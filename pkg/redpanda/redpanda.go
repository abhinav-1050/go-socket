package redpanda

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/scram"
)

type RedpandaSession struct {
	readers map[string]*kafka.Reader
	writer  *kafka.Writer
	mutex   sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	brokers []string
	groupID string
	dialer  *kafka.Dialer

	ready   chan bool
	isReady bool
}

type RedpandaConfig struct {
	Brokers       []string
	Debug         string
	Username      string
	Password      string
	SASLMechanism string
	SASLProtocol  string
	GroupID       string
	IsSASL        bool
	TLSConfig     *tls.Config
}

// NewRedpandaSession initializes a Redpanda (Kafka) producer session.
func NewRedpandaSession(config RedpandaConfig, topic, groupID string) *RedpandaSession {
	ctx, cancel := context.WithCancel(context.Background())

	dialer, err := BuildKafkaDialer(config)
	if err != nil {
		log.Fatal().Err(err).Msg("Kafka dialer setup failed")
	}

	s := &RedpandaSession{
		brokers: config.Brokers,
		groupID: groupID,
		dialer:  dialer,
		readers: make(map[string]*kafka.Reader),
		ctx:     ctx,
		cancel:  cancel,
		ready:   make(chan bool, 1),
	}

	s.writer = &kafka.Writer{
		Addr:                   kafka.TCP(config.Brokers...),
		Balancer:               &kafka.LeastBytes{},
		BatchTimeout:           10 * time.Millisecond,
		Async:                  true,
		AllowAutoTopicCreation: true,
		Transport: &kafka.Transport{
			SASL: dialer.SASLMechanism,
			TLS:  dialer.TLS,
		},
	}

	// Kafka-go is lazy, so we'll just signal ready immediately for now.
	// In a more complex setup, we could probe the brokers here.
	s.setReady(true)

	return s
}

func (s *RedpandaSession) waitReady() {
	s.mutex.Lock()
	if s.isReady {
		s.mutex.Unlock()
		return
	}
	s.mutex.Unlock()

	select {
	case <-s.ready:
	case <-s.ctx.Done():
	}
}

func (s *RedpandaSession) setReady(ready bool) {
	s.mutex.Lock()
	s.isReady = ready
	s.mutex.Unlock()
	if ready {
		select {
		case s.ready <- true:
		default:
		}
	}
}

func (s *RedpandaSession) Push(ex, rt string, data []byte, key string) error {
	s.waitReady()

	topic := rt
	if ex != "" {
		topic = ex
	}

	return s.writer.WriteMessages(s.ctx, kafka.Message{
		Topic: topic,
		Value: data,
		Key:   []byte(key),
	})
}

// Stream continuously reads messages from a topic and passes them to a consumer function.
func (s *RedpandaSession) Stream(topic string, consumer func(kafka.Message)) error {
	s.mutex.Lock()

	if _, exists := s.readers[topic]; exists {
		s.mutex.Unlock()
		log.Warn().Msgf("Already streaming topic: %s", topic)
		return nil
	}

	s.mutex.Unlock()

	reader := kafka.NewReader(kafka.ReaderConfig{
		Brokers:     s.brokers,
		GroupID:     s.groupID,
		Topic:       topic,
		StartOffset: kafka.FirstOffset,
		MinBytes:    1,
		MaxBytes:    10e6,
		MaxWait:     10 * time.Millisecond,
		Dialer:      s.dialer,
	})

	s.mutex.Lock()
	s.readers[topic] = reader
	s.mutex.Unlock()

	go func() {
		log.Info().Msgf("Started consuming Redpanda topic: %s", topic)
		for {
			select {
			case <-s.ctx.Done():
				log.Info().Msgf("Stopped consuming topic: %s", topic)
				return
			default:
				m, err := reader.ReadMessage(s.ctx)
				if err != nil {
					if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
						log.Warn().Msgf("Redpanda consumer context closed for topic: %s", topic)
						return
					}
					log.Error().Err(err).Msgf("Redpanda Read failed on topic: %s, error: %v", topic, err)
					time.Sleep(time.Second)
					continue
				}
				consumer(m)
			}
		}
	}()
	return nil
}

// Close shuts down the session: all readers and the writer.
func (s *RedpandaSession) Close() error {
	log.Info().Msg("Closing Redpanda session")
	s.cancel()

	s.mutex.Lock()
	defer s.mutex.Unlock()

	for topic, reader := range s.readers {
		if err := reader.Close(); err != nil {
			log.Error().Err(err).Msgf("Error closing reader for topic %s", topic)
		}
	}
	s.readers = nil

	if s.writer != nil {
		if err := s.writer.Close(); err != nil {
			log.Error().Err(err).Msg("Error closing writer")
		}
	}

	return nil
}
func BuildKafkaDialer(config RedpandaConfig) (*kafka.Dialer, error) {
	if config.IsSASL {
		return BuildSASLDialer(config.TLSConfig, config)
	}

	return &kafka.Dialer{
		Timeout:   10 * time.Second,
		DualStack: true,
		TLS:       config.TLSConfig,
	}, nil
}

func BuildSASLDialer(tlsConfig *tls.Config, config RedpandaConfig) (*kafka.Dialer, error) {
	mech, err := scram.Mechanism(scram.SHA512, config.Username, config.Password)
	if err != nil {
		return nil, fmt.Errorf("failed creating SCRAM mechanism: %w", err)
	}

	return &kafka.Dialer{
		Timeout:       10 * time.Second,
		DualStack:     true,
		TLS:           tlsConfig,
		SASLMechanism: mech,
	}, nil
}
