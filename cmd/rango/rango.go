package main

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"math/rand"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/openware/rango/pkg/amqp"
	"github.com/openware/rango/pkg/auth"
	"github.com/openware/rango/pkg/metrics"
	"github.com/openware/rango/pkg/redpanda"
	"github.com/openware/rango/pkg/routing"
)

var (
	wsAddr        = flag.String("ws-addr", "", "http service address")
	amqpAddr      = flag.String("amqp-addr", "", "AMQP server address")
	pubKey        = flag.String("pubKey", "config/rsa-key.pub", "Path to public key")
	exName        = flag.String("exchange", "peatio.events.ranger", "Exchange name of upstream messages")
	redpandaGrpID = flag.String("group-id", "messaging.events.ranger", "Group ID for the consumers.")
	topicPrefix   = flag.String("topic-prefix", "messaging.events.", "Topic Prefix for redpanda")
)

const prefix = "Bearer "

type httpHanlder func(w http.ResponseWriter, r *http.Request)

func token(r *http.Request) string {
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(string(authHeader), prefix) {
		return ""
	}

	return authHeader[len(prefix):]
}

func authHandler(h httpHanlder, key *rsa.PublicKey, mustAuth bool) httpHanlder {
	return func(w http.ResponseWriter, r *http.Request) {
		auth, err := auth.ParseAndValidate(token(r), key)

		if err != nil && mustAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		if err == nil {
			r.Header.Set("JwtUID", auth.UID)
			r.Header.Set("JwtRole", auth.Role)
		} else {
			r.Header.Del("JwtUID")
			r.Header.Del("JwtRole")
		}
		h(w, r)
	}
}

func setupLogger() {
	logLevel, ok := os.LookupEnv("LOG_LEVEL")
	if ok {
		level, err := zerolog.ParseLevel(strings.ToLower(logLevel))
		if err != nil {
			panic(err)
		}

		zerolog.SetGlobalLevel(level)
		return
	}

	zerolog.SetGlobalLevel(zerolog.DebugLevel)
}

func getPublicKey() (pub *rsa.PublicKey, err error) {
	ks := auth.KeyStore{}
	encPem := os.Getenv("JWT_PUBLIC_KEY")

	if encPem != "" {
		err = ks.LoadPublicKeyFromString(encPem)
	} else {
		err = ks.LoadPublicKeyFromFile(*pubKey)
	}
	if err != nil {
		return nil, err
	}
	if ks.PublicKey == nil {
		return nil, fmt.Errorf("Failed to load public key.")
	}
	return ks.PublicKey, nil
}

func getEnv(name, value string) string {
	v := os.Getenv(name)
	if v == "" {
		return value
	}
	return v
}

func getAMQPConnectionURL() string {
	if *amqpAddr != "" {
		return *amqpAddr
	}

	user := getEnv("RABBITMQ_USER", "guest")
	pass := getEnv("RABBITMQ_PASSWORD", "guest")
	host := getEnv("RABBITMQ_HOST", "localhost")
	port := getEnv("RABBITMQ_PORT", "5672")

	return fmt.Sprintf("amqp://%s:%s@%s:%s", user, pass, host, port)
}

func getRedpandaConfig() (redpanda.RedpandaConfig, error) {
	isSSL, _ := strconv.ParseBool(getEnv("REDPANDA_SSL", "false"))
	isSASL, _ := strconv.ParseBool(getEnv("REDPANDA_SASL", "false"))
	sslSkipVerify, _ := strconv.ParseBool(getEnv("REDPANDA_SSL_SKIP_VERIFY", "true"))

	var tlsConfig *tls.Config

	if isSSL || isSASL {
		var certificates []tls.Certificate
		brokerCertPath := getEnv("REDPANDA_BROKER_CERT", "")
		brokerKeyPath := getEnv("REDPANDA_BROKER_KEY", "")

		if brokerCertPath != "" && brokerKeyPath != "" {
			certBytes, err := os.ReadFile(brokerCertPath)
			if err != nil {
				return redpanda.RedpandaConfig{}, fmt.Errorf("failed to read Broker Cert: %w", err)
			}
			keyBytes, err := os.ReadFile(brokerKeyPath)
			if err != nil {
				return redpanda.RedpandaConfig{}, fmt.Errorf("failed to read Broker Key: %w", err)
			}

			cert, err := tls.X509KeyPair(certBytes, keyBytes)
			if err != nil {
				return redpanda.RedpandaConfig{}, fmt.Errorf("failed loading X509 key pair: %w", err)
			}
			certificates = []tls.Certificate{cert}
		}

		var caPool *x509.CertPool
		caCertPath := getEnv("REDPANDA_CA_CERT", "")
		if caCertPath != "" {
			caBytes, err := os.ReadFile(caCertPath)
			if err != nil {
				return redpanda.RedpandaConfig{}, fmt.Errorf("failed to read CA Cert: %w", err)
			}

			caPool = x509.NewCertPool()
			if !caPool.AppendCertsFromPEM(caBytes) {
				return redpanda.RedpandaConfig{}, fmt.Errorf("failed appending CA cert to pool")
			}
		}

		tlsConfig = &tls.Config{
			Certificates:       certificates,
			RootCAs:            caPool,
			InsecureSkipVerify: sslSkipVerify,
		}
	}

	return redpanda.RedpandaConfig{
		Brokers:       strings.Split(getEnv("REDPANDA_BROKER", ""), ","),
		Username:      getEnv("REDPANDA_USERNAME", ""),
		Password:      getEnv("REDPANDA_PASSWORD", ""),
		IsSASL:        isSASL,
		TLSConfig:     tlsConfig,
		SASLMechanism: getEnv("REDPANDA_SASL_MECHANISM", ""),
		SASLProtocol:  getEnv("REDPANDA_SASL_PROTOCOL", ""),
		GroupID:       getEnv("REDPANDA_GROUP_ID", ""),
		Debug:         getEnv("REDPANDA_DEBUG", ""),
	}, nil
}

func getServerAddress() string {
	if *wsAddr != "" {
		return *wsAddr
	}
	host := getEnv("RANGER_HOST", "0.0.0.0")
	port := getEnv("RANGER_PORT", "8080")
	return fmt.Sprintf("%s:%s", host, port)
}

func getRBACConfig() map[string][]string {
	envs := os.Environ()

	rbacEnv := filterPrefixed("RANGO_RBAC_", envs)

	return envToMatrix(rbacEnv, "RANGO_RBAC_")
}

func envToMatrix(env []string, trimPrefix string) map[string][]string {
	matr := make(map[string][]string)

	for _, rec := range env {
		kv := strings.Split(rec, "=")
		key := strings.ToLower(strings.TrimPrefix(kv[0], trimPrefix))
		value := strings.Split(kv[1], ",")

		matr[key] = value
	}

	return matr
}

func filterPrefixed(prefix string, arr []string) []string {
	var res []string

	for _, rec := range arr {
		if strings.HasPrefix(rec, prefix) {
			res = append(res, rec)
		}
	}

	return res
}

func main() {
	flag.Parse()

	setupLogger()

	metrics.Enable()

	rbac := getRBACConfig()
	var hub *routing.Hub
	pub, err := getPublicKey()
	if err != nil {
		log.Error().Msgf("Loading public key failed: %s", err.Error())
		time.Sleep(2 * time.Second)
		return
	}

	rand.Seed(time.Now().UnixNano())
	instanceID := fmt.Sprintf("%d", rand.Int())

	source := getEnv("MESSAGE_BROKER", "redpanda")
	if source == "amqp" {
		globalQName := fmt.Sprintf("rango.instance.%s", instanceID)
		privateQName := fmt.Sprintf("rango.instance.private-%s", instanceID)

		// Establish AMQP session for all non private events
		globalMq, err := amqp.NewAMQPSession(getAMQPConnectionURL())
		if err != nil {
			log.Fatal().Msgf("creating new AMQP session failed: %s", err.Error())
			return
		}
		err = globalMq.Stream(*exName, globalQName, "#", hub.SkipPrivateMsg)
		defer globalMq.Close(globalQName)

		if err != nil {
			log.Fatal().Msgf("AMQP init failed: %s", err.Error())
			return
		}

		// Establish AMQP session for private events
		privateMq, err := amqp.NewAMQPSession(getAMQPConnectionURL())
		if err != nil {
			log.Fatal().Msgf("creating new AMQP session failed: %s", err.Error())
			return
		}
		hub = routing.NewHub(rbac, privateMq)
		err = privateMq.Stream(*exName, privateQName, "private.#", hub.ReceiveMsg)
		defer privateMq.Close(privateQName)

		if err != nil {
			log.Fatal().Msgf("AMQP init failed: %s", err.Error())
			return
		}
	} else {
		uniqueGroupID := *redpandaGrpID + "-" + instanceID

		rpConfig, err := getRedpandaConfig()
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to load Redpanda configuration")
		}

		globalSession := redpanda.NewRedpandaSession(rpConfig, *topicPrefix+"public", uniqueGroupID)
		if err := globalSession.Stream(*topicPrefix+"public", hub.HandleKafkaMsg); err != nil {
			log.Fatal().Msgf("creating new Redpanda session failed: %s", err.Error())
		}
		defer globalSession.Close()

		privateSession := redpanda.NewRedpandaSession(rpConfig, *topicPrefix+"private", uniqueGroupID)
		hub = routing.NewHub(rbac, privateSession)
		if err := privateSession.Stream(*topicPrefix+"private", hub.HandleKafkaMsg); err != nil {
			log.Fatal().Msgf("creating new Redpanda session failed: %s", err.Error())
		}

		defer privateSession.Close()
	}

	go hub.ListenWebsocketEvents()

	wsHandler := func(w http.ResponseWriter, r *http.Request) {
		routing.NewClient(hub, w, r)
	}

	http.HandleFunc("/private", authHandler(wsHandler, pub, true))
	http.HandleFunc("/public", authHandler(wsHandler, pub, false))
	http.HandleFunc("/", authHandler(wsHandler, pub, false))

	go http.ListenAndServe(":4242", promhttp.Handler())

	log.Printf("Listenning on %s", getServerAddress())
	err = http.ListenAndServe(getServerAddress(), nil)
	if err != nil {
		log.Fatal().Msg("ListenAndServe failed: " + err.Error())
	}
}
