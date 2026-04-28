package routing

type Broker interface {
	Push(ex, rt string, data []byte, key string) error
}
