package proxy

import (
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

type LoadBalancer struct {
	backends    []*Backend
	strategy    BalanceStrategy
	current     uint32
	healthCheck *HealthChecker
	mu          sync.RWMutex
}

type Backend struct {
	URL         string
	Weight      int
	MaxConns    int
	ActiveConns int32
	Healthy     atomic.Bool
	Fails       int32
	CircuitOpen atomic.Bool
	Host        string
}

type BalanceStrategy interface {
	Select(*LoadBalancer) *Backend
	Name() string
}

type RoundRobinStrategy struct{}

func (s *RoundRobinStrategy) Select(lb *LoadBalancer) *Backend {
	backends := lb.getHealthyBackends()
	if len(backends) == 0 {
		return nil
	}

	idx := atomic.AddUint32(&lb.current, 1)
	return backends[int(idx-1)%len(backends)]
}

func (s *RoundRobinStrategy) Name() string { return "round_robin" }

type LeastConnStrategy struct{}

func (s *LeastConnStrategy) Select(lb *LoadBalancer) *Backend {
	backends := lb.getHealthyBackends()
	if len(backends) == 0 {
		return nil
	}

	var selected *Backend
	var minConns int32 = 1<<31 - 1

	for _, b := range backends {
		conns := atomic.LoadInt32(&b.ActiveConns)
		if conns < minConns {
			minConns = conns
			selected = b
		}
	}

	return selected
}

func (s *LeastConnStrategy) Name() string { return "least_conn" }

type IPHashStrategy struct {
	ipMap map[string]*Backend
	mu    sync.RWMutex
}

func NewIPHashStrategy() *IPHashStrategy {
	return &IPHashStrategy{
		ipMap: make(map[string]*Backend),
	}
}

func (s *IPHashStrategy) Select(lb *LoadBalancer) *Backend {
	backends := lb.getHealthyBackends()
	if len(backends) == 0 {
		return nil
	}

	idx := len(backends) - 1
	return backends[idx]
}

func (s *IPHashStrategy) Name() string { return "ip_hash" }

type RandomStrategy struct{}

func (s *RandomStrategy) Select(lb *LoadBalancer) *Backend {
	backends := lb.getHealthyBackends()
	if len(backends) == 0 {
		return nil
	}

	idx := time.Now().UnixNano() % int64(len(backends))
	return backends[idx]
}

func (s *RandomStrategy) Name() string { return "random" }

func NewLoadBalancer(backends []*Backend, strategy BalanceStrategy) *LoadBalancer {
	lb := &LoadBalancer{
		backends: backends,
		strategy: strategy,
	}

	if strategy == nil {
		lb.strategy = &RoundRobinStrategy{}
	}

	for _, b := range backends {
		b.Healthy.Store(true)
		parsedURL, _ := parseURL(b.URL)
		b.Host = parsedURL
	}

	lb.healthCheck = NewHealthChecker(lb, 10*time.Second, 5*time.Second, "/", 3, 2)
	go lb.healthCheck.Start()

	return lb
}

func (lb *LoadBalancer) SelectBackend() *Backend {
	lb.mu.RLock()
	defer lb.mu.RUnlock()
	return lb.strategy.Select(lb)
}

func (lb *LoadBalancer) getHealthyBackends() []*Backend {
	lb.mu.RLock()
	defer lb.mu.RUnlock()

	healthy := make([]*Backend, 0)
	for _, b := range lb.backends {
		if b.Healthy.Load() && !b.CircuitOpen.Load() {
			healthy = append(healthy, b)
		}
	}

	if len(healthy) == 0 {
		healthy = lb.backends[:1]
	}

	return healthy
}

func (lb *LoadBalancer) AddBackend(backend *Backend) error {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	backend.Healthy.Store(true)
	parsedURL, _ := parseURL(backend.URL)
	backend.Host = parsedURL

	lb.backends = append(lb.backends, backend)
	return nil
}

func (lb *LoadBalancer) RemoveBackend(url string) error {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	for i, b := range lb.backends {
		if b.URL == url {
			lb.backends = append(lb.backends[:i], lb.backends[i+1:]...)
			return nil
		}
	}

	return fmt.Errorf("backend not found: %s", url)
}

func (lb *LoadBalancer) ForwardRequest(req *http.Request) (*http.Response, error) {
	backend := lb.SelectBackend()
	if backend == nil {
		return nil, fmt.Errorf("no available backend")
	}

	atomic.AddInt32(&backend.ActiveConns, 1)
	defer atomic.AddInt32(&backend.ActiveConns, -1)

	if backend.CircuitOpen.Load() {
		return nil, fmt.Errorf("circuit breaker open for %s", backend.URL)
	}

	url := backend.URL + req.URL.Path
	if req.URL.RawQuery != "" {
		url += "?" + req.URL.RawQuery
	}

	forwardReq, err := http.NewRequest(req.Method, url, req.Body)
	if err != nil {
		return nil, err
	}

	forwardReq.Header = make(http.Header)
	for k, v := range req.Header {
		for _, val := range v {
			forwardReq.Header.Add(k, val)
		}
	}
	forwardReq.Host = backend.Host

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}

	resp, err := client.Do(forwardReq)
	if err != nil {
		fails := atomic.AddInt32(&backend.Fails, 1)
		if fails >= 5 {
			backend.CircuitOpen.Store(true)
			go func() {
				time.Sleep(30 * time.Second)
				backend.CircuitOpen.Store(false)
				atomic.StoreInt32(&backend.Fails, 0)
			}()
		}
		return nil, err
	}

	atomic.StoreInt32(&backend.Fails, 0)
	return resp, nil
}

func (lb *LoadBalancer) Close() error {
	if lb.healthCheck != nil {
		lb.healthCheck.Stop()
	}
	return nil
}

func (lb *LoadBalancer) GetStats() map[string]interface{} {
	lb.mu.RLock()
	defer lb.mu.RUnlock()

	backends := make([]map[string]interface{}, 0, len(lb.backends))
	for _, b := range lb.backends {
		backends = append(backends, map[string]interface{}{
			"url":          b.URL,
			"healthy":      b.Healthy.Load(),
			"active_conns": atomic.LoadInt32(&b.ActiveConns),
			"circuit_open": b.CircuitOpen.Load(),
		})
	}

	return map[string]interface{}{
		"strategy": lb.strategy.Name(),
		"backends": backends,
	}
}

func parseURL(rawURL string) (host string, err error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	return parsed.Host, nil
}
