package proxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

type HealthChecker struct {
	lb                 *LoadBalancer
	interval           time.Duration
	timeout            time.Duration
	path               string
	unhealthyThreshold int
	healthyThreshold   int
	stopCh             chan struct{}
}

func NewHealthChecker(lb *LoadBalancer, interval, timeout time.Duration, path string, unhealthyThreshold, healthyThreshold int) *HealthChecker {
	return &HealthChecker{
		lb:                 lb,
		interval:           interval,
		timeout:            timeout,
		path:               path,
		unhealthyThreshold: unhealthyThreshold,
		healthyThreshold:   healthyThreshold,
		stopCh:             make(chan struct{}),
	}
}

func (h *HealthChecker) Start() {
	ticker := time.NewTicker(h.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			h.check()
		case <-h.stopCh:
			return
		}
	}
}

func (h *HealthChecker) Stop() {
	close(h.stopCh)
}

func (h *HealthChecker) check() {
	lb := h.lb
	lb.mu.RLock()
	backends := make([]*Backend, len(lb.backends))
	copy(backends, lb.backends)
	lb.mu.RUnlock()

	client := &http.Client{
		Timeout: h.timeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout: h.timeout,
			}).DialContext,
		},
	}

	for _, backend := range backends {
		go h.checkBackend(client, backend)
	}
}

func (h *HealthChecker) checkBackend(client *http.Client, backend *Backend) {
	url := backend.URL + "/"

	ctx, cancel := context.WithTimeout(context.Background(), h.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		backend.Healthy.Store(false)
		return
	}

	resp, err := client.Do(req)
	if err != nil {
		backend.Healthy.Store(false)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		backend.Healthy.Store(true)
	} else {
		backend.Healthy.Store(false)
	}
}

func (h *HealthChecker) checkBackendV2(client *http.Client, backend *Backend) {
	url := backend.URL + "/"

	ctx, cancel := context.WithTimeout(context.Background(), h.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		backend.Healthy.Store(false)
		return
	}

	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: h.timeout,
		}).DialContext,
	}

	client = &http.Client{Transport: tr}

	resp, err := client.Do(req)
	if err != nil {
		backend.Healthy.Store(false)
		fmt.Printf("Health check failed for %s: %v\n", backend.URL, err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		backend.Healthy.Store(true)
	} else {
		backend.Healthy.Store(false)
		fmt.Printf("Health check unhealthy for %s: status %d\n", backend.URL, resp.StatusCode)
	}
}
