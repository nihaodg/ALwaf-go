package builtin

import (
	"biubo-waf/internal/plugin"
	"sync"
	"time"
)

type RateLimitPlugin struct {
	plugin.PluginBase
	config   *rateLimitConfig
	requests map[string]*slidingWindow
	mu       sync.RWMutex
}

type rateLimitConfig struct {
	RequestsPerMinute int
	RequestsPerHour   int
	BlockDuration     time.Duration
}

type slidingWindow struct {
	timestamps []int64
	windowSize int64
}

func NewRateLimitPlugin() *RateLimitPlugin {
	return &RateLimitPlugin{
		config: &rateLimitConfig{
			RequestsPerMinute: 60,
			RequestsPerHour:   3600,
			BlockDuration:     5 * time.Minute,
		},
		requests: make(map[string]*slidingWindow),
	}
}

func (p *RateLimitPlugin) Name() string    { return "rate_limit" }
func (p *RateLimitPlugin) Version() string { return "1.0.0" }

func (p *RateLimitPlugin) Init(cfg map[string]interface{}) error {
	if cfg == nil {
		return nil
	}

	if rpm, ok := cfg["requests_per_minute"].(int); ok {
		p.config.RequestsPerMinute = rpm
	}
	if rph, ok := cfg["requests_per_hour"].(int); ok {
		p.config.RequestsPerHour = rph
	}
	if bd, ok := cfg["block_duration_seconds"].(int); ok {
		p.config.BlockDuration = time.Duration(bd) * time.Second
	}

	return nil
}

func (p *RateLimitPlugin) OnRequest(req *plugin.Request) *plugin.Decision {
	if req == nil {
		return nil
	}

	key := req.RemoteAddr
	now := time.Now().Unix()

	p.mu.Lock()
	defer p.mu.Unlock()

	window, exists := p.requests[key]
	if !exists {
		window = &slidingWindow{
			timestamps: make([]int64, 0),
			windowSize: 60,
		}
		p.requests[key] = window
	}

	window.clean(now - 3600)

	if len(window.timestamps) >= p.config.RequestsPerHour {
		return plugin.NewBlockDecision("rate limit: hourly limit exceeded", 100, []string{"rate_limit"})
	}

	window.minuteClean(now - 60)
	if len(window.timestamps) >= p.config.RequestsPerMinute {
		return plugin.NewBlockDecision("rate limit: per-minute limit exceeded", 90, []string{"rate_limit"})
	}

	window.timestamps = append(window.timestamps, now)
	return nil
}

func (p *RateLimitPlugin) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests = make(map[string]*slidingWindow)
	return nil
}

func (w *slidingWindow) clean(before int64) {
	kept := make([]int64, 0, len(w.timestamps))
	for _, ts := range w.timestamps {
		if ts >= before {
			kept = append(kept, ts)
		}
	}
	w.timestamps = kept
}

func (w *slidingWindow) minuteClean(before int64) {
	w.clean(before)
}

func init() {
	plugin.GetManager().Register(NewRateLimitPlugin())
}
