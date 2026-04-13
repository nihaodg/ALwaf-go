package builtin

import (
	"biubo-waf/internal/plugin"
	"biubo-waf/internal/utils"
	"strings"
	"sync"
)

type GeoBlockPlugin struct {
	plugin.PluginBase
	config       *geoBlockConfig
	blockedCache map[string]bool
	mu           sync.RWMutex
}

type geoBlockConfig struct {
	BlockedCountries []string
	BlockUnknown     bool
}

func NewGeoBlockPlugin() *GeoBlockPlugin {
	return &GeoBlockPlugin{
		config: &geoBlockConfig{
			BlockedCountries: []string{},
			BlockUnknown:     false,
		},
		blockedCache: make(map[string]bool),
	}
}

func (p *GeoBlockPlugin) Name() string    { return "geo_block" }
func (p *GeoBlockPlugin) Version() string { return "1.0.0" }

func (p *GeoBlockPlugin) Init(cfg map[string]interface{}) error {
	if cfg == nil {
		return nil
	}

	if countries, ok := cfg["blocked_countries"].([]interface{}); ok {
		for _, c := range countries {
			if s, ok := c.(string); ok {
				p.config.BlockedCountries = append(p.config.BlockedCountries, strings.ToUpper(s))
			}
		}
	}

	if blockUnknown, ok := cfg["block_unknown"].(bool); ok {
		p.config.BlockUnknown = blockUnknown
	}

	return nil
}

func (p *GeoBlockPlugin) OnRequest(req *plugin.Request) *plugin.Decision {
	if req == nil {
		return nil
	}

	ip := req.RemoteAddr

	p.mu.RLock()
	blocked, ok := p.blockedCache[ip]
	p.mu.RUnlock()

	if ok {
		if blocked {
			return plugin.NewBlockDecision("geo block: country blocked", 100, []string{"geo_block"})
		}
		return nil
	}

	info := utils.GetIPInfo(ip)
	country := ""
	if info != nil {
		country = strings.ToUpper(info.Country)
	}

	blocked = false
	if country == "" && p.config.BlockUnknown {
		blocked = true
	} else if country != "" {
		for _, blockedCountry := range p.config.BlockedCountries {
			if country == blockedCountry {
				blocked = true
				break
			}
		}
	}

	p.mu.Lock()
	p.blockedCache[ip] = blocked
	p.mu.Unlock()

	if blocked {
		return plugin.NewBlockDecision("geo block: country "+country+" blocked", 100, []string{"geo_block"})
	}

	return nil
}

func (p *GeoBlockPlugin) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.blockedCache = make(map[string]bool)
	return nil
}

func init() {
	plugin.GetManager().Register(NewGeoBlockPlugin())
}
