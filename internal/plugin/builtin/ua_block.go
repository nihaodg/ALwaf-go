package builtin

import (
	"biubo-waf/internal/plugin"
	"regexp"
	"strings"
	"sync"
)

type UABlockPlugin struct {
	plugin.PluginBase
	config          *uaBlockConfig
	blockedPatterns []*regexp.Regexp
	mu              sync.RWMutex
}

type uaBlockConfig struct {
	BlockedPatterns []string
	BlockBots       bool
	BlockedBots     []string
}

func NewUABlockPlugin() *UABlockPlugin {
	return &UABlockPlugin{
		config: &uaBlockConfig{
			BlockedPatterns: []string{},
			BlockBots:       true,
			BlockedBots: []string{
				"curl", "wget", "python-requests", "go-http", "java/",
				"libwww", "apache-httpclient", "okhttp",
			},
		},
		blockedPatterns: make([]*regexp.Regexp, 0),
	}
}

func (p *UABlockPlugin) Name() string    { return "ua_block" }
func (p *UABlockPlugin) Version() string { return "1.0.0" }

func (p *UABlockPlugin) Init(cfg map[string]interface{}) error {
	if cfg == nil {
		return nil
	}

	if patterns, ok := cfg["blocked_patterns"].([]interface{}); ok {
		for _, pattern := range patterns {
			if s, ok := pattern.(string); ok {
				if re, err := regexp.Compile(strings.ToLower(s)); err == nil {
					p.blockedPatterns = append(p.blockedPatterns, re)
				}
			}
		}
	}

	if blockBots, ok := cfg["block_bots"].(bool); ok {
		p.config.BlockBots = blockBots
	}

	if bots, ok := cfg["blocked_bots"].([]interface{}); ok {
		p.config.BlockedBots = make([]string, 0)
		for _, bot := range bots {
			if s, ok := bot.(string); ok {
				p.config.BlockedBots = append(p.config.BlockedBots, strings.ToLower(s))
			}
		}
	}

	return nil
}

func (p *UABlockPlugin) OnRequest(req *plugin.Request) *plugin.Decision {
	if req == nil {
		return nil
	}

	ua := strings.ToLower(req.Headers["User-Agent"])

	if ua == "" && p.config.BlockBots {
		return plugin.NewBlockDecision("ua block: empty user-agent", 70, []string{"ua_block"})
	}

	for _, pattern := range p.blockedPatterns {
		if pattern.MatchString(ua) {
			return plugin.NewBlockDecision("ua block: matched blocked pattern", 90, []string{"ua_block"})
		}
	}

	if p.config.BlockBots && ua != "" {
		for _, bot := range p.config.BlockedBots {
			if strings.Contains(ua, bot) {
				return plugin.NewBlockDecision("ua block: known bot detected", 85, []string{"ua_block", "bot"})
			}
		}
	}

	return nil
}

func (p *UABlockPlugin) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.blockedPatterns = make([]*regexp.Regexp, 0)
	return nil
}

func init() {
	plugin.GetManager().Register(NewUABlockPlugin())
}
