package plugin

import (
	"time"
)

type Request struct {
	ID         string
	Method     string
	URL        string
	Path       string
	Headers    map[string]string
	Cookies    map[string]string
	Body       []byte
	RemoteAddr string
	Host       string
	Timestamp  time.Time
}

type Response struct {
	StatusCode int
	Headers    map[string]string
	Body       []byte
}

type Decision struct {
	Action  string   `json:"action"`
	Score   float64  `json:"score"`
	Message string   `json:"message"`
	Tags    []string `json:"tags"`
}

const (
	ActionAllow = "allow"
	ActionBlock = "block"
	ActionLog   = "log"
)

type Plugin interface {
	Name() string
	Version() string
	Init(config map[string]interface{}) error
	OnRequest(req *Request) *Decision
	OnResponse(req *Request, resp *Response) *Decision
	Close() error
}

type PluginBase struct{}

func (p *PluginBase) Name() string                                 { return "base" }
func (p *PluginBase) Version() string                              { return "1.0.0" }
func (p *PluginBase) Init(_ map[string]interface{}) error          { return nil }
func (p *PluginBase) OnRequest(_ *Request) *Decision               { return nil }
func (p *PluginBase) OnResponse(_ *Request, _ *Response) *Decision { return nil }
func (p *PluginBase) Close() error                                 { return nil }

func NewDecision(action, message string, score float64, tags []string) *Decision {
	return &Decision{
		Action:  action,
		Score:   score,
		Message: message,
		Tags:    tags,
	}
}

func NewBlockDecision(message string, score float64, tags []string) *Decision {
	return NewDecision(ActionBlock, message, score, tags)
}

func NewAllowDecision() *Decision {
	return NewDecision(ActionAllow, "", 0, nil)
}
