package plugin

import (
	"fmt"
	"plugin"
	"sync"
)

type Manager struct {
	plugins map[string]Plugin
	lock    sync.RWMutex
	configs map[string]map[string]interface{}
}

var defaultManager *Manager

func init() {
	defaultManager = NewManager()
}

func NewManager() *Manager {
	return &Manager{
		plugins: make(map[string]Plugin),
		configs: make(map[string]map[string]interface{}),
	}
}

func GetManager() *Manager {
	return defaultManager
}

func (m *Manager) Register(p Plugin) error {
	m.lock.Lock()
	defer m.lock.Unlock()

	name := p.Name()
	if _, exists := m.plugins[name]; exists {
		return fmt.Errorf("plugin %s already registered", name)
	}

	if cfg, exists := m.configs[name]; exists {
		if err := p.Init(cfg); err != nil {
			return fmt.Errorf("failed to init plugin %s: %w", name, err)
		}
	} else {
		if err := p.Init(nil); err != nil {
			return fmt.Errorf("failed to init plugin %s: %w", name, err)
		}
	}

	m.plugins[name] = p
	return nil
}

func (m *Manager) Unregister(name string) error {
	m.lock.Lock()
	defer m.lock.Unlock()

	p, exists := m.plugins[name]
	if !exists {
		return fmt.Errorf("plugin %s not found", name)
	}

	if err := p.Close(); err != nil {
		return fmt.Errorf("failed to close plugin %s: %w", name, err)
	}

	delete(m.plugins, name)
	return nil
}

func (m *Manager) Get(name string) (Plugin, bool) {
	m.lock.RLock()
	defer m.lock.RUnlock()

	p, ok := m.plugins[name]
	return p, ok
}

func (m *Manager) List() []string {
	m.lock.RLock()
	defer m.lock.RUnlock()

	names := make([]string, 0, len(m.plugins))
	for name := range m.plugins {
		names = append(names, name)
	}
	return names
}

func (m *Manager) SetConfig(name string, cfg map[string]interface{}) {
	m.lock.Lock()
	defer m.lock.Unlock()

	m.configs[name] = cfg
}

func (m *Manager) ProcessRequest(req *Request) *Decision {
	m.lock.RLock()
	defer m.lock.RUnlock()

	var worst *Decision

	for _, p := range m.plugins {
		if d := p.OnRequest(req); d != nil {
			if worst == nil || d.Score > worst.Score {
				worst = d
			}
			if d.Action == ActionBlock && d.Score >= 80 {
				return d
			}
		}
	}

	return worst
}

func (m *Manager) ProcessResponse(req *Request, resp *Response) *Decision {
	m.lock.RLock()
	defer m.lock.RUnlock()

	var worst *Decision

	for _, p := range m.plugins {
		if d := p.OnResponse(req, resp); d != nil {
			if worst == nil || d.Score > worst.Score {
				worst = d
			}
		}
	}

	return worst
}

func (m *Manager) Close() error {
	m.lock.Lock()
	defer m.lock.Unlock()

	for name, p := range m.plugins {
		if err := p.Close(); err != nil {
			return fmt.Errorf("failed to close plugin %s: %w", name, err)
		}
	}

	m.plugins = make(map[string]Plugin)
	return nil
}

func LoadFromFile(path string) (Plugin, error) {
	p, err := plugin.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open plugin: %w", err)
	}

	symPlugin, err := p.Lookup("Plugin")
	if err != nil {
		return nil, fmt.Errorf("failed to find Plugin symbol: %w", err)
	}

	var ok bool
	var pl Plugin
	if pl, ok = symPlugin.(Plugin); !ok {
		return nil, fmt.Errorf("Plugin symbol does not implement Plugin interface")
	}

	return pl, nil
}
