package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/viper"
)

var Settings *Config

type Config struct {
	Server    ServerConfig    `mapstructure:"server"`
	WAF       WAFConfig       `mapstructure:"waf"`
	LLM       LLMConfig       `mapstructure:"llm"`
	Storage   StorageConfig   `mapstructure:"storage"`
	Security  SecurityConfig  `mapstructure:"security"`
	Dashboard DashboardConfig `mapstructure:"dashboard"`
	Proxy     ProxyConfig     `mapstructure:"proxy"`
}

type ServerConfig struct {
	Host string `mapstructure:"host"`
	Port int    `mapstructure:"port"`
}

type WAFConfig struct {
	CacheTTL          int    `mapstructure:"cache_ttl"`
	CacheGCInterval   int    `mapstructure:"cache_gc_interval"`
	SessionTimeout    int    `mapstructure:"session_timeout"`
	SessionGCInterval int    `mapstructure:"session_gc_interval"`
	LogRetentionDays  int    `mapstructure:"log_retention_days"`
	LogAutoDelete     bool   `mapstructure:"log_auto_delete"`
	LogRetain         string `mapstructure:"log_retain"`
}

type LLMConfig struct {
	APIKey  string `mapstructure:"api_key"`
	APIURL  string `mapstructure:"api_url"`
	Model   string `mapstructure:"model"`
	Timeout int    `mapstructure:"timeout"`
}

type StorageConfig struct {
	DBRoot       string `mapstructure:"db_root"`
	TemplateRoot string `mapstructure:"template_root"`
	PageRoot     string `mapstructure:"page_root"`
}

type SecurityConfig struct {
	ChallengeSecret string   `mapstructure:"challenge_secret"`
	CORSOrigins     []string `mapstructure:"cors_origins"`
	HostForward     bool     `mapstructure:"host_forward"`
	HTTPSEnabled    bool     `mapstructure:"https_enabled"`
	HTTPSPort       int      `mapstructure:"https_port"`
	TOTPDashboard   bool     `mapstructure:"totp_dashboard"`
	TOTPIssuer      string   `mapstructure:"totp_issuer"`
}

type DashboardConfig struct {
	Path string `mapstructure:"path"`
}

type ProxyConfig struct {
	TargetURL string `mapstructure:"target_url"`
}

func (s *ServerConfig) Address() string {
	return fmt.Sprintf("%s:%d", s.Host, s.Port)
}

func (w *WAFConfig) CacheTTLSeconds() time.Duration {
	return time.Duration(w.CacheTTL) * time.Second
}

func (w *WAFConfig) CacheGCIntervalSeconds() time.Duration {
	return time.Duration(w.CacheGCInterval) * time.Second
}

func (w *WAFConfig) SessionTimeoutSeconds() time.Duration {
	return time.Duration(w.SessionTimeout) * time.Second
}

func (w *WAFConfig) SessionGCIntervalSeconds() time.Duration {
	return time.Duration(w.SessionGCInterval) * time.Second
}

func (l *LLMConfig) TimeoutSeconds() time.Duration {
	return time.Duration(l.Timeout) * time.Second
}

func (s *SecurityConfig) IsOriginAllowed(origin string) bool {
	for _, allowed := range s.CORSOrigins {
		if allowed == "*" || allowed == origin {
			return true
		}
		if strings.HasSuffix(allowed, ".monkeycode-ai.online") {
			if strings.HasSuffix(origin, ".monkeycode-ai.online") {
				return true
			}
		}
	}
	return false
}

func Load(configPath string) error {
	viper.SetConfigFile(configPath)
	viper.SetConfigType("yaml")

	viper.SetDefault("server.host", "0.0.0.0")
	viper.SetDefault("server.port", 8080)
	viper.SetDefault("waf.cache_ttl", 300)
	viper.SetDefault("waf.cache_gc_interval", 60)
	viper.SetDefault("waf.session_timeout", 3600)
	viper.SetDefault("waf.session_gc_interval", 300)
	viper.SetDefault("waf.log_retention_days", 7)
	viper.SetDefault("waf.log_auto_delete", true)
	viper.SetDefault("llm.api_url", "https://api.openai.com/v1/chat/completions")
	viper.SetDefault("llm.model", "gpt-4")
	viper.SetDefault("llm.timeout", 30)
	viper.SetDefault("storage.db_root", "./data")
	viper.SetDefault("storage.template_root", "./templates")
	viper.SetDefault("storage.page_root", "./page")
	viper.SetDefault("security.challenge_secret", "default-secret-change-in-production")
	viper.SetDefault("security.cors_origins", []string{"*"})
	viper.SetDefault("security.host_forward", false)
	viper.SetDefault("security.https_enabled", false)
	viper.SetDefault("security.https_port", 8443)
	viper.SetDefault("security.totp_dashboard", false)
	viper.SetDefault("security.totp_issuer", "ALwaf-go")
	viper.SetDefault("dashboard.path", "/dashboard")
	viper.SetDefault("proxy.target_url", "http://127.0.0.1:8081")

	if err := viper.ReadInConfig(); err != nil {
		return fmt.Errorf("failed to read config file: %w", err)
	}

	Settings = &Config{}
	if err := viper.Unmarshal(Settings); err != nil {
		return fmt.Errorf("failed to unmarshal config: %w", err)
	}

	return nil
}
