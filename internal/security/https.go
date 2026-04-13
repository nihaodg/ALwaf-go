package security

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
)

type HTTPSRedirect struct {
	enabled  bool
	port     int
	excludes []string
}

func NewHTTPSRedirect(port int) *HTTPSRedirect {
	return &HTTPSRedirect{
		enabled:  true,
		port:     port,
		excludes: make([]string, 0),
	}
}

func (h *HTTPSRedirect) Enable() {
	h.enabled = true
}

func (h *HTTPSRedirect) Disable() {
	h.enabled = false
}

func (h *HTTPSRedirect) AddExclude(pattern string) {
	h.excludes = append(h.excludes, pattern)
}

func (h *HTTPSRedirect) IsExcluded(path string) bool {
	for _, pattern := range h.excludes {
		if strings.Contains(path, pattern) {
			return true
		}
	}
	return false
}

func (h *HTTPSRedirect) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.enabled {
			next.ServeHTTP(w, r)
			return
		}

		if h.IsExcluded(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		if r.TLS != nil {
			next.ServeHTTP(w, r)
			return
		}

		proto := r.Header.Get("X-Forwarded-Proto")
		if proto == "https" {
			next.ServeHTTP(w, r)
			return
		}

		host := r.Host
		if strings.Contains(host, ":") {
			host = strings.Split(host, ":")[0]
		}

		redirectURL := "https://" + host
		if h.port != 443 {
			redirectURL = "https://" + host + ":" + fmt.Sprintf("%d", h.port)
		}

		redirectURL += r.URL.RequestURI()

		http.Redirect(w, r, redirectURL, http.StatusMovedPermanently)
	})
}

type TLSConfig struct {
	CertFile   string
	KeyFile    string
	MinVersion uint16
}

func (t *TLSConfig) GetTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: t.MinVersion,
		CurvePreferences: []tls.CurveID{
			tls.CurveP256,
			tls.X25519,
		},
		PreferServerCipherSuites: true,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
}

func IsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}

	proto := r.Header.Get("X-Forwarded-Proto")
	if proto == "https" {
		return true
	}

	cfVisitor := r.Header.Get("CF-Visitor")
	if strings.Contains(cfVisitor, "https") {
		return true
	}

	return false
}

func GetRemoteAddr(r *http.Request) string {
	if cdnIP := r.Header.Get("CF-Connecting-IP"); cdnIP != "" {
		return cdnIP
	}

	if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
		return realIP
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}

	return r.RemoteAddr
}
