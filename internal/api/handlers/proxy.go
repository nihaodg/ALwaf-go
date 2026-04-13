package handlers

import (
	"biubo-waf/internal/config"
	"biubo-waf/internal/core/engine"
	"biubo-waf/internal/core/security"
	"biubo-waf/internal/core/session"
	"biubo-waf/internal/proxy"
	"biubo-waf/internal/storage"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
)

func ProxyHandler(w http.ResponseWriter, r *http.Request) {
	requestID := generateRequestID()

	remoteAddr := getRealIP(r)
	host := r.Host
	if idx := strings.Index(host, ":"); idx != -1 {
		host = host[:idx]
	}

	if host == "" {
		host = config.Settings.Proxy.TargetURL
	}

	db := storage.GetProxyDB(host)
	if db == nil {
		sendError(w, "Internal error", 500)
		return
	}

	if db.IsWhitelisted(remoteAddr) {
		forwardProxy(w, r, requestID, host, remoteAddr, db)
		return
	}

	if db.IsBanned(remoteAddr) {
		sendBlockPage(w, "banned", db)
		return
	}

	challengeToken := getCookie(r, "biubo_challenge")
	if challengeToken == "" {
		deliverChallenge(w, r, host, remoteAddr)
		return
	}

	userAgent := r.UserAgent()
	tokenStatus := security.VerifyChallengeToken(challengeToken, remoteAddr, userAgent)

	switch tokenStatus {
	case security.TokenStatusMissing:
		deliverChallenge(w, r, host, remoteAddr)
		return
	case security.TokenStatusInvalid, security.TokenStatusExpired:
		deliverChallenge(w, r, host, remoteAddr)
		return
	}

	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewBuffer(body))

	args := parseQueryParams(r.URL.RawQuery)

	headers := make(map[string]string)
	for key := range r.Header {
		headers[key] = r.Header.Get(key)
	}

	cookies := make(map[string]string)
	for _, c := range r.Cookies() {
		cookies[c.Name] = c.Value
	}

	detection := engine.DetectRequest(
		r.URL.Path,
		r.Method,
		headers,
		cookies,
		body,
		args,
		db,
	)

	snapshot := map[string]interface{}{
		"remote_addr": remoteAddr,
		"method":      r.Method,
		"url":         r.URL.Path,
		"headers":     headers,
		"cookies":     cookies,
		"form":        parseFormBody(body, r.Header.Get("Content-Type")),
		"json":        parseJSONBody(body),
		"args":        args,
	}

	if detection.IsHacker() {
		logEntry := session.BuildLogEntry(requestID, snapshot, map[string]interface{}{
			"type":         detection.Type,
			"attack_types": detection.AttackTypes,
		}, 403)

		session.CreateSession(requestID, host, logEntry)

		db.BanIP(remoteAddr, strings.Join(detection.AttackTypes, ","), 60)

		sendBlockPage(w, "attack", db)
		return
	}

	logEntry := session.BuildLogEntry(requestID, snapshot, map[string]interface{}{
		"type":         "normal",
		"attack_types": []string{},
	}, 200)

	session.CreateSession(requestID, host, logEntry)

	forwardProxy(w, r, requestID, host, remoteAddr, db)
}

func forwardProxy(w http.ResponseWriter, r *http.Request, requestID, host, remoteAddr string, db *storage.ProxyDB) {
	targetBase := config.Settings.Proxy.TargetURL
	if targetBase == "" {
		targetBase = "http://127.0.0.1:8081"
	}

	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewBuffer(body))

	cookies := make(map[string]string)
	for _, c := range r.Cookies() {
		cookies[c.Name] = c.Value
	}

	resp, err := proxy.ForwardRequest(
		targetBase,
		r.URL.Path,
		r.Method,
		r.Header,
		body,
		cookies,
		r.URL.RawQuery,
	)

	if err != nil {
		log.Printf("Proxy forward error: %v", err)
		sendError(w, "Bad gateway", 502)
		return
	}

	for _, header := range resp.Headers {
		w.Header().Set(header.Key, header.Value)
	}
	w.Header().Set("X-Request-ID", requestID)
	w.Header().Set("X-Content-Type-Options", "nosniff")

	w.WriteHeader(resp.StatusCode)
	w.Write(resp.Body)
}

func deliverChallenge(w http.ResponseWriter, r *http.Request, host, ip string) {
	userAgent := r.UserAgent()
	token := security.GetChallengeToken(ip, userAgent)

	challengePage := generateChallengePage(token, host)

	http.SetCookie(w, &http.Cookie{
		Name:     "biubo_challenge",
		Value:    token,
		Path:     "/",
		MaxAge:   3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(403)
	w.Write([]byte(challengePage))
}

func sendBlockPage(w http.ResponseWriter, reason string, db *storage.ProxyDB) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(403)
	w.Write([]byte(fmt.Sprintf("<html><body><h1>Access Denied</h1><p>Reason: %s</p></body></html>", reason)))
}

func sendError(w http.ResponseWriter, message string, code int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	w.Write([]byte(fmt.Sprintf("<html><body><h1>Error</h1><p>%s</p></body></html>", message)))
}

func generateRequestID() string {
	bytes := make([]byte, 16)
	rand.Read(bytes)
	return hex.EncodeToString(bytes)
}

func getRealIP(r *http.Request) string {
	cfConnectingIP := r.Header.Get("CF-Connecting-IP")
	if cfConnectingIP != "" {
		return cfConnectingIP
	}

	xRealIP := r.Header.Get("X-Real-IP")
	if xRealIP != "" {
		return xRealIP
	}

	xForwardedFor := r.Header.Get("X-Forwarded-For")
	if xForwardedFor != "" {
		parts := strings.Split(xForwardedFor, ",")
		return strings.TrimSpace(parts[0])
	}

	return r.RemoteAddr
}

func getCookie(r *http.Request, name string) string {
	for _, c := range r.Cookies() {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func parseQueryParams(query string) map[string]interface{} {
	result := make(map[string]interface{})
	if query == "" {
		return result
	}

	values, _ := url.ParseQuery(query)
	for key, vals := range values {
		if len(vals) == 1 {
			result[key] = vals[0]
		} else {
			result[key] = vals
		}
	}

	return result
}

func parseFormBody(body []byte, contentType string) map[string]interface{} {
	result := make(map[string]interface{})
	if !strings.Contains(contentType, "application/x-www-form-urlencoded") {
		return result
	}

	values, _ := url.ParseQuery(string(body))
	for key, vals := range values {
		if len(vals) == 1 {
			result[key] = vals[0]
		} else {
			result[key] = vals
		}
	}

	return result
}

func parseJSONBody(body []byte) interface{} {
	if len(body) == 0 {
		return nil
	}

	var result interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil
	}

	return result
}

func generateChallengePage(token, host string) string {
	return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
    <title>Security Check</title>
    <script>
        function solve() {
            var token = "%s";
            document.cookie = "biubo_challenge=" + token + "; path=/; max-age=3600; samesite=lax";
            window.location.reload();
        }
        window.onload = solve;
    </script>
</head>
<body>
    <h1>Security Check in Progress...</h1>
    <p>Please wait while we verify your request.</p>
</body>
</html>`, token)
}
