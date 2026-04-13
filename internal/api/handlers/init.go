package handlers

import (
	"biubo-waf/internal/config"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

func InitPageHandler(w http.ResponseWriter, r *http.Request) {
	serveStaticPage(w, r, "init.html")
}

func IndexPageHandler(w http.ResponseWriter, r *http.Request) {
	serveStaticPage(w, r, "index.html")
}

func SettingsPageHandler(w http.ResponseWriter, r *http.Request) {
	serveStaticPage(w, r, "settings.html")
}

func serveStaticPage(w http.ResponseWriter, r *http.Request, pageName string) {
	pagePath := filepath.Join(config.Settings.Storage.PageRoot, pageName)

	data, err := os.ReadFile(pagePath)
	if err != nil {
		http.Error(w, "Page not found", 404)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(data)
}

func GetConfigHandler(w http.ResponseWriter, r *http.Request) {
	configData := map[string]interface{}{
		"version":        "1.0.0",
		"dashboard_path": config.Settings.Dashboard.Path,
		"server": map[string]interface{}{
			"host": config.Settings.Server.Host,
			"port": config.Settings.Server.Port,
		},
	}

	sendJSON(w, configData, 200)
}

func HealthCheckHandler(w http.ResponseWriter, r *http.Request) {
	sendJSON(w, map[string]interface{}{
		"status":  "healthy",
		"service": "biubo-waf",
	}, 200)
}

func ErrorPageHandler(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	if code == "" {
		code = "500"
	}

	pagePath := filepath.Join(config.Settings.Storage.PageRoot, fmt.Sprintf("%s.html", code))

	data, err := os.ReadFile(pagePath)
	if err != nil {
		http.Error(w, fmt.Sprintf("Error %s", code), 500)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(data)
}

func RRwebHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	response := map[string]interface{}{
		"code": 0,
		"msg":  "ok",
		"data": map[string]interface{}{
			"events": []interface{}{},
		},
	}

	sendJSON(w, response, 200)
}

func RRwebUpdateHandler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var data map[string]interface{}
	if err := json.Unmarshal(body, &data); err != nil {
		sendJSON(w, map[string]interface{}{"error": "Invalid JSON"}, 400)
		return
	}

	events, ok := data["events"].([]interface{})
	if !ok {
		sendJSON(w, map[string]interface{}{"error": "Invalid events"}, 400)
		return
	}

	requestID, _ := data["request_id"].(string)
	host, _ := data["host"].(string)

	if requestID != "" && host != "" && len(events) > 0 {
	}

	sendJSON(w, map[string]interface{}{"success": true}, 200)
}
