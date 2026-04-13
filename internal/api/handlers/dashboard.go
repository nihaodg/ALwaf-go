package handlers

import (
	"biubo-waf/internal/analytics"
	"biubo-waf/internal/config"
	"biubo-waf/internal/storage"
	"encoding/json"
	"net/http"
	"path/filepath"
	"text/template"
)

func DashboardHandler(w http.ResponseWriter, r *http.Request) {
	host := getHostFromRequest(r)
	db := storage.GetProxyDB(host)
	if db == nil {
		sendJSON(w, map[string]interface{}{"error": "Database not found"}, 404)
		return
	}

	stats := analytics.GetAttackStats(db)
	topAttackers := analytics.GetTopAttackers(db, 10)
	recentLogs := analytics.GetRecentLogs(db, 50)
	countryStats := analytics.GetCountryStats(db)
	hourlyStats := analytics.GetHourlyStats(db)

	data := map[string]interface{}{
		"stats":         stats,
		"top_attackers": topAttackers,
		"recent_logs":   recentLogs,
		"country_stats": countryStats,
		"hourly_stats":  hourlyStats,
	}

	sendJSON(w, data, 200)
}

func DashboardPageHandler(w http.ResponseWriter, r *http.Request) {
	pagePath := filepath.Join(config.Settings.Storage.PageRoot, "dashboard.html")

	tmpl, err := template.ParseFiles(pagePath)
	if err != nil {
		http.Error(w, "Dashboard not found", 404)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl.Execute(w, nil)
}

func GetLogsHandler(w http.ResponseWriter, r *http.Request) {
	host := getHostFromRequest(r)
	db := storage.GetProxyDB(host)
	if db == nil {
		sendJSON(w, map[string]interface{}{"error": "Database not found"}, 404)
		return
	}

	limit := 100
	logs := analytics.GetRecentLogs(db, limit)

	sendJSON(w, map[string]interface{}{
		"logs":  logs,
		"total": len(logs),
	}, 200)
}

func GetStatsHandler(w http.ResponseWriter, r *http.Request) {
	host := getHostFromRequest(r)
	db := storage.GetProxyDB(host)
	if db == nil {
		sendJSON(w, map[string]interface{}{"error": "Database not found"}, 404)
		return
	}

	stats := analytics.GetAttackStats(db)
	countryStats := analytics.GetCountryStats(db)
	hourlyStats := analytics.GetHourlyStats(db)

	sendJSON(w, map[string]interface{}{
		"stats":         stats,
		"country_stats": countryStats,
		"hourly_stats":  hourlyStats,
	}, 200)
}

func getHostFromRequest(r *http.Request) string {
	host := r.Host
	for i := len(host) - 1; i >= 0; i-- {
		if host[i] == ':' {
			return host[:i]
		}
	}
	return host
}

func sendJSON(w http.ResponseWriter, data interface{}, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}
