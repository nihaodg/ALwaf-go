package handlers

import (
	"biubo-waf/internal/config"
	"biubo-waf/internal/storage"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func InternalHandler(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/biubo-cgi")
	parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 2)
	if len(parts) < 2 {
		sendJSON(w, map[string]interface{}{"error": "Invalid path"}, 400)
		return
	}

	action := parts[0]
	host := parts[1]

	db := storage.GetProxyDB(host)
	if db == nil {
		sendJSON(w, map[string]interface{}{"error": "Host not found"}, 404)
		return
	}

	switch action {
	case "getRAM":
		handleGetRAM(w, r, db)
	case "setRAM":
		handleSetRAM(w, r, db)
	case "ban":
		handleBan(w, r, db)
	case "unban":
		handleUnban(w, r, db)
	case "whitelist":
		handleWhitelist(w, r, db)
	case "unwhitelist":
		handleUnwhitelist(w, r, db)
	case "getLogs":
		handleGetLogs(w, r, db)
	default:
		sendJSON(w, map[string]interface{}{"error": "Unknown action"}, 400)
	}
}

func handleGetRAM(w http.ResponseWriter, r *http.Request, db *storage.ProxyDB) {
	ram := db.GetRAM()
	data := make(map[string]interface{})
	ramData := ram.Get("security")
	if sec, ok := ramData.(map[string]interface{}); ok {
		data["security"] = sec
	}
	sendJSON(w, data, 200)
}

func handleSetRAM(w http.ResponseWriter, r *http.Request, db *storage.ProxyDB) {
	body, _ := io.ReadAll(r.Body)
	var data map[string]interface{}
	if err := json.Unmarshal(body, &data); err != nil {
		sendJSON(w, map[string]interface{}{"error": "Invalid JSON"}, 400)
		return
	}

	if security, ok := data["security"].(map[string]interface{}); ok {
		db.GetRAM().Set("security", security)
		db.GetRAM().Flush()
	}

	sendJSON(w, map[string]interface{}{"success": true}, 200)
}

func handleBan(w http.ResponseWriter, r *http.Request, db *storage.ProxyDB) {
	query := r.URL.Query()
	ip := query.Get("ip")
	reason := query.Get("reason")
	expire := query.Get("expire")

	if ip == "" {
		sendJSON(w, map[string]interface{}{"error": "IP is required"}, 400)
		return
	}

	var expireVal interface{}
	if expire != "" {
		expireVal = expire
	} else {
		expireVal = true
	}

	db.BanIP(ip, reason, expireVal)
	sendJSON(w, map[string]interface{}{"success": true}, 200)
}

func handleUnban(w http.ResponseWriter, r *http.Request, db *storage.ProxyDB) {
	query := r.URL.Query()
	ip := query.Get("ip")

	if ip == "" {
		sendJSON(w, map[string]interface{}{"error": "IP is required"}, 400)
		return
	}

	success := db.UnbanIP(ip)
	sendJSON(w, map[string]interface{}{"success": success}, 200)
}

func handleWhitelist(w http.ResponseWriter, r *http.Request, db *storage.ProxyDB) {
	query := r.URL.Query()
	ip := query.Get("ip")
	remark := query.Get("remark")

	if ip == "" {
		sendJSON(w, map[string]interface{}{"error": "IP is required"}, 400)
		return
	}

	db.AddWhitelist(ip, remark)
	sendJSON(w, map[string]interface{}{"success": true}, 200)
}

func handleUnwhitelist(w http.ResponseWriter, r *http.Request, db *storage.ProxyDB) {
	query := r.URL.Query()
	ip := query.Get("ip")

	if ip == "" {
		sendJSON(w, map[string]interface{}{"error": "IP is required"}, 400)
		return
	}

	success := db.RemoveWhitelist(ip)
	sendJSON(w, map[string]interface{}{"success": success}, 200)
}

func handleGetLogs(w http.ResponseWriter, r *http.Request, db *storage.ProxyDB) {
	query := r.URL.Query()
	limitStr := query.Get("limit")
	limit := 100
	if limitStr != "" {
		fmt.Sscanf(limitStr, "%d", &limit)
	}

	logs := db.GetRAM().Get("logs")
	if logsList, ok := logs.([]interface{}); ok {
		start := len(logsList) - limit
		if start < 0 {
			start = 0
		}
		result := make([]interface{}, 0)
		for i := start; i < len(logsList); i++ {
			result = append(result, logsList[i])
		}
		sendJSON(w, map[string]interface{}{"logs": result}, 200)
		return
	}

	sendJSON(w, map[string]interface{}{"logs": []interface{}{}}, 200)
}

func InitHandler(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/init")
	parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 2)
	if len(parts) < 2 {
		sendJSON(w, map[string]interface{}{"error": "Invalid path"}, 400)
		return
	}

	action := parts[0]
	host := parts[1]

	db := storage.GetProxyDB(host)
	if db == nil {
		sendJSON(w, map[string]interface{}{"error": "Host not found"}, 404)
		return
	}

	switch action {
	case "site":
		handleInitSite(w, r, db)
	case "rules":
		handleInitRules(w, r, db)
	default:
		sendJSON(w, map[string]interface{}{"error": "Unknown action"}, 400)
	}
}

func handleInitSite(w http.ResponseWriter, r *http.Request, db *storage.ProxyDB) {
	body, _ := io.ReadAll(r.Body)
	var data map[string]interface{}
	if err := json.Unmarshal(body, &data); err != nil {
		sendJSON(w, map[string]interface{}{"error": "Invalid JSON"}, 400)
		return
	}

	site := db.GetRAM().Get("site", map[string]interface{}{})
	if s, ok := site.(map[string]interface{}); ok {
		for k, v := range data {
			s[k] = v
		}
		db.GetRAM().Set("site", s)
		db.GetRAM().Flush()
	}

	sendJSON(w, map[string]interface{}{"success": true}, 200)
}

func handleInitRules(w http.ResponseWriter, r *http.Request, db *storage.ProxyDB) {
	body, _ := io.ReadAll(r.Body)
	var data map[string]interface{}
	if err := json.Unmarshal(body, &data); err != nil {
		sendJSON(w, map[string]interface{}{"error": "Invalid JSON"}, 400)
		return
	}

	security := db.GetRAM().Get("security", map[string]interface{}{})
	if s, ok := security.(map[string]interface{}); ok {
		if rules, ok := data["waf_rules"]; ok {
			s["waf_rules"] = rules
			security = s
			db.GetRAM().Set("security", security)
			db.GetRAM().Flush()
		}
	}

	sendJSON(w, map[string]interface{}{"success": true}, 200)
}

func InfoHandler(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/info")
	parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 2)
	if len(parts) < 2 {
		sendJSON(w, map[string]interface{}{"error": "Invalid path"}, 400)
		return
	}

	action := parts[0]
	remain := parts[1]

	switch action {
	case "biubo":
		handleBiuboInfo(w, r, remain)
	default:
		sendJSON(w, map[string]interface{}{"error": "Unknown action"}, 400)
	}
}

func handleBiuboInfo(w http.ResponseWriter, r *http.Request, path string) {
	parts := strings.SplitN(path, "/", 2)
	action := parts[0]

	query := r.URL.Query()

	switch action {
	case "location":
		sendJSON(w, map[string]interface{}{
			"status": "success",
			"data": map[string]interface{}{
				"country":      "US",
				"city":         "San Francisco",
				"lat":          37.7749,
				"lon":          -122.4194,
				"country_code": "US",
			},
		}, 200)

	case "search":
		host := query.Get("host")
		if host == "" {
			host = "default"
		}
		db := storage.GetProxyDB(host)
		if db == nil {
			sendJSON(w, []interface{}{}, 200)
			return
		}
		logs := db.GetRAM().Get("logs")
		if logsList, ok := logs.([]interface{}); ok {
			hackerLogs := make([]interface{}, 0)
			for _, log := range logsList {
				if e, ok := log.(map[string]interface{}); ok {
					if e["type"] == "hacker" {
						hackerLogs = append(hackerLogs, e)
					}
				}
			}
			sendJSON(w, hackerLogs, 200)
			return
		}
		sendJSON(w, []interface{}{}, 200)

	case "log":
		query.Get("date")
		host := query.Get("host")
		if host == "" {
			host = "default"
		}
		db := storage.GetProxyDB(host)
		if db == nil {
			sendJSON(w, map[string]interface{}{"logs": []interface{}{}}, 200)
			return
		}
		logs := db.GetRAM().Get("logs")
		if logsList, ok := logs.([]interface{}); ok {
			sendJSON(w, map[string]interface{}{"logs": logsList}, 200)
			return
		}
		sendJSON(w, map[string]interface{}{"logs": []interface{}{}}, 200)

	case "waf":
		host := query.Get("host")
		if host == "" {
			host = "default"
		}
		db := storage.GetProxyDB(host)
		if db == nil {
			sendJSON(w, map[string]interface{}{"security": map[string]interface{}{}}, 200)
			return
		}
		security := db.GetRAM().Get("security", map[string]interface{}{})
		sendJSON(w, map[string]interface{}{"security": security}, 200)

	case "blacklist":
		host := query.Get("host")
		if host == "" {
			host = "default"
		}
		db := storage.GetProxyDB(host)
		if db == nil {
			sendJSON(w, map[string]interface{}{"blacklist": []interface{}{}}, 200)
			return
		}
		security := db.GetRAM().Get("security", map[string]interface{}{})
		if sec, ok := security.(map[string]interface{}); ok {
			blacklist, _ := sec["blacklist"].(map[string]interface{})
			items := make([]interface{}, 0)
			for ip, record := range blacklist {
				if r, ok := record.(map[string]interface{}); ok {
					items = append(items, map[string]interface{}{
						"ip":      ip,
						"reason":  r["reason"],
						"expire":  r["expire"],
						"country": r["country"],
						"city":    r["city"],
					})
				}
			}
			sendJSON(w, map[string]interface{}{"blacklist": items}, 200)
			return
		}
		sendJSON(w, map[string]interface{}{"blacklist": []interface{}{}}, 200)

	case "whitelist":
		host := query.Get("host")
		if host == "" {
			host = "default"
		}
		db := storage.GetProxyDB(host)
		if db == nil {
			sendJSON(w, map[string]interface{}{"whitelist": []interface{}{}}, 200)
			return
		}
		security := db.GetRAM().Get("security", map[string]interface{}{})
		if sec, ok := security.(map[string]interface{}); ok {
			whitelist, _ := sec["whitelist"].(map[string]interface{})
			items := make([]interface{}, 0)
			for ip, record := range whitelist {
				if r, ok := record.(map[string]interface{}); ok {
					items = append(items, map[string]interface{}{
						"ip":       ip,
						"remark":   r["remark"],
						"added_at": r["added_at"],
					})
				}
			}
			sendJSON(w, map[string]interface{}{"whitelist": items}, 200)
			return
		}
		sendJSON(w, map[string]interface{}{"whitelist": []interface{}{}}, 200)

	case "ban":
		host := query.Get("host")
		ip := query.Get("ip")
		reason := query.Get("reason")
		if reason == "" {
			reason = "manual ban"
		}
		if host == "" {
			host = "default"
		}
		db := storage.GetProxyDB(host)
		if db != nil {
			db.BanIP(ip, reason, true)
		}
		sendJSON(w, map[string]interface{}{"success": true}, 200)

	case "unban":
		host := query.Get("host")
		ip := query.Get("ip")
		if host == "" {
			host = "default"
		}
		db := storage.GetProxyDB(host)
		if db != nil {
			db.UnbanIP(ip)
		}
		sendJSON(w, map[string]interface{}{"success": true}, 200)

	case "add_whitelist":
		host := query.Get("host")
		ip := query.Get("ip")
		remark := query.Get("remark")
		if host == "" {
			host = "default"
		}
		db := storage.GetProxyDB(host)
		if db != nil {
			db.AddWhitelist(ip, remark)
		}
		sendJSON(w, map[string]interface{}{"success": true}, 200)

	case "remove_whitelist":
		host := query.Get("host")
		ip := query.Get("ip")
		if host == "" {
			host = "default"
		}
		db := storage.GetProxyDB(host)
		if db != nil {
			db.RemoveWhitelist(ip)
		}
		sendJSON(w, map[string]interface{}{"success": true}, 200)

	case "system":
		sendJSON(w, map[string]interface{}{
			"version":  "1.0.0-alpha",
			"uptime":   time.Now().Unix(),
			"platform": "go",
		}, 200)

	case "setting":
		sendJSON(w, map[string]interface{}{
			"challenge_enabled": true,
			"llm_enabled":       config.Settings.LLM.APIKey != "",
		}, 200)

	case "rrweb":
		requestID := query.Get("id")
		date := query.Get("date")
		sendJSON(w, map[string]interface{}{
			"request_id": requestID,
			"date":       date,
			"events":     []interface{}{},
		}, 200)

	default:
		sendJSON(w, map[string]interface{}{"error": "Unknown action"}, 400)
	}
}
