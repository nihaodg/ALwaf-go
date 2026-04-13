package session

import (
	"biubo-waf/internal/analytics"
	"biubo-waf/internal/config"
	"biubo-waf/internal/storage"
	"biubo-waf/internal/utils"
	"sync"
	"time"
)

type Session struct {
	RequestID string
	Host      string
	Log       map[string]interface{}
	Dirty     bool
	Timestamp time.Time
}

var (
	sessions     = make(map[string]*Session)
	sessionsLock sync.Mutex
)

func CreateSession(requestID string, host string, logEntry map[string]interface{}) {
	sessionsLock.Lock()
	sessions[requestID] = &Session{
		RequestID: requestID,
		Host:      host,
		Log:       logEntry,
		Dirty:     false,
		Timestamp: time.Now(),
	}
	sessionsLock.Unlock()

	if country := logEntry["country"]; country == nil || country == "" {
		if cdnIP, ok := logEntry["cdn_ip"].(string); ok && cdnIP != "" {
			info := utils.GetIPInfo(cdnIP)
			if info != nil {
				logEntry["country"] = info.Country
				logEntry["city"] = info.City
			}
		}
	}

	db := storage.GetProxyDB(host)
	if db != nil {
		db.WriteLog(logEntry)
	}
}

func UpdateSessionLog(requestID string, host string, updates map[string]interface{}) {
	sessionsLock.Lock()
	session := sessions[requestID]
	if session != nil {
		for k, v := range updates {
			session.Log[k] = v
		}
		session.Timestamp = time.Now()
		session.Dirty = true
	}
	sessionsLock.Unlock()
}

func UpdateRRwebEvents(requestID string, host string, events []interface{}) {
	if len(events) == 0 {
		return
	}

	sessionsLock.Lock()
	session := sessions[requestID]
	if session != nil {
		session.Timestamp = time.Now()
		if rrweb, ok := session.Log["rrweb"].([]interface{}); ok && len(rrweb) > 0 {
			session.Log["rrweb"] = []interface{}{}
		}
	}
	sessionsLock.Unlock()

	db := storage.GetProxyDB(host)
	if db == nil {
		return
	}

	logs := db.GetRAM().Get("logs")
	if logsList, ok := logs.([]interface{}); ok {
		for i, entry := range logsList {
			if e, ok := entry.(map[string]interface{}); ok {
				if e["request_id"] == requestID {
					existingEvents := make([]interface{}, 0)
					if existingRRweb, ok := e["rrweb"].(string); ok && existingRRweb != "" {
						decoded, err := utils.DecompressJSONToMap([]byte(existingRRweb))
						if err == nil && decoded != nil {
							if eventsList, ok := decoded["events"].([]interface{}); ok {
								existingEvents = eventsList
							}
						}
					}

					existingEvents = append(existingEvents, events...)

					if len(existingEvents) > 0 {
						firstTS := getEventTimestamp(existingEvents[0])
						lastTS := getEventTimestamp(existingEvents[len(existingEvents)-1])
						durationSec := float64(lastTS-firstTS) / 1000
						e["duration_sec"] = durationSec

						compressed, err := utils.CompressJSON(map[string]interface{}{"events": existingEvents})
						if err == nil {
							e["rrweb"] = string(compressed)
						}
					}

					logsList[i] = e
					db.GetRAM().Set("logs", logsList)
				}
			}
		}
	}
}

func getEventTimestamp(event interface{}) int64 {
	if e, ok := event.(map[string]interface{}); ok {
		if ts, ok := e["timestamp"].(float64); ok {
			return int64(ts)
		}
	}
	return 0
}

func StartSessionGC() {
	go func() {
		ticker := time.NewTicker(config.Settings.WAF.SessionGCIntervalSeconds())
		defer ticker.Stop()

		for range ticker.C {
			now := time.Now()
			toFlush := make([]*Session, 0)

			sessionsLock.Lock()
			for rid, session := range sessions {
				if now.Sub(session.Timestamp) > config.Settings.WAF.SessionTimeoutSeconds() {
					toFlush = append(toFlush, session)
					delete(sessions, rid)
				}
			}
			sessionsLock.Unlock()

			for _, session := range toFlush {
				db := storage.GetProxyDB(session.Host)
				if db == nil {
					continue
				}

				log := session.Log

				logs := db.GetRAM().Get("logs")
				if logsList, ok := logs.([]interface{}); ok {
					for _, entry := range logsList {
						if e, ok := entry.(map[string]interface{}); ok {
							if e["request_id"] == session.RequestID {
								log["duration_sec"] = e["duration_sec"]
								break
							}
						}
					}
				}

				analytics.UpdateAnalytics(db, session)

				if session.Dirty {
					if country := log["country"]; country == nil || country == "" {
						if cdnIP, ok := log["cdn_ip"].(string); ok && cdnIP != "" {
							info := utils.GetIPInfo(cdnIP)
							if info != nil {
								log["country"] = info.Country
								log["city"] = info.City
							}
						}
					}
					db.WriteLog(log)
				}
			}
		}
	}()
}

func BuildLogEntry(requestID string, snapshot map[string]interface{}, detection map[string]interface{}, statusCode int) map[string]interface{} {
	return map[string]interface{}{
		"request_id":   requestID,
		"type":         detection["type"],
		"attack_types": detection["attack_types"],
		"time":         time.Now().Format(time.RFC3339),
		"ip":           snapshot["remote_addr"],
		"cdn_ip":       snapshot["remote_addr"],
		"country":      "",
		"city":         "",
		"fingerprint":  "",
		"method":       snapshot["method"],
		"url":          snapshot["url"],
		"headers":      snapshot["headers"],
		"cookies":      snapshot["cookies"],
		"data": map[string]interface{}{
			"form": snapshot["form"],
			"json": snapshot["json"],
			"args": snapshot["args"],
		},
		"browser_info": map[string]interface{}{},
		"rrweb":        []interface{}{},
		"duration_sec": 0,
		"status":       statusCode,
	}
}
