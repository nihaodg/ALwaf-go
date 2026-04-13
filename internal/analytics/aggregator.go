package analytics

import (
	"biubo-waf/internal/storage"
	"time"
)

func UpdateAnalytics(db *storage.ProxyDB, session interface{}) {
	if db == nil {
		return
	}
}

func GetAttackStats(db *storage.ProxyDB) map[string]interface{} {
	if db == nil {
		return map[string]interface{}{}
	}

	stats := map[string]interface{}{
		"total_requests":   0,
		"blocked_requests": 0,
		"attack_types":     map[string]int{},
	}

	logs := db.GetRAM().Get("logs")
	if logsList, ok := logs.([]interface{}); ok {
		stats["total_requests"] = len(logsList)
		for _, entry := range logsList {
			if e, ok := entry.(map[string]interface{}); ok {
				if e["type"] == "hacker" {
					stats["blocked_requests"] = int(stats["blocked_requests"].(int)) + 1

					if attackTypes, ok := e["attack_types"].([]interface{}); ok {
						attackTypeStats := stats["attack_types"].(map[string]int)
						for _, at := range attackTypes {
							if atStr, ok := at.(string); ok {
								attackTypeStats[atStr]++
							}
						}
					}
				}
			}
		}
	}

	return stats
}

func GetTopAttackers(db *storage.ProxyDB, limit int) []map[string]interface{} {
	if db == nil {
		return []map[string]interface{}{}
	}

	ipCounts := make(map[string]int)
	ipDetails := make(map[string]map[string]interface{})

	logs := db.GetRAM().Get("logs")
	if logsList, ok := logs.([]interface{}); ok {
		for _, entry := range logsList {
			if e, ok := entry.(map[string]interface{}); ok {
				if e["type"] == "hacker" {
					ip := ""
					if ipStr, ok := e["ip"].(string); ok {
						ip = ipStr
					}

					ipCounts[ip]++
					if ipDetails[ip] == nil {
						ipDetails[ip] = map[string]interface{}{
							"ip":      ip,
							"country": e["country"],
							"city":    e["city"],
							"attacks": 0,
						}
					}
					ipDetails[ip]["attacks"] = ipCounts[ip]
				}
			}
		}
	}

	topAttackers := make([]map[string]interface{}, 0, limit)
	for ip, count := range ipCounts {
		topAttackers = append(topAttackers, map[string]interface{}{
			"ip":      ip,
			"attacks": count,
			"country": ipDetails[ip]["country"],
			"city":    ipDetails[ip]["city"],
		})
	}

	return topAttackers
}

func GetRecentLogs(db *storage.ProxyDB, limit int) []map[string]interface{} {
	if db == nil {
		return []map[string]interface{}{}
	}

	logs := db.GetRAM().Get("logs")
	if logsList, ok := logs.([]interface{}); ok {
		result := make([]map[string]interface{}, 0, limit)
		start := len(logsList) - limit
		if start < 0 {
			start = 0
		}

		for i := start; i < len(logsList); i++ {
			if e, ok := logsList[i].(map[string]interface{}); ok {
				result = append(result, e)
			}
		}

		return result
	}

	return []map[string]interface{}{}
}

func GetCountryStats(db *storage.ProxyDB) map[string]interface{} {
	if db == nil {
		return map[string]interface{}{}
	}

	countryCounts := make(map[string]int)

	logs := db.GetRAM().Get("logs")
	if logsList, ok := logs.([]interface{}); ok {
		for _, entry := range logsList {
			if e, ok := entry.(map[string]interface{}); ok {
				if country, ok := e["country"].(string); ok && country != "" {
					countryCounts[country]++
				}
			}
		}
	}

	result := make(map[string]interface{})
	for k, v := range countryCounts {
		result[k] = v
	}
	return result
}

func GetHourlyStats(db *storage.ProxyDB) []map[string]interface{} {
	if db == nil {
		return []map[string]interface{}{}
	}

	hourlyStats := make([]map[string]interface{}, 24)
	for i := 0; i < 24; i++ {
		hourlyStats[i] = map[string]interface{}{
			"hour":    i,
			"total":   0,
			"blocked": 0,
		}
	}

	logs := db.GetRAM().Get("logs")
	if logsList, ok := logs.([]interface{}); ok {
		for _, entry := range logsList {
			if e, ok := entry.(map[string]interface{}); ok {
				if timeStr, ok := e["time"].(string); ok {
					t, err := time.Parse(time.RFC3339, timeStr)
					if err == nil {
						hour := t.Hour()
						hourlyStats[hour]["total"] = int(hourlyStats[hour]["total"].(int)) + 1
						if e["type"] == "hacker" {
							hourlyStats[hour]["blocked"] = int(hourlyStats[hour]["blocked"].(int)) + 1
						}
					}
				}
			}
		}
	}

	return hourlyStats
}
