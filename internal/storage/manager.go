package storage

import (
	"biubo-waf/internal/config"
	"biubo-waf/internal/utils"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type ProxyDB struct {
	host    string
	lock    sync.Mutex
	hostDir string
	ram     *Database
	logPath string
	logDB   *Database
}

func NewProxyDB(host string) (*ProxyDB, error) {
	pdb := &ProxyDB{
		host:    host,
		lock:    sync.Mutex{},
		hostDir: filepath.Join(config.Settings.Storage.DBRoot, host),
	}

	if err := os.MkdirAll(filepath.Join(pdb.hostDir, "logs"), 0755); err != nil {
		return nil, err
	}

	var err error
	pdb.ram, err = NewDatabase(filepath.Join(pdb.hostDir, "RAM.msgpack"))
	if err != nil {
		return nil, err
	}

	if pdb.ram.Len() == 0 {
		pdb.initRAMFromTemplate()
	}

	pdb.ensureLogDB()

	return pdb, nil
}

func (pdb *ProxyDB) initRAMFromTemplate() {
	templatePath := filepath.Join(config.Settings.Storage.TemplateRoot, "RAM.json")
	if _, err := os.Stat(templatePath); err == nil {
		data, err := os.ReadFile(templatePath)
		if err == nil {
			var template map[string]interface{}
			if err := json.Unmarshal(data, &template); err == nil {
				for k, v := range template {
					pdb.ram.Set(k, v)
				}
			}
		}
	}

	siteInfo := pdb.ram.Get("site", map[string]interface{}{})
	if site, ok := siteInfo.(map[string]interface{}); ok {
		site["description"] = "This is a WAF proxy."
		site["domain"] = pdb.host
		site["created_at"] = time.Now().Format("2006/01/02 15:04")
		pdb.ram.Set("site", site)
	}

	pdb.ram.Flush()
}

func (pdb *ProxyDB) ensureLogDB() {
	pdb.lock.Lock()
	defer pdb.lock.Unlock()

	dateStr := time.Now().Format("2006-01-02")
	newPath := filepath.Join(pdb.hostDir, "logs", fmt.Sprintf("%s.msgpack", dateStr))

	if newPath == pdb.logPath {
		return
	}

	if pdb.logDB != nil {
		pdb.logDB.Flush()
	}

	var err error
	pdb.logDB, err = NewDatabase(newPath)
	if err != nil {
		return
	}

	if pdb.logDB.Len() == 0 {
		templatePath := filepath.Join(config.Settings.Storage.TemplateRoot, "log.json")
		if _, err := os.Stat(templatePath); err == nil {
			data, err := os.ReadFile(templatePath)
			if err == nil {
				var template map[string]interface{}
				if err := json.Unmarshal(data, &template); err == nil {
					for k, v := range template {
						pdb.logDB.Set(k, v)
					}
				}
			}
		}
	}

	if pdb.logDB.Get("logs") == nil {
		pdb.logDB.Set("logs", []interface{}{})
	}

	overview := pdb.logDB.Get("overview", map[string]interface{}{})
	if o, ok := overview.(map[string]interface{}); ok {
		if o["seen_ips_today"] == nil {
			o["seen_ips_today"] = map[string]interface{}{}
			pdb.logDB.Set("overview", o)
		}
	}

	pdb.logPath = newPath
}

func (pdb *ProxyDB) WriteLog(entry map[string]interface{}) {
	pdb.lock.Lock()
	defer pdb.lock.Unlock()

	pdb.ensureLogDB()

	logs := pdb.logDB.Get("logs", []interface{}{})
	logList, ok := logs.([]interface{})
	if !ok {
		logList = []interface{}{}
	}

	rid, ok := entry["request_id"].(string)
	if ok && rid != "" {
		for i, existing := range logList {
			if e, ok := existing.(map[string]interface{}); ok {
				if e["request_id"] == rid {
					logList[i] = entry
					pdb.logDB.Set("logs", logList)
					return
				}
			}
		}
	}

	logList = append(logList, entry)
	pdb.logDB.Set("logs", logList)
}

func (pdb *ProxyDB) BanIP(ip string, reason string, expireMinutes interface{}) {
	info := utils.GetIPInfo(ip)
	country := ""
	city := ""
	if info != nil {
		country = info.Country
		city = info.City
	}

	record := map[string]interface{}{
		"reason":   reason,
		"expire":   expireMinutes,
		"added_at": time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"country":  country,
		"city":     city,
	}

	pdb.lock.Lock()
	defer pdb.lock.Unlock()

	security := pdb.ram.Get("security", map[string]interface{}{})
	if sec, ok := security.(map[string]interface{}); ok {
		blacklist := sec["blacklist"]
		if bl, ok := blacklist.(map[string]interface{}); ok {
			bl[ip] = record
			sec["blacklist"] = bl
			pdb.ram.Set("security", sec)
		}
	}

	pdb.ensureLogDB()
	overview := pdb.logDB.Get("overview", map[string]interface{}{})
	if o, ok := overview.(map[string]interface{}); ok {
		blockToday := o["block_today"]
		if bt, ok := blockToday.([]interface{}); ok {
			bt = append(bt, map[string]interface{}{ip: record})
			o["block_today"] = bt
			pdb.logDB.Set("overview", o)
		}
	}

	pdb.ram.Flush()
	pdb.logDB.Flush()
}

func (pdb *ProxyDB) UnbanIP(ip string) bool {
	pdb.lock.Lock()
	defer pdb.lock.Unlock()

	security := pdb.ram.Get("security", map[string]interface{}{})
	if sec, ok := security.(map[string]interface{}); ok {
		blacklist, ok := sec["blacklist"].(map[string]interface{})
		if ok {
			if _, exists := blacklist[ip]; exists {
				delete(blacklist, ip)
				sec["blacklist"] = blacklist
				pdb.ram.Set("security", sec)
				pdb.ram.Flush()
				return true
			}
		}
	}
	return false
}

func (pdb *ProxyDB) IsBanned(ip string) bool {
	security := pdb.ram.Get("security", map[string]interface{}{})
	if sec, ok := security.(map[string]interface{}); ok {
		blacklist, ok := sec["blacklist"].(map[string]interface{})
		if ok {
			record, exists := blacklist[ip]
			if !exists {
				return false
			}

			if rec, ok := record.(map[string]interface{}); ok {
				expire := rec["expire"]
				if expire == nil || expire == true {
					return true
				}

				if expMin, ok := expire.(float64); ok {
					addedAtStr, ok := rec["added_at"].(string)
					if !ok {
						return true
					}

					addedAt, err := time.Parse("2006-01-02T15:04:05Z", addedAtStr)
					if err != nil {
						return true
					}

					expireAt := addedAt.Add(time.Duration(expMin) * time.Minute)
					if time.Now().UTC().After(expireAt) {
						pdb.UnbanIP(ip)
						return false
					}
					return true
				}
			}
		}
	}
	return false
}

func (pdb *ProxyDB) IsWhitelisted(ip string) bool {
	security := pdb.ram.Get("security", map[string]interface{}{})
	if sec, ok := security.(map[string]interface{}); ok {
		whitelist, ok := sec["whitelist"].(map[string]interface{})
		if ok {
			_, exists := whitelist[ip]
			return exists
		}
	}
	return false
}

func (pdb *ProxyDB) AddWhitelist(ip string, remark string) {
	pdb.lock.Lock()
	defer pdb.lock.Unlock()

	security := pdb.ram.Get("security", map[string]interface{}{})
	if sec, ok := security.(map[string]interface{}); ok {
		whitelist, ok := sec["whitelist"].(map[string]interface{})
		if !ok {
			whitelist = map[string]interface{}{}
		}
		whitelist[ip] = map[string]interface{}{
			"remark":   remark,
			"added_at": time.Now().Format("2006-01-02 15:04:05"),
		}
		sec["whitelist"] = whitelist
		pdb.ram.Set("security", sec)
		pdb.ram.Flush()
	}
}

func (pdb *ProxyDB) RemoveWhitelist(ip string) bool {
	pdb.lock.Lock()
	defer pdb.lock.Unlock()

	security := pdb.ram.Get("security", map[string]interface{}{})
	if sec, ok := security.(map[string]interface{}); ok {
		whitelist, ok := sec["whitelist"].(map[string]interface{})
		if ok {
			if _, exists := whitelist[ip]; exists {
				delete(whitelist, ip)
				sec["whitelist"] = whitelist
				pdb.ram.Set("security", sec)
				pdb.ram.Flush()
				return true
			}
		}
	}
	return false
}

func (pdb *ProxyDB) GetRAM() *Database {
	return pdb.ram
}

func (pdb *ProxyDB) GetHost() string {
	return pdb.host
}

var (
	proxyDBs = make(map[string]*ProxyDB)
	poolLock sync.Mutex
)

func GetProxyDB(host string) *ProxyDB {
	poolLock.Lock()
	defer poolLock.Unlock()

	if db, exists := proxyDBs[host]; exists {
		return db
	}

	db, err := NewProxyDB(host)
	if err != nil {
		return nil
	}

	proxyDBs[host] = db
	return db
}
