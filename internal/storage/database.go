package storage

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

type Database struct {
	filePath string
	data     map[string]interface{}
	lock     sync.RWMutex
}

func NewDatabase(filePath string) (*Database, error) {
	db := &Database{
		filePath: filePath,
		data:     make(map[string]interface{}),
	}

	if err := db.load(); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
	}

	return db, nil
}

func (db *Database) load() error {
	file, err := os.Open(db.filePath)
	if err != nil {
		return err
	}
	defer file.Close()

	var dataLen uint32
	if err := binary.Read(file, binary.LittleEndian, &dataLen); err != nil {
		return err
	}

	if dataLen > 0 {
		data := make([]byte, dataLen)
		if _, err := file.Read(data); err != nil {
			return err
		}
		if err := json.Unmarshal(data, &db.data); err != nil {
			return err
		}
	}

	return nil
}

func (db *Database) Save() error {
	db.lock.Lock()
	defer db.lock.Unlock()

	data, err := json.Marshal(db.data)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(db.filePath), 0755); err != nil {
		return err
	}

	file, err := os.Create(db.filePath)
	if err != nil {
		return err
	}
	defer file.Close()

	var dataLen uint32 = uint32(len(data))
	if err := binary.Write(file, binary.LittleEndian, dataLen); err != nil {
		return err
	}

	if _, err := file.Write(data); err != nil {
		return err
	}

	return nil
}

func (db *Database) Flush() error {
	return db.Save()
}

func (db *Database) Get(key string, defaultVal ...interface{}) interface{} {
	db.lock.RLock()
	defer db.lock.RUnlock()

	if val, ok := db.data[key]; ok {
		return val
	}

	if len(defaultVal) > 0 {
		return defaultVal[0]
	}
	return nil
}

func (db *Database) Set(key string, value interface{}) {
	db.lock.Lock()
	defer db.lock.Unlock()

	db.data[key] = value
}

func (db *Database) Delete(key string) {
	db.lock.Lock()
	defer db.lock.Unlock()

	delete(db.data, key)
}

func (db *Database) Len() int {
	db.lock.RLock()
	defer db.lock.RUnlock()

	return len(db.data)
}

func (db *Database) Close() error {
	return db.Save()
}
