package main

// 历史任务存储：SQLite 落盘，数据用 AES-256-GCM 加密（密钥内置，SHA-256 派生）。
// 只有带对密钥才能解密查看，避免裸文件被直接读走。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	storeKey  = "Yanyue" // 内置访问密钥
	storeDir  = "data"
	storeFile = "nemesiis.db"
)

var storeKeyBytes = sha256.Sum256([]byte(storeKey))

type taskMeta struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	CreatedAt string `json:"created_at"`
}

var (
	storeOnce sync.Once
	storeErr  error
	storeDB   *sql.DB
)

// openStore 只初始化一次（sync.Once），避免并发请求同时 open 导致 data race。
func openStore() error {
	storeOnce.Do(func() {
		if err := os.MkdirAll(storeDir, 0o755); err != nil {
			storeErr = err
			return
		}
		db, err := sql.Open("sqlite", filepath.Join(storeDir, storeFile))
		if err != nil {
			storeErr = err
			return
		}
		db.SetMaxOpenConns(1)
		if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS tasks (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT NOT NULL,
			created_at TEXT NOT NULL,
			data BLOB NOT NULL
		)`); err != nil {
			db.Close()
			storeErr = err
			return
		}
		if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`); err != nil {
			db.Close()
			storeErr = err
			return
		}
		storeDB = db
	})
	return storeErr
}

func getSetting(key string) (string, bool) {
	if err := openStore(); err != nil {
		return "", false
	}
	var v string
	if err := storeDB.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v); err != nil {
		return "", false
	}
	return v, true
}

func setSetting(key, value string) error {
	if err := openStore(); err != nil {
		return err
	}
	_, err := storeDB.Exec(`INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func encryptJSON(v any) ([]byte, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(storeKeyBytes[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func decryptJSON(data []byte, v any) error {
	block, err := aes.NewCipher(storeKeyBytes[:])
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ns := gcm.NonceSize()
	if len(data) < ns {
		return fmt.Errorf("数据损坏")
	}
	plain, err := gcm.Open(nil, data[:ns], data[ns:], nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, v)
}

// saveTask 加密后写入 SQLite。
func saveTask(kind string, v any) (int64, error) {
	if err := openStore(); err != nil {
		return 0, err
	}
	data, err := encryptJSON(v)
	if err != nil {
		return 0, err
	}
	res, err := storeDB.Exec(`INSERT INTO tasks (kind, created_at, data) VALUES (?, ?, ?)`,
		kind, time.Now().Format(time.RFC3339), data)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func listTasks() ([]taskMeta, error) {
	if err := openStore(); err != nil {
		return nil, err
	}
	rows, err := storeDB.Query(`SELECT id, kind, created_at FROM tasks ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []taskMeta{}
	for rows.Next() {
		var m taskMeta
		if err := rows.Scan(&m.ID, &m.Kind, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func getTask(id int64) (kind string, raw json.RawMessage, err error) {
	if err := openStore(); err != nil {
		return "", nil, err
	}
	var data []byte
	if err := storeDB.QueryRow(`SELECT kind, data FROM tasks WHERE id = ?`, id).Scan(&kind, &data); err != nil {
		return "", nil, err
	}
	if err := decryptJSON(data, &raw); err != nil {
		return "", nil, err
	}
	return kind, raw, nil
}

func deleteTask(id int64) error {
	if err := openStore(); err != nil {
		return err
	}
	_, err := storeDB.Exec(`DELETE FROM tasks WHERE id = ?`, id)
	return err
}

func verifyStoreKey(key string) bool {
	return subtle.ConstantTimeCompare([]byte(key), []byte(storeKey)) == 1
}
