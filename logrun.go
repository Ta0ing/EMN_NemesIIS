package main

// 本地任务结果落盘：不依赖任何第三方库，直接用标准库写 JSON 文件。
// 每次任务（CLI 扫描 / Web 扫描 / 单个 PoC / 一键全部 PoC）都会在 logs/ 下
// 生成一个带时间戳的文件，方便事后回溯与人工复核。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const logDir = "logs"

// saveRunLog 把一次任务结果写到 logs/<kind>-<时间戳>.json，返回文件路径。
func saveRunLog(kind string, v any) (string, error) {
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s-%s.json", kind, time.Now().Format("20060102-150405"))
	path := filepath.Join(logDir, name)
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// logRun 便捷包装：写失败只打印到 stderr，不中断主流程。
func logRun(kind string, v any) {
	if p, err := saveRunLog(kind, v); err != nil {
		fmt.Fprintf(os.Stderr, "记录任务结果失败: %v\n", err)
	} else {
		fmt.Fprintf(os.Stderr, "任务结果已记录：%s\n", p)
	}
}

// persistTask 同时写 JSON 文件与加密 SQLite 历史库。
func persistTask(kind string, v any) {
	logRun(kind, v)
	if _, err := saveTask(kind, v); err != nil {
		fmt.Fprintf(os.Stderr, "写入历史库失败: %v\n", err)
	}
}
