#!/usr/bin/env bash
# 跨平台编译（纯 Go，无 GUI）。启动 Web：./cve-2026-142748-scan -web
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p dist

echo "[1/5] 本机"
go build -o cve-2026-142748-scan .

echo "[2/5] Linux amd64"
GOOS=linux GOARCH=amd64 go build -o dist/cve-2026-142748-scan-linux-amd64 .

echo "[3/5] Windows amd64（双击自动开网页）"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags "-s -w -H windowsgui" -o dist/cve-2026-142748-scan-windows-amd64.exe .

echo "[4/5] macOS amd64"
GOOS=darwin GOARCH=amd64 go build -o dist/cve-2026-142748-scan-darwin-amd64 .

echo "[5/5] macOS arm64"
GOOS=darwin GOARCH=arm64 go build -o dist/cve-2026-142748-scan-darwin-arm64 .

echo ""
echo "完成："
ls -la dist/ cve-2026-142748-scan
