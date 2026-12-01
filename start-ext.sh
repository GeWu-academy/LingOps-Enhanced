#!/bin/bash
# 启动 LingOps 扫描扩展服务（端口扫描 + 上传点探测 + AI 修复包）
# 用法: bash start-ext.sh [端口]   默认 12801
set -e
cd "$(dirname "$0")"

PORT="${1:-12801}"

# 端口被占用不代表占用者就是本服务，必须用 /api/health 确认真身
ext_healthy() {
  local body
  body=$(curl -fsS --max-time 2 "http://127.0.0.1:$1/api/health" 2>/dev/null) || return 1
  printf '%s' "$body" | grep -q '"ok": *true' || return 1
  printf '%s' "$body" | grep -q '"version"'
}

if ext_healthy "$PORT"; then
  echo "扫描扩展服务已在 127.0.0.1:$PORT 运行"
  echo "面板: http://127.0.0.1:12800/assets_v2/lp-ext/panel.html"
  exit 0
fi

if command -v lsof >/dev/null 2>&1 && lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "[错误] 端口 $PORT 已被其他程序占用（/api/health 不是 LingOps 扫描扩展）"
  echo "       请停止占用进程，或换端口：bash start-ext.sh 12802"
  exit 1
fi

echo "========================================"
echo "   LingOps 扩展 · 端口 / 上传点扫描"
echo "========================================"
echo "监听: http://127.0.0.1:$PORT"
echo "面板: http://127.0.0.1:12800/assets_v2/lp-ext/panel.html"
echo "Ctrl+C 停止"
echo "========================================"

exec python3 ./ext/lp_scan_server.py --port "$PORT"
