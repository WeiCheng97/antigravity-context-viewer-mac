#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

if [ "$(uname -s)" = "Darwin" ]; then
  if [ -f "/Applications/Antigravity.app/Contents/Info.plist" ] && grep -q "ElectronAsarIntegrity" "/Applications/Antigravity.app/Contents/Info.plist" 2>/dev/null; then
    echo "ℹ️  [macOS 自动重签] 检测到 Antigravity.app 启用了 ElectronAsarIntegrity。"
    echo "    安装过程将自动备份原版 Info.plist、同步 ASAR Header SHA-256 并保留外层 entitlements 完成本地重签。"
    echo "    （若希望完全不改动应用包，可随时改用免改盘守护模式：node cli.js watch）"
  fi
fi

node cli.js install "$@"
