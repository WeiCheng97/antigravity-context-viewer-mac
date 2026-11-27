#!/usr/bin/env bash
# agy CLI 上下文选择器解锁 —— macOS (arm64) / Linux / Windows (Git Bash) 跨平台落地脚本
#
# 作用：把 model.SelectorModel.offersContextWindow 的入口改成 `return true`，
#       让 /model 里对任意模型都出现 Context 行（Default / 256K / 512K / 900K）。
# 背景：官方只对白名单模型（"Gemini 4 Argon"）放出该选择器。
#
# 用法：
#   bash apply.sh                       # 打补丁（幂等，已打过会跳过）
#   bash apply.sh /path/to/agy          # 对指定路径打补丁
#   bash apply.sh --revert [/path/to/agy] # 从最近备份还原原版
#   AGY_BIN=/path/to/agy bash apply.sh
#
# ⚠️ 每次 `agy update` 覆盖二进制后都要重跑本脚本。

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$(command -v python3 || command -v python || true)"
[ -n "$PY" ] || { echo "[x] 找不到 python3 / python"; exit 1; }

REVERT_MODE=0
POS_AGY=""
for arg in "$@"; do
  case "$arg" in
    --revert|--restore) REVERT_MODE=1 ;;
    *) [ -z "$POS_AGY" ] && POS_AGY="$arg" ;;
  esac
done

resolve_default_agy() {
  if [ -n "$POS_AGY" ]; then
    printf '%s\n' "$POS_AGY"
    return
  fi
  if [ -n "${AGY_BIN:-}" ]; then
    printf '%s\n' "$AGY_BIN"
    return
  fi
  local os_name
  os_name="$(uname -s 2>/dev/null || echo unknown)"
  case "$os_name" in
    MINGW*|MSYS*|CYGWIN*)
      if command -v cygpath >/dev/null 2>&1 && [ -n "${LOCALAPPDATA:-}" ]; then
        printf '%s/agy/bin/agy.exe\n' "$(cygpath -u "$LOCALAPPDATA")"
        return
      fi
      ;;
  esac
  for cand in \
    "$HOME/.local/bin/agy" \
    "$(command -v agy 2>/dev/null || true)" \
    "$HOME/.gemini/bin/agy" \
    "$HOME/.gemini/antigravity-cli/bin/agy" \
    "/opt/homebrew/bin/agy" \
    "/usr/local/bin/agy" \
    "/Applications/Antigravity.app/Contents/Resources/app/bin/agy"; do
    if [ -n "$cand" ] && [ -f "$cand" ]; then
      if [ -f "${cand}.orig-bin" ]; then
        printf '%s\n' "${cand}.orig-bin"
      else
        printf '%s\n' "$cand"
      fi
      return
    fi
  done
  printf '%s\n' "$HOME/.local/bin/agy"
}

AGY="$(resolve_default_agy)"
[ -f "$AGY" ] || { echo "[x] 找不到 agy 可执行文件: $AGY（可通过 AGY_BIN=/path/to/agy 指定）"; exit 1; }

if [ "$REVERT_MODE" -eq 1 ]; then
  BK_ROOT="$HOME/.antigravity-unlock-backups"
  LATEST_BK="$(ls -1dt "$BK_ROOT"/_agy_backup_* 2>/dev/null | head -1 || true)"
  [ -n "$LATEST_BK" ] || { echo "[x] 未找到可还原的 agy 备份目录 ($BK_ROOT/_agy_backup_*)"; exit 1; }
  ORIG_FILE="$(ls -1 "$LATEST_BK"/agy_*.orig* 2>/dev/null | head -1 || true)"
  [ -n "$ORIG_FILE" ] && [ -f "$ORIG_FILE" ] || { echo "[x] 备份目录内未找到原始二进制: $LATEST_BK"; exit 1; }
  TMP_RESTORE="${AGY}.restore_tmp_$$"
  cp -p "$ORIG_FILE" "$TMP_RESTORE"
  chmod +x "$TMP_RESTORE" 2>/dev/null || true
  mv -f "$TMP_RESTORE" "$AGY"
  echo "[*] 已从备份无损还原: $ORIG_FILE -> $AGY"
  exit 0
fi

VER="$("$AGY" --version 2>/dev/null | head -1 | tr -d '\r' || echo unknown)"
echo "[i] agy $VER"
echo "[i] $AGY"

"$PY" "$HERE/agy-patch.py" --binary "$AGY" --locate | grep -E "arch=|offersContextWindow|AutoCompactOverride" || true

UNAME_S="$(uname -s 2>/dev/null || echo unknown)"
EXTRA_FLAGS=()
case "$UNAME_S" in
  MINGW*|MSYS*|CYGWIN*) EXTRA_FLAGS+=(--no-env-fix) ;;
esac

DRY="$("$PY" "$HERE/agy-patch.py" --binary "$AGY" ${EXTRA_FLAGS[@]+"${EXTRA_FLAGS[@]}"} --dry-run)"
if grep -q "nothing to change" <<<"$DRY"; then
  echo "[=] 已经打过补丁，无需变更。"
else
  SAFE_VER="$(printf '%s' "$VER" | tr -c 'A-Za-z0-9._-' '_')"
  BK="$HOME/.antigravity-unlock-backups/_agy_backup_$(date +%Y%m%d_%H%M)_${SAFE_VER}"
  mkdir -p "$BK"
  ORIG_NAME="agy_${SAFE_VER}.orig"
  case "$AGY" in *.exe) ORIG_NAME="agy_${SAFE_VER}.orig.exe" ;; esac
  cp -p "$AGY" "$BK/$ORIG_NAME"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$BK/$ORIG_NAME" > "$BK/sha256.txt"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$BK/$ORIG_NAME" > "$BK/sha256.txt"
  fi
  echo "[i] 备份 -> $BK"
  "$PY" "$HERE/agy-patch.py" --binary "$AGY" ${EXTRA_FLAGS[@]+"${EXTRA_FLAGS[@]}"} --in-place
fi

echo "[i] 校验：$("$AGY" --version 2>&1 | head -1)"
echo
echo "验收（手动，5 秒）：开 agy -> /model -> Tab 切 Context 行"
echo "  [Default] -> [256K] -> [512K] -> [900K] -> 回到 [Default]"
echo "  Enter 确认后写回 ~/.gemini/antigravity-cli/settings.json"
