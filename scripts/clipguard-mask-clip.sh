#!/usr/bin/env bash
# macOS 1-click clipboard masking helper (bind via Apple Shortcuts, Automator Quick Action, or Raycast)
set -euo pipefail

BIN="${CLIPGUARD_BIN:-$HOME/.local/bin/clipguard}"
if [[ ! -x "$BIN" ]]; then
  BIN="$(command -v clipguard || true)"
fi
if [[ -z "$BIN" || ! -x "$BIN" ]]; then
  osascript -e 'display notification "clipguard binary not found (~/.local/bin/clipguard)" with title "ClipGuard"' 2>/dev/null || true
  exit 1
fi

SUMMARY="$("$BIN" mask --clip 2>&1 || true)"
CLEAN_MSG="${SUMMARY//\"/\'}"
osascript -e "display notification \"$CLEAN_MSG\" with title \"ClipGuard — Safe to Paste\"" 2>/dev/null || true
printf '%s\n' "$SUMMARY"
