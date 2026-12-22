#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

# Load optional local overrides from .env if present
if [[ -f "$APP_DIR/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$APP_DIR/.env"
  set +a
fi

# One-time migration: if legacy .folderpass-pin exists and settings.json has no PIN yet,
# migrate it into the unified settings store so existing OAuth sessions survive seamlessly.
LEGACY_PIN_FILE="$APP_DIR/.folderpass-pin"
if [[ -f "$LEGACY_PIN_FILE" && -z "${FOLDERPASS_PIN:-}" ]]; then
  LEGACY_PIN="$(tr -d '\r\n' < "$LEGACY_PIN_FILE" || true)"
  if [[ -n "$LEGACY_PIN" ]]; then
    python3 -c '
import sys
from folderpass.config import SettingsStore, resolve_state_dir
store = SettingsStore(resolve_state_dir())
if not store.get("pin"):
    store.set("pin", sys.argv[1])
' "$LEGACY_PIN" 2>/dev/null || true
  fi
fi

SERVE_ARGS=(
  --config "$APP_DIR/workspaces.json"
)
if [[ -n "${FOLDERPASS_PORT:-}" ]]; then
  SERVE_ARGS+=(--port "${FOLDERPASS_PORT}")
fi
if [[ -n "${FOLDERPASS_PIN:-}" ]]; then
  SERVE_ARGS+=(--pin "${FOLDERPASS_PIN}")
fi
if [[ -n "${NGROK_DOMAIN:-}" ]]; then
  SERVE_ARGS+=(--ngrok-domain "${NGROK_DOMAIN}")
fi
if [[ -n "${FOLDERPASS_EXTRA_ARGS:-}" ]]; then
  # shellcheck disable=SC2206
  EXTRA_ARR=(${FOLDERPASS_EXTRA_ARGS})
  SERVE_ARGS+=("${EXTRA_ARR[@]}")
fi

echo "=========================================="
echo "  FolderPass MCP — Unified LLM Hub"
echo "  Settings: ~/.local/state/folderpass/settings.json"
echo "            (edit live in TUI [g] or via \`folderpass config\`)"
echo "=========================================="
echo ""

if [[ -t 0 && -t 1 ]]; then
  python3 -c '
import os, signal, subprocess, sys
cmd = sys.argv[1:]
child = subprocess.Popen(cmd, preexec_fn=os.setpgrp)
signal.signal(signal.SIGINT, signal.SIG_IGN)
old_pgrp = None
fd = sys.stdin.fileno()
try:
    old_pgrp = os.tcgetpgrp(fd)
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    os.tcsetpgrp(fd, child.pid)
except OSError:
    pass

forwarded = [False]
def _forward(_signum, _frame):
    if not forwarded[0] and child.poll() is None:
        forwarded[0] = True
        try:
            os.kill(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass

for _name in ("SIGTERM", "SIGHUP"):
    _sig = getattr(signal, _name, None)
    if _sig is not None:
        signal.signal(_sig, _forward)

while child.poll() is None:
    try:
        child.wait()
    except InterruptedError:
        continue

try:
    if old_pgrp is not None:
        os.tcsetpgrp(fd, old_pgrp)
except OSError:
    pass
sys.exit(child.returncode if child.returncode is not None else 0)
' ./bin/folderpass serve "${SERVE_ARGS[@]}"
else
  exec ./bin/folderpass serve "${SERVE_ARGS[@]}"
fi
