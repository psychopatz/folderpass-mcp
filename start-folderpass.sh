#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

# Load local overrides from .env if present
if [[ -f "$APP_DIR/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$APP_DIR/.env"
  set +a
fi

DOMAIN="${NGROK_DOMAIN:-}"
PORT="${FOLDERPASS_PORT:-8787}"
PIN_FILE="$APP_DIR/.folderpass-pin"

# Generate a persistent 16-char PIN on first run so sessions survive restarts
if [[ ! -f "$PIN_FILE" ]]; then
  python3 -c "import secrets; print(secrets.token_urlsafe(12)[:16])" > "$PIN_FILE"
  chmod 600 "$PIN_FILE"
fi
PIN="${FOLDERPASS_PIN:-$(cat "$PIN_FILE")}"

echo "=========================================="
echo "  FolderPass MCP — Unified LLM Hub"
if [[ -n "$DOMAIN" ]]; then
  echo "  ngrok   : https://${DOMAIN}/mcp (autorun default)"
else
  echo "  ngrok   : on-demand in TUI (click +ngrok or [s] Setup)"
fi
if [[ "${FOLDERPASS_SHOW_SECRETS:-0}" == "1" ]]; then
  echo "  Auth PIN: ${PIN}"
else
  echo "  Auth PIN: ••••••••  (click PIN in TUI to copy)"
fi
echo "=========================================="
echo ""

SERVE_ARGS=(
  --config "$APP_DIR/workspaces.json"
  --port "$PORT"
  --pin "$PIN"
)
if [[ -n "$DOMAIN" ]]; then
  SERVE_ARGS+=(--ngrok-domain "${DOMAIN}")
fi
if [[ -n "${FOLDERPASS_EXTRA_ARGS:-}" ]]; then
  # shellcheck disable=SC2206
  EXTRA_ARR=(${FOLDERPASS_EXTRA_ARGS})
  SERVE_ARGS+=("${EXTRA_ARR[@]}")
fi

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
