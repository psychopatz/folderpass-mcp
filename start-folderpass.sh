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

exec ./bin/folderpass serve "${SERVE_ARGS[@]}"
