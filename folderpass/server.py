"""HTTP/1.1 Streamable MCP Server with RFC 9112 chunked decoding & OAuth 2.1 endpoints."""

from __future__ import annotations

import base64
import html
import http.server
import ipaddress
import json
import secrets
import socketserver
import sys
import threading
import time
from http import HTTPStatus
from typing import Any, BinaryIO, Mapping
from urllib.parse import parse_qs, urlencode, urlparse

from . import DEFAULT_PROTOCOL_VERSION, SERVER_NAME, __version__
from .audit import AuditLogger
from .config import (
    EDITABLE_SETTINGS,
    SETTINGS_BY_KEY,
    ServerSettings,
    SettingsStore,
    WorkspaceConfigLoader,
    generate_strong_pin,
    parse_setting_value,
)
from .console import TerminalActivityLogger
from .elevation import NativeElevator
from .exposure import ExposureManager
from .health import IngressHealthTracker, IngressIdentity, classify_ingress
from .mcp_bridge import McpBridge, parse_mcp_servers_from_file
from .oauth import OAuthStore, normalize_host, validate_redirect_uri
from .redactor import SecretRedactor
from .snapshots import SnapshotStore
from .tools import ToolRegistry

MAX_REQUEST_BYTES = 10 * 1024 * 1024
SCOPES_SUPPORTED = ["mcp:tools", "ACCESS_VIEW_MANAGE_MCP_CONTENT"]

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_PROXY_HEADERS = (
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "Forwarded",
    "CF-Connecting-IP",
    "True-Client-IP",
    "X-Real-IP",
)
_ALLOWED_EXTENSION_SCHEMES = frozenset(
    {"chrome-extension", "moz-extension", "edge-extension", "safari-web-extension"}
)


def _is_local_or_lan_ip(raw: str) -> bool:
    """Return True if `raw` is a loopback, private RFC1918/ULA, or link-local IP address."""
    candidate = str(raw or "").strip().strip("[]")
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    if not candidate:
        return False
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if ip_obj.version == 6 and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local)


def _is_allowed_local_host(host: str) -> bool:
    """Allow localhost, .local mDNS names, or loopback/private LAN IP literals."""
    norm = normalize_host(host)
    if not norm:
        return True
    if norm == "localhost" or norm.endswith(".local"):
        return True
    return _is_local_or_lan_ip(norm)


def parse_local_mcp_path(path: str) -> str | None:
    """Parse `/local/<token>/mcp` and return `<token>`, or None if path does not match."""
    if not path or not path.startswith("/local/"):
        return None
    parts = path.split("/")
    # Expected: ["", "local", "<token>", "mcp"]
    if len(parts) == 4 and parts[1] == "local" and parts[3] == "mcp" and parts[2]:
        return parts[2]
    return None


def _redact_log_path(path: str) -> str:
    """Mask embedded `/local/<token>/...` path secrets before writing HTTP logs."""
    if path.startswith("/local/"):
        parts = path.split("/")
        if len(parts) >= 4 and parts[2]:
            return "/".join(["", "local", "<redacted>", *parts[3:]])
        return "/local/<redacted>"
    return path


def _is_allowed_local_origin(origin: str) -> bool:
    """Allow absent Origin, browser extension origins, or loopback/LAN origins; block public web pages."""
    raw = str(origin or "").strip()
    if not raw:
        return True
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme in _ALLOWED_EXTENSION_SCHEMES:
        return bool(parsed.netloc)
    if scheme in ("http", "https"):
        host = (parsed.hostname or "").strip().lower()
        return _is_allowed_local_host(host)
    return False


class BodyReadError(Exception):
    """Raised when an HTTP request body is malformed or exceeds size limits."""

    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        piece = stream.read(remaining)
        if not piece:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Unexpected EOF while reading request body")
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def decode_chunked_stream(stream: BinaryIO, max_bytes: int = MAX_REQUEST_BYTES) -> bytes:
    """Decode an RFC 9112 `Transfer-Encoding: chunked` body stream."""
    chunks: list[bytes] = []
    total = 0
    while True:
        size_line = stream.readline(65536)
        if not size_line:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Unexpected EOF in chunked stream")
        raw_size = size_line.rstrip(b"\r\n").split(b";", 1)[0].strip()
        if not raw_size:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Empty chunk size line")
        try:
            chunk_size = int(raw_size, 16)
        except ValueError as exc:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Invalid chunk size hex") from exc
        if chunk_size < 0:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Negative chunk size")

        if chunk_size == 0:
            # Consume optional trailing headers until blank line.
            while True:
                trailer = stream.readline(65536)
                if trailer in (b"", b"\r\n", b"\n"):
                    break
            break

        if total + chunk_size > max_bytes:
            raise BodyReadError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Chunked body exceeds size limit")

        data = _read_exact(stream, chunk_size)
        chunks.append(data)
        total += chunk_size

        # Consume CRLF (or LF) terminating the chunk data.
        eol = stream.readline(65536)
        if eol not in (b"\r\n", b"\n"):
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Missing CRLF after chunk payload")

    return b"".join(chunks)


class FolderPassContext:
    """Shared runtime services for a FolderPass server instance."""

    def __init__(self, settings: ServerSettings, *, settings_store: SettingsStore | None = None) -> None:
        self.settings = settings
        self._settings_lock = threading.RLock()
        self.settings_store = (
            settings_store
            if settings_store is not None
            else SettingsStore(None if settings.ephemeral_tokens else settings.state_dir)
        )
        self.config_loader = WorkspaceConfigLoader(
            config_path=settings.config_path,
            static_workspaces=settings.cli_workspaces,
            global_ignore=settings.global_ignore,
        )
        self.redactor = SecretRedactor(enabled=settings.redact_secrets)
        self.snapshots = SnapshotStore(
            state_dir=settings.state_dir,
            max_snapshots=settings.max_snapshots,
            enabled=settings.enable_snapshots,
        )
        self.audit = AuditLogger(state_dir=settings.state_dir)
        self.health = IngressHealthTracker()
        self.console = TerminalActivityLogger(redactor=self.redactor, config_loader=self.config_loader)
        self.oauth = OAuthStore(
            pin=settings.pin,
            state_dir=settings.state_dir,
            ephemeral=settings.ephemeral_tokens,
        )
        default_auto = ("ngrok",) if settings.ngrok_domain else ()
        self.exposure = ExposureManager(
            local_url=f"http://{settings.host}:{settings.port}",
            oauth_store=self.oauth,
            audit_logger=self.audit,
            state_dir=None if settings.ephemeral_tokens else settings.state_dir,
            settings_store=self.settings_store,
            default_autorun=default_auto,
            ngrok_domain=settings.ngrok_domain,
            lan_listener_factory=self._start_lan_listener,
        )
        self.mcp_bridge = McpBridge(parse_mcp_servers_from_file(settings.config_path))
        self.elevator = NativeElevator(
            approval_timeout_sec=settings.sudo_approval_timeout,
            deny_cooldown_sec=settings.sudo_deny_cooldown,
        )
        self.tools = ToolRegistry(
            config_loader=self.config_loader,
            redactor=self.redactor,
            snapshots=self.snapshots,
            audit=self.audit,
            allow_unsafe=settings.allow_unsafe,
            allow_sudo=settings.allow_sudo,
            elevator=self.elevator,
            on_sudo_pending=self.console.log_sudo_pending,
            trust_tools=settings.trust_tools,
            mcp_bridge=self.mcp_bridge,
            max_batch_chars=settings.max_batch_chars,
        )

    def get_settings_snapshot(self) -> dict[str, Any]:
        """Return current effective values for all editable FolderPass settings."""
        with self._settings_lock:
            return {spec.key: getattr(self.settings, spec.key) for spec in EDITABLE_SETTINGS}

    def update_setting(self, raw_key: str, raw_value: Any, *, persist: bool = True) -> dict[str, Any]:
        """Validate, persist, and hot-apply a FolderPass runtime setting."""
        key, value = parse_setting_value(raw_key, raw_value)
        spec = SETTINGS_BY_KEY[key]
        note = ""
        restart_ngrok = False

        with self._settings_lock:
            prev_val = getattr(self.settings, key)
            setattr(self.settings, key, value)

            if key == "allow_unsafe":
                self.tools.allow_unsafe = bool(value)
            elif key == "allow_sudo":
                self.tools.allow_sudo = bool(value)
            elif key == "redact_secrets":
                self.redactor.enabled = bool(value)
            elif key == "enable_snapshots":
                self.snapshots.enabled = bool(value)
            elif key == "max_snapshots":
                self.snapshots.max_snapshots = max(1, int(value))
            elif key == "trust_tools":
                self.tools.trust_tools = bool(value)
            elif key == "max_batch_chars":
                self.tools.max_batch_chars = int(value)
            elif key == "sudo_approval_timeout":
                self.elevator.approval_timeout_sec = max(10, min(int(value), 300))
            elif key == "sudo_deny_cooldown":
                self.elevator.deny_cooldown_sec = max(0.0, float(value))
            elif key == "pin":
                self.oauth.update_pin(str(value))
                if prev_val != value:
                    note = "OAuth sessions cleared"
            elif key == "ngrok_domain":
                self.exposure.set_ngrok_domain(str(value))
                if prev_val != value:
                    ng_snap = self.exposure.snapshot("ngrok")
                    if ng_snap.state in ("active", "starting"):
                        restart_ngrok = True
                        note = "restarting ngrok"
            elif spec.restart_required:
                note = "applies on restart"

            if persist and not self.settings.ephemeral_tokens:
                self.settings_store.set(key, value)

        if restart_ngrok:
            self.exposure.restart_if_active("ngrok", wait=False)

        audit_val = "<redacted>" if spec.value_type == "secret" else value
        self.audit.log("settings_updated", ok=True, key=key, value=audit_val)
        return {
            "key": key,
            "label": spec.label,
            "value": value,
            "restart_required": spec.restart_required,
            "note": note,
        }

    def generate_and_set_pin(self, *, persist: bool = True) -> dict[str, Any]:
        """Generate a fresh strong CSPRNG PIN, apply live, and persist."""
        new_pin = generate_strong_pin(16)
        return self.update_setting("pin", new_pin, persist=persist)

    def _start_lan_listener(self, lan_ip: str, port: int) -> tuple[Any, Any]:
        """Spin up an on-demand secondary HTTP listener bound to the private LAN IP."""
        lan_srv = FolderPassHTTPServer((lan_ip, port), self, is_secondary=True)
        thread = threading.Thread(
            target=lan_srv.serve_forever,
            name=f"folderpass-lan-{lan_ip}:{port}",
            daemon=True,
        )
        thread.start()
        closed = [False]

        def _stop() -> None:
            if closed[0]:
                return
            closed[0] = True
            try:
                lan_srv.shutdown()
            except Exception:
                pass
            try:
                lan_srv.server_close()
            except Exception:
                pass

        def _is_alive() -> bool:
            return not closed[0] and thread.is_alive()

        return _stop, _is_alive


class FolderPassHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Multi-threaded HTTP/1.1 server for FolderPass MCP."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        ctx: FolderPassContext,
        *,
        is_secondary: bool = False,
    ) -> None:
        self.ctx = ctx
        super().__init__(server_address, FolderPassRequestHandler)
        if not is_secondary:
            bound_host = str(self.server_address[0] or ctx.settings.host)
            bound_port = int(self.server_address[1])
            ctx.exposure.set_local_url(f"http://{bound_host}:{bound_port}")


class FolderPassRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP/1.1 handler implementing MCP Streamable HTTP + OAuth 2.1 PKCE."""

    protocol_version = "HTTP/1.1"
    server_version = f"FolderPassMCP/{__version__}"
    sys_version = ""

    @property
    def ctx(self) -> FolderPassContext:
        return self.server.ctx  # type: ignore[attr-defined]

    def _ingress_identity(self) -> IngressIdentity:
        raw_path = urlparse(getattr(self, "path", "/") or "/").path or "/"
        peer_ip = str((self.client_address[0] if self.client_address else "") or "")
        req_host = normalize_host(self._request_host())
        local_snap = self.ctx.exposure.snapshot("local")
        local_lan_ip = local_snap.host if local_snap.is_active else ""
        ngrok_snap = self.ctx.exposure.snapshot("ngrok")
        ngrok_hosts = {ngrok_snap.host} if (ngrok_snap.is_active and ngrok_snap.host) else set()
        if not ngrok_hosts and self.ctx.settings.public_url:
            pub_host = normalize_host(urlparse(self.ctx.settings.public_url).netloc)
            if "ngrok" in pub_host:
                ngrok_hosts.add(pub_host)
        return classify_ingress(
            path=raw_path,
            peer_ip=peer_ip,
            request_host=req_host,
            active_cloudflare_hosts=self.ctx.exposure.active_hosts(auth_modes=("header",)),
            active_ngrok_hosts=ngrok_hosts,
            local_lan_ip=local_lan_ip,
        )

    def log_message(self, format: str, *args: Any) -> None:
        # Never print query strings or embedded local tokens in logs.
        if getattr(self, "_rpc_logged", False):
            self._rpc_logged = False
            self._logged_tool_call = False
            return
        raw_path = urlparse(getattr(self, "path", "/") or "/").path or "/"
        clean_path = _redact_log_path(raw_path)
        status = str(args[1]) if len(args) > 1 else "-"
        method = getattr(self, "command", "-") or "-"
        is_mcp_path = raw_path == "/mcp" or parse_local_mcp_path(raw_path) is not None
        if (
            not self.ctx.settings.verbose_http
            and is_mcp_path
            and method == "POST"
            and status == "200"
            and getattr(self, "_logged_tool_call", False)
        ):
            self._logged_tool_call = False
            return
        self._logged_tool_call = False

        ident = self._ingress_identity()
        try:
            status_int = int(status)
        except ValueError:
            status_int = 0

        is_noise = False
        if is_mcp_path:
            if method == "OPTIONS" and status == "204":
                is_noise = True
                self.ctx.health.record(ident, method="OPTIONS", status_code=204, ok=True, quiet=True)
            elif method == "GET" and status == "405":
                is_noise = True
                self.ctx.health.record(ident, method="GET probe", status_code=405, ok=True, quiet=True)
            elif method == "DELETE" and status in ("200", "401"):
                is_noise = True
                if status == "200":
                    self.ctx.health.record(ident, method="DELETE", status_code=200, ok=True, quiet=True)
            elif method == "HEAD" and status == "200":
                is_noise = True
                self.ctx.health.record(ident, method="HEAD", status_code=200, ok=True, quiet=True)
            elif status == "401" and (
                method in ("HEAD", "GET")
                or not (self.headers.get("Authorization") or "").strip()
            ):
                # Routine RFC 9728 OAuth 2.1 discovery / unauthenticated challenge — not a tunnel failure.
                is_noise = True
            elif status_int >= 400:
                self.ctx.health.record(
                    ident,
                    method=f"{method} {clean_path}",
                    status_code=status_int,
                    ok=False,
                    error=f"HTTP {status_int}",
                )
        elif method == "OPTIONS" and status == "204":
            is_noise = True

        if is_noise and not self.ctx.settings.verbose_http and self.ctx.console._tui is None:
            # In plain stdout mode without --verbose-http, suppress routine preflight/probe noise.
            return

        self.ctx.console.log_http(
            method,
            clean_path,
            status,
            source_label=ident.label if is_mcp_path else "",
            source_kind=ident.kind if is_mcp_path else "",
            is_noise=is_noise and not self.ctx.settings.verbose_http,
        )

    def _request_host(self) -> str:
        raw_host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
        return raw_host.split(",", 1)[0].strip().replace("\r", "").replace("\n", "")

    def _base_url(self) -> str:
        host = self._request_host()
        norm_host = normalize_host(host)
        if norm_host and norm_host in self.ctx.exposure.active_hosts():
            return f"https://{norm_host}"
        if self.ctx.settings.public_url:
            return self.ctx.settings.public_url
        ngrok_snap = self.ctx.exposure.snapshot("ngrok")
        if ngrok_snap.is_active and ngrok_snap.public_url:
            return ngrok_snap.public_url
        if not host:
            host = f"{self.ctx.settings.host}:{self.ctx.settings.port}"
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",", 1)[0].strip().lower()
        if proto not in ("http", "https"):
            host_only = host.split(":", 1)[0].lower()
            proto = "http" if host_only in ("127.0.0.1", "localhost", "::1") else "https"
        return f"{proto}://{host}".rstrip("/")

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, HEAD, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-ID",
        )
        self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate")
        self.send_header("Access-Control-Max-Age", "7200")

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
        head_only: bool = False,
        include_cors: bool = True,
    ) -> None:
        self.close_connection = True
        self.send_response(status)
        if include_cors:
            self._send_cors_headers()
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        if content_type:
            self.send_header("Content-Type", content_type)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if not head_only and body:
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        extra_headers: Mapping[str, str] | None = None,
        head_only: bool = False,
        include_cors: bool = True,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            status,
            raw,
            content_type="application/json; charset=utf-8",
            extra_headers=extra_headers,
            head_only=head_only,
            include_cors=include_cors,
        )

    def _send_html(self, status: int, document: str) -> None:
        raw = document.encode("utf-8")
        self._send_bytes(status, raw, content_type="text/html; charset=utf-8")

    def _send_unauthorized(self, *, head_only: bool = False) -> None:
        www_auth = f'Bearer resource_metadata="{self._base_url()}/.well-known/oauth-protected-resource"'
        if head_only:
            self._send_bytes(
                HTTPStatus.UNAUTHORIZED,
                b"",
                content_type="application/json; charset=utf-8",
                extra_headers={"WWW-Authenticate": www_auth},
                head_only=True,
            )
            return
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"error": "unauthorized", "message": "Valid OAuth 2.1 Bearer token required."},
            extra_headers={"WWW-Authenticate": www_auth},
        )

    def _check_bearer(self) -> bool:
        return self.ctx.oauth.is_valid_bearer(
            self.headers.get("Authorization", ""),
            request_host=self._request_host(),
        )

    def _read_body(self) -> bytes:
        te_values = self.headers.get_all("Transfer-Encoding") or []
        te_combined = ",".join(te_values).lower()
        if "chunked" in te_combined:
            return decode_chunked_stream(self.rfile, max_bytes=MAX_REQUEST_BYTES)

        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header") from exc
        if length < 0:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Negative Content-Length")
        if length > MAX_REQUEST_BYTES:
            raise BodyReadError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body exceeds size limit")
        if length == 0:
            return b""
        return _read_exact(self.rfile, length)

    def _check_local_guard(self) -> tuple[bool, str]:
        """Enforce loopback/LAN peer, zero proxy headers, local/LAN Host, and non-public Origin."""
        peer_ip = str((self.client_address[0] if self.client_address else "") or "").strip()
        if not _is_local_or_lan_ip(peer_ip):
            return False, "Local/LAN endpoint requires a direct loopback or private LAN connection"
        for hdr in _PROXY_HEADERS:
            if self.headers.get(hdr):
                return False, f"Proxied requests ({hdr}) are not allowed on local/LAN endpoint"
        host_hdr = self.headers.get("Host") or ""
        if host_hdr and not _is_allowed_local_host(host_hdr):
            return False, "Invalid Host header for local/LAN endpoint"
        origin = self.headers.get("Origin") or ""
        if not _is_allowed_local_origin(origin):
            return False, "Cross-origin web access is denied on local/LAN endpoint"
        return True, ""

    def _authorize_local_mcp(self, token: str, *, head_only: bool = False) -> bool:
        """Validate loopback security guards and active RAM-only local exposure token."""
        ok_guard, reason = self._check_local_guard()
        if not ok_guard:
            self.ctx.audit.log("local_access_denied", ok=False, error=reason)
            if head_only:
                self._send_bytes(HTTPStatus.FORBIDDEN, b"", head_only=True, include_cors=False)
            else:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden", "message": reason},
                    include_cors=False,
                )
            return False

        if not self.ctx.oauth.is_valid_local_token(token):
            if head_only:
                self._send_bytes(HTTPStatus.NOT_FOUND, b"", head_only=True)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return False
        return True

    def do_OPTIONS(self) -> None:
        path = urlparse(self.path).path
        if path.startswith("/local/"):
            ok_guard, reason = self._check_local_guard()
            if not ok_guard:
                self.ctx.audit.log("local_access_denied", ok=False, error=reason)
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden", "message": reason},
                    include_cors=False,
                )
                return
        self._send_bytes(HTTPStatus.NO_CONTENT, b"")

    def do_HEAD(self) -> None:
        path = urlparse(self.path).path
        local_token = parse_local_mcp_path(path)
        if local_token is not None:
            if not self._authorize_local_mcp(local_token, head_only=True):
                return
            self._send_bytes(HTTPStatus.OK, b"", head_only=True)
            return
        if path == "/mcp":
            if not self._check_bearer():
                self._send_unauthorized(head_only=True)
                return
            self._send_bytes(HTTPStatus.OK, b"", head_only=True)
            return
        self._send_bytes(HTTPStatus.OK, b"", head_only=True)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        base = self._base_url()

        if path in (
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ):
            self._send_json(
                HTTPStatus.OK,
                {
                    "resource": f"{base}/mcp",
                    "authorization_servers": [base],
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": SCOPES_SUPPORTED,
                },
            )
            return

        if path in (
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ):
            self._send_json(
                HTTPStatus.OK,
                {
                    "issuer": base,
                    "authorization_endpoint": f"{base}/authorize",
                    "token_endpoint": f"{base}/token",
                    "registration_endpoint": f"{base}/register",
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": [
                        "none",
                        "client_secret_post",
                        "client_secret_basic",
                    ],
                    "scopes_supported": SCOPES_SUPPORTED,
                },
            )
            return

        if path == "/authorize":
            qs = parse_qs(parsed.query)
            self._render_authorize_form(qs, error_msg="")
            return

        local_token = parse_local_mcp_path(path)
        if local_token is not None:
            if not self._authorize_local_mcp(local_token):
                return
            self._send_bytes(
                HTTPStatus.METHOD_NOT_ALLOWED,
                b"",
                extra_headers={"Allow": "POST, DELETE, OPTIONS"},
            )
            return

        if path == "/mcp":
            if not self._check_bearer():
                self._send_unauthorized()
                return
            self._send_bytes(
                HTTPStatus.METHOD_NOT_ALLOWED,
                b"",
                extra_headers={"Allow": "POST, DELETE, OPTIONS"},
            )
            return

        if path == "/":
            workspaces = self.ctx.config_loader.get_workspaces()
            exp_snap = self.ctx.exposure.snapshot()
            all_exps = {
                s.provider: {"state": s.state, "auth_mode": s.auth_mode}
                for s in self.ctx.exposure.snapshots()
            }
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "server": {"name": SERVER_NAME, "version": __version__},
                    "mcp_endpoint": f"{base}/mcp",
                    "workspaces": [
                        {"alias": alias, "mode": workspaces[alias].mode}
                        for alias in sorted(workspaces)
                    ],
                    "safe_mode": self.ctx.settings.safe_mode,
                    "sudo_elevation": self.ctx.settings.allow_sudo,
                    "secret_redaction": self.ctx.settings.redact_secrets,
                    "snapshots": self.ctx.settings.enable_snapshots,
                    "dynamic_exposure": {
                        "provider": exp_snap.provider,
                        "state": exp_snap.state,
                    },
                    "dynamic_exposures": all_exps,
                    "health": self.ctx.health.to_public_dict(),
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path

        if path == "/register":
            self._handle_register()
            return
        if path == "/authorize":
            self._handle_authorize_submit()
            return
        if path == "/token":
            self._handle_token()
            return
        local_token = parse_local_mcp_path(path)
        if local_token is not None:
            if not self._authorize_local_mcp(local_token):
                return
            self._handle_mcp_rpc()
            return
        if path == "/mcp":
            if not self._check_bearer():
                self._send_unauthorized()
                return
            self._handle_mcp_rpc()
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_DELETE(self) -> None:
        path = urlparse(self.path).path
        local_token = parse_local_mcp_path(path)
        if local_token is not None:
            if not self._authorize_local_mcp(local_token):
                return
            self._send_json(HTTPStatus.OK, {"status": "session_closed"})
            return
        if path == "/mcp":
            if not self._check_bearer():
                self._send_unauthorized()
                return
            self._send_json(HTTPStatus.OK, {"status": "session_closed"})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def _read_body_or_error(self) -> bytes | None:
        try:
            return self._read_body()
        except BodyReadError as exc:
            self.ctx.audit.log(
                "http_body_error",
                ok=False,
                path=urlparse(self.path).path,
                status=int(exc.status),
                content_length=self.headers.get("Content-Length") or "",
                error=exc.message,
            )
            self._send_json(exc.status, {"error": "bad_request", "message": exc.message})
            return None

    def _render_authorize_form(
        self,
        qs: dict[str, list[str]],
        *,
        error_msg: str,
        status: int = HTTPStatus.OK,
    ) -> None:
        fields = {
            "client_id": qs.get("client_id", [""])[0],
            "redirect_uri": qs.get("redirect_uri", [""])[0],
            "state": qs.get("state", [""])[0],
            "code_challenge": qs.get("code_challenge", [""])[0],
            "code_challenge_method": qs.get("code_challenge_method", ["S256"])[0],
            "scope": qs.get("scope", ["mcp:tools"])[0],
            "resource": qs.get("resource", [""])[0],
        }
        hidden_inputs = "\n".join(
            f'<input type="hidden" name="{html.escape(k, quote=True)}" value="{html.escape(v, quote=True)}">'
            for k, v in fields.items()
        )
        err_html = (
            f'<div class="err">{html.escape(error_msg)}</div>' if error_msg else ""
        )

        workspaces = self.ctx.config_loader.get_workspaces()
        show_paths = self.ctx.settings.show_paths_on_auth
        ws_rows = []
        for alias in sorted(workspaces):
            spec = workspaces[alias]
            badge_cls = "rw" if spec.is_writable else "ro"
            badge_txt = "RW" if spec.is_writable else "RO"
            path_part = f" &rarr; <code>{html.escape(str(spec.path))}</code>" if show_paths else ""
            ws_rows.append(
                f'<li><span class="badge {badge_cls}">{badge_txt}</span> '
                f"<code>{html.escape(alias)}</code>{path_part}</li>"
            )
        ws_html = "".join(ws_rows) or "<li><em>No workspaces configured</em></li>"

        mode_label = (
            "Safe Mode (delete / download / shell disabled)"
            if self.ctx.settings.safe_mode
            else "Full Mode (includes delete / download / shell)"
        )
        if self.ctx.settings.allow_sudo:
            mode_label += " + Native Sudo Elevation (desktop popup required)"
        page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Authorize FolderPass MCP</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px 16px; }}
    .card {{ max-width: 520px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 28px; box-shadow: 0 12px 32px rgba(0,0,0,.35); }}
    h1 {{ margin: 0 0 8px; font-size: 20px; color: #f8fafc; }}
    p {{ margin: 8px 0 14px; font-size: 14px; color: #cbd5e1; line-height: 1.5; }}
    ul {{ list-style: none; padding: 0; margin: 0 0 18px; }}
    li {{ padding: 6px 0; font-size: 14px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
    code {{ background: #0f172a; color: #38bdf8; padding: 2px 7px; border-radius: 5px; font-size: 13px; }}
    .badge {{ font-size: 11px; font-weight: 700; padding: 2px 6px; border-radius: 4px; }}
    .rw {{ background: #14532d; color: #86efac; }}
    .ro {{ background: #1e3a8a; color: #93c5fd; }}
    .err {{ background: #450a0a; border: 1px solid #dc2626; color: #fecaca; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; }}
    input[type=password] {{ width: 100%; box-sizing: border-box; padding: 11px 12px; font-size: 16px; background: #0f172a; color: #f8fafc; border: 1px solid #475569; border-radius: 8px; margin: 6px 0 14px; }}
    button {{ width: 100%; padding: 11px 16px; font-size: 15px; font-weight: 600; color: #fff; background: #2563eb; border: 0; border-radius: 8px; cursor: pointer; }}
    button:hover {{ background: #1d4ed8; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize FolderPass MCP</h1>
    <p>Mode: <strong>{html.escape(mode_label)}</strong></p>
    <p>Mounted workspaces accessible after approval:</p>
    <ul>{ws_html}</ul>
    {err_html}
    <form method="POST" action="/authorize">
      {hidden_inputs}
      <label for="pin" style="font-size:13px;color:#94a3b8;">Enter local server PIN:</label>
      <input id="pin" type="password" name="pin" autocomplete="one-time-code" placeholder="PIN from terminal or server env" autofocus required>
      <button type="submit">Approve Access</button>
    </form>
  </div>
</body>
</html>"""
        self._send_html(status, page)

    def _handle_register(self) -> None:
        raw = self._read_body_or_error()
        if raw is None:
            return
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_client_metadata"})
            return
        if not isinstance(payload, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_client_metadata"})
            return
        record = self.ctx.oauth.register_client(payload)
        self.ctx.audit.log("oauth_register", ok=True)
        self._send_json(HTTPStatus.CREATED, record)

    def _handle_authorize_submit(self) -> None:
        raw = self._read_body_or_error()
        if raw is None:
            return
        try:
            form = parse_qs(raw.decode("utf-8"))
        except UnicodeDecodeError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"})
            return

        redirect_uri = form.get("redirect_uri", [""])[0].strip()
        if not validate_redirect_uri(redirect_uri):
            self.ctx.audit.log("auth_invalid_redirect", ok=False, error="invalid redirect_uri")
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "invalid_request", "error_description": "A valid http/https redirect_uri is required."},
            )
            return

        pin = form.get("pin", [""])[0]
        pin_res = self.ctx.oauth.check_pin(pin)
        if not pin_res.ok:
            if pin_res.locked:
                self.ctx.audit.log("auth_locked", ok=False, error=f"locked {pin_res.retry_after_sec}s")
                self._render_authorize_form(
                    form,
                    error_msg=f"Too many failed PIN attempts. Try again in {pin_res.retry_after_sec}s.",
                    status=HTTPStatus.TOO_MANY_REQUESTS,
                )
            else:
                self.ctx.audit.log("auth_failed", ok=False, error="incorrect PIN")
                self._render_authorize_form(
                    form,
                    error_msg=f"Incorrect PIN ({pin_res.remaining_attempts} attempt(s) left).",
                    status=HTTPStatus.UNAUTHORIZED,
                )
            return

        code = self.ctx.oauth.create_auth_code(
            client_id=form.get("client_id", [""])[0],
            redirect_uri=redirect_uri,
            code_challenge=form.get("code_challenge", [""])[0],
            code_challenge_method=form.get("code_challenge_method", ["S256"])[0],
            scope=form.get("scope", ["mcp:tools"])[0],
        )
        params = {"code": code}
        state = form.get("state", [""])[0]
        if state:
            params["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        location = f"{redirect_uri}{sep}{urlencode(params)}"
        self.ctx.audit.log("auth_granted", ok=True)

        safe_attr = html.escape(location, quote=True)
        safe_js = json.dumps(location)
        redirect_html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="refresh" content="0;url={safe_attr}">
  <title>Authorization Approved</title>
</head>
<body style="font-family:system-ui,sans-serif;text-align:center;margin-top:80px;color:#0f172a;">
  <p>Authorization approved. Returning to your AI client...</p>
  <p><a href="{safe_attr}">Click here if you are not redirected automatically</a></p>
  <script>window.location.replace({safe_js});</script>
</body>
</html>"""
        self._send_html(HTTPStatus.OK, redirect_html)

    def _extract_basic_auth(self) -> tuple[str, str]:
        header = self.headers.get("Authorization", "")
        if not header.lower().startswith("basic "):
            return "", ""
        token = header.split(None, 1)[1].strip()
        try:
            decoded = base64.b64decode(token).decode("utf-8")
        except Exception:
            return "", ""
        if ":" not in decoded:
            return "", ""
        cid, csec = decoded.split(":", 1)
        return cid, csec

    def _handle_token(self) -> None:
        raw = self._read_body_or_error()
        if raw is None:
            return
        no_store = {"Cache-Control": "no-store", "Pragma": "no-cache"}
        ctype = (self.headers.get("Content-Type") or "").lower()
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"}, extra_headers=no_store)
            return

        if "application/json" in ctype:
            try:
                body = json.loads(decoded or "{}")
            except json.JSONDecodeError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"}, extra_headers=no_store)
                return
            if not isinstance(body, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"}, extra_headers=no_store)
                return
            get_val = lambda k: str(body.get(k) or "")
        else:
            form = parse_qs(decoded)
            get_val = lambda k: form.get(k, [""])[0]

        basic_cid, basic_sec = self._extract_basic_auth()
        grant_type = get_val("grant_type")

        if grant_type == "authorization_code":
            tokens, err = self.ctx.oauth.exchange_authorization_code(
                code=get_val("code"),
                code_verifier=get_val("code_verifier"),
                redirect_uri=get_val("redirect_uri"),
                client_id=get_val("client_id") or basic_cid,
                client_secret=get_val("client_secret") or basic_sec,
            )
            if not tokens:
                self.ctx.audit.log("oauth_token", ok=False, error=err)
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_grant", "error_description": err},
                    extra_headers=no_store,
                )
                return
            self.ctx.audit.log("oauth_token", ok=True)
            self._send_json(HTTPStatus.OK, tokens, extra_headers=no_store)
            return

        if grant_type == "refresh_token":
            tokens, err = self.ctx.oauth.exchange_refresh_token(refresh_token=get_val("refresh_token"))
            if not tokens:
                self.ctx.audit.log("oauth_refresh", ok=False, error=err)
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_grant", "error_description": err},
                    extra_headers=no_store,
                )
                return
            self.ctx.audit.log("oauth_refresh", ok=True)
            self._send_json(HTTPStatus.OK, tokens, extra_headers=no_store)
            return

        self._send_json(
            HTTPStatus.BAD_REQUEST,
            {"error": "unsupported_grant_type"},
            extra_headers=no_store,
        )

    def _handle_mcp_rpc(self) -> None:
        t_req = time.monotonic()
        ident = self._ingress_identity()
        raw = self._read_body_or_error()
        if raw is None:
            self.ctx.health.record(ident, method="rpc", status_code=400, ok=False, error="Body read error")
            return
        try:
            req = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.ctx.health.record(ident, method="rpc", status_code=400, ok=False, error="JSON parse error")
            self.ctx.audit.log(
                "mcp_parse_error",
                ok=False,
                bytes=len(raw),
                status=int(HTTPStatus.BAD_REQUEST),
                error=str(exc)[:160],
            )
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            )
            return

        if not isinstance(req, dict):
            self.ctx.health.record(ident, method="rpc", status_code=400, ok=False, error="Invalid JSON-RPC request")
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
            )
            return

        session_id = self.headers.get("Mcp-Session-Id") or secrets.token_hex(12)
        if "id" not in req or req["id"] is None:
            notif_method = str(req.get("method") or "notification")
            elapsed_ms = (time.monotonic() - t_req) * 1000.0
            self.ctx.health.record(
                ident,
                method=notif_method,
                status_code=202,
                ok=True,
                duration_ms=elapsed_ms,
                quiet=True,
            )
            self._rpc_logged = True
            self.ctx.console.log_rpc_event(
                "event",
                source_label=ident.label,
                source_kind=ident.kind,
                summary=notif_method,
                meta=f"{int(round(elapsed_ms))}ms",
                is_noise=not self.ctx.settings.verbose_http,
                coalesce_key=f"event:{ident.channel_id}:{notif_method}",
            )
            self._send_bytes(
                HTTPStatus.ACCEPTED,
                b"",
                extra_headers={"Mcp-Session-Id": session_id},
            )
            return

        req_id = req["id"]
        method = str(req.get("method") or "")
        params = req.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            self.ctx.health.record(ident, method=method or "rpc", status_code=200, ok=False, error="Invalid params")
            self._send_json(
                HTTPStatus.OK,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params"},
                },
                extra_headers={"Mcp-Session-Id": session_id},
            )
            return

        if method == "initialize":
            client_proto = str(params.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION)
            client_info = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
            c_name = str(client_info.get("name") or "").strip()
            c_ver = str(client_info.get("version") or "").strip()
            client_disp = f"{c_name} v{c_ver}" if (c_name and c_ver) else (c_name or "MCP client")
            result: dict[str, Any] = {
                "protocolVersion": client_proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
                "instructions": (
                    "To conserve per-turn tool limits, use `batch_ops` whenever performing 2 or more "
                    "file reads, directory listings, searches, shell commands, or small targeted edits (<2 KB each). "
                    "Use `replace_in_file(edits=[...])` for multiple hunks in one file, and keep `write_file` "
                    "and large multi-KB `replace_in_file` payloads standalone to avoid nested-JSON serialization "
                    "failures on MCP clients. Never nest `batch_ops` or call `run_sudo_command` inside `batch_ops`."
                ),
            }
            elapsed_ms = (time.monotonic() - t_req) * 1000.0
            self.ctx.health.record(
                ident,
                method="initialize",
                status_code=200,
                ok=True,
                duration_ms=elapsed_ms,
                client_name=c_name or client_disp,
            )
            self._rpc_logged = True
            self.ctx.console.log_rpc_event(
                "connect",
                source_label=ident.label,
                source_kind=ident.kind,
                summary=f"{client_disp} connected",
                meta=f"{int(round(elapsed_ms))}ms",
                is_noise=False,
                coalesce_key=f"connect:{ident.channel_id}:{client_disp}",
            )
        elif method == "ping":
            result = {}
            elapsed_ms = (time.monotonic() - t_req) * 1000.0
            self.ctx.health.record(
                ident,
                method="ping",
                status_code=200,
                ok=True,
                duration_ms=elapsed_ms,
                quiet=True,
            )
            self._rpc_logged = True
            self.ctx.console.log_rpc_event(
                "ping",
                source_label=ident.label,
                source_kind=ident.kind,
                summary="ping",
                meta=f"{int(round(elapsed_ms))}ms",
                is_noise=not self.ctx.settings.verbose_http,
                coalesce_key=f"ping:{ident.channel_id}",
            )
        elif method == "tools/list":
            tools_list = self.ctx.tools.list_tool_schemas()
            result = {"tools": tools_list}
            elapsed_ms = (time.monotonic() - t_req) * 1000.0
            self.ctx.health.record(
                ident,
                method="tools/list",
                status_code=200,
                ok=True,
                duration_ms=elapsed_ms,
                quiet=True,
            )
            self._rpc_logged = True
            grouped_tools: dict[str, list[str]] = {}
            for tdef in tools_list:
                tname = str(tdef.get("name") or "").strip()
                if not tname:
                    continue
                if "__" in tname:
                    srv_name, orig_name = tname.split("__", 1)
                    grouped_tools.setdefault(srv_name, []).append(orig_name)
                else:
                    grouped_tools.setdefault("folderpass", []).append(tname)
            tools_preview: list[str] = []
            for grp_name, names in grouped_tools.items():
                tools_preview.append(f"{grp_name} ({len(names)}): {', '.join(names)}")
            self.ctx.console.log_rpc_event(
                "sync",
                source_label=ident.label,
                source_kind=ident.kind,
                summary=f"tools/list ({len(tools_list)} tools)",
                meta=f"{int(round(elapsed_ms))}ms",
                is_noise=not self.ctx.settings.verbose_http,
                coalesce_key=f"sync:{ident.channel_id}",
                body_lines=tools_preview,
            )
        elif method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments")
            if tool_args is not None and not isinstance(tool_args, dict):
                self.ctx.health.record(
                    ident,
                    method=f"tools/call:{tool_name}",
                    status_code=200,
                    ok=False,
                    error="Tool arguments must be an object",
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Tool arguments must be an object"},
                    },
                    extra_headers={"Mcp-Session-Id": session_id},
                )
                return
            t0 = time.monotonic()
            content_blocks, log_text, is_error = self.ctx.tools.execute_content(tool_name, tool_args)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            self._logged_tool_call = True
            self._rpc_logged = True
            # Completed HTTP 200 JSON-RPC proves the tunnel & auth are healthy; tool-level
            # isError results (e.g. missing file or bad arg) are shown in the feed, not as tunnel ERR.
            self.ctx.health.record(
                ident,
                method=f"tools/call:{tool_name}",
                status_code=200,
                ok=True,
                duration_ms=elapsed_ms,
                is_tool_call=True,
            )
            self.ctx.console.log_tool_call(
                tool_name,
                tool_args,
                log_text,
                is_error,
                elapsed_ms,
                source_label=ident.label,
                source_kind=ident.kind,
            )
            result = {
                "content": content_blocks,
                "isError": is_error,
            }
        else:
            self.ctx.health.record(
                ident,
                method=method or "unknown",
                status_code=200,
                ok=False,
                error=f"Method not found: {method}",
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                },
                extra_headers={"Mcp-Session-Id": session_id},
            )
            return

        self._send_json(
            HTTPStatus.OK,
            {"jsonrpc": "2.0", "id": req_id, "result": result},
            extra_headers={"Mcp-Session-Id": session_id},
        )
