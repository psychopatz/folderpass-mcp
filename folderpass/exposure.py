"""Universal, registry-driven exposure & autorun pipeline for FolderPass MCP.

Manages all ingress providers through one unified, self-registering TunnelProvider
registry and persistent startup autorun preferences (`<state_dir>/settings.json`):
  - `ngrok`: Managed ngrok HTTPS tunnel (`--url=<domain>` or dynamic) using OAuth 2.1 + PIN
  - `cloudflare`: On-demand Cloudflare Quick Tunnel (`*.trycloudflare.com`) + host-bound Bearer header
  - `local`: On-demand Local/LAN listener (`http://<lan-ip>:<port>/local/<token>/mcp`) with saved token
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Sequence
from urllib.parse import urlsplit

from .audit import AuditLogger
from .config import SettingsStore
from .oauth import OAuthStore

_TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9][a-z0-9-]*\.trycloudflare\.com", re.IGNORECASE)
_NGROK_URL_RE = re.compile(r"\burl=(https://[^\s\"']+)", re.IGNORECASE)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_PROVIDER_ORDER = ("ngrok", "cloudflare", "local")
SUPERASSISTANT_SEARCH_URL = "https://www.google.com/search?q=MCP+SuperAssistant+github"


def _terminate_process_group(proc: subprocess.Popen[Any], timeout_sec: float = 2.0) -> None:
    """Best-effort clean shutdown of a spawned tunnel subprocess (and its process group)."""
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except ProcessLookupError:
        return
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass

    deadline = time.monotonic() + max(0.2, timeout_sec)
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)

    if proc.poll() is None:
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass


def _extract_host(url: str) -> str:
    parsed = urlsplit(url.strip())
    return (parsed.hostname or "").strip().lower()


def _normalize_domain(raw: str) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if "://" in val:
        return _extract_host(val)
    return val.split("/", 1)[0].strip().lower()


def _extract_ngrok_url_arg(argv: Sequence[str]) -> str:
    """Extract normalized `--url` / `--domain` argument from an ngrok command line."""
    for idx, tok in enumerate(argv):
        if tok.startswith("--url="):
            return _normalize_domain(tok.split("=", 1)[1])
        if tok.startswith("--domain="):
            return _normalize_domain(tok.split("=", 1)[1])
        if tok in ("--url", "--domain") and idx + 1 < len(argv):
            return _normalize_domain(argv[idx + 1])
    return ""


def _find_stale_ngrok_pids(domain: str) -> list[int]:
    """Find local ngrok processes holding the exact same static domain (POSIX /proc scan)."""
    target = _normalize_domain(domain)
    if not target or os.name != "posix":
        return []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    my_pid = os.getpid()
    parent_pid = os.getppid()
    my_uid = os.getuid() if hasattr(os, "getuid") else None
    matches: list[int] = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in (my_pid, parent_pid):
            continue
        try:
            if my_uid is not None and entry.stat().st_uid != my_uid:
                continue
            raw_cmd = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw_cmd:
            continue
        argv = [part.decode("utf-8", errors="replace") for part in raw_cmd.split(b"\x00") if part]
        if not argv:
            continue
        exe = os.path.basename(argv[0]).lower()
        if exe != "ngrok" or "http" not in argv[1:]:
            continue
        if _extract_ngrok_url_arg(argv[1:]) == target:
            matches.append(pid)
    return matches


def _terminate_pid(pid: int, timeout_sec: float = 2.0) -> bool:
    """Stop a stale local process by PID (SIGTERM then SIGKILL fallback)."""
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return False
    except OSError:
        return False

    deadline = time.monotonic() + max(0.2, timeout_sec)
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except OSError:
            return True
        time.sleep(0.05)

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    time.sleep(0.1)
    return True


def _reclaim_stale_ngrok(domain: str) -> int:
    """Terminate any local orphaned ngrok processes holding `domain`."""
    killed = 0
    for pid in _find_stale_ngrok_pids(domain):
        if _terminate_pid(pid):
            killed += 1
    return killed


def _format_ngrok_error(lines: Sequence[str], returncode: int | None) -> str:
    """Produce a concise, human-readable error message from ngrok stdout lines."""
    joined = "\n".join(lines)
    if "ERR_NGROK_334" in joined:
        return "Already online elsewhere (ERR_NGROK_334)"
    err_line = next(
        (ln for ln in reversed(lines) if "lvl=eror" in ln or "ERR_NGROK_" in ln),
        None,
    )
    tail = err_line or (lines[-1] if lines else f"exit code {returncode}")
    tail = re.sub(r"^ERROR:\s*", "", tail).strip()
    return f"ngrok exited early: {tail[:140]}"


def detect_lan_ipv4() -> str | None:
    """Detect this machine's primary private/LAN IPv4 address without sending network traffic."""
    for target in (("10.255.255.255", 1), ("192.0.2.1", 80), ("1.1.1.1", 80)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(target)
            candidate = sock.getsockname()[0]
        except OSError:
            continue
        finally:
            sock.close()
        try:
            ip_obj = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if ip_obj.version == 4 and not ip_obj.is_loopback and (ip_obj.is_private or ip_obj.is_link_local):
            return str(ip_obj)
    return None


@dataclass(frozen=True)
class TunnelHandle:
    """Running exposure instance returned by a TunnelProvider."""

    provider: str
    public_url: str
    host: str
    stop: Callable[[], None]
    is_alive: Callable[[], bool]


class TunnelProvider(ABC):
    """Abstract interface for pluggable dynamic exposure providers."""

    name: str = ""
    label: str = ""
    auth_mode: str = "header"  # "oauth" (PIN/OAuth 2.1) | "header" (Bearer) | "path" (/local/<token>/mcp)
    supports_rotate: bool = True
    helper_url: str = ""
    helper_label: str = ""

    @abstractmethod
    def check_available(self) -> tuple[bool, str]:
        """Return `(ok, message)` indicating whether this provider can run."""

    @abstractmethod
    def start(
        self,
        local_url: str,
        *,
        cancel_event: threading.Event,
        timeout_sec: float = 25.0,
    ) -> TunnelHandle:
        """Start an exposure forwarding to `local_url` and return its handle."""


_PROVIDER_REGISTRY: dict[str, type[TunnelProvider]] = {}


def register_exposure_provider(cls: type[TunnelProvider]) -> type[TunnelProvider]:
    """Self-register a TunnelProvider subclass by its lowercase `name`."""
    key = str(getattr(cls, "name", "") or "").strip().lower()
    if not key:
        raise ValueError(f"TunnelProvider {cls.__name__} must define a non-empty `name`")
    _PROVIDER_REGISTRY[key] = cls
    return cls


def get_exposure_provider(name: str) -> TunnelProvider:
    key = str(name or "").strip().lower()
    cls = _PROVIDER_REGISTRY.get(key)
    if cls is None:
        avail = ", ".join(sorted(_PROVIDER_REGISTRY)) or "(none)"
        raise ValueError(f"Unknown exposure provider '{name}'. Available: {avail}")
    return cls()


def list_exposure_providers() -> list[str]:
    ordered = [p for p in _DEFAULT_PROVIDER_ORDER if p in _PROVIDER_REGISTRY]
    for name in sorted(_PROVIDER_REGISTRY):
        if name not in ordered:
            ordered.append(name)
    return ordered


@register_exposure_provider
class NgrokTunnelProvider(TunnelProvider):
    """Managed ngrok HTTPS tunnel using FolderPass OAuth 2.1 + PIN authentication."""

    name = "ngrok"
    label = "ngrok"
    auth_mode = "oauth"
    supports_rotate = False

    def __init__(self) -> None:
        self._domain: str = ""

    def configure_ngrok(self, *, domain: str = "") -> None:
        self._domain = _normalize_domain(domain)

    def _find_binary(self) -> str | None:
        found = shutil.which("ngrok")
        if found:
            return found
        for candidate in (
            Path("/usr/local/bin/ngrok"),
            Path.home() / ".local" / "bin" / "ngrok",
        ):
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
        return None

    def check_available(self) -> tuple[bool, str]:
        binary = self._find_binary()
        if not binary:
            return False, "ngrok not found in PATH or /usr/local/bin"
        return True, binary

    def _wait_for_ngrok(
        self,
        cmd: list[str],
        *,
        cancel_event: threading.Event,
        deadline: float,
        timeout_sec: float,
    ) -> tuple[subprocess.Popen[str] | None, str, list[str]]:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=(os.name == "posix"),
        )

        found_url: list[str] = []
        recent_lines: list[str] = []
        ready_ev = threading.Event()
        exited_ev = threading.Event()

        def _drain_output() -> None:
            stream = proc.stdout
            if stream is None:
                exited_ev.set()
                return
            try:
                for line in stream:
                    cleaned = line.strip()
                    if cleaned and not found_url:
                        recent_lines.append(cleaned)
                        if len(recent_lines) > 15:
                            recent_lines.pop(0)
                    if not found_url:
                        m = _NGROK_URL_RE.search(line)
                        if m:
                            found_url.append(m.group(1).rstrip("/"))
                            ready_ev.set()
            except Exception:
                pass
            finally:
                exited_ev.set()

        reader = threading.Thread(target=_drain_output, name="folderpass-ngrok-reader", daemon=True)
        reader.start()

        while not ready_ev.is_set():
            if cancel_event.is_set():
                _terminate_process_group(proc)
                raise RuntimeError("Cancelled")
            if proc.poll() is not None and exited_ev.is_set() and not ready_ev.is_set():
                return proc, "", recent_lines
            if time.monotonic() >= deadline:
                _terminate_process_group(proc)
                raise RuntimeError(f"Timed out waiting for ngrok URL ({int(timeout_sec)}s)")
            time.sleep(0.05)

        return proc, found_url[0], recent_lines

    def start(
        self,
        local_url: str,
        *,
        cancel_event: threading.Event,
        timeout_sec: float = 25.0,
    ) -> TunnelHandle:
        binary = self._find_binary()
        if not binary:
            raise RuntimeError("ngrok is not installed (expected in PATH or /usr/local/bin)")

        parsed = urlsplit(str(local_url or "http://127.0.0.1:8787"))
        port = int(parsed.port or 8787)
        cmd = [binary, "http"]
        if self._domain:
            cmd.append(f"--url={self._domain}")
        cmd.extend([str(port), "--log=stdout"])

        deadline = time.monotonic() + max(2.0, timeout_sec)
        # Reclaim any orphaned local ngrok process already holding our exact static domain.
        if self._domain:
            reclaimed = _reclaim_stale_ngrok(self._domain)
            if reclaimed > 0 and not cancel_event.is_set():
                cancel_event.wait(0.6)

        max_attempts = 3 if self._domain else 1
        proc: subprocess.Popen[str] | None = None
        public_url = ""
        recent_lines: list[str] = []

        for attempt in range(max_attempts):
            if cancel_event.is_set():
                raise RuntimeError("Cancelled")
            proc, public_url, recent_lines = self._wait_for_ngrok(
                cmd,
                cancel_event=cancel_event,
                deadline=deadline,
                timeout_sec=timeout_sec,
            )
            if public_url:
                break
            is_conflict = any("ERR_NGROK_334" in ln for ln in recent_lines)
            if is_conflict and self._domain and attempt < max_attempts - 1:
                _reclaim_stale_ngrok(self._domain)
                delay = 0.8 * (attempt + 1)
                if time.monotonic() + delay < deadline:
                    if cancel_event.wait(delay):
                        raise RuntimeError("Cancelled")
                    continue
            rc = proc.returncode if proc is not None else None
            raise RuntimeError(_format_ngrok_error(recent_lines, rc))

        if proc is None or not public_url:
            raise RuntimeError(_format_ngrok_error(recent_lines, None))

        host = _extract_host(public_url)
        if not host:
            _terminate_process_group(proc)
            raise RuntimeError(f"Invalid ngrok URL: {public_url}")

        def _stop() -> None:
            _terminate_process_group(proc)

        def _is_alive() -> bool:
            return proc.poll() is None

        return TunnelHandle(
            provider=self.name,
            public_url=public_url,
            host=host,
            stop=_stop,
            is_alive=_is_alive,
        )


@register_exposure_provider
class CloudflareQuickTunnelProvider(TunnelProvider):
    """Zero-config Cloudflare Quick Tunnel (`*.trycloudflare.com`) via `cloudflared`."""

    name = "cloudflare"
    label = "Cloudflare"
    auth_mode = "header"
    supports_rotate = True

    def _find_binary(self) -> str | None:
        found = shutil.which("cloudflared")
        if found:
            return found
        fallback = Path.home() / ".local" / "bin" / "cloudflared"
        if fallback.is_file() and os.access(fallback, os.X_OK):
            return str(fallback)
        return None

    def check_available(self) -> tuple[bool, str]:
        binary = self._find_binary()
        if not binary:
            return False, "cloudflared not found in PATH or ~/.local/bin"
        return True, binary

    def start(
        self,
        local_url: str,
        *,
        cancel_event: threading.Event,
        timeout_sec: float = 25.0,
    ) -> TunnelHandle:
        binary = self._find_binary()
        if not binary:
            raise RuntimeError("cloudflared is not installed (expected in PATH or ~/.local/bin)")

        cmd = [
            binary,
            "tunnel",
            "--no-autoupdate",
            "--url",
            local_url,
        ]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=(os.name == "posix"),
        )

        found_url: list[str] = []
        recent_lines: list[str] = []
        ready_ev = threading.Event()
        exited_ev = threading.Event()

        def _drain_output() -> None:
            stream = proc.stdout
            if stream is None:
                exited_ev.set()
                return
            try:
                for line in stream:
                    cleaned = line.strip()
                    if cleaned and not found_url:
                        recent_lines.append(cleaned)
                        if len(recent_lines) > 12:
                            recent_lines.pop(0)
                    if not found_url:
                        m = _TRYCLOUDFLARE_RE.search(line)
                        if m:
                            found_url.append(m.group(0).rstrip("/"))
                            ready_ev.set()
            except Exception:
                pass
            finally:
                exited_ev.set()

        reader = threading.Thread(target=_drain_output, name="folderpass-cf-reader", daemon=True)
        reader.start()

        deadline = time.monotonic() + max(2.0, timeout_sec)
        while not ready_ev.is_set():
            if cancel_event.is_set():
                _terminate_process_group(proc)
                raise RuntimeError("Cancelled")
            if proc.poll() is not None and exited_ev.is_set() and not ready_ev.is_set():
                tail = recent_lines[-1] if recent_lines else f"exit code {proc.returncode}"
                raise RuntimeError(f"cloudflared exited early: {tail[:120]}")
            if time.monotonic() >= deadline:
                _terminate_process_group(proc)
                raise RuntimeError(f"Timed out waiting for Cloudflare URL ({int(timeout_sec)}s)")
            time.sleep(0.05)

        public_url = found_url[0]
        host = _extract_host(public_url)
        if not host:
            _terminate_process_group(proc)
            raise RuntimeError(f"Invalid Cloudflare URL: {public_url}")

        def _stop() -> None:
            _terminate_process_group(proc)

        def _is_alive() -> bool:
            return proc.poll() is None

        return TunnelHandle(
            provider=self.name,
            public_url=public_url,
            host=host,
            stop=_stop,
            is_alive=_is_alive,
        )


@register_exposure_provider
class LocalLoopbackProvider(TunnelProvider):
    """On-demand Local + LAN exposure for local & LAN browser extensions (e.g. MCP SuperAssistant).

    When the primary server binds loopback (`127.0.0.1`), activating Local/LAN binds an
    on-demand secondary HTTP listener on the machine's private LAN IPv4 (same port) and
    closes it immediately upon stop — zero open LAN ports while OFF.
    """

    name = "local"
    label = "Local/LAN"
    auth_mode = "path"
    supports_rotate = True
    helper_url = SUPERASSISTANT_SEARCH_URL
    helper_label = "MCP SuperAssistant"

    def __init__(self) -> None:
        self._lan_listener_factory: Callable[[str, int], tuple[Callable[[], None], Callable[[], bool]]] | None = None
        self._lan_ip_detector: Callable[[], str | None] = detect_lan_ipv4

    def configure_local(
        self,
        *,
        lan_listener_factory: Callable[[str, int], tuple[Callable[[], None], Callable[[], bool]]] | None = None,
        lan_ip_detector: Callable[[], str | None] | None = None,
    ) -> None:
        self._lan_listener_factory = lan_listener_factory
        if lan_ip_detector is not None:
            self._lan_ip_detector = lan_ip_detector

    def check_available(self) -> tuple[bool, str]:
        lan_ip = self._lan_ip_detector()
        return True, (f"lan:{lan_ip}" if lan_ip else "loopback")

    def start(
        self,
        local_url: str,
        *,
        cancel_event: threading.Event,
        timeout_sec: float = 25.0,
    ) -> TunnelHandle:
        if cancel_event.is_set():
            raise RuntimeError("Cancelled")
        base = str(local_url or "http://127.0.0.1:8787").rstrip("/")
        parsed = urlsplit(base)
        scheme = parsed.scheme or "http"
        base_host = (parsed.hostname or "127.0.0.1").strip().lower()
        port = int(parsed.port or 8787)

        lan_ip = self._lan_ip_detector()
        alive = [True]
        lan_stop: Callable[[], None] | None = None
        lan_alive: Callable[[], bool] | None = None
        expose_host = base_host

        if lan_ip:
            if base_host in ("0.0.0.0", "::", lan_ip):
                expose_host = lan_ip
            elif self._lan_listener_factory is not None and port > 0:
                try:
                    lan_stop, lan_alive = self._lan_listener_factory(lan_ip, port)
                    expose_host = lan_ip
                except OSError:
                    expose_host = base_host

        public_url = f"{scheme}://{expose_host}:{port}"

        def _stop() -> None:
            alive[0] = False
            if lan_stop is not None:
                try:
                    lan_stop()
                except Exception:
                    pass

        def _is_alive() -> bool:
            if not alive[0]:
                return False
            if lan_alive is not None:
                return bool(lan_alive())
            return True

        return TunnelHandle(
            provider=self.name,
            public_url=public_url,
            host=expose_host,
            stop=_stop,
            is_alive=_is_alive,
        )


@dataclass(frozen=True)
class ExposureSnapshot:
    """Immutable view of one dynamic exposure slot for TUI/HTTP/CLI."""

    provider: str = "cloudflare"
    label: str = "Cloudflare"
    state: str = "off"  # "off" | "starting" | "active" | "error"
    auth_mode: str = "header"  # "oauth" | "header" | "path"
    supports_rotate: bool = True
    autorun: bool = False
    public_url: str = ""
    mcp_url: str = ""
    display_url: str = ""
    host: str = ""
    token: str = ""
    error: str = ""
    generation: int = 0
    auto_copy: bool = True
    helper_url: str = ""
    helper_label: str = ""

    @property
    def is_active(self) -> bool:
        if self.state != "active" or not self.public_url:
            return False
        return True if self.auth_mode == "oauth" else bool(self.token)


@dataclass
class _ExposureSlot:
    provider: str
    snapshot: ExposureSnapshot
    generation: int = 0
    handle: TunnelHandle | None = None
    cancel_event: threading.Event | None = None
    worker: threading.Thread | None = None


class ExposureManager:
    """Thread-safe multi-slot controller for unified ingresses + persistent startup autorun."""

    def __init__(
        self,
        *,
        local_url: str,
        oauth_store: OAuthStore,
        audit_logger: AuditLogger | None = None,
        state_dir: Path | None = None,
        settings_store: SettingsStore | None = None,
        default_provider: str = "cloudflare",
        managed_providers: Sequence[str] | None = None,
        default_autorun: Sequence[str] = (),
        ngrok_domain: str = "",
        startup_timeout_sec: float = 25.0,
        provider_factory: Callable[[str], TunnelProvider] | None = None,
        lan_listener_factory: Callable[[str, int], tuple[Callable[[], None], Callable[[], bool]]] | None = None,
        lan_ip_detector: Callable[[], str | None] | None = None,
    ) -> None:
        self._local_url = str(local_url).rstrip("/")
        self._oauth = oauth_store
        self._audit = audit_logger
        self._state_dir = state_dir
        self._settings_store = settings_store if settings_store is not None else SettingsStore(state_dir)
        self._settings_path = self._settings_store.path
        self._default_provider = str(default_provider or "cloudflare").strip().lower()
        self._ngrok_domain = _normalize_domain(ngrok_domain)
        self._startup_timeout_sec = float(startup_timeout_sec)
        self._provider_factory = provider_factory or get_exposure_provider
        self._lan_listener_factory = lan_listener_factory
        self._lan_ip_detector = lan_ip_detector

        self._lock = threading.Lock()
        self._listeners: list[Callable[[ExposureSnapshot, str], None]] = []
        self._slots: dict[str, _ExposureSlot] = {}

        if managed_providers is not None:
            ordered = [str(p).strip().lower() for p in managed_providers if str(p).strip()]
        else:
            ordered = list_exposure_providers()

        self._provider_order: list[str] = ordered or [self._default_provider]
        self._autorun: set[str] = set()
        self._load_preferences_locked(default_autorun)

        for prov_name in self._provider_order:
            self._ensure_slot_locked(prov_name)

    def _load_preferences_locked(self, default_autorun: Sequence[str]) -> None:
        saved_auto = self._settings_store.get_autorun()
        if saved_auto is not None:
            self._autorun = set(saved_auto)
        else:
            self._autorun = {
                str(item).strip().lower()
                for item in default_autorun
                if str(item).strip()
            }

    def _save_preferences_locked(self) -> None:
        ordered_auto = [p for p in self._provider_order if p in self._autorun]
        for extra in sorted(self._autorun):
            if extra not in ordered_auto:
                ordered_auto.append(extra)
        self._settings_store.set_autorun(ordered_auto)

    def _resolve_meta(self, provider_name: str) -> tuple[str, str, bool, str, str]:
        try:
            prov = self._provider_factory(provider_name)
            label = prov.label or provider_name.capitalize()
            auth_mode = getattr(prov, "auth_mode", "header") or "header"
            supports_rotate = bool(getattr(prov, "supports_rotate", True))
            helper_url = str(getattr(prov, "helper_url", "") or "")
            helper_label = str(getattr(prov, "helper_label", "") or "")
            return label, auth_mode, supports_rotate, helper_url, helper_label
        except Exception:
            return (provider_name.capitalize() or "Tunnel"), "header", True, "", ""

    def _ensure_slot_locked(self, provider_name: str) -> _ExposureSlot:
        key = str(provider_name or self._default_provider).strip().lower()
        slot = self._slots.get(key)
        if slot is None:
            label, auth_mode, supports_rotate, helper_url, helper_label = self._resolve_meta(key)
            slot = _ExposureSlot(
                provider=key,
                snapshot=ExposureSnapshot(
                    provider=key,
                    label=label,
                    state="off",
                    auth_mode=auth_mode,
                    supports_rotate=supports_rotate,
                    autorun=(key in self._autorun),
                    helper_url=helper_url,
                    helper_label=helper_label,
                ),
            )
            self._slots[key] = slot
            if key not in self._provider_order:
                self._provider_order.append(key)
        return slot

    def set_local_url(self, local_url: str) -> None:
        with self._lock:
            self._local_url = str(local_url).rstrip("/")

    def set_ngrok_domain(self, domain: str) -> None:
        with self._lock:
            self._ngrok_domain = _normalize_domain(domain)

    def restart_if_active(self, provider: str, *, wait: bool = False) -> ExposureSnapshot | None:
        """Restart a provider slot only if it is currently active or starting."""
        key = str(provider or "").strip().lower()
        with self._lock:
            slot = self._ensure_slot_locked(key)
            is_running = slot.snapshot.state in ("active", "starting")
        if not is_running:
            return None
        self.revoke(key, forget_saved=False)
        return self.enable(key, wait=wait, auto_copy=False)

    def providers(self) -> list[str]:
        with self._lock:
            return list(self._provider_order)

    def autorun_providers(self) -> list[str]:
        with self._lock:
            return [p for p in self._provider_order if p in self._autorun]

    def is_autorun(self, provider: str) -> bool:
        key = str(provider or "").strip().lower()
        with self._lock:
            return key in self._autorun

    def set_autorun(self, provider: str, enabled: bool) -> ExposureSnapshot:
        """Persist startup autorun preference for a single exposure provider."""
        key = str(provider or "").strip().lower()
        with self._lock:
            slot = self._ensure_slot_locked(key)
            if enabled:
                self._autorun.add(key)
            else:
                self._autorun.discard(key)
            self._save_preferences_locked()
            cur = slot.snapshot
            updated = ExposureSnapshot(
                provider=cur.provider,
                label=cur.label,
                state=cur.state,
                auth_mode=cur.auth_mode,
                supports_rotate=cur.supports_rotate,
                autorun=enabled,
                public_url=cur.public_url,
                mcp_url=cur.mcp_url,
                display_url=cur.display_url,
                host=cur.host,
                token=cur.token,
                error=cur.error,
                generation=cur.generation,
                auto_copy=cur.auto_copy,
                helper_url=cur.helper_url,
                helper_label=cur.helper_label,
            )
            slot.snapshot = updated
        self._notify(updated, "autorun_changed")
        return updated

    def toggle_autorun(self, provider: str) -> ExposureSnapshot:
        key = str(provider or "").strip().lower()
        return self.set_autorun(key, not self.is_autorun(key))

    def start_autorun(self, *, extra_providers: Sequence[str] = (), wait: bool = False) -> list[ExposureSnapshot]:
        """Start every provider configured for startup autorun plus optional CLI overrides."""
        targets: list[str] = []
        for p in self.autorun_providers():
            if p not in targets:
                targets.append(p)
        for p in extra_providers:
            key = str(p or "").strip().lower()
            if key and key not in targets:
                targets.append(key)
        results: list[ExposureSnapshot] = []
        for prov in targets:
            results.append(self.enable(prov, wait=wait, auto_copy=False))
        return results

    def subscribe(self, callback: Callable[[ExposureSnapshot, str], None]) -> None:
        with self._lock:
            self._listeners.append(callback)

    def _notify(self, snap: ExposureSnapshot, reason: str) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for cb in listeners:
            try:
                cb(snap, reason)
            except Exception:
                pass

    def _refresh_slot_locked(self, slot: _ExposureSlot) -> ExposureSnapshot:
        snap = slot.snapshot
        handle = slot.handle
        if snap.state == "active" and handle is not None and not handle.is_alive():
            if snap.token:
                self._oauth.revoke_ephemeral_token(snap.token)
            slot.handle = None
            snap = ExposureSnapshot(
                provider=snap.provider,
                label=snap.label,
                state="error",
                auth_mode=snap.auth_mode,
                supports_rotate=snap.supports_rotate,
                autorun=(snap.provider in self._autorun),
                error="Tunnel disconnected unexpectedly",
                generation=snap.generation,
                helper_url=snap.helper_url,
                helper_label=snap.helper_label,
            )
            slot.snapshot = snap
        return snap

    def snapshot(self, provider: str | None = None) -> ExposureSnapshot:
        key = str(provider or self._default_provider).strip().lower()
        with self._lock:
            slot = self._ensure_slot_locked(key)
            return self._refresh_slot_locked(slot)

    def snapshots(self) -> list[ExposureSnapshot]:
        with self._lock:
            return [self._refresh_slot_locked(self._ensure_slot_locked(name)) for name in self._provider_order]

    def active_hosts(self, *, auth_modes: Sequence[str] | None = None) -> set[str]:
        allowed_modes = set(auth_modes) if auth_modes is not None else {"header", "oauth"}
        hosts: set[str] = set()
        for snap in self.snapshots():
            if (
                snap.state == "active"
                and snap.host
                and snap.auth_mode in allowed_modes
                and snap.host not in _LOOPBACK_HOSTS
            ):
                hosts.add(snap.host)
        return hosts

    def _teardown_slot_locked(self, slot: _ExposureSlot) -> tuple[TunnelHandle | None, str]:
        """Cancel pending startup, revoke active token, and detach handle for one slot (caller holds lock)."""
        if slot.cancel_event is not None:
            slot.cancel_event.set()
            slot.cancel_event = None
        old_token = slot.snapshot.token
        if old_token:
            self._oauth.revoke_ephemeral_token(old_token)
        old_handle = slot.handle
        slot.handle = None
        return old_handle, old_token

    def enable(
        self,
        provider: str | None = None,
        *,
        wait: bool = False,
        auto_copy: bool = True,
    ) -> ExposureSnapshot:
        """Start (or reuse) a dynamic exposure slot and configure its auth."""
        prov_name = str(provider or self._default_provider).strip().lower()
        try:
            prov_obj = self._provider_factory(prov_name)
            if hasattr(prov_obj, "configure_local"):
                prov_obj.configure_local(
                    lan_listener_factory=self._lan_listener_factory,
                    lan_ip_detector=self._lan_ip_detector,
                )
            if hasattr(prov_obj, "configure_ngrok"):
                prov_obj.configure_ngrok(domain=self._ngrok_domain)
        except Exception as exc:
            with self._lock:
                slot = self._ensure_slot_locked(prov_name)
                snap = ExposureSnapshot(
                    provider=prov_name,
                    label=prov_name.capitalize() or "Tunnel",
                    state="error",
                    auth_mode=slot.snapshot.auth_mode,
                    supports_rotate=slot.snapshot.supports_rotate,
                    autorun=(prov_name in self._autorun),
                    error=str(exc),
                    generation=slot.generation,
                    auto_copy=auto_copy,
                    helper_url=slot.snapshot.helper_url,
                    helper_label=slot.snapshot.helper_label,
                )
                slot.snapshot = snap
            self._notify(snap, "error")
            return snap

        label = prov_obj.label or prov_name.capitalize()
        auth_mode = getattr(prov_obj, "auth_mode", "header") or "header"
        supports_rotate = bool(getattr(prov_obj, "supports_rotate", True))
        helper_url = str(getattr(prov_obj, "helper_url", "") or "")
        helper_label = str(getattr(prov_obj, "helper_label", "") or "")
        old_handle: TunnelHandle | None = None

        with self._lock:
            slot = self._ensure_slot_locked(prov_name)
            if slot.snapshot.state == "active" and slot.handle is not None and slot.handle.is_alive():
                return slot.snapshot
            if slot.snapshot.state == "starting":
                worker = slot.worker
                snap = slot.snapshot
            else:
                old_handle, _ = self._teardown_slot_locked(slot)
                slot.generation += 1
                gen = slot.generation
                cancel_ev = threading.Event()
                slot.cancel_event = cancel_ev
                snap = ExposureSnapshot(
                    provider=prov_name,
                    label=label,
                    state="starting",
                    auth_mode=auth_mode,
                    supports_rotate=supports_rotate,
                    autorun=(prov_name in self._autorun),
                    generation=gen,
                    auto_copy=auto_copy,
                    helper_url=helper_url,
                    helper_label=helper_label,
                )
                slot.snapshot = snap
                worker = threading.Thread(
                    target=self._run_start,
                    args=(prov_name, prov_obj, gen, cancel_ev, auto_copy),
                    name=f"folderpass-expose-{prov_name}-{gen}",
                    daemon=True,
                )
                slot.worker = worker
                worker.start()

        if old_handle is not None:
            try:
                old_handle.stop()
            except Exception:
                pass

        self._notify(snap, "starting")
        if wait and worker is not None:
            worker.join(timeout=self._startup_timeout_sec + 5.0)
            return self.snapshot(prov_name)
        return snap

    def _run_start(
        self,
        prov_name: str,
        prov_obj: TunnelProvider,
        gen: int,
        cancel_ev: threading.Event,
        auto_copy: bool,
    ) -> None:
        label = prov_obj.label or prov_name.capitalize()
        auth_mode = getattr(prov_obj, "auth_mode", "header") or "header"
        supports_rotate = bool(getattr(prov_obj, "supports_rotate", True))
        helper_url = str(getattr(prov_obj, "helper_url", "") or "")
        helper_label = str(getattr(prov_obj, "helper_label", "") or "")
        try:
            handle = prov_obj.start(
                self._local_url,
                cancel_event=cancel_ev,
                timeout_sec=self._startup_timeout_sec,
            )
        except Exception as exc:
            err_msg = str(exc).strip() or "Failed to start tunnel"
            should_notify = False
            snap: ExposureSnapshot | None = None
            with self._lock:
                slot = self._ensure_slot_locked(prov_name)
                if slot.generation == gen and not cancel_ev.is_set():
                    snap = ExposureSnapshot(
                        provider=prov_name,
                        label=label,
                        state="error",
                        auth_mode=auth_mode,
                        supports_rotate=supports_rotate,
                        autorun=(prov_name in self._autorun),
                        error=err_msg,
                        generation=gen,
                        auto_copy=auto_copy,
                        helper_url=helper_url,
                        helper_label=helper_label,
                    )
                    slot.snapshot = snap
                    slot.cancel_event = None
                    should_notify = True
            if should_notify and snap is not None:
                if self._audit is not None:
                    self._audit.log("exposure_error", ok=False, provider=prov_name, error=err_msg[:180])
                self._notify(snap, "error")
            return

        # Commit handle only if this slot's generation is still current.
        stale = False
        snap_active: ExposureSnapshot | None = None
        with self._lock:
            slot = self._ensure_slot_locked(prov_name)
            if slot.generation != gen or cancel_ev.is_set():
                stale = True
            else:
                if auth_mode == "path":
                    token = self._oauth.activate_saved_local_token(
                        allowed_host=handle.host,
                        label=f"exposure:{prov_name}",
                    )
                    mcp_url = f"{handle.public_url}/local/{token}/mcp"
                    display_url = mcp_url
                elif auth_mode == "oauth":
                    token = ""
                    mcp_url = f"{handle.public_url}/mcp"
                    display_url = mcp_url
                else:
                    token = self._oauth.mint_ephemeral_token(
                        allowed_host=handle.host,
                        label=f"exposure:{prov_name}",
                        mode="bearer",
                    )
                    mcp_url = f"{handle.public_url}/mcp"
                    display_url = mcp_url

                slot.handle = handle
                slot.cancel_event = None
                snap_active = ExposureSnapshot(
                    provider=prov_name,
                    label=label,
                    state="active",
                    auth_mode=auth_mode,
                    supports_rotate=supports_rotate,
                    autorun=(prov_name in self._autorun),
                    public_url=handle.public_url,
                    mcp_url=mcp_url,
                    display_url=display_url,
                    host=handle.host,
                    token=token,
                    generation=gen,
                    auto_copy=auto_copy,
                    helper_url=helper_url,
                    helper_label=helper_label,
                )
                slot.snapshot = snap_active

        if stale:
            try:
                handle.stop()
            except Exception:
                pass
            return

        if self._audit is not None and snap_active is not None:
            self._audit.log(
                "exposure_enabled",
                ok=True,
                provider=prov_name,
                host=snap_active.host,
            )
        if snap_active is not None:
            self._notify(snap_active, "activated")

    def rotate(self, provider: str | None = None, *, wait: bool = False) -> ExposureSnapshot:
        """Permanently revoke the current URL/token (including saved Local/LAN token) and generate a fresh one."""
        target_provider = str(provider or self._default_provider).strip().lower()
        self.revoke(target_provider, forget_saved=True)
        return self.enable(target_provider, wait=wait, auto_copy=True)

    def revoke(self, provider: str | None = None, *, forget_saved: bool = False) -> ExposureSnapshot:
        """Stop an exposure slot and deactivate its active token (preserving saved Local/LAN token unless forget_saved)."""
        target_provider = str(provider or self._default_provider).strip().lower()
        with self._lock:
            slot = self._ensure_slot_locked(target_provider)
            prev_label = slot.snapshot.label or self._resolve_meta(target_provider)[0]
            prev_auth_mode = slot.snapshot.auth_mode
            prev_supports_rotate = slot.snapshot.supports_rotate
            prev_helper_url = slot.snapshot.helper_url
            prev_helper_label = slot.snapshot.helper_label
            was_live = slot.snapshot.state in ("starting", "active", "error")
            prev_host = slot.snapshot.host
            slot.generation += 1
            gen = slot.generation
            old_handle, _old_token = self._teardown_slot_locked(slot)
            if forget_saved and prev_auth_mode == "path":
                self._oauth.delete_saved_local_token(f"exposure:{target_provider}")
            snap = ExposureSnapshot(
                provider=target_provider,
                label=prev_label,
                state="off",
                auth_mode=prev_auth_mode,
                supports_rotate=prev_supports_rotate,
                autorun=(target_provider in self._autorun),
                generation=gen,
                helper_url=prev_helper_url,
                helper_label=prev_helper_label,
            )
            slot.snapshot = snap

        if old_handle is not None:
            try:
                old_handle.stop()
            except Exception:
                pass

        if was_live or forget_saved:
            if self._audit is not None:
                event_name = "exposure_rotated" if forget_saved else "exposure_revoked"
                self._audit.log(event_name, ok=True, provider=target_provider, host=prev_host)
            self._notify(snap, "revoked")
        return snap

    def revoke_all(self) -> None:
        for name in self.providers():
            self.revoke(name)

    def close(self) -> None:
        self.revoke_all()
