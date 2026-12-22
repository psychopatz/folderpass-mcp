"""Universal, registry-driven dynamic exposure pipeline for FolderPass MCP.

Supports independent on-demand secondary ingresses side-by-side with the primary
tunnel/server, each managed through the same self-registering TunnelProvider
interface and isolated RAM-only token lifecycle:
  - `cloudflare`: Cloudflare Quick Tunnel (`*.trycloudflare.com`) + host-bound Bearer header
  - `local`: Loopback-only browser-extension endpoint (`http://127.0.0.1:<port>/local/<token>/mcp`)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Sequence
from urllib.parse import urlsplit

from .audit import AuditLogger
from .oauth import OAuthStore

_TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9][a-z0-9-]*\.trycloudflare\.com", re.IGNORECASE)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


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
    auth_mode: str = "header"  # "header" (Authorization: Bearer) | "path" (/local/<token>/mcp)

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
        """Start a dynamic exposure forwarding to `local_url` and return its handle."""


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
    return sorted(_PROVIDER_REGISTRY)


@register_exposure_provider
class CloudflareQuickTunnelProvider(TunnelProvider):
    """Zero-config Cloudflare Quick Tunnel (`*.trycloudflare.com`) via `cloudflared`."""

    name = "cloudflare"
    label = "Cloudflare"
    auth_mode = "header"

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
    closes it immediately upon revoke — zero open LAN ports while OFF.
    """

    name = "local"
    label = "Local/LAN"
    auth_mode = "path"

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
                    # Fallback cleanly to loopback if the LAN interface cannot bind this port.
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
    auth_mode: str = "header"  # "header" | "path"
    public_url: str = ""
    mcp_url: str = ""
    display_url: str = ""
    host: str = ""
    token: str = ""
    error: str = ""
    generation: int = 0

    @property
    def is_active(self) -> bool:
        return self.state == "active" and bool(self.public_url) and bool(self.token)


@dataclass
class _ExposureSlot:
    provider: str
    snapshot: ExposureSnapshot
    generation: int = 0
    handle: TunnelHandle | None = None
    cancel_event: threading.Event | None = None
    worker: threading.Thread | None = None


class ExposureManager:
    """Thread-safe multi-slot controller for on-demand dynamic exposures + isolated RAM-only tokens."""

    def __init__(
        self,
        *,
        local_url: str,
        oauth_store: OAuthStore,
        audit_logger: AuditLogger | None = None,
        default_provider: str = "cloudflare",
        managed_providers: Sequence[str] | None = None,
        startup_timeout_sec: float = 25.0,
        provider_factory: Callable[[str], TunnelProvider] | None = None,
        lan_listener_factory: Callable[[str, int], tuple[Callable[[], None], Callable[[], bool]]] | None = None,
        lan_ip_detector: Callable[[], str | None] | None = None,
    ) -> None:
        self._local_url = str(local_url).rstrip("/")
        self._oauth = oauth_store
        self._audit = audit_logger
        self._default_provider = str(default_provider or "cloudflare").strip().lower()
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
            registered = list_exposure_providers()
            ordered = []
            if self._default_provider:
                ordered.append(self._default_provider)
            for name in registered:
                if name not in ordered:
                    ordered.append(name)

        self._provider_order: list[str] = ordered or [self._default_provider]
        for prov_name in self._provider_order:
            self._ensure_slot_locked(prov_name)

    def _resolve_meta(self, provider_name: str) -> tuple[str, str]:
        try:
            prov = self._provider_factory(provider_name)
            label = prov.label or provider_name.capitalize()
            auth_mode = getattr(prov, "auth_mode", "header") or "header"
            return label, auth_mode
        except Exception:
            return (provider_name.capitalize() or "Tunnel"), "header"

    def _ensure_slot_locked(self, provider_name: str) -> _ExposureSlot:
        key = str(provider_name or self._default_provider).strip().lower()
        slot = self._slots.get(key)
        if slot is None:
            label, auth_mode = self._resolve_meta(key)
            slot = _ExposureSlot(
                provider=key,
                snapshot=ExposureSnapshot(
                    provider=key,
                    label=label,
                    state="off",
                    auth_mode=auth_mode,
                ),
            )
            self._slots[key] = slot
            if key not in self._provider_order:
                self._provider_order.append(key)
        return slot

    def set_local_url(self, local_url: str) -> None:
        with self._lock:
            self._local_url = str(local_url).rstrip("/")

    def providers(self) -> list[str]:
        with self._lock:
            return list(self._provider_order)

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
                error="Tunnel disconnected unexpectedly",
                generation=snap.generation,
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

    def active_hosts(self) -> set[str]:
        hosts: set[str] = set()
        for snap in self.snapshots():
            if snap.state == "active" and snap.host and snap.auth_mode == "header" and snap.host not in _LOOPBACK_HOSTS:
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

    def enable(self, provider: str | None = None, *, wait: bool = False) -> ExposureSnapshot:
        """Start (or reuse) a dynamic exposure slot and mint its isolated RAM-only token."""
        prov_name = str(provider or self._default_provider).strip().lower()
        try:
            prov_obj = self._provider_factory(prov_name)
            if hasattr(prov_obj, "configure_local"):
                prov_obj.configure_local(
                    lan_listener_factory=self._lan_listener_factory,
                    lan_ip_detector=self._lan_ip_detector,
                )
        except Exception as exc:
            with self._lock:
                slot = self._ensure_slot_locked(prov_name)
                snap = ExposureSnapshot(
                    provider=prov_name,
                    label=prov_name.capitalize() or "Tunnel",
                    state="error",
                    auth_mode=slot.snapshot.auth_mode,
                    error=str(exc),
                    generation=slot.generation,
                )
                slot.snapshot = snap
            self._notify(snap, "error")
            return snap

        label = prov_obj.label or prov_name.capitalize()
        auth_mode = getattr(prov_obj, "auth_mode", "header") or "header"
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
                    generation=gen,
                )
                slot.snapshot = snap
                worker = threading.Thread(
                    target=self._run_start,
                    args=(prov_name, prov_obj, gen, cancel_ev),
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
    ) -> None:
        label = prov_obj.label or prov_name.capitalize()
        auth_mode = getattr(prov_obj, "auth_mode", "header") or "header"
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
                        error=err_msg,
                        generation=gen,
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
                    # Local/LAN URL is shown openly (never masked) so it is easy to read from another LAN PC.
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
                    public_url=handle.public_url,
                    mcp_url=mcp_url,
                    display_url=display_url,
                    host=handle.host,
                    token=token,
                    generation=gen,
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
        return self.enable(target_provider, wait=wait)

    def revoke(self, provider: str | None = None, *, forget_saved: bool = False) -> ExposureSnapshot:
        """Stop an exposure slot and deactivate its active token (preserving saved Local/LAN token unless forget_saved)."""
        target_provider = str(provider or self._default_provider).strip().lower()
        with self._lock:
            slot = self._ensure_slot_locked(target_provider)
            prev_label = slot.snapshot.label or self._resolve_meta(target_provider)[0]
            prev_auth_mode = slot.snapshot.auth_mode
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
                generation=gen,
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
