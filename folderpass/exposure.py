"""Universal, registry-driven dynamic exposure pipeline for FolderPass MCP.

Allows spinning up an on-demand secondary HTTPS tunnel (starting with Cloudflare
Quick Tunnels via `cloudflared`) side-by-side with the primary tunnel/server,
paired with an isolated, RAM-only, host-bound Bearer token that can be copied,
rotated, or revoked instantly from the TUI or CLI.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from .audit import AuditLogger
from .oauth import OAuthStore

_TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9][a-z0-9-]*\.trycloudflare\.com", re.IGNORECASE)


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


@dataclass(frozen=True)
class TunnelHandle:
    """Running tunnel instance returned by a TunnelProvider."""

    provider: str
    public_url: str
    host: str
    stop: Callable[[], None]
    is_alive: Callable[[], bool]


class TunnelProvider(ABC):
    """Abstract interface for pluggable dynamic exposure providers."""

    name: str = ""
    label: str = ""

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
        """Start a dynamic tunnel forwarding to `local_url` and return its handle."""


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


@dataclass(frozen=True)
class ExposureSnapshot:
    """Immutable view of the active dynamic exposure state for TUI/HTTP/CLI."""

    provider: str = "cloudflare"
    label: str = "Cloudflare"
    state: str = "off"  # "off" | "starting" | "active" | "error"
    public_url: str = ""
    mcp_url: str = ""
    host: str = ""
    token: str = ""
    error: str = ""
    generation: int = 0

    @property
    def is_active(self) -> bool:
        return self.state == "active" and bool(self.public_url) and bool(self.token)


class ExposureManager:
    """Thread-safe controller for on-demand dynamic tunnel exposure + isolated Bearer auth."""

    def __init__(
        self,
        *,
        local_url: str,
        oauth_store: OAuthStore,
        audit_logger: AuditLogger | None = None,
        default_provider: str = "cloudflare",
        startup_timeout_sec: float = 25.0,
        provider_factory: Callable[[str], TunnelProvider] | None = None,
    ) -> None:
        self._local_url = str(local_url).rstrip("/")
        self._oauth = oauth_store
        self._audit = audit_logger
        self._default_provider = str(default_provider or "cloudflare").strip().lower()
        self._startup_timeout_sec = float(startup_timeout_sec)
        self._provider_factory = provider_factory or get_exposure_provider

        self._lock = threading.Lock()
        self._generation = 0
        self._handle: TunnelHandle | None = None
        self._cancel_event: threading.Event | None = None
        self._worker: threading.Thread | None = None
        self._listeners: list[Callable[[ExposureSnapshot, str], None]] = []

        label = self._resolve_label(self._default_provider)
        self._snapshot = ExposureSnapshot(provider=self._default_provider, label=label, state="off")

    def _resolve_label(self, provider_name: str) -> str:
        try:
            prov = self._provider_factory(provider_name)
            return prov.label or provider_name.capitalize()
        except Exception:
            return provider_name.capitalize() or "Tunnel"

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

    def snapshot(self) -> ExposureSnapshot:
        with self._lock:
            snap = self._snapshot
            handle = self._handle
            if snap.state == "active" and handle is not None and not handle.is_alive():
                # Tunnel died unexpectedly; immediately revoke its token so stale credentials cannot linger.
                if snap.token:
                    self._oauth.revoke_ephemeral_token(snap.token)
                self._handle = None
                snap = ExposureSnapshot(
                    provider=snap.provider,
                    label=snap.label,
                    state="error",
                    error="Tunnel disconnected unexpectedly",
                    generation=snap.generation,
                )
                self._snapshot = snap
            return snap

    def active_hosts(self) -> set[str]:
        snap = self.snapshot()
        return {snap.host} if (snap.state == "active" and snap.host) else set()

    def _teardown_locked(self) -> tuple[TunnelHandle | None, str]:
        """Cancel any pending startup, revoke active token, and detach handle (caller holds lock)."""
        if self._cancel_event is not None:
            self._cancel_event.set()
            self._cancel_event = None
        old_token = self._snapshot.token
        if old_token:
            self._oauth.revoke_ephemeral_token(old_token)
        old_handle = self._handle
        self._handle = None
        return old_handle, old_token

    def enable(self, provider: str | None = None, *, wait: bool = False) -> ExposureSnapshot:
        """Start (or reuse) a dynamic tunnel exposure and mint an isolated host-bound Bearer token."""
        prov_name = str(provider or self._default_provider).strip().lower()
        try:
            prov_obj = self._provider_factory(prov_name)
        except Exception as exc:
            snap = ExposureSnapshot(
                provider=prov_name,
                label=prov_name.capitalize() or "Tunnel",
                state="error",
                error=str(exc),
                generation=self._generation,
            )
            with self._lock:
                self._snapshot = snap
            self._notify(snap, "error")
            return snap

        label = prov_obj.label or prov_name.capitalize()
        old_handle: TunnelHandle | None = None

        with self._lock:
            if (
                self._snapshot.state == "active"
                and self._snapshot.provider == prov_name
                and self._handle is not None
                and self._handle.is_alive()
            ):
                return self._snapshot
            if self._snapshot.state == "starting" and self._snapshot.provider == prov_name:
                worker = self._worker
                snap = self._snapshot
            else:
                old_handle, _ = self._teardown_locked()
                self._generation += 1
                gen = self._generation
                cancel_ev = threading.Event()
                self._cancel_event = cancel_ev
                snap = ExposureSnapshot(
                    provider=prov_name,
                    label=label,
                    state="starting",
                    generation=gen,
                )
                self._snapshot = snap
                worker = threading.Thread(
                    target=self._run_start,
                    args=(prov_obj, gen, cancel_ev),
                    name=f"folderpass-expose-{prov_name}-{gen}",
                    daemon=True,
                )
                self._worker = worker
                worker.start()

        if old_handle is not None:
            try:
                old_handle.stop()
            except Exception:
                pass

        self._notify(snap, "starting")
        if wait and worker is not None:
            worker.join(timeout=self._startup_timeout_sec + 5.0)
            return self.snapshot()
        return snap

    def _run_start(self, prov_obj: TunnelProvider, gen: int, cancel_ev: threading.Event) -> None:
        label = prov_obj.label or prov_obj.name.capitalize()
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
                if self._generation == gen and not cancel_ev.is_set():
                    snap = ExposureSnapshot(
                        provider=prov_obj.name,
                        label=label,
                        state="error",
                        error=err_msg,
                        generation=gen,
                    )
                    self._snapshot = snap
                    self._cancel_event = None
                    should_notify = True
            if should_notify and snap is not None:
                if self._audit is not None:
                    self._audit.log("exposure_error", ok=False, provider=prov_obj.name, error=err_msg[:180])
                self._notify(snap, "error")
            return

        # Commit handle only if this generation is still current.
        stale = False
        snap_active: ExposureSnapshot | None = None
        with self._lock:
            if self._generation != gen or cancel_ev.is_set():
                stale = True
            else:
                token = self._oauth.mint_ephemeral_token(
                    allowed_host=handle.host,
                    label=f"exposure:{prov_obj.name}",
                )
                self._handle = handle
                self._cancel_event = None
                snap_active = ExposureSnapshot(
                    provider=prov_obj.name,
                    label=label,
                    state="active",
                    public_url=handle.public_url,
                    mcp_url=f"{handle.public_url}/mcp",
                    host=handle.host,
                    token=token,
                    generation=gen,
                )
                self._snapshot = snap_active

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
                provider=prov_obj.name,
                host=snap_active.host,
            )
        if snap_active is not None:
            self._notify(snap_active, "activated")

    def rotate(self, provider: str | None = None, *, wait: bool = False) -> ExposureSnapshot:
        """Immediately revoke current URL/token and generate a fresh tunnel + Bearer token."""
        target_provider = str(provider or self._snapshot.provider or self._default_provider).strip().lower()
        self.revoke()
        return self.enable(target_provider, wait=wait)

    def revoke(self) -> ExposureSnapshot:
        """Immediately revoke the ephemeral Bearer token and terminate the active tunnel."""
        with self._lock:
            prev_provider = self._snapshot.provider or self._default_provider
            prev_label = self._snapshot.label or self._resolve_label(prev_provider)
            was_live = self._snapshot.state in ("starting", "active", "error")
            prev_host = self._snapshot.host
            self._generation += 1
            gen = self._generation
            old_handle, _old_token = self._teardown_locked()
            snap = ExposureSnapshot(
                provider=prev_provider,
                label=prev_label,
                state="off",
                generation=gen,
            )
            self._snapshot = snap

        if old_handle is not None:
            try:
                old_handle.stop()
            except Exception:
                pass

        if was_live:
            if self._audit is not None:
                self._audit.log("exposure_revoked", ok=True, provider=prev_provider, host=prev_host)
            self._notify(snap, "revoked")
        return snap

    def close(self) -> None:
        self.revoke()
