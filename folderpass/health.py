"""Thread-safe connection & ping health tracker across all FolderPass MCP ingresses."""

from __future__ import annotations

from dataclasses import dataclass
import threading
import time
from typing import Any, Callable

_POLLING_HEALTHY_SEC = 60.0
_REQUEST_HEALTHY_SEC = 300.0
_MAX_TRACKED_CHANNELS = 20

_KIND_ORDER = {
    "web": 0,
    "cloudflare": 1,
    "local": 2,
    "lan": 3,
}


def format_age(seconds: float) -> str:
    """Format elapsed seconds into a compact human-readable age string."""
    sec = max(0.0, float(seconds))
    if sec < 2.0:
        return "now"
    if sec < 60.0:
        return f"{int(sec)}s"
    if sec < 3600.0:
        return f"{int(sec // 60)}m"
    return f"{int(sec // 3600)}h"


def _clean_peer_ip(peer_ip: str) -> str:
    raw = str(peer_ip or "").strip().strip("[]")
    if raw.lower().startswith("::ffff:"):
        raw = raw[7:]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    return raw


@dataclass(frozen=True)
class IngressIdentity:
    """Normalized caller identity derived from ingress route, host, and peer IP."""

    channel_id: str
    label: str
    kind: str  # "web" | "cloudflare" | "local" | "lan"
    peer_ip: str = ""


def classify_ingress(
    *,
    path: str,
    peer_ip: str = "",
    request_host: str = "",
    active_cloudflare_hosts: set[str] | frozenset[str] | None = None,
    active_ngrok_hosts: set[str] | frozenset[str] | None = None,
    local_lan_ip: str = "",
) -> IngressIdentity:
    """Classify an incoming HTTP/MCP request into ngrok/Web, Cloudflare, Local, or LAN peer."""
    clean_ip = _clean_peer_ip(peer_ip)
    norm_host = str(request_host or "").strip().lower()
    if path.startswith("/local/"):
        if not clean_ip or clean_ip in ("127.0.0.1", "::1") or (local_lan_ip and clean_ip == _clean_peer_ip(local_lan_ip)):
            return IngressIdentity(
                channel_id="local",
                label="Local",
                kind="local",
                peer_ip=clean_ip or "127.0.0.1",
            )
        suffix = clean_ip.rsplit(".", 1)[-1] if "." in clean_ip else clean_ip[-6:]
        return IngressIdentity(
            channel_id=f"lan:{clean_ip}",
            label=f"LAN .{suffix}",
            kind="lan",
            peer_ip=clean_ip,
        )

    if norm_host and active_cloudflare_hosts and norm_host in active_cloudflare_hosts:
        return IngressIdentity(
            channel_id="cloudflare",
            label="Cloudflare",
            kind="cloudflare",
            peer_ip=clean_ip,
        )

    if norm_host and active_ngrok_hosts and norm_host in active_ngrok_hosts:
        return IngressIdentity(
            channel_id="ngrok",
            label="ngrok",
            kind="web",
            peer_ip=clean_ip,
        )

    return IngressIdentity(
        channel_id="web",
        label="Web",
        kind="web",
        peer_ip=clean_ip,
    )


@dataclass(frozen=True)
class ChannelHealthSnapshot:
    """Immutable view of one ingress channel's ping & connection health."""

    channel_id: str
    label: str
    kind: str
    status: str  # "healthy" | "idle" | "error"
    age_sec: float
    age_text: str
    client_name: str = ""
    peer_ip: str = ""
    last_method: str = ""
    last_status_code: int = 200
    last_ms: float | None = None
    total_requests: int = 0
    tool_calls: int = 0
    quiet_heartbeats: int = 0
    error_count: int = 0
    last_error: str = ""


@dataclass
class _ChannelState:
    channel_id: str
    label: str
    kind: str
    peer_ip: str = ""
    client_name: str = ""
    first_seen: float = 0.0
    last_seen: float = 0.0
    last_ok_at: float = 0.0
    last_method: str = ""
    last_status_code: int = 200
    last_ms: float | None = None
    total_requests: int = 0
    tool_calls: int = 0
    quiet_heartbeats: int = 0
    error_count: int = 0
    last_error: str = ""


class IngressHealthTracker:
    """Tracks live ping/heartbeat health, latency, and errors per ingress channel."""

    def __init__(self, *, now_fn: Callable[[], float] | None = None) -> None:
        self._now = now_fn or time.monotonic
        self._lock = threading.Lock()
        self._channels: dict[str, _ChannelState] = {}
        self._listeners: list[Callable[[], None]] = []

    def subscribe(self, callback: Callable[[], None]) -> None:
        with self._lock:
            self._listeners.append(callback)

    def _notify(self) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for cb in listeners:
            try:
                cb()
            except Exception:
                pass

    def record(
        self,
        identity: IngressIdentity,
        *,
        method: str,
        status_code: int = 200,
        ok: bool = True,
        duration_ms: float | None = None,
        client_name: str = "",
        error: str = "",
        quiet: bool = False,
        is_tool_call: bool = False,
    ) -> None:
        now = float(self._now())
        clean_client = str(client_name or "").strip()[:48]
        clean_err = str(error or "").strip()[:120]
        clean_method = str(method or "").strip()[:48]

        with self._lock:
            st = self._channels.get(identity.channel_id)
            if st is None:
                if len(self._channels) >= _MAX_TRACKED_CHANNELS:
                    # Evict oldest idle LAN peer first if we hit the cap.
                    lan_keys = [k for k, v in self._channels.items() if v.kind == "lan"]
                    if lan_keys:
                        oldest = min(lan_keys, key=lambda k: self._channels[k].last_seen)
                        self._channels.pop(oldest, None)
                st = _ChannelState(
                    channel_id=identity.channel_id,
                    label=identity.label,
                    kind=identity.kind,
                    peer_ip=identity.peer_ip,
                    first_seen=now,
                    last_seen=now,
                )
                self._channels[identity.channel_id] = st

            st.label = identity.label
            if identity.peer_ip:
                st.peer_ip = identity.peer_ip
            if clean_client:
                st.client_name = clean_client
            st.last_seen = now
            st.last_method = clean_method or st.last_method
            st.last_status_code = int(status_code)
            if duration_ms is not None:
                st.last_ms = float(duration_ms)
            st.total_requests += 1
            if is_tool_call:
                st.tool_calls += 1
            if quiet:
                st.quiet_heartbeats += 1

            if ok:
                st.last_ok_at = now
                st.last_error = ""
            else:
                st.error_count += 1
                st.last_error = clean_err or f"HTTP {status_code}"

        self._notify()

    def snapshots(self) -> list[ChannelHealthSnapshot]:
        now = float(self._now())
        with self._lock:
            items = list(self._channels.values())

        out: list[ChannelHealthSnapshot] = []
        for st in items:
            age = max(0.0, now - st.last_seen)
            threshold = _POLLING_HEALTHY_SEC if st.kind in ("local", "lan") else _REQUEST_HEALTHY_SEC
            if st.last_error:
                status = "error"
            elif age <= threshold:
                status = "healthy"
            else:
                status = "idle"
            out.append(
                ChannelHealthSnapshot(
                    channel_id=st.channel_id,
                    label=st.label,
                    kind=st.kind,
                    status=status,
                    age_sec=age,
                    age_text=format_age(age),
                    client_name=st.client_name,
                    peer_ip=st.peer_ip,
                    last_method=st.last_method,
                    last_status_code=st.last_status_code,
                    last_ms=st.last_ms,
                    total_requests=st.total_requests,
                    tool_calls=st.tool_calls,
                    quiet_heartbeats=st.quiet_heartbeats,
                    error_count=st.error_count,
                    last_error=st.last_error,
                )
            )

        out.sort(key=lambda s: (_KIND_ORDER.get(s.kind, 9), s.age_sec, s.label))
        return out

    def total_quiet_heartbeats(self) -> int:
        with self._lock:
            return sum(st.quiet_heartbeats for st in self._channels.values())

    def to_public_dict(self) -> dict[str, Any]:
        """Return a secret-free summary dictionary suitable for GET / status JSON."""
        snaps = self.snapshots()
        return {
            "active_channels": sum(1 for s in snaps if s.status == "healthy"),
            "quiet_heartbeats": sum(s.quiet_heartbeats for s in snaps),
            "channels": [
                {
                    "id": s.channel_id,
                    "label": s.label,
                    "kind": s.kind,
                    "status": s.status,
                    "age_sec": round(s.age_sec, 1),
                    "client_name": s.client_name,
                    "last_method": s.last_method,
                    "last_ms": round(s.last_ms, 1) if s.last_ms is not None else None,
                    "total_requests": s.total_requests,
                    "tool_calls": s.tool_calls,
                    "quiet_heartbeats": s.quiet_heartbeats,
                    "error_count": s.error_count,
                }
                for s in snaps
            ],
        }
