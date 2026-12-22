"""Zero-dependency, mouse-clickable terminal UI (TUI) for FolderPass MCP.

Purely visual display layer — never touches MCP payloads or LLM tool results.
Supports:
  - Clean empty-state startup banner (reappears automatically after [c] Clear)
  - Visible click-to-copy MCP URL and masked click-to-copy Auth PIN in the top bar
  - Click ▸ / ▾ (or card header) to collapse/expand diffs, outputs, & nested batch ops
  - Click [copy] on any expanded card to copy its plain text to the clipboard
  - Click any file path to open it with the system default opener (xdg-open)
  - Press [m] to toggle native mouse text-selection mode
  - Mouse wheel / arrow keys to scroll, [f] filter, [a] expand/collapse all,
    [u] undo, [c] clear, [y] copy URL, [p] copy PIN, Ctrl+C quit
"""

from __future__ import annotations

import base64
from collections import deque
from dataclasses import dataclass, field
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import termios
import threading
import time
import tty
from typing import Any, Callable
import webbrowser

from .config import EDITABLE_SETTINGS, SETTINGS_BY_KEY, parse_setting_value
from .exposure import SUPERASSISTANT_SEARCH_URL

_ALT_ON = "\033[?1049h"
_ALT_OFF = "\033[?1049l"
_CURSOR_HIDE = "\033[?25l"
_CURSOR_SHOW = "\033[?25h"
_MOUSE_ON = "\033[?1000h\033[?1006h"
_MOUSE_OFF = "\033[?1006l\033[?1000l"
_CLEAR_HOME = "\033[2J\033[H"

_RESET = "\033[0m"
_BOLD = "\033[1m"
_UNDERLINE = "\033[4m"
_WHITE = "\033[38;5;255m"
_GRAY = "\033[38;5;245m"
_BORDER = "\033[38;5;240m"
_CYAN = "\033[38;5;81m"
_GREEN = "\033[38;5;114m"
_YELLOW = "\033[38;5;221m"
_RED = "\033[38;5;203m"

_BG_HEADER = "\033[48;2;24;28;38m\033[38;5;252m"
_BG_EXP_BAR = "\033[48;2;20;32;42m\033[38;5;252m"
_BG_HEALTH = "\033[48;2;20;26;36m\033[38;5;252m"
_BG_FOOTER = "\033[48;2;22;26;34m\033[38;5;250m"
_BG_SELECT_BAR = "\033[48;2;118;76;14m\033[38;5;231m\033[1m"
_BG_QUIT_BAR = "\033[48;2;128;38;38m\033[38;5;231m\033[1m"
_QUIT_CONFIRM_SEC = 3.0
_BG_STICKY = "\033[48;2;36;40;56m"
_BG_PILL = "\033[48;2;45;95;165m\033[38;5;231m\033[1m"
_BG_CHIP = "\033[48;2;40;48;66m\033[38;5;253m"
_BG_CHIP_URL = "\033[48;2;30;70;112m\033[38;5;231m"
_BG_CHIP_CF_OFF = "\033[48;2;34;46;64m\033[38;5;81m"
_BG_CHIP_CF_ON = "\033[48;2;22;88;72m\033[38;5;231m"
_BG_CHIP_AUTO_ON = "\033[48;2;92;70;18m\033[38;5;221m\033[1m"
_BG_CHIP_AUTO_OFF = "\033[48;2;36;42;56m\033[38;5;245m"
_BG_CHIP_DANGER = "\033[48;2;108;32;38m\033[38;5;231m"
_BG_CHIP_COPY = "\033[48;2;36;46;62m\033[38;5;81m"
_BG_BANNER = "\033[48;2;20;24;33m"
_BG_ROW_SEL = "\033[48;2;30;38;56m"
_BG_EDIT_BOX = "\033[48;2;32;52;84m\033[38;5;231m"

_SGR_MOUSE_RE = re.compile(r"\033\[<(\d+);(\d+);(\d+)([mM])")
_ANSI_RE = re.compile(r"\033\[[0-9;]*m|\033\]8;;[^\033]*\033\\")
_ANSI_TOK_RE = re.compile(r"(\033\[[0-9;]*m|\033\]8;;[^\033]*\033\\|[^\033]+|\033)")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _visible_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def _clip_ansi(text: str, max_cols: int) -> str:
    """Clip an ANSI-styled string to at most max_cols visible columns (never wraps)."""
    if max_cols <= 0:
        return ""
    out: list[str] = []
    vis = 0
    clipped = False
    for tok in _ANSI_TOK_RE.findall(text):
        if tok.startswith("\033[") or tok.startswith("\033]8;;"):
            out.append(tok)
            continue
        rem = max_cols - vis
        if rem <= 0:
            clipped = True
            break
        if len(tok) <= rem:
            out.append(tok)
            vis += len(tok)
        else:
            if rem > 1:
                out.append(tok[: rem - 1] + "…")
            else:
                out.append("…")
            vis = max_cols
            clipped = True
            break
    if clipped:
        out.append(_RESET)
    return "".join(out)


def mask_pin(pin: str) -> str:
    """Return a fixed-width masked PIN placeholder (never exposes PIN length or chars)."""
    return "••••••••" if str(pin or "").strip() else "(none)"


def _copy_to_clipboard(text: str) -> tuple[bool, str]:
    """Copy `text` to OS clipboard (non-blocking) with OSC 52 fallback."""
    if not text:
        return False, "empty"
    raw = text.encode("utf-8")

    candidates: list[tuple[str, list[str]]] = []
    if sys.platform == "darwin":
        if shutil.which("pbcopy"):
            candidates.append(("pbcopy", ["pbcopy"]))
    elif sys.platform.startswith("win"):
        if shutil.which("clip"):
            candidates.append(("clip", ["clip"]))
    else:
        if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
            candidates.append(("wl-copy", ["wl-copy"]))
        if os.environ.get("DISPLAY"):
            if shutil.which("xclip"):
                candidates.append(("xclip", ["xclip", "-selection", "clipboard"]))
            if shutil.which("xsel"):
                candidates.append(("xsel", ["xsel", "--clipboard", "--input"]))
        if shutil.which("wl-copy") and not any(n == "wl-copy" for n, _ in candidates):
            candidates.append(("wl-copy", ["wl-copy"]))

    copied_via = ""
    for label, cmd in candidates:
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
            )
            assert proc.stdin is not None
            proc.stdin.write(raw)
            proc.stdin.close()
            rc = proc.wait(timeout=1.5)
            if rc == 0:
                copied_via = label
                break
        except Exception:
            continue

    try:
        if sys.stdout.isatty():
            b64 = base64.b64encode(raw).decode("ascii")
            sys.stdout.write(f"\033]52;c;{b64}\007")
            sys.stdout.flush()
            if not copied_via:
                copied_via = "terminal"
    except Exception:
        pass

    return bool(copied_via), copied_via or "unavailable"


def _open_file(path: str) -> None:
    if not path:
        return
    try:
        subprocess.Popen(
            ["xdg-open", path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except Exception:
        pass


def _open_url(url: str) -> bool:
    """Open an HTTP(S) URL in the user's default browser (non-blocking)."""
    target = str(url or "").strip()
    if not target:
        return False
    try:
        if sys.platform == "darwin" and shutil.which("open"):
            subprocess.Popen(
                ["open", target],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return True
        if sys.platform.startswith("linux"):
            if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
                return False
            if shutil.which("xdg-open"):
                subprocess.Popen(
                    ["xdg-open", target],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                return True
        return bool(webbrowser.open(target, new=2))
    except Exception:
        return False


@dataclass
class TuiEvent:
    event_id: int
    ts: str
    tag: str
    tag_color: str
    summary: str
    file_label: str = ""
    file_path: str = ""
    meta: str = ""
    body_lines: list[str] = field(default_factory=list)
    expanded: bool = False
    row_bg: str = ""
    border_color: str = ""
    children: list["TuiEvent"] = field(default_factory=list)
    index_label: str = ""
    source_label: str = ""
    source_color: str = ""
    is_noise: bool = False
    coalesce_key: str = ""
    repeat_count: int = 1

    @property
    def expandable(self) -> bool:
        return bool(self.body_lines) or bool(self.children)

    def plain_text(self) -> str:
        """Render clean ANSI-free text for one-click clipboard copy."""
        rep = f"×{self.repeat_count}" if self.repeat_count > 1 else ""
        hdr_parts = [
            p
            for p in (
                self.index_label,
                self.tag.strip(),
                self.source_label,
                self.file_label,
                _strip_ansi(self.summary),
                _strip_ansi(self.meta),
                rep,
            )
            if p
        ]
        lines = [" ".join(hdr_parts)]
        for ln in self.body_lines:
            lines.append("  " + _strip_ansi(ln))
        for child in self.children:
            for cln in child.plain_text().splitlines():
                lines.append("  " + cln)
        return "\n".join(lines)


class FolderPassTUI:
    """Alternate-screen, mouse-interactive live feed for FolderPass MCP."""

    def __init__(
        self,
        *,
        public_url: str,
        pin_hint: str,
        workspaces: list[str],
        workspace_modes: dict[str, str] | None = None,
        workspace_missing: list[str] | None = None,
        mcp_statuses_callback: Callable[[], list[dict[str, Any]]] | None = None,
        undo_callback: Any | None = None,
        version: str = "",
        safe_mode: bool = True,
        allow_sudo: bool = False,
        redact_secrets: bool = True,
        enable_snapshots: bool = True,
        clipboard_callback: Callable[[str], tuple[bool, str]] | None = None,
        url_opener_callback: Callable[[str], bool] | None = None,
        settings_getter_callback: Callable[[], dict[str, Any]] | None = None,
        setting_update_callback: Callable[[str, Any], dict[str, Any]] | None = None,
        generate_pin_callback: Callable[[], dict[str, Any]] | None = None,
        exposure_manager: Any | None = None,
        health_tracker: Any | None = None,
    ) -> None:
        self._public_url = str(public_url or "").rstrip("/")
        self._mcp_url = f"{self._public_url}/mcp" if self._public_url else "/mcp"
        self._pin_hint = str(pin_hint or "")
        self._workspaces = list(workspaces or [])
        self._workspace_modes = {str(k): str(v) for k, v in (workspace_modes or {}).items()}
        self._workspace_missing = {str(k) for k in (workspace_missing or ())}
        self._mcp_statuses_cb = mcp_statuses_callback
        self._undo_callback = undo_callback
        self._version = str(version or "")
        self._safe_mode = bool(safe_mode)
        self._allow_sudo = bool(allow_sudo)
        self._redact_secrets = bool(redact_secrets)
        self._enable_snapshots = bool(enable_snapshots)
        self._copy_fn = clipboard_callback or _copy_to_clipboard
        self._open_url_fn = url_opener_callback or _open_url
        self._settings_getter_cb = settings_getter_callback
        self._setting_update_cb = setting_update_callback
        self._generate_pin_cb = generate_pin_callback
        self._exposure = exposure_manager
        self._health = health_tracker

        self._local_settings: dict[str, Any] = {spec.key: spec.default for spec in EDITABLE_SETTINGS}
        self._local_settings.update(
            {
                "allow_unsafe": not self._safe_mode,
                "allow_sudo": self._allow_sudo,
                "redact_secrets": self._redact_secrets,
                "enable_snapshots": self._enable_snapshots,
                "pin": self._pin_hint,
                "public_url": self._public_url,
            }
        )

        self._lock = threading.RLock()
        self._events: deque[TuiEvent] = deque(maxlen=300)
        self._scroll_from_bottom = 0
        self._hide_noise = True
        self._show_health = False
        self._show_banner = False
        self._hub_detail = ""  # "" | "mounts" | "mcps" | "settings"
        self._hub_detail_scroll = 0
        self._settings_cursor = 0
        self._edit_key = ""
        self._edit_buf = ""
        self._edit_pos = 0
        self._edit_reveal = False
        self._confirm_undo = False
        self._confirm_quit_until = 0.0
        self._confirm_quit_key = "Ctrl+C"
        self._select_mode = False
        self._dirty = threading.Event()
        self._stop = threading.Event()

        if self._exposure is not None:
            self._exposure.subscribe(self._on_exposure_change)
        if self._health is not None:
            self._health.subscribe(self._on_health_change)

        # Maps 1-based screen row -> (TuiEvent, file_c1, file_c2, copy_c1, copy_c2)
        self._row_hitmap: dict[int, tuple[TuiEvent, int, int, int, int]] = {}
        # Clickable controls on header and footer: (row, col1, col2, action_id)
        self._action_hitmap: list[tuple[int, int, int, str]] = []
        # Optional clickable bottom-center jump-to-latest pill: (row, col1, col2)
        self._jump_pill_hit: tuple[int, int, int] | None = None

        self._status_msg = ""
        self._status_tone = "info"  # "info" | "ok" | "warn"
        self._status_expires_at = 0.0

    def _set_status(self, msg: str, *, tone: str = "info", ttl_sec: float = 3.0) -> None:
        self._status_msg = msg
        self._status_tone = tone
        self._status_expires_at = (time.monotonic() + ttl_sec) if (msg and ttl_sec > 0) else 0.0

    def _active_status(self) -> tuple[str, str]:
        if self._status_msg and self._status_expires_at > 0 and time.monotonic() >= self._status_expires_at:
            self._status_msg = ""
            self._status_expires_at = 0.0
        return self._status_msg, self._status_tone

    def _on_health_change(self) -> None:
        self._dirty.set()

    def _is_event_noise(self, ev: TuiEvent) -> bool:
        return bool(ev.is_noise) or ev.tag.strip() in ("Probe", "Close", "Event", "Ping", "Sync", "CORS")

    def _visible_event_count(self) -> int:
        if not self._hide_noise:
            return len(self._events)
        return sum(1 for e in self._events if not self._is_event_noise(e))

    def _health_snapshots(self) -> list[Any]:
        if self._health is None:
            return []
        try:
            return list(self._health.snapshots())
        except Exception:
            return []

    def _health_signature(self) -> tuple[Any, ...]:
        if self._health is None:
            return ()
        snaps = self._health_snapshots()
        return tuple((s.channel_id, s.status, s.age_text, s.error_count, s.quiet_heartbeats) for s in snaps)

    def push_event(self, ev: TuiEvent) -> None:
        with self._lock:
            if ev.coalesce_key and self._events:
                ev_noise = self._is_event_noise(ev)
                target: TuiEvent | None = None
                if ev_noise:
                    # Coalesce with the latest event if it shares the same noise coalesce_key.
                    if self._events[-1].coalesce_key == ev.coalesce_key:
                        target = self._events[-1]
                else:
                    # For visible events (e.g. Connect), skip over hidden quiet pings so Clean mode deduplicates cleanly.
                    for prev in reversed(self._events):
                        if self._is_event_noise(prev):
                            continue
                        if prev.coalesce_key == ev.coalesce_key:
                            target = prev
                        break
                if target is not None:
                    target.ts = ev.ts
                    target.summary = ev.summary
                    target.meta = ev.meta
                    if ev.body_lines:
                        target.body_lines = ev.body_lines
                    target.repeat_count += 1
                    self._dirty.set()
                    return
            self._events.append(ev)
        self._dirty.set()

    def stop(self) -> None:
        self._stop.set()
        self._dirty.set()

    def _showing_banner(self) -> bool:
        return self._show_banner or self._visible_event_count() == 0

    def _primary_copy_url(self) -> str:
        if self._exposure is not None:
            ng = self._exposure_snapshot("ngrok")
            if ng is not None and ng.is_active and ng.mcp_url:
                return ng.mcp_url
        if self._public_url:
            return self._mcp_url
        for snap in self._exposure_snapshots():
            if snap.is_active and snap.mcp_url:
                return snap.mcp_url
        return self._mcp_url

    def _copy_secret(self, kind: str) -> None:
        if kind == "url":
            target = self._primary_copy_url()
            ok, _via = self._copy_fn(target)
            if ok:
                self._set_status("Copied URL", tone="ok")
            else:
                self._set_status("Clipboard unavailable (install xclip/wl-copy)", tone="warn")
        elif kind == "pin":
            ok, _via = self._copy_fn(self._pin_hint)
            if ok:
                self._set_status("Copied PIN", tone="ok")
            else:
                self._set_status("Clipboard unavailable (install xclip/wl-copy)", tone="warn")

    def _copy_event(self, ev: TuiEvent) -> None:
        ok, _via = self._copy_fn(ev.plain_text())
        if ok:
            label = f"#{ev.event_id}" if ev.event_id > 0 else (ev.index_label or ev.tag.strip())
            self._set_status(f"Copied {label}", tone="ok")
        else:
            self._set_status("Clipboard unavailable", tone="warn")

    def _exposure_snapshots(self) -> list[Any]:
        if self._exposure is None:
            return []
        try:
            if hasattr(self._exposure, "snapshots"):
                return list(self._exposure.snapshots())
            snap = self._exposure.snapshot()
            return [snap] if snap is not None else []
        except Exception:
            return []

    def _exposure_snapshot(self, provider: str | None = None) -> Any | None:
        if self._exposure is None:
            return None
        try:
            if provider is not None:
                return self._exposure.snapshot(provider)
            return self._exposure.snapshot()
        except Exception:
            return None

    def _on_exposure_change(self, snap: Any, reason: str) -> None:
        if reason == "activated" and getattr(snap, "mcp_url", ""):
            should_copy = bool(getattr(snap, "auto_copy", True))
            auth_mode = getattr(snap, "auth_mode", "header")
            if should_copy:
                ok, _via = self._copy_fn(snap.mcp_url)
                with self._lock:
                    if ok:
                        if auth_mode == "path":
                            msg = f"{snap.label} ready — Copied URL (usable on this PC & LAN)"
                        elif auth_mode == "oauth":
                            msg = f"{snap.label} ready — Copied URL (click PIN for OAuth)"
                        else:
                            msg = f"{snap.label} ready — Copied URL (click Key for Bearer)"
                        self._set_status(msg, tone="ok", ttl_sec=5.0)
                    else:
                        self._set_status(f"{snap.label} ready (clipboard unavailable)", tone="warn", ttl_sec=5.0)
            else:
                with self._lock:
                    self._set_status(f"{snap.label} ready (autorun)", tone="ok", ttl_sec=3.5)
        elif reason == "autorun_changed":
            state_txt = "ON" if getattr(snap, "autorun", False) else "OFF"
            with self._lock:
                self._set_status(f"{snap.label} startup autorun {state_txt} (saved)", tone="ok", ttl_sec=3.5)
        elif reason == "error":
            err = str(getattr(snap, "error", "") or "Failed to start exposure")[:64]
            with self._lock:
                self._set_status(f"{snap.label} error: {err}", tone="warn", ttl_sec=6.0)
        elif reason == "revoked":
            auth_mode = getattr(snap, "auth_mode", "header")
            if auth_mode == "path":
                msg = f"{snap.label} paused (URL saved — click ↻ to revoke)"
            elif auth_mode == "oauth":
                msg = f"{snap.label} stopped"
            else:
                msg = f"{snap.label} exposure revoked"
            with self._lock:
                self._set_status(msg, tone="info", ttl_sec=4.0)
        self._dirty.set()

    def _trigger_action(self, action: str) -> None:
        base_action, _, prov_suffix = action.partition(":")
        prov = prov_suffix.strip() or None

        if base_action == "copy_url":
            self._confirm_undo = False
            self._copy_secret("url")
        elif base_action == "copy_pin":
            self._confirm_undo = False
            self._copy_secret("pin")
        elif base_action == "expose_enable":
            self._confirm_undo = False
            if self._exposure is None:
                self._set_status("Dynamic exposure unavailable", tone="warn")
                return
            snap = self._exposure_snapshot(prov)
            if snap is not None and snap.is_active:
                ok, _via = self._copy_fn(snap.mcp_url)
                self._set_status(
                    f"Copied {snap.label} URL" if ok else "Clipboard unavailable",
                    tone="ok" if ok else "warn",
                )
            else:
                lbl = snap.label if snap is not None else (prov.capitalize() if prov else "Cloudflare")
                self._set_status(f"Starting {lbl}…", tone="info", ttl_sec=12.0)
                self._exposure.enable(prov)
        elif base_action == "expose_copy_url":
            self._confirm_undo = False
            snap = self._exposure_snapshot(prov)
            if snap is not None and snap.is_active:
                ok, _via = self._copy_fn(snap.mcp_url)
                self._set_status(
                    f"Copied {snap.label} URL" if ok else "Clipboard unavailable",
                    tone="ok" if ok else "warn",
                )
            elif self._exposure is not None:
                self._trigger_action(f"expose_enable:{prov}" if prov else "expose_enable")
        elif base_action == "expose_copy_key":
            self._confirm_undo = False
            snap = self._exposure_snapshot(prov)
            if snap is not None and snap.is_active and snap.token:
                ok, _via = self._copy_fn(snap.token)
                self._set_status(
                    f"Copied {snap.label} Bearer Key" if ok else "Clipboard unavailable",
                    tone="ok" if ok else "warn",
                )
            else:
                self._set_status("No active exposure key", tone="warn", ttl_sec=2.5)
        elif base_action == "expose_rotate":
            self._confirm_undo = False
            if self._exposure is None:
                self._set_status("Dynamic exposure unavailable", tone="warn")
                return
            snap = self._exposure_snapshot(prov)
            lbl = snap.label if snap is not None else (prov.capitalize() if prov else "Cloudflare")
            auth_mode = getattr(snap, "auth_mode", "header") if snap is not None else "header"
            rot_msg = f"Revoking & regenerating {lbl} URL…" if auth_mode == "path" else f"Rotating {lbl} URL & Key…"
            self._set_status(rot_msg, tone="info", ttl_sec=12.0)
            self._exposure.rotate(prov)
        elif base_action == "expose_revoke":
            self._confirm_undo = False
            if self._exposure is None:
                return
            self._exposure.revoke(prov)
        elif base_action == "expose_autorun":
            self._confirm_undo = False
            if self._exposure is None or not prov:
                return
            self._exposure.toggle_autorun(prov)
        elif base_action == "expose_open_helper":
            self._confirm_undo = False
            snap = self._exposure_snapshot(prov)
            url = str(getattr(snap, "helper_url", "") or "")
            lbl = str(getattr(snap, "helper_label", "") or "MCP SuperAssistant")
            if not url and prov == "local":
                url = SUPERASSISTANT_SEARCH_URL
            if not url:
                self._set_status("No download link configured", tone="warn")
                return
            if self._open_url_fn(url):
                self._set_status(f"Opening {lbl} search in browser…", tone="ok", ttl_sec=4.0)
            else:
                ok, _via = self._copy_fn(url)
                self._set_status(
                    f"Browser unavailable — copied {lbl} URL" if ok else f"Open: {url}",
                    tone="info" if ok else "warn",
                    ttl_sec=5.0,
                )
        elif base_action == "toggle_setting" and prov:
            self._confirm_undo = False
            cur = self._get_current_settings()
            spec = SETTINGS_BY_KEY.get(prov)
            if spec is not None and spec.value_type == "bool":
                self._apply_setting(prov, not bool(cur.get(prov, spec.default)))
        elif base_action == "select_setting" and prov:
            self._confirm_undo = False
            for idx_s, sp in enumerate(EDITABLE_SETTINGS):
                if sp.key == prov:
                    self._settings_cursor = idx_s
                    if sp.value_type == "bool":
                        cur = self._get_current_settings()
                        self._apply_setting(sp.key, not bool(cur.get(sp.key, sp.default)))
                    else:
                        self._start_edit(sp.key)
                    break
        elif base_action == "edit_setting" and prov:
            self._confirm_undo = False
            self._start_edit(prov)
        elif base_action == "clear_setting" and prov:
            self._confirm_undo = False
            if prov in ("ngrok_domain", "public_url"):
                self._cancel_edit()
                self._apply_setting(prov, "")
        elif action == "generate_pin":
            self._confirm_undo = False
            self._cancel_edit()
            self._generate_new_pin()
        elif action == "edit_save":
            self._confirm_undo = False
            self._commit_edit()
        elif action == "edit_cancel":
            self._confirm_undo = False
            self._cancel_edit()
        elif action == "edit_toggle_reveal":
            self._confirm_undo = False
            self._edit_reveal = not self._edit_reveal
        elif action == "open_hub_settings":
            self._confirm_undo = False
            self._cancel_edit()
            self._show_health = False
            if not self._showing_banner():
                self._show_banner = True
            self._hub_detail = "settings"
            self._hub_detail_scroll = 0
        elif action == "toggle_select":
            self._confirm_undo = False
            self._select_mode = not self._select_mode
            if not self._select_mode:
                self._set_status("Mouse clicks active", tone="ok", ttl_sec=2.0)
        elif action == "toggle_health":
            self._confirm_undo = False
            if self._health is None:
                self._set_status("Health monitor unavailable", tone="info", ttl_sec=2.0)
            else:
                self._show_health = not self._show_health
                if self._show_health:
                    self._show_banner = False
        elif action == "open_hub_mounts":
            self._confirm_undo = False
            self._hub_detail = "mounts"
            self._hub_detail_scroll = 0
        elif action == "open_hub_mcps":
            self._confirm_undo = False
            self._hub_detail = "mcps"
            self._hub_detail_scroll = 0
        elif action == "close_hub_detail":
            self._confirm_undo = False
            self._cancel_edit()
            self._hub_detail = ""
            self._hub_detail_scroll = 0
        elif action == "toggle_banner":
            self._confirm_undo = False
            self._cancel_edit()
            self._hub_detail = ""
            self._hub_detail_scroll = 0
            if self._visible_event_count() == 0:
                self._show_banner = False
                self._set_status("Banner active (no log events yet)", tone="info", ttl_sec=2.0)
            else:
                self._show_banner = not self._show_banner
                if self._show_banner:
                    self._show_health = False
        elif action == "jump_live":
            self._confirm_undo = False
            self._scroll_from_bottom = 0
        elif action == "toggle_filter":
            self._hide_noise = not self._hide_noise
            self._confirm_undo = False
            self._set_status(
                "Clean feed (hiding pings/preflights)" if self._hide_noise else "Raw feed (showing HTTP/ping traffic)",
                tone="info",
            )
        elif action == "toggle_all":
            self._confirm_undo = False
            expandable = [e for e in self._events if e.expandable]
            any_top_closed = any(not e.expanded for e in expandable)
            if any_top_closed:
                for e in expandable:
                    e.expanded = True
            else:
                nested = [c for e in expandable for c in e.children if c.expandable]
                any_child_closed = any(not c.expanded for c in nested)
                if any_child_closed:
                    for c in nested:
                        c.expanded = True
                else:
                    for e in expandable:
                        e.expanded = False
                        for c in e.children:
                            c.expanded = False
        elif action == "clear":
            self._events.clear()
            self._scroll_from_bottom = 0
            self._show_banner = False
            self._hub_detail = ""
            self._hub_detail_scroll = 0
            self._confirm_undo = False
            self._set_status("Cleared", tone="info", ttl_sec=2.0)
        elif action == "undo":
            if not self._undo_callback:
                self._set_status("Undo unavailable", tone="warn")
            elif not self._confirm_undo:
                self._confirm_undo = True
                self._set_status("Press [u] again to UNDO latest edit", tone="warn", ttl_sec=6.0)
            else:
                self._confirm_undo = False
                try:
                    msg = str(self._undo_callback())
                    self._set_status(msg, tone="ok", ttl_sec=4.0)
                except Exception as exc:
                    self._set_status(f"Undo failed: {exc}", tone="warn", ttl_sec=4.0)

    def _get_current_settings(self) -> dict[str, Any]:
        if self._settings_getter_cb is not None:
            try:
                data = dict(self._settings_getter_cb() or {})
                self._sync_cached_flags(data)
                return data
            except Exception:
                pass
        return dict(self._local_settings)

    def _sync_cached_flags(self, data: dict[str, Any]) -> None:
        if "allow_unsafe" in data:
            self._safe_mode = not bool(data["allow_unsafe"])
        if "allow_sudo" in data:
            self._allow_sudo = bool(data["allow_sudo"])
        if "redact_secrets" in data:
            self._redact_secrets = bool(data["redact_secrets"])
        if "enable_snapshots" in data:
            self._enable_snapshots = bool(data["enable_snapshots"])
        if "pin" in data:
            self._pin_hint = str(data["pin"] or "")
        if "public_url" in data:
            self._public_url = str(data["public_url"] or "").rstrip("/")
            self._mcp_url = f"{self._public_url}/mcp" if self._public_url else "/mcp"

    def _apply_setting(self, key: str, raw_value: Any) -> bool:
        try:
            if self._setting_update_cb is not None:
                res = dict(self._setting_update_cb(key, raw_value) or {})
                canon = str(res.get("key") or key)
                val = res.get("value", raw_value)
                note = str(res.get("note") or "")
                self._local_settings[canon] = val
                self._sync_cached_flags({canon: val})
            else:
                canon, val = parse_setting_value(key, raw_value)
                spec_local = SETTINGS_BY_KEY[canon]
                note = "applies on restart" if spec_local.restart_required else ""
                self._local_settings[canon] = val
                self._sync_cached_flags({canon: val})
        except Exception as exc:
            self._set_status(str(exc), tone="warn", ttl_sec=5.0)
            return False

        spec = SETTINGS_BY_KEY.get(canon)
        lbl = spec.label if spec is not None else canon
        if canon == "allow_unsafe":
            val_txt = "FULL" if val else "SAFE"
            msg = f"Mode -> {val_txt} (saved)"
        elif spec is not None and spec.value_type == "bool":
            msg = f"{lbl} -> {'ON' if val else 'OFF'} (saved)"
        elif spec is not None and spec.value_type == "secret":
            msg = f"{lbl} updated (saved)"
        elif val == "":
            msg = f"{lbl} cleared (saved)"
        else:
            msg = f"{lbl} -> {val} (saved)"
        if note:
            msg += f" · {note}"
        self._set_status(msg, tone="ok", ttl_sec=4.5)
        return True

    def _generate_new_pin(self) -> None:
        try:
            if self._generate_pin_cb is not None:
                res = dict(self._generate_pin_cb() or {})
                val = str(res.get("value") or "")
                note = str(res.get("note") or "")
            else:
                from .config import generate_strong_pin

                val = generate_strong_pin(16)
                note = ""
            self._local_settings["pin"] = val
            self._sync_cached_flags({"pin": val})
            ok_clip, _via = self._copy_fn(val)
            msg = "Generated new PIN & copied" if ok_clip else "Generated new PIN (saved)"
            if note:
                msg += f" · {note}"
            self._set_status(msg, tone="ok", ttl_sec=5.0)
        except Exception as exc:
            self._set_status(f"PIN generation failed: {exc}", tone="warn", ttl_sec=4.5)

    def _start_edit(self, key: str) -> None:
        spec = SETTINGS_BY_KEY.get(key)
        if spec is None or spec.value_type == "bool":
            return
        for idx_s, sp in enumerate(EDITABLE_SETTINGS):
            if sp.key == key:
                self._settings_cursor = idx_s
                break
        cur = self._get_current_settings()
        self._edit_key = key
        self._edit_reveal = False
        if spec.value_type == "secret":
            self._edit_buf = ""
        else:
            val = cur.get(key, spec.default)
            self._edit_buf = "" if val is None else str(val)
        self._edit_pos = len(self._edit_buf)
        self._set_status(f"Editing {spec.label} — Enter save · Esc cancel", tone="info", ttl_sec=0.0)

    def _cancel_edit(self) -> None:
        if self._edit_key:
            self._edit_key = ""
            self._edit_buf = ""
            self._edit_pos = 0
            self._edit_reveal = False
            self._set_status("", tone="info", ttl_sec=0.0)

    def _commit_edit(self) -> None:
        if not self._edit_key:
            return
        key = self._edit_key
        raw_val = self._edit_buf
        if self._apply_setting(key, raw_val):
            self._edit_key = ""
            self._edit_buf = ""
            self._edit_pos = 0
            self._edit_reveal = False

    def _move_settings_cursor(self, delta: int) -> None:
        total = len(EDITABLE_SETTINGS)
        if total <= 0:
            return
        self._settings_cursor = max(0, min(total - 1, self._settings_cursor + delta))

    def _activate_selected_setting(self) -> None:
        if not (0 <= self._settings_cursor < len(EDITABLE_SETTINGS)):
            return
        spec = EDITABLE_SETTINGS[self._settings_cursor]
        if spec.value_type == "bool":
            cur = self._get_current_settings()
            self._apply_setting(spec.key, not bool(cur.get(spec.key, spec.default)))
        else:
            self._start_edit(spec.key)

    def _build_header_bar(self, width: int, exps: list[Any] | None = None) -> str:
        """Row 1: Single streamlined bar — clickable FolderPass brand on left, compact live endpoints indicator on right."""
        self._get_current_settings()
        dot = f"{_GREEN}●{_RESET}{_BG_HEADER}"
        ver_str = f" v{self._version}" if self._version else ""
        mode_part = (
            f"  {_GREEN}SAFE{_RESET}{_BG_HEADER}"
            if self._safe_mode
            else f"  {_YELLOW}FULL{_RESET}{_BG_HEADER}"
        )
        if self._allow_sudo:
            mode_part += f"{_GRAY}·{_RESET}{_BG_HEADER}{_RED}SUDO{_RESET}{_BG_HEADER}"

        brand_full = f" {dot} {_CYAN}{_BOLD}FolderPass{_RESET}{_BG_HEADER}{_GRAY}{ver_str}{_RESET}{_BG_HEADER}{mode_part}"
        brand_mid = f" {dot} {_CYAN}{_BOLD}FolderPass{_RESET}{_BG_HEADER}{_GRAY}{ver_str}{_RESET}{_BG_HEADER}"
        brand_short = f" {dot} {_CYAN}{_BOLD}FolderPass{_RESET}{_BG_HEADER}"

        showing = self._showing_banner()
        toggle_chip = (" ▴ " if showing else " ▾ ") if width < 32 else (" ▴ Hub " if showing else " ▾ Hub ")
        right_vis = len(toggle_chip) + 1

        if _visible_len(brand_full) + right_vis + 2 <= width:
            brand = brand_full
        elif _visible_len(brand_mid) + right_vis + 2 <= width:
            brand = brand_mid
        else:
            brand = brand_short

        brand_vis = _visible_len(brand)
        # Clicking the FolderPass brand/icon toggles the Banner Overlay
        self._action_hitmap.append((1, 1, min(width, brand_vis), "toggle_banner"))

        gap = max(1, width - brand_vis - right_vis)
        out = [f"{_BG_HEADER}{brand}{' ' * gap}"]
        cur_col = brand_vis + gap + 1

        c1_t = cur_col
        c2_t = cur_col + len(toggle_chip) - 1
        if c2_t <= width:
            self._action_hitmap.append((1, c1_t, c2_t, "toggle_banner"))
        chip_bg = _BG_CHIP_URL if showing else _BG_CHIP
        out.append(f"{chip_bg}{toggle_chip}{_RESET}{_BG_HEADER}")
        cur_col += len(toggle_chip)

        rem = max(0, width - (cur_col - 1))
        out.append(f"{_BG_HEADER}{' ' * rem}{_RESET}")
        return _clip_ansi("".join(out), width)

    def _active_tunnel_count(self, exps: list[Any] | None = None) -> int:
        exp_list = list(exps if exps is not None else self._exposure_snapshots())
        active_exps = [e for e in exp_list if getattr(e, "state", "") in ("active", "starting")]
        has_ngrok = any(getattr(e, "provider", "") == "ngrok" for e in active_exps)
        count = len(active_exps)
        if self._public_url and not has_ngrok:
            count += 1
        return count

    def _get_mcp_statuses(self) -> list[dict[str, Any]]:
        if self._mcp_statuses_cb is None:
            return []
        try:
            return list(self._mcp_statuses_cb() or [])
        except Exception:
            return []

    def _build_banner_lines(
        self,
        width: int,
        body_h: int,
        *,
        body_start_row: int = 2,
        exps: list[Any] | None = None,
    ) -> list[str]:
        """Responsive Hub Banner: adapts to any terminal size, dynamically bounds Mounts & MCPs, and supports full scrollable detail view."""
        margin = 4 if width >= 60 else (2 if width >= 28 else 0)
        box_w = min(max(12, width - margin), 96)
        inner_w = max(10, box_w - 2)
        pad_left = max(0, (width - box_w) // 2)
        indent = " " * pad_left
        has_logs = self._visible_event_count() > 0

        def _row(content: str) -> str:
            clipped = _clip_ansi(content, max(1, inner_w))
            vis = _visible_len(clipped)
            fill = max(0, inner_w - vis)
            return f"{indent}{_CYAN}│{_RESET}{_BG_BANNER}{clipped}{_BG_BANNER}{' ' * fill}{_RESET}{_CYAN}│{_RESET}"

        top = f"{indent}{_CYAN}╭{'─' * inner_w}╮{_RESET}"
        sep = f"{indent}{_BORDER}├{'─' * inner_w}┤{_RESET}"
        bot = f"{indent}{_CYAN}╰{'─' * inner_w}╯{_RESET}"
        banner_hits: list[tuple[int, int, int, str]] = []  # (card_row_idx, vis_off, length, action)

        def _register_card_hits(card_len: int, top_pad: int) -> None:
            for card_row_idx, vis_off, seg_len, act in banner_hits:
                if card_row_idx >= card_len:
                    continue
                screen_row = body_start_row + top_pad + card_row_idx
                if screen_row < body_start_row + body_h:
                    c1 = pad_left + 2 + vis_off
                    c2 = c1 + seg_len - 1
                    if c1 >= 1 and c2 <= width:
                        self._action_hitmap.append((screen_row, c1, c2, act))

        mount_entries: list[tuple[str, str]] = []
        for alias in self._workspaces:
            mode_val = self._workspace_modes.get(alias, "").lower()
            if alias in self._workspace_missing:
                mount_entries.append((f"{_RED}!{alias}{_RESET}{_BG_BANNER}", f"!{alias} (missing)"))
            elif mode_val == "ro":
                mount_entries.append((f"{_WHITE}{alias}{_RESET}{_BG_BANNER}{_GRAY}[ro]{_RESET}{_BG_BANNER}", f"{alias}  [ro]"))
            else:
                detail_mode = f"  [{mode_val}]" if mode_val else ""
                mount_entries.append((f"{_WHITE}{alias}{_RESET}{_BG_BANNER}", f"{alias}{detail_mode}"))

        mcp_statuses = self._get_mcp_statuses()
        mcp_entries: list[tuple[str, str]] = []
        for st in mcp_statuses:
            name = str(st.get("name") or "").strip()
            if not name:
                continue
            is_running = bool(st.get("running", False))
            dot_m = f"{_GREEN}●{_RESET}{_BG_BANNER}" if is_running else f"{_GRAY}○{_RESET}{_BG_BANNER}"
            tool_cnt = st.get("tool_count")
            cnt_txt = f" {_GRAY}({tool_cnt}){_RESET}{_BG_BANNER}" if isinstance(tool_cnt, int) else ""
            compact_txt = f"{dot_m} {_WHITE if is_running else _GRAY}{name}{_RESET}{_BG_BANNER}{cnt_txt}"
            state_txt = "running" if is_running else "idle"
            tools_detail = f" · {tool_cnt} tools" if isinstance(tool_cnt, int) else ""
            detail_txt = f"{dot_m} {_WHITE if is_running else _GRAY}{name}{_RESET}{_BG_BANNER}  {_GRAY}{state_txt}{tools_detail}{_RESET}{_BG_BANNER}"
            mcp_entries.append((compact_txt, detail_txt))

        # Scrollable interactive Settings view (toggles + inline text/numeric/PIN editor)
        if self._hub_detail == "settings":
            cur_settings = self._get_current_settings()
            card_s: list[str] = [top]
            back_lbl = " ← " if inner_w < 34 else " ← Back "
            t_raw = f"  {_CYAN}{_BOLD}SETTINGS{_RESET}{_BG_BANNER}"
            max_t = max(4, inner_w - len(back_lbl) - 2)
            t_clip = _clip_ansi(t_raw, max_t)
            t_vis = _visible_len(t_clip)
            gap = max(1, inner_w - t_vis - len(back_lbl) - 1)
            banner_hits.append((len(card_s), t_vis + gap, len(back_lbl), "close_hub_detail"))
            card_s.append(_row(f"{t_clip}{' ' * gap}{_BG_CHIP}{back_lbl}{_RESET}{_BG_BANNER}"))
            card_s.append(sep)

            editing_spec = SETTINGS_BY_KEY.get(self._edit_key) if self._edit_key else None
            editor_rows = 3 if editing_spec is not None else 0
            list_h = max(1, body_h - 6 - editor_rows)
            total_items = len(EDITABLE_SETTINGS)
            if self._settings_cursor >= total_items:
                self._settings_cursor = max(0, total_items - 1)
            if self._settings_cursor < self._hub_detail_scroll:
                self._hub_detail_scroll = self._settings_cursor
            elif self._settings_cursor >= self._hub_detail_scroll + list_h:
                self._hub_detail_scroll = self._settings_cursor - list_h + 1
            max_scroll = max(0, total_items - list_h)
            if self._hub_detail_scroll > max_scroll:
                self._hub_detail_scroll = max_scroll
            if self._hub_detail_scroll < 0:
                self._hub_detail_scroll = 0

            start_i = self._hub_detail_scroll
            end_i = min(total_items, start_i + list_h)
            tight_s = inner_w < 54
            ultra_s = inner_w < 36
            lbl_w = 12 if ultra_s else (15 if tight_s else 18)

            for idx_s in range(start_i, end_i):
                spec = EDITABLE_SETTINGS[idx_s]
                row_idx = len(card_s)
                val = cur_settings.get(spec.key, spec.default)
                is_sel = idx_s == self._settings_cursor
                row_bg = _BG_ROW_SEL if is_sel else _BG_BANNER
                marker = f"{_CYAN}▸{_RESET}{row_bg} " if is_sel else "  "
                lbl_short = spec.label[:lbl_w]
                prefix = f"{marker}{_WHITE if is_sel else _GRAY}{lbl_short:<{lbl_w}}{_RESET}{row_bg} "
                vis_off = _visible_len(prefix)
                parts_s: list[str] = [prefix]

                def _add_s_chip(text: str, bg: str, act: str) -> None:
                    nonlocal vis_off
                    if vis_off + len(text) <= inner_w - 1:
                        banner_hits.append((row_idx, vis_off, len(text), act))
                        parts_s.append(f"{bg}{text}{_RESET}{row_bg}")
                        vis_off += len(text)

                if spec.value_type == "bool":
                    bval = bool(val)
                    if spec.key == "allow_unsafe":
                        chip_txt = " FULL " if bval else " SAFE "
                        chip_bg = _BG_CHIP_AUTO_ON if bval else _BG_CHIP_CF_ON
                    elif spec.key == "allow_sudo":
                        chip_txt = " ON " if bval else " OFF "
                        chip_bg = _BG_CHIP_DANGER if bval else _BG_CHIP
                    else:
                        chip_txt = " ON " if bval else " OFF "
                        chip_bg = _BG_CHIP_CF_ON if bval else _BG_CHIP
                    banner_hits.append((row_idx, 1, max(1, vis_off - 1), f"select_setting:{spec.key}"))
                    _add_s_chip(chip_txt, chip_bg, f"select_setting:{spec.key}")
                    if not tight_s and inner_w - vis_off > 12:
                        hint_s = _clip_ansi(f"  {_GRAY}{spec.description}{_RESET}{row_bg}", inner_w - vis_off - 1)
                        parts_s.append(hint_s)
                        vis_off += _visible_len(hint_s)
                else:
                    tail_s: list[tuple[str, str, str]] = []
                    if spec.key == "pin" and not ultra_s:
                        tail_s.append((" ↻ Gen " if not tight_s else "↻", _BG_CHIP, "generate_pin"))
                    if spec.key in ("ngrok_domain", "public_url") and str(val or "").strip() and not ultra_s:
                        tail_s.append((" Clear " if not tight_s else "Clr", _BG_CHIP_DANGER, f"clear_setting:{spec.key}"))
                    tail_s.append((" Edit " if not ultra_s else "Ed", _BG_CHIP_CF_OFF, f"edit_setting:{spec.key}"))

                    sep_t = " " if not ultra_s else ""
                    tail_len = sum(len(t[0]) for t in tail_s) + len(sep_t) * max(0, len(tail_s) - 1)
                    max_val = max(4, inner_w - vis_off - tail_len - 3)
                    if spec.value_type == "secret":
                        disp = mask_pin(str(val or ""))
                        val_styled = f"{_WHITE}{disp}{_RESET}{row_bg}"
                    else:
                        raw_disp = str(val) if val not in (None, "") else ("(dynamic)" if spec.key == "ngrok_domain" else "(none)")
                        if spec.restart_required and not tight_s:
                            raw_disp = f"{raw_disp} (restart)"
                        if len(raw_disp) > max_val:
                            raw_disp = raw_disp[: max(1, max_val - 1)] + "…"
                        val_col = _GRAY if raw_disp.startswith("(") else _WHITE
                        val_styled = f"{val_col}{raw_disp}{_RESET}{row_bg}"
                    parts_s.append(val_styled)
                    v_len = _visible_len(val_styled)
                    banner_hits.append((row_idx, 1, max(1, vis_off + v_len - 1), f"select_setting:{spec.key}"))
                    vis_off += v_len
                    gap_t = max(1, inner_w - vis_off - tail_len - 1)
                    parts_s.append(" " * gap_t)
                    vis_off += gap_t
                    for idx_t, (tl, tbg, tact) in enumerate(tail_s):
                        _add_s_chip(tl, tbg, tact)
                        if idx_t < len(tail_s) - 1 and sep_t:
                            parts_s.append(sep_t)
                            vis_off += len(sep_t)

                row_line = _clip_ansi("".join(parts_s), max(1, inner_w))
                r_vis = _visible_len(row_line)
                fill_r = max(0, inner_w - r_vis)
                card_s.append(f"{indent}{_CYAN}│{_RESET}{row_bg}{row_line}{row_bg}{' ' * fill_r}{_RESET}{_CYAN}│{_RESET}")

            if editing_spec is not None:
                card_s.append(sep)
                edit_row_idx = len(card_s)
                e_parts: list[str] = [f"  {_CYAN}{_BOLD}{editing_spec.label}:{_RESET}{_BG_BANNER} "]
                e_off = _visible_len(e_parts[0])
                e_tail: list[tuple[str, str, str]] = []
                if editing_spec.value_type == "secret" and not ultra_s:
                    e_tail.append((" Hide " if self._edit_reveal else " Show ", _BG_CHIP, "edit_toggle_reveal"))
                e_tail.append((" Save " if not ultra_s else "OK", _BG_CHIP_CF_ON, "edit_save"))
                e_tail.append((" Cancel " if not ultra_s else "✕", _BG_CHIP_DANGER, "edit_cancel"))
                e_sep = " " if not ultra_s else ""
                e_tail_len = sum(len(t[0]) for t in e_tail) + len(e_sep) * max(0, len(e_tail) - 1)
                box_avail = max(6, inner_w - e_off - e_tail_len - 3)
                shown_text = (
                    ("•" * len(self._edit_buf))
                    if (editing_spec.value_type == "secret" and not self._edit_reveal)
                    else self._edit_buf
                )
                pos = max(0, min(self._edit_pos, len(shown_text)))
                with_cursor = shown_text[:pos] + "▏" + shown_text[pos:]
                if len(with_cursor) > box_avail - 2:
                    start_c = max(0, pos - (box_avail - 4))
                    with_cursor = with_cursor[start_c : start_c + max(1, box_avail - 2)]
                box_pad = max(0, (box_avail - 2) - len(with_cursor))
                box_str = f" {with_cursor}{' ' * box_pad} "
                e_parts.append(f"{_BG_EDIT_BOX}{box_str}{_RESET}{_BG_BANNER}")
                e_off += len(box_str)
                gap_e = max(1, inner_w - e_off - e_tail_len - 1)
                e_parts.append(" " * gap_e)
                e_off += gap_e
                for idx_e, (el, ebg, eact) in enumerate(e_tail):
                    if e_off + len(el) <= inner_w - 1:
                        banner_hits.append((edit_row_idx, e_off, len(el), eact))
                        e_parts.append(f"{ebg}{el}{_RESET}{_BG_BANNER}")
                        e_off += len(el)
                    if idx_e < len(e_tail) - 1 and e_sep:
                        e_parts.append(e_sep)
                        e_off += len(e_sep)
                card_s.append(_row("".join(e_parts)))
                e_hint = "Enter save · Esc cancel · Tab show/hide" if editing_spec.value_type == "secret" else "Enter save · Esc cancel · Ctrl+U clear"
                card_s.append(_row(f"  {_GRAY}{e_hint}{_RESET}{_BG_BANNER}"))
            elif body_h >= 6:
                card_s.append(sep)
                range_txt = f"{start_i + 1}-{end_i} of {total_items}" if total_items > list_h else f"{total_items} settings"
                hint_txt = (
                    f"  {_GRAY}{range_txt} · Click/Enter toggle or edit · ↑↓ · Esc back{_RESET}{_BG_BANNER}"
                    if inner_w >= 56
                    else f"  {_GRAY}{range_txt} · Enter edit · Esc{_RESET}{_BG_BANNER}"
                )
                card_s.append(_row(hint_txt))

            card_s.append(bot)
            top_pad = max(0, (body_h - len(card_s)) // 3) if body_h > len(card_s) else 0
            _register_card_hits(len(card_s), top_pad)
            return ([""] * top_pad + card_s) if top_pad > 0 else card_s

        # Scrollable full detail view for Mounts or MCPs (supports hundreds of entries cleanly)
        if self._hub_detail in ("mounts", "mcps"):
            is_mounts = self._hub_detail == "mounts"
            entries = mount_entries if is_mounts else mcp_entries
            section_title = f"MOUNTS ({len(entries)})" if is_mounts else f"MCP SERVERS ({len(entries)})"
            card: list[str] = [top]
            back_lbl = " ← " if inner_w < 34 else " ← Back "
            t_raw = f"  {_CYAN}{_BOLD}{section_title}{_RESET}{_BG_BANNER}"
            max_t = max(4, inner_w - len(back_lbl) - 2)
            t_clip = _clip_ansi(t_raw, max_t)
            t_vis = _visible_len(t_clip)
            gap = max(1, inner_w - t_vis - len(back_lbl) - 1)
            banner_hits.append((len(card), t_vis + gap, len(back_lbl), "close_hub_detail"))
            card.append(_row(f"{t_clip}{' ' * gap}{_BG_CHIP}{back_lbl}{_RESET}{_BG_BANNER}"))
            card.append(sep)

            list_h = max(1, body_h - 6)
            total_items = len(entries)
            max_scroll = max(0, total_items - list_h)
            if self._hub_detail_scroll > max_scroll:
                self._hub_detail_scroll = max_scroll
            if self._hub_detail_scroll < 0:
                self._hub_detail_scroll = 0
            start_i = self._hub_detail_scroll
            end_i = min(total_items, start_i + list_h)
            if total_items == 0:
                card.append(_row(f"  {_GRAY}none{_RESET}{_BG_BANNER}"))
            else:
                for idx in range(start_i, end_i):
                    item_line = entries[idx][1]
                    if is_mounts:
                        plain_d = _strip_ansi(item_line)
                        if plain_d.startswith("!"):
                            styled_d = f"  {_RED}●{_RESET}{_BG_BANNER} {_RED}{plain_d}{_RESET}{_BG_BANNER}"
                        elif "[ro]" in plain_d:
                            styled_d = f"  {_CYAN}●{_RESET}{_BG_BANNER} {_WHITE}{plain_d}{_RESET}{_BG_BANNER}"
                        else:
                            styled_d = f"  {_GREEN}●{_RESET}{_BG_BANNER} {_WHITE}{plain_d}{_RESET}{_BG_BANNER}"
                    else:
                        styled_d = f"  {item_line}"
                    card.append(_row(styled_d))

            if body_h >= 6:
                card.append(sep)
                if total_items > list_h:
                    range_txt = f"{start_i + 1}-{end_i} of {total_items}"
                    hint_txt = f"  {_GRAY}{range_txt} · ↑↓/wheel · Esc back{_RESET}{_BG_BANNER}" if inner_w >= 38 else f"  {_GRAY}{range_txt} · Esc{_RESET}{_BG_BANNER}"
                else:
                    hint_txt = f"  {_GRAY}{total_items} total · Esc or ← Back{_RESET}{_BG_BANNER}" if inner_w >= 32 else f"  {_GRAY}Esc back{_RESET}{_BG_BANNER}"
                card.append(_row(hint_txt))
            card.append(bot)
            top_pad = max(0, (body_h - len(card)) // 3) if body_h > len(card) else 0
            _register_card_hits(len(card), top_pad)
            return ([""] * top_pad + card) if top_pad > 0 else card

        compact_col = inner_w < 46
        col_w = 0 if compact_col else max(11, len(f"Mounts ({len(mount_entries)})"), len(f"MCPs ({len(mcp_entries)})") if mcp_entries else 0)

        def _pack_labeled_items(
            label_text: str,
            items: list[str],
            *,
            card_row_idx: int,
            max_lines: int,
            detail_action: str,
            sep_str: str = " · ",
        ) -> list[str]:
            """Pack styled items neatly within `max_lines` and fold overflow into clickable `+N more`."""
            if max_lines <= 0:
                return []
            sep_vis = _visible_len(sep_str)
            sep_styled = f"{_GRAY}{sep_str}{_RESET}{_BG_BANNER}"
            if compact_col:
                lead_plain = f"  {label_text}: "
                lead_vis = len(lead_plain)
                banner_hits.append((card_row_idx, 2, len(label_text), detail_action))
                avail_first = max(4, inner_w - lead_vis - 1)
                if not items:
                    return [_row(f"  {_GRAY}{label_text}:{_RESET}{_BG_BANNER} {_GRAY}none{_RESET}{_BG_BANNER}")]
                first_parts: list[str] = []
                cur_v = 0
                shown = 0
                for idx, raw_item in enumerate(items):
                    iv = _visible_len(raw_item)
                    rem_after = len(items) - (idx + 1)
                    more_txt = f" +{rem_after}" if rem_after > 0 else ""
                    add_v = iv + (sep_vis if first_parts else 0)
                    if first_parts and cur_v + add_v + len(more_txt) > avail_first:
                        break
                    if not first_parts and iv + len(more_txt) > avail_first:
                        first_parts.append(_clip_ansi(raw_item, max(1, avail_first - len(more_txt))))
                        cur_v = _visible_len(first_parts[0])
                        shown += 1
                        break
                    first_parts.append(raw_item)
                    cur_v += add_v
                    shown += 1
                rem_n = len(items) - shown
                line = f"  {_GRAY}{label_text}:{_RESET}{_BG_BANNER} " + sep_styled.join(first_parts)
                if rem_n > 0:
                    more_chip = f"+{rem_n}"
                    off_m = lead_vis + cur_v + 1
                    banner_hits.append((card_row_idx, off_m, len(more_chip), detail_action))
                    line += f" {_CYAN}{more_chip}{_RESET}{_BG_BANNER}"
                return [_row(line)]

            prefix = f"  {_GRAY}{label_text:<{col_w}}{_RESET}{_BG_BANNER} "
            prefix_vis = 2 + col_w + 1
            cont_prefix = " " * prefix_vis
            avail = max(10, inner_w - prefix_vis - 2)
            if not items:
                return [_row(f"{prefix}{_GRAY}none{_RESET}{_BG_BANNER}")]

            banner_hits.append((card_row_idx, 2, len(label_text), detail_action))
            lines_out: list[str] = []
            cur_parts: list[str] = []
            cur_vis = 0
            idx = 0
            total_n = len(items)
            while idx < total_n and len(lines_out) < max_lines:
                is_last_line = len(lines_out) == max_lines - 1
                raw_item = items[idx]
                item_vis = _visible_len(raw_item)
                rem_after = total_n - (idx + 1)
                more_lbl = f" +{rem_after} more" if (is_last_line and rem_after > 0) else ""
                add_vis = item_vis + (sep_vis if cur_parts else 0)

                if cur_parts and cur_vis + add_vis + len(more_lbl) > avail:
                    if is_last_line:
                        rem_now = total_n - idx
                        chip_txt = f"+{rem_now} more"
                        chip_sep = "  " if cur_vis + 2 + len(chip_txt) <= avail else " "
                        line_str = (prefix if not lines_out else cont_prefix) + sep_styled.join(cur_parts) + f"{chip_sep}{_CYAN}{chip_txt}{_RESET}{_BG_BANNER}"
                        off_m = prefix_vis + cur_vis + len(chip_sep)
                        banner_hits.append((card_row_idx + len(lines_out), off_m, len(chip_txt), detail_action))
                        lines_out.append(_row(line_str))
                        cur_parts = []
                        idx = total_n
                        break
                    lines_out.append(_row((prefix if not lines_out else cont_prefix) + sep_styled.join(cur_parts)))
                    cur_parts = []
                    cur_vis = 0
                    continue

                if not cur_parts and item_vis + len(more_lbl) > avail:
                    clipped_item = _clip_ansi(raw_item, max(3, avail - len(more_lbl)))
                    cur_parts = [clipped_item]
                    cur_vis = _visible_len(clipped_item)
                    idx += 1
                    if is_last_line:
                        rem_now = total_n - idx
                        if rem_now > 0:
                            chip_txt = f"+{rem_now} more"
                            line_str = (prefix if not lines_out else cont_prefix) + cur_parts[0] + f" {_CYAN}{chip_txt}{_RESET}{_BG_BANNER}"
                            off_m = prefix_vis + cur_vis + 1
                            banner_hits.append((card_row_idx + len(lines_out), off_m, len(chip_txt), detail_action))
                            lines_out.append(_row(line_str))
                            cur_parts = []
                            idx = total_n
                            break
                    continue

                cur_parts.append(raw_item)
                cur_vis += add_vis
                idx += 1

            if cur_parts and idx == total_n:
                lines_out.append(_row((prefix if not lines_out else cont_prefix) + sep_styled.join(cur_parts)))
            elif cur_parts:
                rem_now = total_n - idx
                line_str = (prefix if not lines_out else cont_prefix) + sep_styled.join(cur_parts)
                if rem_now > 0:
                    chip_txt = f"+{rem_now} more"
                    off_m = prefix_vis + cur_vis + 1
                    banner_hits.append((card_row_idx + len(lines_out), off_m, len(chip_txt), detail_action))
                    line_str += f" {_CYAN}{chip_txt}{_RESET}{_BG_BANNER}"
                lines_out.append(_row(line_str))
            return lines_out

        def _estimate_lines(items: list[str], *, sep_str: str = " · ") -> int:
            if not items:
                return 1
            if compact_col:
                return 1
            avail = max(10, inner_w - (2 + col_w + 1) - 2)
            sep_v = _visible_len(sep_str)
            lines = 1
            cur_v = 0
            for raw_item in items:
                iv = _visible_len(raw_item)
                add_v = iv + (sep_v if cur_v > 0 else 0)
                if cur_v > 0 and cur_v + add_v > avail:
                    lines += 1
                    cur_v = iv
                else:
                    cur_v += add_v
            return lines

        self._get_current_settings()

        def _make_mode_row(card_row_idx: int) -> str:
            mode_txt = f"{_GREEN}SAFE{_RESET}{_BG_BANNER}" if self._safe_mode else f"{_YELLOW}FULL{_RESET}{_BG_BANNER}"
            sudo_txt = f"{_RED}ON{_RESET}{_BG_BANNER}" if self._allow_sudo else f"{_GRAY}OFF{_RESET}{_BG_BANNER}"
            shield_txt = f"{_GREEN}ON{_RESET}{_BG_BANNER}" if self._redact_secrets else f"{_GRAY}OFF{_RESET}{_BG_BANNER}"
            snap_txt = f"{_GREEN}ON{_RESET}{_BG_BANNER}" if self._enable_snapshots else f"{_GRAY}OFF{_RESET}{_BG_BANNER}"

            sep_dot = f"  {_GRAY}•{_RESET}{_BG_BANNER}  "
            sep_dot_vis = 5
            seg_mode = f"  {_GRAY}{'Mode':<{col_w}}{_RESET}{_BG_BANNER} {mode_txt}"
            seg_sudo = f"{_GRAY}Sudo{_RESET}{_BG_BANNER} {sudo_txt}"
            seg_shield = f"{_GRAY}Shield{_RESET}{_BG_BANNER} {shield_txt}"
            seg_snap = f"{_GRAY}Snapshots{_RESET}{_BG_BANNER} {snap_txt}"

            def _join_clickable(segments: list[tuple[str, str]], lead_pad: int = 0, joiner: str = sep_dot, joiner_vis: int = sep_dot_vis) -> str:
                out_s: list[str] = [" " * lead_pad] if lead_pad else []
                off = lead_pad
                for idx_seg, (styled_seg, act) in enumerate(segments):
                    if idx_seg > 0:
                        out_s.append(joiner)
                        off += joiner_vis
                    seg_v = _visible_len(styled_seg)
                    hit_start = off + (2 if idx_seg == 0 and styled_seg.startswith("  ") else 0)
                    hit_len = seg_v - (2 if idx_seg == 0 and styled_seg.startswith("  ") else 0)
                    if hit_start + hit_len <= inner_w:
                        banner_hits.append((card_row_idx, hit_start, max(1, hit_len), act))
                    out_s.append(styled_seg)
                    off += seg_v
                return _row("".join(out_s))

            full_segs = [
                (seg_mode, "toggle_setting:allow_unsafe"),
                (seg_sudo, "toggle_setting:allow_sudo"),
                (seg_shield, "toggle_setting:redact_secrets"),
                (seg_snap, "toggle_setting:enable_snapshots"),
            ]
            mid_segs = full_segs[:3]
            full_w = sum(_visible_len(s) for s, _ in full_segs) + sep_dot_vis * 3
            mid_w = sum(_visible_len(s) for s, _ in mid_segs) + sep_dot_vis * 2
            if not compact_col and full_w <= inner_w - 2:
                return _join_clickable(full_segs)
            if not compact_col and mid_w <= inner_w - 2:
                return _join_clickable(mid_segs)
            if inner_w >= 20:
                short_sep = f" {_GRAY}•{_RESET}{_BG_BANNER} "
                return _join_clickable(
                    [
                        (mode_txt, "toggle_setting:allow_unsafe"),
                        (f"Sudo {sudo_txt}", "toggle_setting:allow_sudo"),
                    ],
                    lead_pad=2,
                    joiner=short_sep,
                    joiner_vis=3,
                )
            return _join_clickable([(mode_txt, "toggle_setting:allow_unsafe")], lead_pad=1)

        def _make_title_row(card_row_idx: int) -> str:
            title_text = "F O L D E R P A S S   M C P" if inner_w >= 38 else "FolderPass MCP"
            title = f"  {_CYAN}{_BOLD}{title_text}{_RESET}{_BG_BANNER}"
            cfg_lbl = " ⚙ Settings " if inner_w >= 54 else (" ⚙ " if inner_w >= 24 else "")
            right_chips: list[tuple[str, str]] = []
            if cfg_lbl:
                right_chips.append((cfg_lbl, "open_hub_settings"))
            if has_logs:
                right_chips.append((" ✕ ", "toggle_banner"))
            if not right_chips:
                return _row(title)
            chip_sep = " "
            right_w = sum(len(lbl) for lbl, _ in right_chips) + len(chip_sep) * max(0, len(right_chips) - 1)
            t_clip = _clip_ansi(title, max(4, inner_w - right_w - 2))
            t_vis = _visible_len(t_clip)
            gap = max(1, inner_w - t_vis - right_w - 1)
            cur_off = t_vis + gap
            tail_parts: list[str] = []
            for idx_r, (lbl, act) in enumerate(right_chips):
                if idx_r > 0:
                    tail_parts.append(chip_sep)
                    cur_off += len(chip_sep)
                banner_hits.append((card_row_idx, cur_off, len(lbl), act))
                tail_parts.append(f"{_BG_CHIP}{lbl}{_RESET}{_BG_BANNER}")
                cur_off += len(lbl)
            return _row(f"{t_clip}{' ' * gap}{''.join(tail_parts)}")

        def _make_pin_row(card_row_idx: int) -> str:
            if compact_col:
                prefix = f"  {_GRAY}PIN{_RESET}{_BG_BANNER} "
                pin_chip = f" {mask_pin(self._pin_hint)} "
                vis_off = _visible_len(prefix)
                if vis_off + len(pin_chip) <= inner_w - 1:
                    banner_hits.append((card_row_idx, vis_off, len(pin_chip), "copy_pin"))
                hint = f" {_GRAY}[p]{_RESET}{_BG_BANNER}" if inner_w >= 24 else ""
                return _row(f"{prefix}{_BG_CHIP}{pin_chip}{_RESET}{_BG_BANNER}{hint}")
            prefix = f"  {_GRAY}{'Auth PIN':<{col_w}}{_RESET}{_BG_BANNER} "
            pin_chip = f" {mask_pin(self._pin_hint)} "
            vis_off = _visible_len(prefix)
            banner_hits.append((card_row_idx, vis_off, len(pin_chip), "copy_pin"))
            hint_full = f"  {_GRAY}(click or [p] to copy){_RESET}{_BG_BANNER}"
            hint_short = f"  {_GRAY}[p] copy{_RESET}{_BG_BANNER}"
            hint = hint_full if vis_off + len(pin_chip) + _visible_len(hint_full) <= inner_w - 1 else (
                hint_short if vis_off + len(pin_chip) + _visible_len(hint_short) <= inner_w - 1 else ""
            )
            return _row(f"{prefix}{_BG_CHIP}{pin_chip}{_RESET}{_BG_BANNER}{hint}")

        def _make_external_row(card_row_idx: int) -> str:
            lbl = "ngrok" if "ngrok" in self._public_url.lower() else "Tunnel"
            if inner_w < 38:
                prefix = f"  {_GREEN}●{_RESET}{_BG_BANNER} {lbl} "
            else:
                prefix = f"  {_GREEN}●{_RESET}{_BG_BANNER} {_BOLD}{lbl:<10}{_RESET}{_BG_BANNER} "
            p_vis = _visible_len(prefix)
            max_url = max(6, inner_w - p_vis - 4)
            url_disp = self._mcp_url
            if len(url_disp) > max_url and url_disp.startswith("https://"):
                url_disp = url_disp[len("https://") :]
            if len(url_disp) > max_url:
                url_disp = url_disp[: max(1, max_url - 1)] + "…"
            url_chip = f" {url_disp} "
            if p_vis + len(url_chip) <= inner_w - 1:
                banner_hits.append((card_row_idx, p_vis, len(url_chip), "copy_url"))
            return _row(f"{prefix}{_BG_CHIP_URL}{url_chip}{_RESET}{_BG_BANNER}")

        def _make_endpoint_row(exp_item: Any, card_row_idx: int) -> str:
            prov = exp_item.provider
            auth_mode = getattr(exp_item, "auth_mode", "header")
            has_key = auth_mode == "header"
            has_rot = bool(getattr(exp_item, "supports_rotate", True))
            is_auto = bool(getattr(exp_item, "autorun", False))
            tight = inner_w < 54
            ultra = inner_w < 34

            parts: list[str] = [" " if tight else "  "]
            vis_off = 1 if tight else 2

            def _add_chip(text: str, bg: str, act: str) -> None:
                nonlocal vis_off
                if vis_off + len(text) <= inner_w - 1:
                    banner_hits.append((card_row_idx, vis_off, len(text), act))
                    parts.append(f"{bg}{text}{_RESET}{_BG_BANNER}")
                    vis_off += len(text)

            def _append_tail(tail_chips: list[tuple[str, str, str]]) -> None:
                nonlocal vis_off
                sep_chip = "" if ultra else " "
                t_len = sum(len(t[0]) for t in tail_chips) + (len(sep_chip) * max(0, len(tail_chips) - 1))
                gap = max(1, inner_w - vis_off - t_len - 1)
                parts.append(" " * gap)
                vis_off += gap
                for idx_t, (t_lbl, t_bg, t_act) in enumerate(tail_chips):
                    _add_chip(t_lbl, t_bg, t_act)
                    if idx_t < len(tail_chips) - 1 and sep_chip:
                        parts.append(sep_chip)
                        vis_off += len(sep_chip)

            if not ultra:
                star_lbl = ("★" if is_auto else "☆") if tight else (" ★ " if is_auto else " ☆ ")
                _add_chip(star_lbl, _BG_CHIP_AUTO_ON if is_auto else _BG_CHIP_AUTO_OFF, f"expose_autorun:{prov}")
                parts.append(" ")
                vis_off += 1

            if exp_item.state == "active":
                dot_c, dot_ch = _GREEN, "●"
            elif exp_item.state == "starting":
                dot_c, dot_ch = _YELLOW, "◐"
            elif exp_item.state == "error":
                dot_c, dot_ch = _RED, "✕"
            else:
                dot_c, dot_ch = _GRAY, "○"

            lbl_txt = exp_item.label
            if ultra:
                lbl_txt = {"cloudflare": "CF", "local": "LAN", "ngrok": "ng"}.get(prov, lbl_txt[:3])
                lbl_str = f"{dot_c}{dot_ch}{_RESET}{_BG_BANNER} {lbl_txt} "
            elif tight:
                lbl_short = {"cloudflare": "CF", "local": "LAN", "ngrok": "ngrok"}.get(prov, lbl_txt[:6])
                lbl_str = f"{dot_c}{dot_ch}{_RESET}{_BG_BANNER} {_BOLD if exp_item.state == 'active' else _GRAY}{lbl_short:<5}{_RESET}{_BG_BANNER} "
            else:
                lbl_str = f"{dot_c}{dot_ch}{_RESET}{_BG_BANNER} {_BOLD if exp_item.state == 'active' else _GRAY}{lbl_txt:<10}{_RESET}{_BG_BANNER} "
            parts.append(lbl_str)
            vis_off += _visible_len(lbl_str)

            if exp_item.state == "off":
                if inner_w >= 26:
                    parts.append(f"{_GRAY}off{_RESET}{_BG_BANNER}")
                    vis_off += 3
                _append_tail([(" ▶ " if not ultra else "▶", _BG_CHIP_CF_OFF, f"expose_enable:{prov}")])
            elif exp_item.state == "starting":
                st_lbl = "starting…" if inner_w >= 38 else "…"
                parts.append(f"{_YELLOW}{st_lbl}{_RESET}{_BG_BANNER}")
                vis_off += len(st_lbl)
                _append_tail([(" ✕ " if not ultra else "✕", _BG_CHIP_DANGER, f"expose_revoke:{prov}")])
            elif exp_item.state == "active":
                helper_url = str(getattr(exp_item, "helper_url", "") or "")
                if not helper_url and prov == "local":
                    helper_url = SUPERASSISTANT_SEARCH_URL
                tail: list[tuple[str, str, str]] = []
                if has_key and not ultra:
                    tail.append((" Key " if not tight else "K", _BG_CHIP, f"expose_copy_key:{prov}"))
                if helper_url and not ultra:
                    tail.append((" ↗ " if not tight else "↗", _BG_CHIP_CF_OFF, f"expose_open_helper:{prov}"))
                if has_rot and not ultra:
                    tail.append((" ↻ " if not tight else "↻", _BG_CHIP, f"expose_rotate:{prov}"))
                tail.append((" ✕ " if not ultra else "✕", _BG_CHIP_DANGER, f"expose_revoke:{prov}"))

                sep_chip = "" if ultra else " "
                tail_len = sum(len(t[0]) for t in tail) + (len(sep_chip) * max(0, len(tail) - 1))
                max_url = inner_w - vis_off - tail_len - (2 if ultra else 4)
                if max_url >= 6:
                    url_disp = getattr(exp_item, "display_url", "") or exp_item.mcp_url
                    if len(url_disp) > max_url:
                        for scheme in ("https://", "http://"):
                            if url_disp.startswith(scheme):
                                url_disp = url_disp[len(scheme) :]
                                break
                    if len(url_disp) > max_url:
                        url_disp = url_disp[: max(1, max_url - 1)] + "…"
                    url_chip = f" {url_disp} " if not ultra else url_disp
                    url_bg = _BG_CHIP_URL if auth_mode == "oauth" else _BG_CHIP_CF_ON
                    _add_chip(url_chip, url_bg, f"expose_copy_url:{prov}")
                else:
                    banner_hits.append((card_row_idx, 1, max(1, vis_off - 1), f"expose_copy_url:{prov}"))
                _append_tail(tail)
            else:
                if ultra or tight:
                    tail_err = [("↻", _BG_CHIP, f"expose_enable:{prov}"), ("✕", _BG_CHIP_DANGER, f"expose_revoke:{prov}")]
                else:
                    tail_err = [(" ↻ ", _BG_CHIP, f"expose_enable:{prov}"), (" ✕ ", _BG_CHIP_DANGER, f"expose_revoke:{prov}")]
                sep_chip = "" if ultra else " "
                tail_len = sum(len(t[0]) for t in tail_err) + (len(sep_chip) * max(0, len(tail_err) - 1))
                max_err = inner_w - vis_off - tail_len - 3
                if max_err >= 4:
                    err_txt = exp_item.error or "error"
                    if len(err_txt) > max_err:
                        err_txt = err_txt[: max(1, max_err - 1)] + "…"
                    parts.append(f"{_YELLOW}{err_txt}{_RESET}{_BG_BANNER}")
                    vis_off += len(err_txt)
                _append_tail(tail_err)

            return _row("".join(parts))

        exp_list = list(exps or [])
        has_managed_ngrok = any(e.provider == "ngrok" and e.state in ("active", "starting") for e in exp_list)
        has_ext = bool(self._public_url and not has_managed_ngrok)
        has_endpoints = has_ext or bool(exp_list)
        ep_rows_count = (1 if has_ext else 0) + len(exp_list)

        show_hint = body_h >= (10 if has_endpoints else 8)
        fixed_rows = 5 + (1 + ep_rows_count if has_endpoints else 0) + (2 if show_hint else 0) + 1

        mount_styled = [m[0] for m in mount_entries]
        mcp_styled = [m[0] for m in mcp_entries]
        need_mounts = _estimate_lines(mount_styled)
        need_mcps = _estimate_lines(mcp_styled) if mcp_styled else 0

        # Dynamically allocate vertical space so huge Mounts/MCPs lists never push endpoints off screen
        avail_list_rows = max(1 + (1 if mcp_styled else 0), body_h - fixed_rows)
        if not mcp_styled:
            max_mount_lines = min(need_mounts, max(1, avail_list_rows))
            max_mcp_lines = 0
        elif need_mounts + need_mcps <= avail_list_rows:
            max_mount_lines = need_mounts
            max_mcp_lines = need_mcps
        else:
            half = max(1, avail_list_rows // 2)
            if need_mounts <= half:
                max_mount_lines = need_mounts
                max_mcp_lines = max(1, avail_list_rows - max_mount_lines)
            elif need_mcps <= half:
                max_mcp_lines = need_mcps
                max_mount_lines = max(1, avail_list_rows - max_mcp_lines)
            else:
                max_mount_lines = max(1, avail_list_rows - half)
                max_mcp_lines = max(1, half)

        card: list[str] = [top]
        card.append(_make_title_row(len(card)))
        card.append(sep)
        card.append(_make_mode_row(len(card)))
        card.append(_make_pin_row(len(card)))
        card.extend(
            _pack_labeled_items(
                f"Mounts ({len(mount_styled)})",
                mount_styled,
                card_row_idx=len(card),
                max_lines=max_mount_lines,
                detail_action="open_hub_mounts",
            )
        )
        if mcp_styled:
            card.extend(
                _pack_labeled_items(
                    f"MCPs ({len(mcp_styled)})",
                    mcp_styled,
                    card_row_idx=len(card),
                    max_lines=max_mcp_lines,
                    detail_action="open_hub_mcps",
                )
            )

        if has_endpoints:
            card.append(sep)
            if has_ext:
                card.append(_make_external_row(len(card)))
            for exp_item in exp_list:
                card.append(_make_endpoint_row(exp_item, len(card)))

        if show_hint:
            card.append(sep)
            if has_logs:
                h_full = f"  {_GREEN}●{_RESET}{_BG_BANNER} {_GRAY}Click Mode/URL/PIN · ▶ start · ★ auto · ↗ ext · ↻ rotate · ⚙ [g] · Esc logs{_RESET}{_BG_BANNER}"
                h_mid = f"  {_GREEN}●{_RESET}{_BG_BANNER} {_GRAY}Click Mode/URL/PIN · ▶ · ★ · ↗ · ↻ · ⚙ [g] · Esc logs{_RESET}{_BG_BANNER}"
                h_short = f"  {_GREEN}●{_RESET}{_BG_BANNER} {_GRAY}Click copy · [g] settings · Esc logs{_RESET}{_BG_BANNER}"
            else:
                h_full = f"  {_GREEN}●{_RESET}{_BG_BANNER} Waiting for MCP calls…  {_GRAY}(Click Mode/Sudo · ▶ · ★ · ↗ ext · ↻ · ⚙ [g]){_RESET}{_BG_BANNER}"
                h_mid = f"  {_GREEN}●{_RESET}{_BG_BANNER} Waiting for MCP calls…  {_GRAY}(▶ · ★ · ↗ · ↻ · ⚙ [g]){_RESET}{_BG_BANNER}"
                h_short = f"  {_GREEN}●{_RESET}{_BG_BANNER} {_GRAY}Waiting for calls…{_RESET}{_BG_BANNER}"
            if _visible_len(h_full) <= inner_w - 1:
                hint_line = h_full
            elif _visible_len(h_mid) <= inner_w - 1:
                hint_line = h_mid
            else:
                hint_line = h_short
            card.append(_row(hint_line))

        card.append(bot)

        top_pad = max(0, (body_h - len(card)) // 3) if body_h > len(card) else 0
        _register_card_hits(len(card), top_pad)
        if top_pad > 0:
            return [""] * top_pad + card
        return card

    def _build_health_panel(self, width: int, start_row: int) -> list[str]:
        """Compact expandable Connection & Ping Health drawer anchored above the footer."""
        snaps = self._health_snapshots()
        quiet_total = self._health.total_quiet_heartbeats() if self._health is not None else 0
        close_lbl = " [h] Close "
        hdr_left = f" {_CYAN}{_BOLD}Connection & Ping Health{_RESET}{_BG_HEALTH}  {_GRAY}({quiet_total} quiet heartbeats absorbed){_RESET}{_BG_HEALTH}"
        hdr_left_vis = _visible_len(hdr_left)
        gap = max(1, width - hdr_left_vis - len(close_lbl) - 1)
        c1 = hdr_left_vis + gap + 1
        c2 = c1 + len(close_lbl) - 1
        if c2 <= width:
            self._action_hitmap.append((start_row, c1, c2, "toggle_health"))
        hdr_rem = max(0, width - c2)
        lines = [
            _clip_ansi(
                f"{_BG_HEALTH}{hdr_left}{' ' * gap}{_BG_CHIP}{close_lbl}{_RESET}{_BG_HEALTH}{' ' * hdr_rem}{_RESET}",
                width,
            )
        ]

        if not snaps:
            msg = f"  {_GRAY}○ Waiting for MCP clients on primary tunnel, Cloudflare, or Local/LAN…{_RESET}{_BG_HEALTH}"
            pad = max(0, width - _visible_len(msg))
            lines.append(_clip_ansi(f"{_BG_HEALTH}{msg}{' ' * pad}{_RESET}", width))
            return lines

        for s in snaps[:5]:
            dot_col = _GREEN if s.status == "healthy" else (_RED if s.status == "error" else _YELLOW)
            st_lbl = "OK" if s.status == "healthy" else ("ERR" if s.status == "error" else "IDLE")
            client_part = f" {_WHITE}{s.client_name}{_RESET}{_BG_HEALTH}" if s.client_name else ""
            ip_part = f" {_GRAY}({s.peer_ip}){_RESET}{_BG_HEALTH}" if s.peer_ip and s.kind in ("local", "lan") else ""
            rtt_part = f"  {_GRAY}{int(round(s.last_ms))}ms{_RESET}{_BG_HEALTH}" if s.last_ms is not None else ""
            method_part = f"  {_GRAY}{s.last_method}{_RESET}{_BG_HEALTH}" if s.last_method else ""
            counts_part = f"  {_CYAN}{s.tool_calls} tools{_RESET}{_BG_HEALTH} {_GRAY}· {s.quiet_heartbeats} pings{_RESET}{_BG_HEALTH}"
            err_part = f"  {_RED}{s.last_error[:36]}{_RESET}{_BG_HEALTH}" if s.last_error else ""
            row = (
                f"  {dot_col}●{_RESET}{_BG_HEALTH} {_BOLD}{s.label:<10}{_RESET}{_BG_HEALTH}"
                f" {dot_col}{st_lbl:<4}{_RESET}{_BG_HEALTH}"
                f" {_GRAY}{s.age_text:>4}{_RESET}{_BG_HEALTH}"
                f"{client_part}{ip_part}{rtt_part}{method_part}{counts_part}{err_part}"
            )
            pad = max(0, width - _visible_len(row))
            lines.append(_clip_ansi(f"{_BG_HEALTH}{row}{' ' * pad}{_RESET}", width))
        return lines

    def _build_footer_bar(self, width: int, footer_row: int) -> str:
        """Single crisp footer bar: live per-channel ping health on left, clickable keys on right."""
        if self._confirm_quit_until > time.monotonic():
            n_tun = self._active_tunnel_count()
            tun_txt = f" & {n_tun} active tunnel{'s' if n_tun != 1 else ''}" if n_tun > 0 else ""
            qk = self._confirm_quit_key or "Ctrl+C"
            msg_full = f" ⚠ Press {qk} again to stop FolderPass{tun_txt}  (Esc cancels) "
            msg_mid = f" ⚠ {qk} again to quit ({n_tun} tunnel{'s' if n_tun != 1 else ''}) " if n_tun > 0 else f" ⚠ Press {qk} again to quit "
            msg_min = f" ⚠ {qk} again to quit "
            msg = msg_full if len(msg_full) <= width else (msg_mid if len(msg_mid) <= width else msg_min)
            clipped = _clip_ansi(msg, width)
            pad = max(0, width - _visible_len(clipped))
            return f"{_BG_QUIT_BAR}{clipped}{' ' * pad}{_RESET}"
        if self._select_mode:
            msg = " SELECT MODE — drag to highlight & Ctrl+Shift+C  │  Press [m] for clicks "
            clipped = _clip_ansi(msg, width)
            pad = max(0, width - _visible_len(clipped))
            return f"{_BG_SELECT_BAR}{clipped}{' ' * pad}{_RESET}"

        vis_count = self._visible_event_count()
        raw_lbl = f" {_YELLOW}RAW{_RESET}{_BG_FOOTER}" if not self._hide_noise else ""
        status_msg, status_tone = self._active_status()
        status_part = ""
        if status_msg:
            tone_col = _GREEN if status_tone == "ok" else (_YELLOW if status_tone == "warn" else _CYAN)
            status_part = f"  {_GRAY}│{_RESET}{_BG_FOOTER} {tone_col}{status_msg}{_RESET}{_BG_FOOTER}"

        # Build right shortcuts first so we know exact space available for the live health strip.
        items: list[tuple[str, str, str]] = []
        if self._health is not None:
            items.append(("toggle_health", "[h]", "Health"))
        items.extend(
            [
                ("toggle_select", "[m]", "Select"),
                ("toggle_filter", "[f]", "Filter"),
                ("toggle_all", "[a]", "Expand"),
                ("undo", "[u]", "Undo"),
                ("clear", "[c]", "Clear"),
            ]
        )
        compact = width < 100
        sep_str = " " if compact else "  "
        joiner = "" if compact else " "

        chosen: list[tuple[str, str, str, str]] = []
        used = 0
        for action, key_lbl, name_lbl in items:
            seg = f"{key_lbl}{joiner}{name_lbl}"
            need = len(seg) + (len(sep_str) if chosen else 0)
            if used + need > max(0, width - (12 if width < 40 else 22)):
                break
            chosen.append((action, key_lbl, name_lbl, seg))
            used += need

        max_left = max(14, width - used - 3)
        left_action = ""
        left_click_len = 0

        if self._scroll_from_bottom > 0:
            base_left = f" {_YELLOW}▲{_RESET}{_BG_FOOTER} {_BOLD}↑{self._scroll_from_bottom}{_RESET}{_BG_FOOTER} {_GRAY}({vis_count}){_RESET}{_BG_FOOTER}"
            left_action = "jump_live"
            left_click_len = _visible_len(base_left)
        elif self._health is not None:
            snaps = self._health_snapshots()
            left_action = "toggle_health"
            if not snaps:
                if vis_count > 0:
                    base_left = f" {_GREEN}●{_RESET}{_BG_FOOTER} {_BOLD}LIVE{_RESET}{_BG_FOOTER} {_GRAY}({vis_count}){_RESET}{_BG_FOOTER}"
                else:
                    base_left = f" {_GRAY}○{_RESET}{_BG_FOOTER} {_GRAY}IDLE{_RESET}{_BG_FOOTER} {_GRAY}({vis_count}){_RESET}{_BG_FOOTER}"
            else:
                count_str = f" {_GRAY}({vis_count}){_RESET}{_BG_FOOTER}"
                avail_for_pills = max(12, max_left - _visible_len(count_str) - _visible_len(raw_lbl) - (18 if status_part else 0))
                pills: list[str] = []
                used_p = 1
                hidden = 0
                for s in snaps:
                    dot_col = _GREEN if s.status == "healthy" else (_RED if s.status == "error" else _YELLOW)
                    age_part = f" {_GRAY}{s.age_text}{_RESET}{_BG_FOOTER}" if s.status != "error" else f" {_RED}ERR{_RESET}{_BG_FOOTER}"
                    pill = f"{dot_col}●{_RESET}{_BG_FOOTER} {_BOLD}{s.label}{_RESET}{_BG_FOOTER}{age_part}"
                    sep_p = f" {_GRAY}·{_RESET}{_BG_FOOTER} " if pills else ""
                    add_len = _visible_len(sep_p) + _visible_len(pill)
                    if pills and used_p + add_len > avail_for_pills:
                        hidden += 1
                        continue
                    pills.append(sep_p + pill)
                    used_p += add_len
                if hidden > 0:
                    pills.append(f" {_GRAY}+{hidden}{_RESET}{_BG_FOOTER}")
                base_left = " " + "".join(pills) + count_str
            left_click_len = _visible_len(base_left)
        else:
            base_left = f" {_GREEN}●{_RESET}{_BG_FOOTER} {_BOLD}LIVE{_RESET}{_BG_FOOTER} {_GRAY}({vis_count}){_RESET}{_BG_FOOTER}"

        left = f"{base_left}{raw_lbl}{status_part}"
        if _visible_len(left) > max_left:
            left = _clip_ansi(left, max_left) + _BG_FOOTER
        left_vis = _visible_len(left)

        if left_action and left_click_len > 0:
            c2_l = min(left_vis, left_click_len)
            if c2_l >= 2:
                self._action_hitmap.append((footer_row, 1, c2_l, left_action))

        gap = max(1, width - left_vis - used - 1)
        out = [f"{_BG_FOOTER}{left}{' ' * gap}"]
        cur_col = left_vis + gap + 1
        for idx, (action, key_lbl, name_lbl, seg) in enumerate(chosen):
            if idx > 0:
                out.append(f"{_BG_FOOTER}{sep_str}")
                cur_col += len(sep_str)
            c1 = cur_col
            c2 = cur_col + len(seg) - 1
            self._action_hitmap.append((footer_row, c1, c2, action))
            out.append(f"{_CYAN}{_BOLD}{key_lbl}{_RESET}{_BG_FOOTER}{joiner}{name_lbl}")
            cur_col += len(seg)

        rem = max(0, width - (cur_col - 1))
        out.append(f"{_BG_FOOTER}{' ' * rem}{_RESET}")
        return _clip_ansi("".join(out), width)

    def _format_event_header(
        self,
        ev: TuiEvent,
        *,
        sticky: bool = False,
        nested_prefix: str = "",
    ) -> tuple[str, int, int, int, int]:
        has_body = ev.expandable
        if has_body:
            arrow = f"{_CYAN}{'▾' if ev.expanded else '▸'}{_RESET}"
        else:
            arrow = f"{_GRAY}·{_RESET}"

        bg = _BG_STICKY if sticky else ev.row_bg
        if nested_prefix:
            idx_part = f"{_GRAY}{ev.index_label}{_RESET}{bg} " if ev.index_label else ""
            prefix = f"{nested_prefix}{bg}{arrow}{bg} {idx_part}{ev.tag_color}{ev.tag}{_RESET}{bg} "
        else:
            eid_str = f"#{ev.event_id}" if ev.event_id > 0 else "  "
            src_part = ""
            if ev.source_label:
                scol = ev.source_color or _GRAY
                src_part = f"{scol}{ev.source_label}{_RESET}{bg} "
            prefix = f"{bg}{_GRAY}{ev.ts} {eid_str:>3}{_RESET}{bg} {arrow}{bg} {ev.tag_color}{ev.tag}{_RESET}{bg} {src_part}"
        prefix_vis = _visible_len(prefix)

        file_c1 = -1
        file_c2 = -1
        copy_c1 = -1
        copy_c2 = -1
        parts = [prefix]
        if ev.file_label:
            file_c1 = prefix_vis + 1
            lbl = f"{_UNDERLINE}{ev.file_label}{_RESET}{bg}" if ev.file_path else ev.file_label
            parts.append(lbl)
            file_c2 = file_c1 + _visible_len(ev.file_label) - 1
            if ev.summary:
                parts.append(" " + ev.summary)
        elif ev.summary:
            parts.append(ev.summary)

        if ev.meta:
            parts.append(f"  {_GRAY}{ev.meta}{_RESET}{bg}")

        if ev.repeat_count > 1:
            parts.append(f"  {_CYAN}×{ev.repeat_count}{_RESET}{bg}")

        if ev.expanded and ev.expandable:
            cur_vis = _visible_len("".join(parts))
            copy_lbl = " copy "
            parts.append(f"  {_BG_CHIP_COPY}{copy_lbl}{_RESET}{bg}")
            copy_c1 = cur_vis + 3
            copy_c2 = copy_c1 + len(copy_lbl) - 1

        if sticky:
            parts.append(f"  {_CYAN}[click to collapse]{_RESET}{bg}")

        return "".join(parts), file_c1, file_c2, copy_c1, copy_c2

    def _build_lines(
        self, width: int
    ) -> list[tuple[str, TuiEvent | None, int, int, int, int, TuiEvent | None]]:
        """Build flattened display rows: `(line, hit_event, file_c1, file_c2, copy_c1, copy_c2, owner)`."""
        rows: list[tuple[str, TuiEvent | None, int, int, int, int, TuiEvent | None]] = []
        for ev in self._events:
            if self._hide_noise and self._is_event_noise(ev):
                continue
            hdr_line, file_c1, file_c2, copy_c1, copy_c2 = self._format_event_header(ev, sticky=False)
            if ev.row_bg:
                pad = max(0, width - _visible_len(hdr_line))
                hdr_line = f"{hdr_line}{ev.row_bg}{' ' * pad}{_RESET}"
            rows.append((hdr_line, ev, file_c1, file_c2, copy_c1, copy_c2, ev))

            if ev.expandable and ev.expanded:
                bcol = ev.border_color or _BORDER
                bar = "┃" if ev.border_color else "│"
                corner = "┗" if ev.border_color else "╰"
                horiz = "━" if ev.border_color else "─"
                parent_bar = f"      {bcol}{bar}{_RESET} "
                for ln in ev.body_lines:
                    rows.append((f"{parent_bar}{ln}", None, -1, -1, -1, -1, ev))
                for child in ev.children:
                    c_hdr, c_fc1, c_fc2, c_cp1, c_cp2 = self._format_event_header(
                        child, sticky=False, nested_prefix=parent_bar + " "
                    )
                    rows.append((c_hdr, child, c_fc1, c_fc2, c_cp1, c_cp2, child))
                    if child.body_lines and child.expanded:
                        cbcol = child.border_color or _BORDER
                        for cln in child.body_lines:
                            rows.append((f"{parent_bar}   {cbcol}│{_RESET} {cln}", None, -1, -1, -1, -1, child))
                        rows.append(
                            (f"{parent_bar}   {cbcol}╰{'─' * min(max(12, width - 16), 60)}{_RESET}", None, -1, -1, -1, -1, child)
                        )
                rows.append((f"      {bcol}{corner}{horiz * min(width - 8, 68)}{_RESET}", None, -1, -1, -1, -1, ev))

        return rows

    def _render_frame(self, width: int, height: int) -> str:
        """Render the complete TUI frame into a string (used by live loop and unit tests)."""
        width = max(16, width)
        height = max(4, height)
        exps = self._exposure_snapshots()

        header_rows = 1
        body_start_row = 2

        self._row_hitmap.clear()
        self._action_hitmap.clear()
        self._jump_pill_hit = None

        drawer_lines: list[str] = []
        avail_after_header = max(1, height - header_rows - 1)
        if self._show_health and self._health is not None and not self._showing_banner() and avail_after_header >= 4:
            est_rows = 1 + max(1, min(5, len(self._health_snapshots())))
            drawer_start_row = body_start_row + max(1, avail_after_header - est_rows)
            drawer_lines = self._build_health_panel(width, drawer_start_row)
            if len(drawer_lines) > avail_after_header - 1:
                drawer_lines = drawer_lines[: max(0, avail_after_header - 1)]

        body_h = max(1, avail_after_header - len(drawer_lines))

        out: list[str] = ["\033[H"]
        out.append(f"{self._build_header_bar(width, exps)}\033[K\r\n")

        if self._showing_banner():
            banner_rows = self._build_banner_lines(width, body_h, body_start_row=body_start_row, exps=exps)
            for i in range(body_h):
                if i < len(banner_rows):
                    safe_line = _clip_ansi(banner_rows[i], width)
                    out.append(f"{safe_line}{_RESET}\033[K\r\n")
                else:
                    out.append("\033[K\r\n")
        else:
            all_rows = self._build_lines(width)
            total = len(all_rows)
            max_scroll = max(0, total - body_h)
            if self._scroll_from_bottom > max_scroll:
                self._scroll_from_bottom = max_scroll

            end_idx = total - self._scroll_from_bottom
            start_idx = max(0, end_idx - body_h)
            visible = list(all_rows[start_idx:end_idx])

            if visible and visible[0][1] is None and visible[0][6] is not None and visible[0][6].expanded:
                owner = visible[0][6]
                sh_line, sh_fc1, sh_fc2, sh_cp1, sh_cp2 = self._format_event_header(owner, sticky=True)
                visible[0] = (sh_line, owner, sh_fc1, sh_fc2, sh_cp1, sh_cp2, owner)

            show_pill = self._scroll_from_bottom > 0 and body_h >= 3
            for i in range(body_h):
                screen_row = i + body_start_row
                if show_pill and i == body_h - 1:
                    pill_txt = "  ↓ Jump to latest  "
                    pad_left = max(0, (width - len(pill_txt)) // 2)
                    self._jump_pill_hit = (screen_row, pad_left + 1, pad_left + len(pill_txt))
                    out.append(f"{' ' * pad_left}{_BG_PILL}{pill_txt}{_RESET}\033[K\r\n")
                    continue
                if i < len(visible):
                    line, ev, fc1, fc2, cp1, cp2, _owner = visible[i]
                    if ev is not None:
                        self._row_hitmap[screen_row] = (ev, fc1, fc2, cp1, cp2)
                    safe_line = _clip_ansi(line, width)
                    out.append(f"{safe_line}{_RESET}\033[K\r\n")
                else:
                    out.append("\033[K\r\n")

        for dline in drawer_lines:
            out.append(f"{dline}{_RESET}\033[K\r\n")

        footer_row = body_start_row + body_h + len(drawer_lines)
        out.append(f"{self._build_footer_bar(width, footer_row)}\033[K")
        return "".join(out)

    def _render(self) -> None:
        size = shutil.get_terminal_size((100, 24))
        with self._lock:
            frame = self._render_frame(size.columns, size.lines)
        sys.stdout.write(frame)
        sys.stdout.flush()

    def _handle_click(self, btn: int, col: int, row: int, is_press: bool) -> None:
        if not is_press:
            return
        with self._lock:
            if btn == 64:
                if self._showing_banner() and self._hub_detail:
                    self._hub_detail_scroll = max(0, self._hub_detail_scroll - 3)
                else:
                    self._scroll_from_bottom += 3
                return
            if btn == 65:
                if self._showing_banner() and self._hub_detail:
                    self._hub_detail_scroll += 3
                else:
                    self._scroll_from_bottom = max(0, self._scroll_from_bottom - 3)
                return
            if btn != 0:
                return
            if self._confirm_quit_until > 0:
                self._confirm_quit_until = 0.0

            for ar, c1, c2, action in self._action_hitmap:
                if row == ar and c1 <= col <= c2:
                    self._trigger_action(action)
                    return

            if self._jump_pill_hit is not None:
                pr, pc1, pc2 = self._jump_pill_hit
                if row == pr and pc1 <= col <= pc2:
                    self._scroll_from_bottom = 0
                    self._set_status("", tone="info", ttl_sec=0.0)
                    return

            hit = self._row_hitmap.get(row)
            if not hit:
                return
            ev, fc1, fc2, cp1, cp2 = hit
            if cp1 > 0 and cp1 <= col <= cp2:
                self._copy_event(ev)
                return
            if ev.file_path and fc1 <= col <= fc2:
                self._set_status(f"Opened {os.path.basename(ev.file_path)}", tone="info")
                _open_file(ev.file_path)
            elif ev.expandable:
                ev.expanded = not ev.expanded
                self._set_status("", tone="info", ttl_sec=0.0)

    def _process_input(self, buf: str) -> str:
        while buf:
            m = _SGR_MOUSE_RE.match(buf)
            if m:
                btn, col, row, kind = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)
                self._handle_click(btn, col, row, is_press=(kind == "M"))
                buf = buf[m.end() :]
                self._dirty.set()
                continue

            if self._edit_key:
                if buf.startswith("\033[D"):
                    with self._lock:
                        self._edit_pos = max(0, self._edit_pos - 1)
                    buf = buf[3:]
                    self._dirty.set()
                    continue
                if buf.startswith("\033[C"):
                    with self._lock:
                        self._edit_pos = min(len(self._edit_buf), self._edit_pos + 1)
                    buf = buf[3:]
                    self._dirty.set()
                    continue
                if buf.startswith("\033[3~"):
                    with self._lock:
                        if self._edit_pos < len(self._edit_buf):
                            self._edit_buf = self._edit_buf[: self._edit_pos] + self._edit_buf[self._edit_pos + 1 :]
                    buf = buf[4:]
                    self._dirty.set()
                    continue
                if buf.startswith("\033[H") or buf.startswith("\033OH"):
                    with self._lock:
                        self._edit_pos = 0
                    buf = buf[3:]
                    self._dirty.set()
                    continue
                if buf.startswith("\033[F") or buf.startswith("\033OF"):
                    with self._lock:
                        self._edit_pos = len(self._edit_buf)
                    buf = buf[3:]
                    self._dirty.set()
                    continue
                if buf.startswith("\033"):
                    if len(buf) == 1:
                        with self._lock:
                            self._cancel_edit()
                        self._dirty.set()
                        return ""
                    if len(buf) < 16 and not any(c in buf[1:] for c in "mM~ABCDHF"):
                        return buf
                    buf = buf[1:]
                    continue
                ch = buf[0]
                buf = buf[1:]
                with self._lock:
                    if ch in ("\r", "\n"):
                        self._commit_edit()
                    elif ch == "\x03":
                        self._cancel_edit()
                    elif ch in ("\x7f", "\x08"):
                        if self._edit_pos > 0:
                            self._edit_buf = self._edit_buf[: self._edit_pos - 1] + self._edit_buf[self._edit_pos :]
                            self._edit_pos -= 1
                    elif ch == "\x15":
                        self._edit_buf = ""
                        self._edit_pos = 0
                    elif ch == "\x01":
                        self._edit_pos = 0
                    elif ch == "\x05":
                        self._edit_pos = len(self._edit_buf)
                    elif ch == "\t":
                        self._edit_reveal = not self._edit_reveal
                    elif ord(ch) >= 32 and ch != "\x7f":
                        self._edit_buf = self._edit_buf[: self._edit_pos] + ch + self._edit_buf[self._edit_pos :]
                        self._edit_pos += 1
                self._dirty.set()
                continue

            if buf.startswith("\033[A"):
                with self._lock:
                    if self._showing_banner() and self._hub_detail == "settings":
                        self._move_settings_cursor(-1)
                    elif self._showing_banner() and self._hub_detail:
                        self._hub_detail_scroll = max(0, self._hub_detail_scroll - 1)
                    else:
                        self._scroll_from_bottom += 1
                buf = buf[3:]
                self._dirty.set()
                continue
            if buf.startswith("\033[B"):
                with self._lock:
                    if self._showing_banner() and self._hub_detail == "settings":
                        self._move_settings_cursor(1)
                    elif self._showing_banner() and self._hub_detail:
                        self._hub_detail_scroll += 1
                    else:
                        self._scroll_from_bottom = max(0, self._scroll_from_bottom - 1)
                buf = buf[3:]
                self._dirty.set()
                continue
            if buf.startswith("\033[5~"):
                with self._lock:
                    if self._showing_banner() and self._hub_detail == "settings":
                        self._move_settings_cursor(-6)
                    elif self._showing_banner() and self._hub_detail:
                        self._hub_detail_scroll = max(0, self._hub_detail_scroll - 10)
                    else:
                        self._scroll_from_bottom += 10
                buf = buf[4:]
                self._dirty.set()
                continue
            if buf.startswith("\033[6~"):
                with self._lock:
                    if self._showing_banner() and self._hub_detail == "settings":
                        self._move_settings_cursor(6)
                    elif self._showing_banner() and self._hub_detail:
                        self._hub_detail_scroll += 10
                    else:
                        self._scroll_from_bottom = max(0, self._scroll_from_bottom - 10)
                buf = buf[4:]
                self._dirty.set()
                continue
            if buf.startswith("\033"):
                if len(buf) == 1:
                    with self._lock:
                        if self._confirm_quit_until > time.monotonic():
                            self._confirm_quit_until = 0.0
                            self._set_status("Exit cancelled", tone="info", ttl_sec=1.5)
                            self._dirty.set()
                            return ""
                        if self._hub_detail:
                            self._cancel_edit()
                            self._hub_detail = ""
                            self._hub_detail_scroll = 0
                            self._dirty.set()
                            return ""
                        if self._show_health or self._show_banner:
                            self._show_health = False
                            self._show_banner = False
                            self._dirty.set()
                            return ""
                if len(buf) < 16 and not any(c in buf[1:] for c in "mM~ABCD"):
                    return buf
                buf = buf[1:]
                continue

            ch = buf[0]
            buf = buf[1:]
            if ch in ("\r", "\n", " ") and self._showing_banner() and self._hub_detail == "settings":
                with self._lock:
                    self._activate_selected_setting()
                self._dirty.set()
                continue

            if ch in ("\x03", "\x04", "\x11"):
                qk = {"\x03": "Ctrl+C", "\x04": "Ctrl+D", "\x11": "Ctrl+Q"}[ch]
                now_m = time.monotonic()
                with self._lock:
                    if self._confirm_quit_until > now_m:
                        self._confirm_quit_until = 0.0
                        self._stop.set()
                        return ""
                    self._confirm_undo = False
                    self._confirm_quit_key = qk
                    self._confirm_quit_until = now_m + _QUIT_CONFIRM_SEC
                self._dirty.set()
                continue

            key_map = {
                "y": "copy_url",
                "Y": "copy_url",
                "p": "copy_pin",
                "P": "copy_pin",
                "b": "toggle_banner",
                "B": "toggle_banner",
                "s": "toggle_banner",
                "S": "toggle_banner",
                "g": "open_hub_settings",
                "G": "open_hub_settings",
                ",": "open_hub_settings",
                "h": "toggle_health",
                "H": "toggle_health",
                "m": "toggle_select",
                "M": "toggle_select",
                "a": "toggle_all",
                "A": "toggle_all",
                "c": "clear",
                "C": "clear",
                "f": "toggle_filter",
                "F": "toggle_filter",
                "u": "undo",
                "U": "undo",
            }
            if self._exposure is not None:
                key_map.update(
                    {
                        "n": "expose_enable:ngrok",
                        "N": "expose_enable:ngrok",
                        "e": "expose_enable:cloudflare",
                        "E": "expose_enable:cloudflare",
                        "k": "expose_copy_key:cloudflare",
                        "K": "expose_copy_key:cloudflare",
                        "r": "expose_rotate:cloudflare",
                        "R": "expose_rotate:cloudflare",
                        "x": "expose_revoke:cloudflare",
                        "X": "expose_revoke:cloudflare",
                        "l": "expose_enable:local",
                        "L": "expose_enable:local",
                    }
                )
            action = key_map.get(ch)
            if action:
                with self._lock:
                    self._confirm_quit_until = 0.0
                    self._trigger_action(action)
                self._dirty.set()
            else:
                with self._lock:
                    changed = False
                    if self._confirm_quit_until > 0:
                        self._confirm_quit_until = 0.0
                        self._set_status("Exit cancelled", tone="info", ttl_sec=1.5)
                        changed = True
                    if self._confirm_undo:
                        self._confirm_undo = False
                        self._set_status("Undo cancelled", tone="info", ttl_sec=2.0)
                        changed = True
                    if changed:
                        self._dirty.set()
        return buf

    def run(self) -> None:
        fd = sys.stdin.fileno()
        old_settings = termios.tcgetattr(fd)
        buf = ""
        last_size = shutil.get_terminal_size((100, 24))
        last_mouse_on = True
        last_health_tick = time.monotonic()
        last_health_sig = self._health_signature()
        prev_winch = None

        def _on_winch(_signum: int, _frame: Any) -> None:
            self._dirty.set()

        try:
            prev_winch = signal.signal(signal.SIGWINCH, _on_winch)
        except Exception:
            prev_winch = None

        try:
            tty.setraw(fd)
            sys.stdout.write(_ALT_ON + _CURSOR_HIDE + _MOUSE_ON + _CLEAR_HOME)
            sys.stdout.flush()
            self._render()

            while not self._stop.is_set():
                cur_size = shutil.get_terminal_size((100, 24))
                if cur_size != last_size:
                    last_size = cur_size
                    self._dirty.set()
                try:
                    rlist, _, _ = select.select([fd], [], [], 0.08)
                except InterruptedError:
                    continue
                if rlist:
                    data = os.read(fd, 1024).decode("utf-8", errors="ignore")
                    if data:
                        buf = self._process_input(buf + data)

                with self._lock:
                    want_mouse = not self._select_mode
                    now_m = time.monotonic()
                    if self._status_msg and self._status_expires_at > 0 and now_m >= self._status_expires_at:
                        self._status_msg = ""
                        self._status_expires_at = 0.0
                        self._dirty.set()
                    if self._confirm_quit_until > 0 and now_m >= self._confirm_quit_until:
                        self._confirm_quit_until = 0.0
                        self._dirty.set()
                    if self._health is not None and (now_m - last_health_tick) >= 1.0:
                        last_health_tick = now_m
                        cur_sig = self._health_signature()
                        if cur_sig != last_health_sig:
                            last_health_sig = cur_sig
                            self._dirty.set()

                if want_mouse != last_mouse_on:
                    sys.stdout.write(_MOUSE_ON if want_mouse else _MOUSE_OFF)
                    sys.stdout.flush()
                    last_mouse_on = want_mouse

                if self._dirty.is_set():
                    self._dirty.clear()
                    self._render()
        finally:
            if prev_winch is not None:
                try:
                    signal.signal(signal.SIGWINCH, prev_winch)
                except Exception:
                    pass
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
            sys.stdout.write(_MOUSE_OFF + _CURSOR_SHOW + _ALT_OFF)
            sys.stdout.flush()
