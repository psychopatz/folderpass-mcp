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
        undo_callback: Any | None = None,
        version: str = "",
        safe_mode: bool = True,
        allow_sudo: bool = False,
        redact_secrets: bool = True,
        enable_snapshots: bool = True,
        clipboard_callback: Callable[[str], tuple[bool, str]] | None = None,
        exposure_manager: Any | None = None,
        health_tracker: Any | None = None,
    ) -> None:
        self._public_url = str(public_url or "").rstrip("/")
        self._mcp_url = f"{self._public_url}/mcp" if self._public_url else "/mcp"
        self._pin_hint = str(pin_hint or "")
        self._workspaces = list(workspaces or [])
        self._undo_callback = undo_callback
        self._version = str(version or "")
        self._safe_mode = bool(safe_mode)
        self._allow_sudo = bool(allow_sudo)
        self._redact_secrets = bool(redact_secrets)
        self._enable_snapshots = bool(enable_snapshots)
        self._copy_fn = clipboard_callback or _copy_to_clipboard
        self._exposure = exposure_manager
        self._health = health_tracker

        self._lock = threading.RLock()
        self._events: deque[TuiEvent] = deque(maxlen=300)
        self._scroll_from_bottom = 0
        self._hide_noise = True
        self._show_health = False
        self._show_setup = False
        self._confirm_undo = False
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
                    target.repeat_count += 1
                    self._dirty.set()
                    return
            self._events.append(ev)
        self._dirty.set()

    def stop(self) -> None:
        self._stop.set()
        self._dirty.set()

    def _showing_banner(self) -> bool:
        return self._visible_event_count() == 0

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
                    self._show_setup = False
        elif action == "toggle_setup":
            self._confirm_undo = False
            if self._exposure is None:
                self._set_status("Endpoints setup unavailable", tone="info", ttl_sec=2.0)
            else:
                self._show_setup = not self._show_setup
                if self._show_setup:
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

    def _build_header_bar(self, width: int, exps: list[Any] | None = None) -> str:
        """Row 1: Clean brand + mode badge + masked PIN + quick-start pills for OFF exposures (zero cramped URLs)."""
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

        pin_lbl = f" PIN: {mask_pin(self._pin_hint)} "
        pin_len = len(pin_lbl)

        off_chips: list[tuple[str, str]] = [
            (f" +{e.label} ", f"expose_enable:{e.provider}")
            for e in (exps or [])
            if e.state == "off"
        ]
        off_extra = sum(1 + len(lbl) for lbl, _act in off_chips)
        right_vis = pin_len + off_extra + 1

        if _visible_len(brand_full) + right_vis + 2 <= width:
            brand = brand_full
        elif _visible_len(brand_mid) + right_vis + 2 <= width:
            brand = brand_mid
        else:
            brand = brand_short
        brand_vis = _visible_len(brand)

        # Fit as many off_chips as comfortably remain on narrow terminals.
        fitted_off: list[tuple[str, str]] = []
        used_right = pin_len + 1
        for chip_lbl, chip_act in off_chips:
            if brand_vis + used_right + 1 + len(chip_lbl) + 1 <= width:
                fitted_off.append((chip_lbl, chip_act))
                used_right += 1 + len(chip_lbl)

        gap = max(1, width - brand_vis - used_right)
        out = [f"{_BG_HEADER}{brand}{' ' * gap}"]
        cur_col = brand_vis + gap + 1

        # Clickable masked PIN pill
        c1_p = cur_col
        c2_p = cur_col + pin_len - 1
        if c2_p <= width:
            self._action_hitmap.append((1, c1_p, c2_p, "copy_pin"))
        out.append(f"{_BG_CHIP}{pin_lbl}{_RESET}{_BG_HEADER}")
        cur_col += pin_len

        for chip_lbl, chip_act in fitted_off:
            out.append(" ")
            cur_col += 1
            c1_c = cur_col
            c2_c = cur_col + len(chip_lbl) - 1
            if c2_c <= width:
                self._action_hitmap.append((1, c1_c, c2_c, chip_act))
            out.append(f"{_BG_CHIP_CF_OFF}{chip_lbl}{_RESET}{_BG_HEADER}")
            cur_col += len(chip_lbl)

        rem = max(0, width - (cur_col - 1))
        out.append(f"{_BG_HEADER}{' ' * rem}{_RESET}")
        return _clip_ansi("".join(out), width)

    def _build_external_bar(self, width: int, row_num: int = 2) -> str:
        """Dedicated row for an externally supplied `--public-url` when managed ngrok is not active."""
        lbl = "ngrok" if "ngrok" in self._public_url.lower() else "Tunnel"
        prefix = f" {_GREEN}●{_RESET}{_BG_EXP_BAR} {_CYAN}{_BOLD}{lbl:<10}{_RESET}{_BG_EXP_BAR}"
        prefix_vis = _visible_len(prefix)
        max_url = max(14, width - prefix_vis - 4)
        url_disp = self._mcp_url
        if len(url_disp) > max_url and url_disp.startswith("https://"):
            url_disp = url_disp[len("https://") :]
        if len(url_disp) > max_url:
            url_disp = url_disp[: max_url - 1] + "…"
        url_lbl = f" {url_disp} "
        gap = max(1, width - prefix_vis - len(url_lbl) - 1)
        c1 = prefix_vis + gap + 1
        c2 = c1 + len(url_lbl) - 1
        if c2 <= width:
            self._action_hitmap.append((row_num, c1, c2, "copy_url"))
        rem = max(0, width - c2)
        return _clip_ansi(
            f"{_BG_EXP_BAR}{prefix}{' ' * gap}{_BG_CHIP_URL}{url_lbl}{_RESET}{_BG_EXP_BAR}{' ' * rem}{_RESET}",
            width,
        )

    def _build_exposure_bar(self, width: int, exp: Any, row_num: int = 2) -> str:
        """Dedicated full-width endpoint row: Label + full URL (+ Key) + ★ Autorun + [↻] + [✕]."""
        lbl = exp.label or "Tunnel"
        prov = exp.provider
        if exp.state == "starting":
            left = f" {_YELLOW}◐{_RESET}{_BG_EXP_BAR} {_CYAN}{_BOLD}{lbl:<10}{_RESET}{_BG_EXP_BAR} Starting…"
            cancel_lbl = " ✕ Cancel "
            left_vis = _visible_len(left)
            gap = max(1, width - left_vis - len(cancel_lbl) - 1)
            c1 = left_vis + gap + 1
            c2 = c1 + len(cancel_lbl) - 1
            if c2 <= width:
                self._action_hitmap.append((row_num, c1, c2, f"expose_revoke:{prov}"))
            rem = max(0, width - c2)
            return _clip_ansi(
                f"{_BG_EXP_BAR}{left}{' ' * gap}{_BG_CHIP_DANGER}{cancel_lbl}{_RESET}{_BG_EXP_BAR}{' ' * rem}{_RESET}",
                width,
            )

        if exp.state == "error":
            retry_lbl = " ↻ Retry "
            close_lbl = " ✕ "
            right_len = len(retry_lbl) + 1 + len(close_lbl) + 1
            max_err = max(10, width - right_len - 16)
            err_txt = exp.error or "Failed"
            if len(err_txt) > max_err:
                err_txt = err_txt[: max_err - 1] + "…"
            left = f" {_RED}✕{_RESET}{_BG_EXP_BAR} {_BOLD}{lbl:<10}{_RESET}{_BG_EXP_BAR} {_YELLOW}{err_txt}{_RESET}{_BG_EXP_BAR}"
            left_vis = _visible_len(left)
            gap = max(1, width - left_vis - right_len)
            cur = left_vis + gap + 1
            c1_r, c2_r = cur, cur + len(retry_lbl) - 1
            if c2_r <= width:
                self._action_hitmap.append((row_num, c1_r, c2_r, f"expose_enable:{prov}"))
            cur = c2_r + 2
            c1_x, c2_x = cur, cur + len(close_lbl) - 1
            if c2_x <= width:
                self._action_hitmap.append((row_num, c1_x, c2_x, f"expose_revoke:{prov}"))
            rem = max(0, width - c2_x)
            return _clip_ansi(
                f"{_BG_EXP_BAR}{left}{' ' * gap}"
                f"{_BG_CHIP}{retry_lbl}{_RESET}{_BG_EXP_BAR} "
                f"{_BG_CHIP_DANGER}{close_lbl}{_RESET}{_BG_EXP_BAR}{' ' * rem}{_RESET}",
                width,
            )

        # Active state: clean dedicated row with aligned label + full URL + right-side controls
        prefix = f" {_GREEN}●{_RESET}{_BG_EXP_BAR} {_CYAN}{_BOLD}{lbl:<10}{_RESET}{_BG_EXP_BAR}"
        prefix_vis = _visible_len(prefix)
        auth_mode = getattr(exp, "auth_mode", "header")
        has_key_chip = auth_mode == "header"
        has_rotate = bool(getattr(exp, "supports_rotate", True))
        is_auto = bool(getattr(exp, "autorun", False))

        key_lbl = " Key: •••••••• "
        auto_lbl = " ★ " if is_auto else " ☆ "
        auto_bg = _BG_CHIP_AUTO_ON if is_auto else _BG_CHIP_AUTO_OFF
        rot_lbl = " ↻ "
        rev_lbl = " ✕ "

        tail_chips: list[tuple[str, str, str]] = []
        if has_key_chip:
            tail_chips.append((key_lbl, _BG_CHIP, f"expose_copy_key:{prov}"))
        tail_chips.append((auto_lbl, auto_bg, f"expose_autorun:{prov}"))
        if has_rotate:
            tail_chips.append((rot_lbl, _BG_CHIP, f"expose_rotate:{prov}"))
        tail_chips.append((rev_lbl, _BG_CHIP_DANGER, f"expose_revoke:{prov}"))

        controls_len = sum(len(c[0]) for c in tail_chips) + len(tail_chips)  # 1 space between each + trailing 1
        max_url = max(14, width - prefix_vis - controls_len - 4)
        url_disp = getattr(exp, "display_url", "") or exp.mcp_url
        if len(url_disp) > max_url and url_disp.startswith("https://"):
            url_disp = url_disp[len("https://") :]
        if len(url_disp) > max_url:
            url_disp = url_disp[: max_url - 1] + "…"
        url_lbl = f" {url_disp} "
        url_bg = _BG_CHIP_URL if auth_mode == "oauth" else _BG_CHIP_CF_ON

        right_vis = len(url_lbl) + controls_len
        gap = max(1, width - prefix_vis - right_vis)

        out = [f"{_BG_EXP_BAR}{prefix}{' ' * gap}"]
        cur = prefix_vis + gap + 1

        chips: list[tuple[str, str, str]] = [(url_lbl, url_bg, f"expose_copy_url:{prov}"), *tail_chips]
        for idx, (chip_lbl, bg_style, act) in enumerate(chips):
            c1 = cur
            c2 = cur + len(chip_lbl) - 1
            if c2 <= width:
                self._action_hitmap.append((row_num, c1, c2, act))
            out.append(f"{bg_style}{chip_lbl}{_RESET}{_BG_EXP_BAR}")
            cur = c2 + 1
            if idx < len(chips) - 1:
                out.append(" ")
                cur += 1

        rem = max(0, width - (cur - 1))
        out.append(f"{' ' * rem}{_RESET}")
        return _clip_ansi("".join(out), width)

    def _build_banner_lines(
        self,
        width: int,
        body_h: int,
        *,
        body_start_row: int = 2,
        exps: list[Any] | None = None,
    ) -> list[str]:
        """Minimal empty-state welcome card with Swiss-Army-Knife endpoints & autorun stars."""
        box_w = min(max(48, width - 6), 68)
        inner_w = box_w - 2
        pad_left = max(0, (width - box_w) // 2)
        indent = " " * pad_left

        def _row(content: str) -> str:
            clipped = _clip_ansi(content, max(1, inner_w - 2))
            vis = _visible_len(clipped)
            fill = max(0, inner_w - vis)
            return f"{indent}{_CYAN}│{_RESET}{_BG_BANNER}{clipped}{_BG_BANNER}{' ' * fill}{_RESET}{_CYAN}│{_RESET}"

        top = f"{indent}{_CYAN}╭{'─' * inner_w}╮{_RESET}"
        sep = f"{indent}{_BORDER}├{'─' * inner_w}┤{_RESET}"
        bot = f"{indent}{_CYAN}╰{'─' * inner_w}╯{_RESET}"

        mode_txt = (
            f"{_GREEN}SAFE{_RESET}{_BG_BANNER}"
            if self._safe_mode
            else f"{_YELLOW}FULL{_RESET}{_BG_BANNER}"
        )
        sudo_txt = (
            f"{_RED}ON{_RESET}{_BG_BANNER}"
            if self._allow_sudo
            else f"{_GRAY}OFF{_RESET}{_BG_BANNER}"
        )
        ws_list = ", ".join(self._workspaces[:5])
        if len(self._workspaces) > 5:
            ws_list += f" +{len(self._workspaces) - 5}"

        expose_hits: list[tuple[int, int, int, str]] = []  # (card_row_idx, vis_off, length, action)

        def _make_expose_row(exp_item: Any, card_row_idx: int, is_first: bool) -> str:
            prov = exp_item.provider
            auth_mode = getattr(exp_item, "auth_mode", "header")
            has_key = auth_mode == "header"
            has_rot = bool(getattr(exp_item, "supports_rotate", True))
            is_auto = bool(getattr(exp_item, "autorun", False))
            prefix = f"  {_GRAY}Endpoints{_RESET}{_BG_BANNER} " if is_first else "            "
            parts = [prefix]
            vis_off = _visible_len(prefix)

            def _add_chip(text: str, bg: str, act: str) -> None:
                nonlocal vis_off
                if vis_off + len(text) <= inner_w - 1:
                    expose_hits.append((card_row_idx, vis_off, len(text), act))
                    parts.append(f"{bg}{text}{_RESET}{_BG_BANNER}")
                    vis_off += len(text)

            # Autorun star toggle first on each endpoint row
            _add_chip(" ★ " if is_auto else " ☆ ", _BG_CHIP_AUTO_ON if is_auto else _BG_CHIP_AUTO_OFF, f"expose_autorun:{prov}")
            parts.append(" ")
            vis_off += 1

            if exp_item.state == "off":
                st = f"{_GRAY}{exp_item.label:<10} OFF{_RESET}{_BG_BANNER}  "
                parts.append(st)
                vis_off += _visible_len(st)
                _add_chip(" Enable & Copy ", _BG_CHIP_CF_OFF, f"expose_enable:{prov}")
            elif exp_item.state == "starting":
                st = f"{_YELLOW}{exp_item.label:<10} …  {_RESET}{_BG_BANNER}  "
                parts.append(st)
                vis_off += _visible_len(st)
                _add_chip(" Cancel ", _BG_CHIP_DANGER, f"expose_revoke:{prov}")
            elif exp_item.state == "active":
                st = f"{_GREEN}{exp_item.label:<10} ON {_RESET}{_BG_BANNER}  "
                parts.append(st)
                vis_off += _visible_len(st)
                url_bg = _BG_CHIP_URL if auth_mode == "oauth" else _BG_CHIP_CF_ON
                _add_chip(" Copy URL ", url_bg, f"expose_copy_url:{prov}")
                if has_key:
                    parts.append(" ")
                    vis_off += 1
                    _add_chip(" Key ", _BG_CHIP, f"expose_copy_key:{prov}")
                if has_rot:
                    parts.append(" ")
                    vis_off += 1
                    _add_chip(" ↻ ", _BG_CHIP, f"expose_rotate:{prov}")
                parts.append(" ")
                vis_off += 1
                _add_chip(" ✕ ", _BG_CHIP_DANGER, f"expose_revoke:{prov}")
            else:
                st = f"{_RED}{exp_item.label:<10} ERR{_RESET}{_BG_BANNER}  "
                parts.append(st)
                vis_off += _visible_len(st)
                _add_chip(" Retry ", _BG_CHIP, f"expose_enable:{prov}")
                parts.append(" ")
                vis_off += 1
                _add_chip(" ✕ ", _BG_CHIP_DANGER, f"expose_revoke:{prov}")

            return _row("".join(parts))

        card = [
            top,
            _row(f"  {_CYAN}{_BOLD}F O L D E R P A S S   M C P{_RESET}{_BG_BANNER}"),
            sep,
            _row(f"  {_GRAY}Mode{_RESET}{_BG_BANNER}      {mode_txt}  {_GRAY}•{_RESET}{_BG_BANNER}  {_GRAY}Sudo{_RESET}{_BG_BANNER} {sudo_txt}"),
            _row(f"  {_GRAY}Mounts{_RESET}{_BG_BANNER}    {_WHITE}{len(self._workspaces)}{_RESET}{_BG_BANNER} {_GRAY}({ws_list or 'none'}){_RESET}{_BG_BANNER}"),
        ]
        for idx_e, exp_item in enumerate(exps or []):
            card_row_idx = len(card)
            card.append(_make_expose_row(exp_item, card_row_idx, is_first=(idx_e == 0)))
        card.extend(
            [
                sep,
                _row(f"  {_GREEN}●{_RESET}{_BG_BANNER} Waiting for MCP calls…  {_GRAY}(★ = startup autorun, [s] Setup){_RESET}{_BG_BANNER}"),
                bot,
            ]
        )

        top_pad = max(0, (body_h - len(card)) // 3) if body_h > len(card) else 0
        for card_row_idx, vis_off, seg_len, act in expose_hits:
            screen_row = body_start_row + top_pad + card_row_idx
            if screen_row < body_start_row + body_h:
                c1 = pad_left + 2 + vis_off
                c2 = c1 + seg_len - 1
                if c2 <= width:
                    self._action_hitmap.append((screen_row, c1, c2, act))

        if top_pad > 0:
            return [""] * top_pad + card
        return card

    def _build_setup_panel(self, width: int, start_row: int, exps: list[Any]) -> list[str]:
        """Swiss-Army-Knife Endpoints & Startup Autorun drawer anchored above the footer."""
        close_lbl = " [s] Close "
        hdr_left = f" {_CYAN}{_BOLD}Endpoints & Startup Autorun{_RESET}{_BG_HEALTH}  {_GRAY}(saved to settings.json){_RESET}{_BG_HEALTH}"
        hdr_left_vis = _visible_len(hdr_left)
        gap = max(1, width - hdr_left_vis - len(close_lbl) - 1)
        c1 = hdr_left_vis + gap + 1
        c2 = c1 + len(close_lbl) - 1
        if c2 <= width:
            self._action_hitmap.append((start_row, c1, c2, "toggle_setup"))
        hdr_rem = max(0, width - c2)
        lines = [
            _clip_ansi(
                f"{_BG_HEALTH}{hdr_left}{' ' * gap}{_BG_CHIP}{close_lbl}{_RESET}{_BG_HEALTH}{' ' * hdr_rem}{_RESET}",
                width,
            )
        ]

        for idx, exp in enumerate(exps):
            row_num = start_row + 1 + idx
            prov = exp.provider
            auth_mode = getattr(exp, "auth_mode", "header")
            has_key = auth_mode == "header"
            has_rot = bool(getattr(exp, "supports_rotate", True))
            is_auto = bool(getattr(exp, "autorun", False))

            if exp.state == "active":
                dot_c, st_c, st_txt = _GREEN, _GREEN, "ON "
            elif exp.state == "starting":
                dot_c, st_c, st_txt = _YELLOW, _YELLOW, "…  "
            elif exp.state == "error":
                dot_c, st_c, st_txt = _RED, _RED, "ERR"
            else:
                dot_c, st_c, st_txt = _GRAY, _GRAY, "OFF"

            left = f"  {dot_c}{'●' if exp.state != 'off' else '○'}{_RESET}{_BG_HEALTH} {_BOLD}{exp.label:<10}{_RESET}{_BG_HEALTH} {st_c}{st_txt}{_RESET}{_BG_HEALTH}"
            left_vis = _visible_len(left)

            auto_lbl = " ★ Auto: ON  " if is_auto else " ☆ Auto: OFF "
            auto_bg = _BG_CHIP_AUTO_ON if is_auto else _BG_CHIP_AUTO_OFF
            chips: list[tuple[str, str, str]] = [(auto_lbl, auto_bg, f"expose_autorun:{prov}")]
            if exp.state == "active":
                url_bg = _BG_CHIP_URL if auth_mode == "oauth" else _BG_CHIP_CF_ON
                chips.append((" Copy URL ", url_bg, f"expose_copy_url:{prov}"))
                if has_key:
                    chips.append((" Key ", _BG_CHIP, f"expose_copy_key:{prov}"))
                if has_rot:
                    chips.append((" ↻ ", _BG_CHIP, f"expose_rotate:{prov}"))
                chips.append((" Stop ", _BG_CHIP_DANGER, f"expose_revoke:{prov}"))
            elif exp.state == "starting":
                chips.append((" Cancel ", _BG_CHIP_DANGER, f"expose_revoke:{prov}"))
            else:
                chips.append((" Start ", _BG_CHIP_CF_OFF, f"expose_enable:{prov}"))

            out = [f"{_BG_HEALTH}{left}  "]
            cur = left_vis + 3
            for c_idx, (c_lbl, c_bg, c_act) in enumerate(chips):
                c1_ch = cur
                c2_ch = cur + len(c_lbl) - 1
                if c2_ch <= width:
                    self._action_hitmap.append((row_num, c1_ch, c2_ch, c_act))
                out.append(f"{c_bg}{c_lbl}{_RESET}{_BG_HEALTH}")
                cur = c2_ch + 1
                if c_idx < len(chips) - 1:
                    out.append(" ")
                    cur += 1

            rem = max(0, width - (cur - 1))
            out.append(f"{' ' * rem}{_RESET}")
            lines.append(_clip_ansi("".join(out), width))

        return lines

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
        if self._exposure is not None:
            items.append(("toggle_setup", "[s]", "Setup"))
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
            if used + need > max(0, width - 22):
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
        width = max(50, width)
        height = max(10, height)
        exps = self._exposure_snapshots()
        active_bars = [e for e in exps if e.state in ("starting", "active", "error")]
        has_ngrok_bar = any(e.provider == "ngrok" for e in active_bars)
        show_external_bar = bool(self._public_url) and not has_ngrok_bar

        header_rows = 1 + (1 if show_external_bar else 0) + len(active_bars)
        body_start_row = header_rows + 1

        self._row_hitmap.clear()
        self._action_hitmap.clear()
        self._jump_pill_hit = None

        drawer_lines: list[str] = []
        avail_after_header = max(1, height - header_rows - 1)
        if self._show_setup and self._exposure is not None and avail_after_header >= 4:
            est_rows = 1 + max(1, len(exps))
            drawer_start_row = body_start_row + max(1, avail_after_header - est_rows)
            drawer_lines = self._build_setup_panel(width, drawer_start_row, exps)
            if len(drawer_lines) > avail_after_header - 1:
                drawer_lines = drawer_lines[: max(0, avail_after_header - 1)]
        elif self._show_health and self._health is not None and avail_after_header >= 4:
            est_rows = 1 + max(1, min(5, len(self._health_snapshots())))
            drawer_start_row = body_start_row + max(1, avail_after_header - est_rows)
            drawer_lines = self._build_health_panel(width, drawer_start_row)
            if len(drawer_lines) > avail_after_header - 1:
                drawer_lines = drawer_lines[: max(0, avail_after_header - 1)]

        body_h = max(1, avail_after_header - len(drawer_lines))

        out: list[str] = ["\033[H"]
        out.append(f"{self._build_header_bar(width, exps)}\033[K\r\n")
        next_row = 2
        if show_external_bar:
            out.append(f"{self._build_external_bar(width, row_num=next_row)}\033[K\r\n")
            next_row += 1
        for exp_bar in active_bars:
            out.append(f"{self._build_exposure_bar(width, exp_bar, row_num=next_row)}\033[K\r\n")
            next_row += 1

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
                self._scroll_from_bottom += 3
                return
            if btn == 65:
                self._scroll_from_bottom = max(0, self._scroll_from_bottom - 3)
                return
            if btn != 0:
                return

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

            if buf.startswith("\033[A"):
                with self._lock:
                    self._scroll_from_bottom += 1
                buf = buf[3:]
                self._dirty.set()
                continue
            if buf.startswith("\033[B"):
                with self._lock:
                    self._scroll_from_bottom = max(0, self._scroll_from_bottom - 1)
                buf = buf[3:]
                self._dirty.set()
                continue
            if buf.startswith("\033[5~"):
                with self._lock:
                    self._scroll_from_bottom += 10
                buf = buf[4:]
                self._dirty.set()
                continue
            if buf.startswith("\033[6~"):
                with self._lock:
                    self._scroll_from_bottom = max(0, self._scroll_from_bottom - 10)
                buf = buf[4:]
                self._dirty.set()
                continue
            if buf.startswith("\033"):
                if len(buf) == 1:
                    with self._lock:
                        if self._show_health or self._show_setup:
                            self._show_health = False
                            self._show_setup = False
                            self._dirty.set()
                            return ""
                if len(buf) < 16 and not any(c in buf[1:] for c in "mM~ABCD"):
                    return buf
                buf = buf[1:]
                continue

            ch = buf[0]
            buf = buf[1:]
            if ch in ("\x03", "\x11"):
                self._stop.set()
                return ""

            key_map = {
                "y": "copy_url",
                "Y": "copy_url",
                "p": "copy_pin",
                "P": "copy_pin",
                "h": "toggle_health",
                "H": "toggle_health",
                "s": "toggle_setup",
                "S": "toggle_setup",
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
                    self._trigger_action(action)
                self._dirty.set()
            else:
                with self._lock:
                    if self._confirm_undo:
                        self._confirm_undo = False
                        self._set_status("Undo cancelled", tone="info", ttl_sec=2.0)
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
