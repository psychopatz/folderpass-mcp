"""Zero-dependency, mouse-clickable terminal UI (TUI) for FolderPass MCP.

Purely visual display layer — never touches MCP payloads or LLM tool results.
Supports:
  - Click ▸ / ▾ (or card header) to collapse/expand full diffs & command output
  - Click any file path to open it with the system default opener (xdg-open)
  - Mouse wheel / arrow keys to scroll, 'a' toggle all, 'c' clear, 'q' quit
"""

from __future__ import annotations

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
import tty
from typing import Any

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
_GRAY = "\033[38;5;244m"
_BORDER = "\033[38;5;240m"
_CYAN = "\033[38;5;81m"
_BG_BAR = "\033[48;5;236m\033[38;5;252m"
_BG_STICKY = "\033[48;2;36;40;56m"
_BG_PILL = "\033[48;2;45;95;165m\033[38;5;231m\033[1m"

_SGR_MOUSE_RE = re.compile(r"\033\[<(\d+);(\d+);(\d+)([mM])")
_ANSI_RE = re.compile(r"\033\[[0-9;]*m|\033\]8;;[^\033]*\033\\")
_ANSI_TOK_RE = re.compile(r"(\033\[[0-9;]*m|\033\]8;;[^\033]*\033\\|[^\033]+|\033)")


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


class FolderPassTUI:
    """Alternate-screen, mouse-interactive live feed for FolderPass MCP."""

    def __init__(
        self,
        *,
        public_url: str,
        pin_hint: str,
        workspaces: list[str],
        undo_callback: Any | None = None,
    ) -> None:
        self._public_url = public_url
        self._pin_hint = pin_hint
        self._workspaces = workspaces
        self._undo_callback = undo_callback
        self._lock = threading.Lock()
        self._events: deque[TuiEvent] = deque(maxlen=300)
        self._scroll_from_bottom = 0
        self._hide_noise = False
        self._confirm_undo = False
        self._dirty = threading.Event()
        self._stop = threading.Event()
        # Maps 1-based screen row -> (TuiEvent, file_col_start, file_col_end)
        self._row_hitmap: dict[int, tuple[TuiEvent, int, int]] = {}
        # Optional clickable bottom-center jump-to-latest pill: (row, col1, col2)
        self._jump_pill_hit: tuple[int, int, int] | None = None
        self._status_msg = ""

    def push_event(self, ev: TuiEvent) -> None:
        with self._lock:
            self._events.append(ev)
        self._dirty.set()

    def stop(self) -> None:
        self._stop.set()
        self._dirty.set()

    def _format_event_header(self, ev: TuiEvent, *, sticky: bool = False) -> tuple[str, int, int]:
        has_body = bool(ev.body_lines)
        if has_body:
            arrow = f"{_CYAN}{'▾' if ev.expanded else '▸'}{_RESET}"
        else:
            arrow = f"{_GRAY}·{_RESET}"

        bg = _BG_STICKY if sticky else ev.row_bg
        eid_str = f"#{ev.event_id}" if ev.event_id > 0 else "  "
        prefix = f"{bg}{_GRAY}{ev.ts} {eid_str:>3}{_RESET}{bg} {arrow}{bg} {ev.tag_color}{ev.tag}{_RESET}{bg} "
        prefix_vis = _visible_len(prefix)

        file_c1 = -1
        file_c2 = -1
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
        if sticky:
            parts.append(f"  {_CYAN}[click to collapse]{_RESET}{bg}")

        return "".join(parts), file_c1, file_c2

    def _build_lines(self, width: int) -> list[tuple[str, TuiEvent | None, int, int, TuiEvent | None]]:
        """Build flattened display rows: (rendered_line, hit_event, file_c1, file_c2, owner_event)."""
        rows: list[tuple[str, TuiEvent | None, int, int, TuiEvent | None]] = []
        for ev in self._events:
            if self._hide_noise and ev.tag.strip() in ("Probe", "Close", "Event"):
                continue
            has_body = bool(ev.body_lines)
            hdr_line, file_c1, file_c2 = self._format_event_header(ev, sticky=False)
            if ev.row_bg:
                pad = max(0, width - _visible_len(hdr_line))
                hdr_line = f"{hdr_line}{ev.row_bg}{' ' * pad}{_RESET}"
            rows.append((hdr_line, ev, file_c1, file_c2, ev))

            if has_body and ev.expanded:
                bcol = ev.border_color or _BORDER
                bar = "┃" if ev.border_color else "│"
                corner = "┗" if ev.border_color else "╰"
                horiz = "━" if ev.border_color else "─"
                for ln in ev.body_lines:
                    rows.append((f"      {bcol}{bar}{_RESET} {ln}", None, -1, -1, ev))
                rows.append((f"      {bcol}{corner}{horiz * min(width - 8, 68)}{_RESET}", None, -1, -1, ev))

        return rows

    def _render(self) -> None:
        size = shutil.get_terminal_size((100, 24))
        width = max(50, size.columns)
        height = max(10, size.lines)
        body_h = height - 2

        with self._lock:
            all_rows = self._build_lines(width)
            total = len(all_rows)
            max_scroll = max(0, total - body_h)
            if self._scroll_from_bottom > max_scroll:
                self._scroll_from_bottom = max_scroll

            end_idx = total - self._scroll_from_bottom
            start_idx = max(0, end_idx - body_h)
            visible = list(all_rows[start_idx:end_idx])

            # Sticky header: if top visible row is inside an expanded card whose header scrolled off
            if visible and visible[0][1] is None and visible[0][4] is not None and visible[0][4].expanded:
                owner = visible[0][4]
                sh_line, sh_c1, sh_c2 = self._format_event_header(owner, sticky=True)
                visible[0] = (sh_line, owner, sh_c1, sh_c2, owner)

            # Build frame in memory and write once (flicker-free)
            out: list[str] = ["\033[H"]
            title = f" FolderPass MCP  │  {self._public_url}/mcp  │  PIN: {self._pin_hint}"
            out.append(f"{_BG_BAR}{title[:width]:<{width}}{_RESET}\r\n")

            self._row_hitmap.clear()
            self._jump_pill_hit = None
            show_pill = self._scroll_from_bottom > 0 and body_h >= 3

            for i in range(body_h):
                screen_row = i + 2
                if show_pill and i == body_h - 1:
                    pill_txt = "  ↓ Jump to latest  "
                    pad_left = max(0, (width - len(pill_txt)) // 2)
                    self._jump_pill_hit = (screen_row, pad_left + 1, pad_left + len(pill_txt))
                    out.append(f"{' ' * pad_left}{_BG_PILL}{pill_txt}{_RESET}\033[K\r\n")
                    continue
                if i < len(visible):
                    line, ev, fc1, fc2, _owner = visible[i]
                    if ev is not None:
                        self._row_hitmap[screen_row] = (ev, fc1, fc2)
                    safe_line = _clip_ansi(line, width)
                    out.append(f"{safe_line}{_RESET}\033[K\r\n")
                else:
                    out.append("\033[K\r\n")

            scroll_lbl = "LIVE" if self._scroll_from_bottom == 0 else f"↑{self._scroll_from_bottom}"
            filt_lbl = " [FILTERED]" if self._hide_noise else ""
            status = f"  │  {self._status_msg}" if self._status_msg else ""
            footer = (
                f" [{scroll_lbl}]{filt_lbl} Events: {len(self._events)}  │  "
                f"Click ▸/▾ • Click file • [f] filter • [u] undo • [a] all • [c] clear • [Ctrl+C] quit{status}"
            )
            out.append(f"{_BG_BAR}{footer[:width]:<{width}}{_RESET}")

        sys.stdout.write("".join(out))
        sys.stdout.flush()

    def _handle_click(self, btn: int, col: int, row: int, is_press: bool) -> None:
        if not is_press:
            return
        with self._lock:
            if btn == 64:  # Wheel up
                self._scroll_from_bottom += 3
                return
            if btn == 65:  # Wheel down
                self._scroll_from_bottom = max(0, self._scroll_from_bottom - 3)
                return
            if btn != 0:  # Only left-click
                return
            if self._jump_pill_hit is not None:
                pr, pc1, pc2 = self._jump_pill_hit
                if row == pr and pc1 <= col <= pc2:
                    self._scroll_from_bottom = 0
                    self._status_msg = ""
                    return
            hit = self._row_hitmap.get(row)
            if not hit:
                return
            ev, fc1, fc2 = hit
            if ev.file_path and fc1 <= col <= fc2:
                self._status_msg = f"Opened {os.path.basename(ev.file_path)}"
                _open_file(ev.file_path)
            elif ev.body_lines:
                ev.expanded = not ev.expanded
                self._status_msg = ""

    def _process_input(self, buf: str) -> str:
        while buf:
            m = _SGR_MOUSE_RE.match(buf)
            if m:
                btn, col, row, kind = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)
                self._handle_click(btn, col, row, is_press=(kind == "M"))
                buf = buf[m.end() :]
                self._dirty.set()
                continue

            if buf.startswith("\033[A"):  # Up arrow
                with self._lock:
                    self._scroll_from_bottom += 1
                buf = buf[3:]
                self._dirty.set()
                continue
            if buf.startswith("\033[B"):  # Down arrow
                with self._lock:
                    self._scroll_from_bottom = max(0, self._scroll_from_bottom - 1)
                buf = buf[3:]
                self._dirty.set()
                continue
            if buf.startswith("\033[5~"):  # Page Up
                with self._lock:
                    self._scroll_from_bottom += 10
                buf = buf[4:]
                self._dirty.set()
                continue
            if buf.startswith("\033[6~"):  # Page Down
                with self._lock:
                    self._scroll_from_bottom = max(0, self._scroll_from_bottom - 10)
                buf = buf[4:]
                self._dirty.set()
                continue
            if buf.startswith("\033"):
                # Incomplete escape sequence: wait for more bytes if short
                if len(buf) < 16 and not any(c in buf[1:] for c in "mM~ABCD"):
                    return buf
                buf = buf[1:]
                continue

            ch = buf[0]
            buf = buf[1:]
            if ch in ("\x03", "\x11"):  # Ctrl+C or Ctrl+Q
                self._stop.set()
                return ""
            if ch in ("a", "A"):
                with self._lock:
                    expandable = [e for e in self._events if e.body_lines]
                    any_closed = any(not e.expanded for e in expandable)
                    for e in expandable:
                        e.expanded = any_closed
                self._dirty.set()
            elif ch in ("c", "C"):
                with self._lock:
                    self._events.clear()
                    self._scroll_from_bottom = 0
                    self._confirm_undo = False
                    self._status_msg = "Cleared"
                self._dirty.set()
            elif ch in ("f", "F"):
                with self._lock:
                    self._hide_noise = not self._hide_noise
                    self._confirm_undo = False
                    self._status_msg = "Hiding probes/close" if self._hide_noise else "Showing all events"
                self._dirty.set()
            elif ch in ("u", "U"):
                with self._lock:
                    if not self._undo_callback:
                        self._status_msg = "Undo unavailable"
                    elif not self._confirm_undo:
                        self._confirm_undo = True
                        self._status_msg = "Press 'u' again to UNDO latest edit (any other key cancels)"
                    else:
                        self._confirm_undo = False
                        try:
                            msg = str(self._undo_callback())
                            self._status_msg = msg
                        except Exception as exc:
                            self._status_msg = f"Undo failed: {exc}"
                self._dirty.set()
            else:
                with self._lock:
                    if self._confirm_undo:
                        self._confirm_undo = False
                        self._status_msg = "Undo cancelled"
                        self._dirty.set()
        return buf

    def run(self) -> None:
        fd = sys.stdin.fileno()
        old_settings = termios.tcgetattr(fd)
        buf = ""
        last_size = shutil.get_terminal_size((100, 24))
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
