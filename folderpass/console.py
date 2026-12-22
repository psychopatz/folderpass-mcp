"""Gemini CLI-style, thread-safe, bounded terminal activity logger for FolderPass MCP.

Purely visual terminal output — never modifies MCP payloads or LLM tool results.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime
import difflib
import json
import os
import re
import shutil
import sys
import threading
from typing import Any
from urllib.parse import quote

from .batch import classify_batch
from .config import WorkspaceConfigLoader
from .redactor import SecretRedactor
from .tui import FolderPassTUI, TuiEvent

_MAX_EDIT_LINES = 12
_MAX_WRITE_LINES = 10
_MAX_CMD_OUT_LINES = 6
_HISTORY_LIMIT = 50

# ANSI 256-color / bright palette (crisp on dark & semi-transparent terminals)
_RESET = "\033[0m"
_BOLD = "\033[1m"
_GRAY = "\033[38;5;244m"
_BORDER = "\033[38;5;240m"
_CYAN = "\033[38;5;81m"
_BLUE = "\033[38;5;75m"
_GREEN = "\033[38;5;114m"
_YELLOW = "\033[38;5;221m"
_MAGENTA = "\033[38;5;177m"
_RED = "\033[38;5;203m"

# Subtle truecolor diff & block background tints (calm VS Code / Antigravity style)
_BG_DEL = "\033[48;2;56;24;28m"
_BG_ADD = "\033[48;2;20;44;28m"
_BG_CMD = "\033[48;2;28;32;50m"
_BG_OUT = "\033[48;2;22;32;36m"
_BG_SUDO_TAG = "\033[48;2;168;34;48m\033[38;5;231m\033[1m"
_BG_SUDO_WAIT_TAG = "\033[48;2;155;98;18m\033[38;5;231m\033[1m"
_BG_SUDO_ROW = "\033[48;2;46;18;24m"
_BG_SUDO_WAIT_ROW = "\033[48;2;46;34;16m"
_BG_SUDO_SCRIPT = "\033[48;2;36;18;24m"

# Batch pill palettes (distinct per intent: B·Read, B·Write, B·Edit, B·Scan, B·Exec, B·MCP, Batch)
_BATCH_STYLES: dict[str, tuple[str, str, str]] = {
    # kind -> (pill_color, subtle_row_bg, border_color)
    "batch_read": ("\033[48;2;32;82;148m\033[38;5;231m\033[1m", "\033[48;2;20;30;46m", _BLUE),
    "batch_write": ("\033[48;2;28;112;68m\033[38;5;231m\033[1m", "\033[48;2;18;38;28m", _GREEN),
    "batch_edit": ("\033[48;2;148;104;22m\033[38;5;231m\033[1m", "\033[48;2;42;34;18m", _YELLOW),
    "batch_scan": ("\033[48;2;22;108;124m\033[38;5;231m\033[1m", "\033[48;2;18;36;42m", _CYAN),
    "batch_exec": ("\033[48;2;124;46;138m\033[38;5;231m\033[1m", "\033[48;2;36;22;44m", _MAGENTA),
    "batch_mcp": ("\033[48;2;24;102;118m\033[38;5;231m\033[1m", "\033[48;2;18;34;40m", _CYAN),
    "batch_mixed": ("\033[48;2;68;64;156m\033[38;5;231m\033[1m", "\033[48;2;26;26;48m", _CYAN),
}

_FG_DEL = "\033[38;5;217m"
_FG_ADD = "\033[38;5;157m"

_SOURCE_COLORS: dict[str, str] = {
    "web": _BLUE,
    "cloudflare": _CYAN,
    "local": _GREEN,
    "lan": _YELLOW,
}


def _source_color(kind: str) -> str:
    return _SOURCE_COLORS.get(str(kind or "").strip().lower(), _GRAY)


def _is_mcp_clean_path(clean_path: str) -> bool:
    return clean_path == "/mcp" or (clean_path.startswith("/local/") and clean_path.endswith("/mcp"))

# Vibrant Tokyo-Night-inspired syntax palette (fast single-pass regex highlighter)
_SYN_COMMENT = "\033[3;38;5;245m"
_SYN_STRING = "\033[38;5;114m"
_SYN_KEYWORD = "\033[38;5;176m"
_SYN_CONST = "\033[38;5;209m"
_SYN_NUMBER = "\033[38;5;215m"
_SYN_FUNC = "\033[38;5;111m"

_TOKEN_RE = re.compile(
    r"(?P<comment>(?:--|//|#).*$)"
    r"|(?P<string>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
    r"|(?P<keyword>\b(?:local|function|if|then|else|elseif|end|for|in|do|while|repeat|until|return|break|and|or|not|"
    r"def|class|import|from|as|try|except|finally|with|raise|yield|lambda|pass|continue|"
    r"const|let|var|async|await|export|default|switch|case|new|typeof|"
    r"public|private|protected|static|final|void|boolean|int|long|float|double|String|"
    r"fn|pub|struct|enum|impl|trait|match|mut|use|mod)\b)"
    r"|(?P<const>\b(?:true|false|nil|null|None|True|False|self|this|super|undefined)\b)"
    r"|(?P<number>\b\d+(?:\.\d+)?\b)"
    r"|(?P<func>\b[A-Za-z_][A-Za-z0-9_]*(?=\s*\())"
)


def _highlight_code(line: str, *, color: bool, bg: str = "", default_fg: str = "") -> str:
    """Fast single-pass syntax highlighter preserving optional diff background."""
    if not color:
        return line
    base = bg + default_fg

    def _repl(m: re.Match[str]) -> str:
        kind = m.lastgroup
        tok = m.group(0)
        if kind == "comment":
            return f"{bg}{_SYN_COMMENT}{tok}{_RESET}{base}"
        if kind == "string":
            return f"{bg}{_SYN_STRING}{tok}{_RESET}{base}"
        if kind == "keyword":
            return f"{bg}{_SYN_KEYWORD}{tok}{_RESET}{base}"
        if kind == "const":
            return f"{bg}{_SYN_CONST}{tok}{_RESET}{base}"
        if kind == "number":
            return f"{bg}{_SYN_NUMBER}{tok}{_RESET}{base}"
        if kind == "func":
            return f"{bg}{_SYN_FUNC}{tok}{_RESET}{base}"
        return tok

    return f"{base}{_TOKEN_RE.sub(_repl, line)}{_RESET}"


def _use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def _term_width() -> int:
    try:
        cols = shutil.get_terminal_size((100, 24)).columns
        return max(60, min(cols, 160))
    except Exception:
        return 100


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("\r", "")).strip()


_SEARCH_HIT_RE = re.compile(r"^([A-Za-z0-9._-]+):([^:\n]+):(\d+):\s?(.*)$")
_LIST_ITEM_RE = re.compile(r"^\[(DIR|FILE)\]\s+(.+?)(?:\s+(\([^)]+\)))?$")


def _truncate(text: str, limit: int) -> str:
    clean = text.replace("\r", "").replace("\t", "  ")
    if limit <= 1:
        return clean[:limit]
    if len(clean) <= limit:
        return clean
    return clean[: limit - 1] + "…"


def _shorten_path_parts(full: str, max_len: int) -> tuple[str, str]:
    """Visually shorten a slash-separated path by whole directory segments.

    Returns `(dir_prefix, base_name)` where `dir_prefix` is empty if there is no slash.
    """
    cleaned = str(full or "").strip()
    if "/" not in cleaned:
        return "", _truncate(cleaned, max_len)
    parts = cleaned.split("/")
    base = parts[-1]
    dirs = parts[:-1]
    if len(cleaned) <= max_len:
        return "/".join(dirs), base
    prefix = dirs[0]
    tail: list[str] = []
    used = len(prefix) + len(base) + 4  # "<prefix>/…/<base>"
    for seg in reversed(dirs[1:]):
        if used + len(seg) + 1 <= max_len:
            tail.append(seg)
            used += len(seg) + 1
        else:
            break
    tail.reverse()
    dir_str = f"{prefix}/…/{'/'.join(tail)}" if tail else f"{prefix}/…"
    return dir_str, _truncate(base, max_len)


def _parse_exec_output(result_text: str) -> tuple[int | None, list[str]]:
    """Extract exit_code and strip boilerplate headers from run_command output."""
    exit_code: int | None = None
    body: list[str] = []
    for raw in (result_text or "").splitlines():
        s = raw.strip()
        if not s:
            continue
        if exit_code is None and s.startswith("exit_code="):
            try:
                exit_code = int(s.split("=", 1)[1].strip())
            except ValueError:
                pass
            continue
        if s in ("--- stdout ---", "--- stderr ---"):
            continue
        body.append(raw)
    return exit_code, body


_BATCH_MANIFEST_ROW_RE = re.compile(r"^\[(\d+)/(\d+)\]\s+(OK|ERR|SKIP)\s+(\S+)\s+(.*)$")
_BATCH_SECTION_HDR_RE = re.compile(r"^===\s+\[(\d+)/(\d+)\]\s+(OK|ERR|SKIP)\s+(\S+)\s+::\s+(.*?)\s+===$")
_BATCH_MS_RE = re.compile(r"\((\d+)ms(?:,|\))")


def _parse_batch_manifest(result_text: str) -> tuple[str, str, list[tuple[str, str, str, str, str]]]:
    """Extract `(header_line, snapshot_line, rows)` from `batch_ops` output.

    Each row is `(index_str, total_str, status, tool_name, rest_summary)`.
    """
    lines = (result_text or "").splitlines()
    header = lines[0].strip() if lines and lines[0].startswith("BATCH ") else ""
    snap_line = ""
    rows: list[tuple[str, str, str, str, str]] = []
    for raw in lines[1:]:
        s = raw.strip()
        if not s:
            if rows:
                break
            continue
        if s.startswith("==="):
            break
        if s.startswith("Snapshots:"):
            snap_line = s
            continue
        m = _BATCH_MANIFEST_ROW_RE.match(s)
        if m:
            rows.append((m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)))
    return header, snap_line, rows


def _parse_batch_sections(result_text: str) -> dict[int, tuple[str, str, str]]:
    """Extract per-op `(status, tool_name, body_text)` keyed by 1-based op index."""
    sections: dict[int, tuple[str, str, str]] = {}
    cur_idx: int | None = None
    cur_status = ""
    cur_tool = ""
    buf: list[str] = []

    def _flush() -> None:
        if cur_idx is not None:
            sections[cur_idx] = (cur_status, cur_tool, "\n".join(buf).rstrip("\n"))

    for raw in (result_text or "").splitlines():
        m = _BATCH_SECTION_HDR_RE.match(raw)
        if m:
            _flush()
            cur_idx = int(m.group(1))
            cur_status = m.group(3)
            cur_tool = m.group(4)
            buf = []
        elif cur_idx is not None:
            buf.append(raw)
    _flush()
    return sections


def _collect_replace_hunks(a: dict[str, Any]) -> list[tuple[str, str]]:
    """Normalize single (`old_text`, `new_text`) or multi-hunk `edits` into pairs."""
    raw_edits = a.get("edits")
    if isinstance(raw_edits, list) and raw_edits:
        out: list[tuple[str, str]] = []
        for item in raw_edits:
            if isinstance(item, dict):
                out.append((str(item.get("old_text") or ""), str(item.get("new_text") or "")))
        if out:
            return out
    return [(str(a.get("old_text") or ""), str(a.get("new_text") or ""))]


class TerminalActivityLogger:
    """Formats concise, color-themed, redacted, thread-safe activity for stdout."""

    def __init__(
        self,
        redactor: SecretRedactor,
        config_loader: WorkspaceConfigLoader | None = None,
    ) -> None:
        self._redactor = redactor
        self._config_loader = config_loader
        self._lock = threading.Lock()
        self._color = _use_color()
        self._compact = False
        self._seq = 0
        self._history: deque[tuple[int, str, str]] = deque(maxlen=_HISTORY_LIMIT)
        self._tui: FolderPassTUI | None = None

    def attach_tui(self, tui: FolderPassTUI) -> None:
        self._tui = tui

    def _resolve_abs_path(self, ws: str, rel: str) -> str:
        if not self._config_loader or not ws:
            return ""
        try:
            workspaces, _ = self._config_loader.load()
            spec = workspaces.get(ws)
            if not spec:
                return ""
            target = (spec.path / rel).resolve(strict=False) if rel else spec.path.resolve(strict=False)
            return str(target)
        except Exception:
            return ""

    def _link(self, url: str, text: str) -> str:
        if not self._color or not url:
            return text
        return f"\033]8;;{url}\033\\{text}\033]8;;\033\\"

    def _resolve_file_url(self, ws: str, rel: str) -> str:
        if not self._config_loader or not ws:
            return ""
        try:
            workspaces, _ = self._config_loader.load()
            spec = workspaces.get(ws)
            if not spec:
                return ""
            target = (spec.path / rel).resolve(strict=False) if rel else spec.path.resolve(strict=False)
            return "file://" + quote(str(target), safe="/:")
        except Exception:
            return ""

    def _c(self, code: str, text: str) -> str:
        if not self._color:
            return text
        return f"{code}{text}{_RESET}"

    def _redact(self, text: str) -> str:
        redacted, _ = self._redactor.redact(text)
        return redacted

    def _format_path(self, args: dict[str, Any], max_len: int) -> str:
        ws = str(args.get("workspace") or "").strip()
        rel = str(args.get("path") or args.get("source_path") or "").strip().lstrip("/")
        if not ws and not rel:
            return ""
        full = f"{ws}/{rel}" if (ws and rel) else (ws or rel)
        dir_str, base = _shorten_path_parts(full, max_len)
        if not dir_str:
            return self._c(_BOLD, base)
        file_url = self._resolve_file_url(ws, rel)
        styled = self._c(_GRAY, dir_str + "/") + self._c(_BOLD, base)
        return self._link(file_url, styled)

    def _format_search_hit_line(self, raw_line: str, max_loc: int = 40) -> str:
        """Visually shorten file locations in search results while preserving code readability."""
        safe = self._redact(raw_line)
        m = _SEARCH_HIT_RE.match(safe)
        if not m:
            if safe.startswith("Found ") or safe.startswith("No matches"):
                return self._c(_GRAY, safe)
            return _highlight_code(safe, color=self._color)
        ws, rel_path, lno, snippet = m.group(1), m.group(2), m.group(3), m.group(4)
        full_loc = f"{ws}/{rel_path.lstrip('/')}"
        dir_str, base = _shorten_path_parts(full_loc, max_loc)
        loc_styled = (
            self._c(_GRAY, dir_str + "/") + self._c(_BOLD, base)
            if dir_str
            else self._c(_BOLD, base)
        )
        return f"{loc_styled}{self._c(_CYAN, ':' + lno + ':')} {_highlight_code(snippet, color=self._color)}"

    def _format_list_workspaces_body(self, result_text: str) -> tuple[list[str], str]:
        """Render the exact workspace list sent to the LLM as clean expandable lines."""
        text = (result_text or "").strip()
        if not text:
            return [], "0 ws"
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            lines = [self._redact(ln) for ln in text.splitlines() if ln.strip()]
            return lines[:200], f"{len(lines)}L"
        if not isinstance(payload, dict) or not isinstance(payload.get("workspaces"), list):
            lines = [self._redact(ln) for ln in text.splitlines() if ln.strip()]
            return lines[:200], f"{len(lines)}L"
        ws_items = payload["workspaces"]
        body: list[str] = []
        mode_lbl = "SAFE" if payload.get("safe_mode") else "FULL"
        sudo_lbl = "ON" if payload.get("sudo_enabled") else "OFF"
        body.append(
            self._c(_GRAY, f"mode={mode_lbl} · sudo={sudo_lbl} · {len(ws_items)} workspace(s)")
        )
        for item in ws_items[:200]:
            if not isinstance(item, dict):
                continue
            alias = str(item.get("alias") or "?")
            mode = str(item.get("mode") or "rw")
            avail = bool(item.get("available", True))
            dot = self._c(_GREEN, "●") if avail else self._c(_RED, "✕")
            mode_col = _CYAN if mode == "ro" else _GREEN
            status_txt = "" if avail else f" {self._c(_RED, '(missing)')}"
            body.append(f"{dot} {self._c(_BOLD, alias)}  {self._c(mode_col, '[' + mode + ']')}{status_txt}")
        if len(ws_items) > 200:
            body.append(self._c(_GRAY, f"  … (+{len(ws_items) - 200} more workspaces)"))
        return body, f"{len(ws_items)} ws"

    def _format_list_files_body(self, result_text: str) -> tuple[list[str], str]:
        """Render the exact file/folder listing sent to the LLM as clean expandable lines."""
        raw_lines = [ln for ln in (result_text or "").splitlines() if ln.strip()]
        if not raw_lines:
            return [], "0 items"
        body: list[str] = []
        item_count = 0
        for idx, raw_ln in enumerate(raw_lines[:201]):
            safe = self._redact(raw_ln)
            if idx == 0 and safe.startswith("Workspace "):
                body.append(self._c(_GRAY, safe))
                continue
            m = _LIST_ITEM_RE.match(safe)
            if m:
                item_count += 1
                kind, entry_path, size_part = m.group(1), m.group(2), m.group(3) or ""
                trimmed = entry_path.rstrip("/")
                dir_str, base = _shorten_path_parts(trimmed, 56)
                if kind == "DIR":
                    path_s = (self._c(_GRAY, dir_str + "/") if dir_str else "") + self._c(_CYAN + _BOLD, base + "/")
                    body.append(f"{self._c(_CYAN, '[DIR] ')} {path_s}")
                else:
                    path_s = (self._c(_GRAY, dir_str + "/") if dir_str else "") + self._c(_BOLD, base)
                    sz_s = f" {self._c(_GRAY, size_part)}" if size_part else ""
                    body.append(f"{self._c(_GRAY, '[FILE]')} {path_s}{sz_s}")
            else:
                body.append(safe)
        total_items = max(item_count, max(0, len(raw_lines) - (1 if raw_lines and raw_lines[0].startswith("Workspace ") else 0)))
        if len(raw_lines) > 201:
            body.append(self._c(_GRAY, f"  … (+{len(raw_lines) - 201} more lines)"))
        return body, f"{total_items} items"

    def _card(self, header: str, body_lines: list[str], width: int) -> str:
        if self._compact or not body_lines:
            return header + "\n"
        top = self._c(_BORDER, "╭─ ") + header
        bottom = self._c(_BORDER, "╰" + "─" * min(width - 2, 72))
        mid = "\n".join(self._c(_BORDER, "│ ") + ln for ln in body_lines)
        return f"{top}\n{mid}\n{bottom}\n"

    def format_http(
        self,
        method: str,
        clean_path: str,
        status: str,
        *,
        source_label: str = "",
        source_kind: str = "",
    ) -> str:
        ts = self._c(_GRAY, datetime.now().strftime("%H:%M:%S"))
        src = f"{self._c(_source_color(source_kind), source_label)} " if source_label else ""
        is_mcp = _is_mcp_clean_path(clean_path)
        if is_mcp and method == "OPTIONS" and status == "204":
            return f"{ts} {self._c(_GRAY, '· CORS  ')} {src}{self._c(_GRAY, f'OPTIONS {clean_path} -> 204')}\n"
        if is_mcp and method == "GET" and status == "405":
            return f"{ts} {self._c(_GRAY, '· Probe ')} {src}{self._c(_GRAY, f'GET {clean_path} -> 405 (SSE ok)')}\n"
        if is_mcp and method == "DELETE" and status in ("200", "401"):
            return f"{ts} {self._c(_GRAY, '· Close ')} {src}{self._c(_GRAY, f'DELETE {clean_path} (session end)')}\n"
        if is_mcp and method == "POST" and status == "202":
            return f"{ts} {self._c(_GRAY, '· Event ')} {src}{self._c(_GRAY, f'POST {clean_path} -> 202 (ack)')}\n"
        if clean_path.startswith(("/oauth", "/authorize", "/token", "/register", "/.well-known")):
            color = _GREEN if status.startswith("2") else _YELLOW
            return f"{ts} {self._c(color, '· Auth  ')} {method} {clean_path} -> {self._c(color, status)}\n"
        color = _RED if status.startswith(("4", "5")) else _GRAY
        return f"{ts} {self._c(color, '· HTTP  ')} {src}{method} {clean_path} -> {self._c(color, status)}\n"

    def log_http(
        self,
        method: str,
        clean_path: str,
        status: str,
        *,
        source_label: str = "",
        source_kind: str = "",
        is_noise: bool = False,
    ) -> None:
        try:
            if self._tui is not None:
                ts = datetime.now().strftime("%H:%M:%S")
                src_col = _source_color(source_kind)
                is_mcp = _is_mcp_clean_path(clean_path)
                ckey = f"http:{source_label}:{method}:{clean_path}:{status}" if is_noise else ""
                if is_mcp and method == "OPTIONS" and status == "204":
                    ev = TuiEvent(
                        0, ts, "CORS  ", _GRAY, f"OPTIONS {clean_path} -> 204",
                        source_label=source_label, source_color=src_col, is_noise=True, coalesce_key=ckey,
                    )
                elif is_mcp and method == "GET" and status == "405":
                    ev = TuiEvent(
                        0, ts, "Probe ", _GRAY, f"GET {clean_path} -> 405 (SSE ok)",
                        source_label=source_label, source_color=src_col, is_noise=True, coalesce_key=ckey,
                    )
                elif is_mcp and method == "DELETE" and status in ("200", "401"):
                    ev = TuiEvent(
                        0, ts, "Close ", _GRAY, f"DELETE {clean_path} (session end)",
                        source_label=source_label, source_color=src_col, is_noise=is_noise, coalesce_key=ckey,
                    )
                elif is_mcp and method == "POST" and status == "202":
                    ev = TuiEvent(
                        0, ts, "Event ", _GRAY, f"POST {clean_path} -> 202 (ack)",
                        source_label=source_label, source_color=src_col, is_noise=True, coalesce_key=ckey,
                    )
                elif clean_path.startswith(("/oauth", "/authorize", "/token", "/register", "/.well-known")):
                    col = _GREEN if status.startswith("2") else _YELLOW
                    ev = TuiEvent(
                        0, ts, "Auth  ", col, f"{method} {clean_path} -> {status}",
                        source_label=source_label, source_color=src_col, is_noise=is_noise,
                    )
                else:
                    col = _RED if status.startswith(("4", "5")) else _GRAY
                    ev = TuiEvent(
                        0, ts, "HTTP  ", col, f"{method} {clean_path} -> {status}",
                        source_label=source_label, source_color=src_col, is_noise=is_noise, coalesce_key=ckey,
                    )
                self._tui.push_event(ev)
                return
            rendered = self.format_http(
                method, clean_path, status, source_label=source_label, source_kind=source_kind
            )
            with self._lock:
                sys.stdout.write(rendered)
                sys.stdout.flush()
        except Exception:
            pass

    def log_rpc_event(
        self,
        kind: str,
        *,
        source_label: str = "",
        source_kind: str = "",
        summary: str = "",
        meta: str = "",
        is_noise: bool = False,
        coalesce_key: str = "",
        body_lines: list[str] | None = None,
    ) -> None:
        """Log structured MCP lifecycle/sync/ping RPC activity cleanly."""
        tag_map = {
            "connect": ("Conn  ", _GREEN),
            "sync": ("Sync  ", _GRAY),
            "ping": ("Ping  ", _GRAY),
            "event": ("Event ", _GRAY),
        }
        tag, tag_col = tag_map.get(kind, ("RPC   ", _GRAY))
        try:
            if self._tui is not None:
                ts = datetime.now().strftime("%H:%M:%S")
                ev = TuiEvent(
                    0,
                    ts,
                    tag,
                    tag_col,
                    summary,
                    meta=meta,
                    body_lines=list(body_lines or []),
                    source_label=source_label,
                    source_color=_source_color(source_kind),
                    is_noise=is_noise,
                    coalesce_key=coalesce_key,
                )
                self._tui.push_event(ev)
                return
            if is_noise:
                return
            ts_c = self._c(_GRAY, datetime.now().strftime("%H:%M:%S"))
            src = f"{self._c(_source_color(source_kind), source_label)} " if source_label else ""
            meta_part = f"  {self._c(_GRAY, meta)}" if meta else ""
            line = f"{ts_c} {self._c(tag_col, '· ' + tag)} {src}{summary}{meta_part}\n"
            with self._lock:
                sys.stdout.write(line)
                sys.stdout.flush()
        except Exception:
            pass

    def _build_tool_view(
        self,
        event_id: int,
        tool_name: str,
        args: dict[str, Any] | None,
        result_text: str,
        is_error: bool,
        duration_ms: float,
        *,
        full: bool = False,
    ) -> str:
        a = args if isinstance(args, dict) else {}
        width = _term_width()
        inner_w = max(40, width - 6)
        ts = self._c(_GRAY, datetime.now().strftime("%H:%M:%S"))
        eid = self._c(_GRAY, f"#{event_id}")
        dur = self._c(_GRAY, f"{int(round(duration_ms))}ms")
        path_lbl = self._format_path(a, max_len=max(24, width - 38))

        if tool_name == "batch_ops":
            ops = a.get("operations") if isinstance(a.get("operations"), list) else []
            cls = classify_batch([op for op in ops if isinstance(op, dict)])
            pill_col, _row_bg, _border_col = _BATCH_STYLES.get(cls.kind, _BATCH_STYLES["batch_mixed"])
            tag_lbl = self._c(pill_col, f" {cls.tag.strip()} ")
            hdr_line, snap_line, rows = _parse_batch_manifest(result_text)
            ok_n = sum(1 for r in rows if r[2] == "OK")
            err_n = sum(1 for r in rows if r[2] == "ERR")
            skip_n = sum(1 for r in rows if r[2] == "SKIP")
            total_n = len(rows) or len(ops)
            if is_error and not rows:
                badge = self._c(_RED + _BOLD, "✗ REJECTED")
            elif err_n == 0 and skip_n == 0:
                badge = self._c(_GREEN + _BOLD, f"✓ {ok_n}/{total_n}")
            elif ok_n == 0:
                badge = self._c(_RED + _BOLD, f"✗ 0/{total_n}")
            else:
                badge = self._c(_YELLOW + _BOLD, f"⚠ {ok_n}/{total_n} ({err_n} err)")
            ws = str(a.get("workspace") or "").strip()
            ws_lbl = self._c(_GRAY, f"({ws}) ") if ws else ""
            hdr = f"{ts} {eid} {tag_lbl} {ws_lbl}{self._c(_BOLD, cls.summary)}  {badge}  {dur}"
            body: list[str] = []
            if hdr_line:
                body.append(self._c(_GRAY, _truncate(self._redact(hdr_line), inner_w)))
            if snap_line:
                body.append(self._c(_CYAN, _truncate(self._redact(snap_line), inner_w)))
            if rows:
                limit = len(rows) if full else min(10, len(rows))
                for idx_s, tot_s, st, tname, rest in rows[:limit]:
                    if st == "OK":
                        sym = self._c(_GREEN, "✓")
                    elif st == "ERR":
                        sym = self._c(_RED, "✗")
                    else:
                        sym = self._c(_YELLOW, "⊘")
                    row_txt = f"[{idx_s}/{tot_s}] {sym} {tname} {self._redact(rest)}"
                    body.append(row_txt if full else _truncate(row_txt, inner_w))
                if not full and len(rows) > limit:
                    body.append(self._c(_GRAY, f"… (+{len(rows) - limit} more ops — type 'e {event_id}' to expand)"))
            elif is_error:
                for ln in (result_text or "error").splitlines()[:3]:
                    body.append(self._c(_RED, _truncate(self._redact(ln), inner_w)))
            return self._card(hdr, body, width)

        if tool_name == "read_batch_overflow":
            oid = str(a.get("overflow_id") or "")
            sl = a.get("start_line", 1)
            return f"{ts} {eid} {self._c(_CYAN, '● More  ')} overflow={self._c(_BOLD, oid)} (L{sl}+)  {dur}\n"

        if tool_name == "run_sudo_command":
            ws = str(a.get("workspace") or "").strip()
            raw_cmd = str(a.get("command") or "").strip()
            cmd = _collapse_ws(raw_cmd)
            reason = _collapse_ws(str(a.get("reason") or ""))
            cmd_disp = self._redact(cmd) if full else _truncate(self._redact(cmd), max(24, width - 48))
            badge, _plain_badge = self._sudo_outcome_badge(result_text, is_error)
            ws_lbl = self._c(_RED + _BOLD, f"{ws} # ") if ws else self._c(_RED + _BOLD, "# ")
            tag_lbl = self._c(_BG_SUDO_TAG, " SUDO ")
            hdr = f"{ts} {eid} {tag_lbl} {ws_lbl}{self._c(_BOLD, cmd_disp)}  {badge}  {dur}"
            body: list[str] = []
            if reason:
                reason_disp = self._redact(reason) if full else _truncate(self._redact(reason), inner_w - 10)
                body.append(self._c(_YELLOW + _BOLD, "Reason: ") + self._c(_YELLOW, reason_disp))
            cmd_lines = raw_cmd.splitlines() or [raw_cmd]
            cmd_limit = len(cmd_lines) if full else min(6, len(cmd_lines))
            for idx, cln in enumerate(cmd_lines[:cmd_limit], start=1):
                safe = self._redact(cln) if full else _truncate(self._redact(cln), inner_w - 8)
                body.append(self._c(_RED, f"{idx:>3} # ") + self._c(_BG_SUDO_SCRIPT, safe))
            if not full and len(cmd_lines) > cmd_limit:
                body.append(self._c(_GRAY, f"    … (+{len(cmd_lines) - cmd_limit} more script lines — type 'e {event_id}' to expand)"))
            if is_error:
                err_lines = (result_text or "error").splitlines()
                shown = err_lines if full else err_lines[:3]
                for ln in shown:
                    body.append(self._c(_RED + _BOLD, "✗ ") + self._c(_RED, _truncate(self._redact(ln), inner_w - 4)))
            else:
                _code, out_lines = _parse_exec_output(result_text)
                limit = len(out_lines) if full else _MAX_CMD_OUT_LINES
                for ln in out_lines[:limit]:
                    body.append(self._redact(ln) if full else _truncate(self._redact(ln), inner_w))
                if not full and len(out_lines) > _MAX_CMD_OUT_LINES:
                    body.append(self._c(_GRAY, f"… (+{len(out_lines) - _MAX_CMD_OUT_LINES} more lines — type 'e {event_id}' to expand)"))
            return self._card(hdr, body, width)

        if is_error:
            err_lines = (result_text or "error").splitlines()
            shown = err_lines if full else err_lines[:2]
            body = [self._c(_RED, _truncate(self._redact(ln), inner_w)) for ln in shown]
            hdr = f"{ts} {eid} {self._c(_RED + _BOLD, '✗ Error ')} {tool_name} {path_lbl}  {dur}"
            return self._card(hdr, body, width)

        if tool_name == "list_workspaces":
            return f"{ts} {eid} {self._c(_CYAN, '● List  ')} {self._c(_BOLD, 'workspaces')}  {dur}\n"

        if tool_name == "read_media":
            lines = [ln.strip() for ln in (result_text or "").splitlines() if ln.strip()]
            detail = lines[1] if len(lines) > 1 else (lines[0] if lines else "")
            return f"{ts} {eid} {self._c(_MAGENTA + _BOLD, '● Media ')} {path_lbl}  {self._c(_GRAY, _truncate(self._redact(detail), 52))}  {dur}\n"

        if tool_name == "list_files":
            return f"{ts} {eid} {self._c(_CYAN, '● List  ')} {path_lbl or '/'}  {dur}\n"

        if tool_name == "read_file":
            start = a.get("start_line")
            end = a.get("end_line")
            span = ""
            if start is not None or end is not None:
                span = self._c(_GRAY, f" (L{start or 1}-{end or 'end'})")
            return f"{ts} {eid} {self._c(_BLUE, '● Read  ')} {path_lbl}{span}  {dur}\n"

        if tool_name == "search_text":
            search_path_lbl = self._format_path(a, max_len=min(36, max(20, width - 54)))
            query = _truncate(self._redact(str(a.get("query") or "")), 48)
            q_lbl = self._c(_YELLOW, f'"{query}"')
            return f"{ts} {eid} {self._c(_CYAN, '● Search')} {search_path_lbl}  {q_lbl}  {dur}\n"

        if tool_name == "list_snapshots":
            return f"{ts} {eid} {self._c(_CYAN, '● Snaps ')} list snapshots  {dur}\n"

        if tool_name == "create_directory":
            return f"{ts} {eid} {self._c(_GREEN, '● Mkdir ')} {path_lbl}  {dur}\n"

        if tool_name == "move_or_rename":
            dst = str(a.get("destination_path") or "").strip().lstrip("/")
            return f"{ts} {eid} {self._c(_YELLOW, '● Move  ')} {path_lbl} → {self._c(_BOLD, _truncate(dst, 40))}  {dur}\n"

        if tool_name == "write_binary_file":
            return f"{ts} {eid} {self._c(_GREEN, '● Write ')} {path_lbl} {self._c(_GRAY, '(binary)')}  {dur}\n"

        if tool_name == "delete_path":
            return f"{ts} {eid} {self._c(_RED, '● Delete')} {path_lbl}  {dur}\n"

        if tool_name == "download_url_to_file":
            url = _truncate(str(a.get("url") or ""), 48)
            return f"{ts} {eid} {self._c(_MAGENTA, '● Fetch ')} {url} → {path_lbl}  {dur}\n"

        if tool_name == "write_file":
            lines = str(a.get("content") or "").splitlines()
            stat = self._c(_GREEN, f"+{len(lines)} lines")
            hdr = f"{ts} {eid} {self._c(_GREEN + _BOLD, '✎ Write ')} {path_lbl}  {stat}  {dur}"
            limit = len(lines) if full else _MAX_WRITE_LINES
            body: list[str] = []
            for idx, ln in enumerate(lines[:limit], start=1):
                safe = self._redact(ln) if full else _truncate(self._redact(ln), inner_w - 6)
                lno = self._c(_GRAY, f"{idx:>3} ")
                body.append(lno + self._c(_BG_ADD, f"+ {safe}"))
            if not full and len(lines) > _MAX_WRITE_LINES:
                body.append(self._c(_GRAY, f"    … (+{len(lines) - _MAX_WRITE_LINES} more lines — type 'e {event_id}' to expand)"))
            return self._card(hdr, body, width)

        if tool_name == "replace_in_file":
            hunks = _collect_replace_hunks(a)
            rendered_diff: list[str] = []
            added = 0
            removed = 0
            for old_t, new_t in hunks:
                diff = list(difflib.unified_diff(old_t.splitlines(), new_t.splitlines(), lineterm="", n=1))
                added += sum(1 for d in diff if d.startswith("+") and not d.startswith("+++"))
                removed += sum(1 for d in diff if d.startswith("-") and not d.startswith("---"))
                rendered_diff.extend(d for d in diff if not d.startswith(("---", "+++", "@@")))
            hunk_lbl = self._c(_GRAY, f" ({len(hunks)} hunks)") if len(hunks) > 1 else ""
            stat = f"{self._c(_GREEN, f'+{added}')} {self._c(_RED, f'-{removed}')}{hunk_lbl}"
            hdr = f"{ts} {eid} {self._c(_YELLOW + _BOLD, '✎ Edit  ')} {path_lbl}  {stat}  {dur}"

            limit = len(rendered_diff) if full else _MAX_EDIT_LINES
            body = []
            for ln in rendered_diff[:limit]:
                safe = self._redact(ln[1:]) if full else _truncate(self._redact(ln[1:]), inner_w - 3)
                if ln.startswith("-"):
                    body.append(self._c(_BG_DEL, f"- {safe}"))
                elif ln.startswith("+"):
                    body.append(self._c(_BG_ADD, f"+ {safe}"))
                else:
                    body.append(self._c(_GRAY, f"  {safe}"))
            if not full and len(rendered_diff) > _MAX_EDIT_LINES:
                body.append(self._c(_GRAY, f"… (+{len(rendered_diff) - _MAX_EDIT_LINES} more diff lines — type 'e {event_id}' to expand)"))
            return self._card(hdr, body, width)

        if tool_name == "run_command":
            ws = str(a.get("workspace") or "").strip()
            cmd = _collapse_ws(str(a.get("command") or ""))
            cmd_disp = self._redact(cmd) if full else _truncate(self._redact(cmd), max(24, width - 42))
            exit_code, out_lines = _parse_exec_output(result_text)
            if exit_code is None or exit_code == 0:
                badge = self._c(_GREEN, f"✓ {exit_code if exit_code is not None else 0}")
            else:
                badge = self._c(_RED, f"✗ {exit_code}")
            ws_lbl = self._c(_GRAY, f"{ws} $ ") if ws else "$ "
            hdr = f"{ts} {eid} {self._c(_MAGENTA + _BOLD, '▶ Exec  ')} {ws_lbl}{self._c(_BOLD, cmd_disp)}  {badge}  {dur}"
            limit = len(out_lines) if full else _MAX_CMD_OUT_LINES
            body = [
                self._redact(ln) if full else _truncate(self._redact(ln), inner_w)
                for ln in out_lines[:limit]
            ]
            if not full and len(out_lines) > _MAX_CMD_OUT_LINES:
                body.append(self._c(_GRAY, f"… (+{len(out_lines) - _MAX_CMD_OUT_LINES} more lines — type 'e {event_id}' to expand)"))
            return self._card(hdr, body, width)

        return f"{ts} {eid} {self._c(_CYAN, '● Tool  ')} {tool_name} {path_lbl}  {dur}\n"

    def _sudo_outcome_badge(self, result_text: str, is_error: bool) -> tuple[str, str]:
        """Return `(colored_badge, plain_badge)` for a completed or rejected sudo call."""
        if is_error:
            low = (result_text or "").lower()
            if "denied" in low or "cancelled" in low or "canceled" in low:
                return self._c(_YELLOW + _BOLD, "⊘ DENIED"), "⊘ DENIED"
            if "timed out" in low or "timeout" in low:
                return self._c(_YELLOW + _BOLD, "⏱ TIMEOUT"), "⏱ TIMEOUT"
            if "blocked" in low or "catastrophic" in low:
                return self._c(_RED + _BOLD, "⛔ BLOCKED"), "⛔ BLOCKED"
            if "cooldown" in low:
                return self._c(_YELLOW + _BOLD, "⏳ COOLDOWN"), "⏳ COOLDOWN"
            if "not authorized" in low or "authentication" in low:
                return self._c(_RED + _BOLD, "✗ AUTH FAIL"), "✗ AUTH FAIL"
            return self._c(_RED + _BOLD, "✗ ERROR"), "✗ ERROR"

        code, _ = _parse_exec_output(result_text)
        rc = code if code is not None else 0
        if rc == 0:
            return self._c(_GREEN + _BOLD, "✓ ROOT (0)"), "✓ ROOT (0)"
        return self._c(_RED + _BOLD, f"✗ ROOT ({rc})"), f"✗ ROOT ({rc})"

    def log_sudo_pending(
        self,
        workspace: str,
        command: str,
        reason: str,
        warnings: tuple[str, ...] = (),
    ) -> None:
        """Emit an immediate live log line when the native desktop sudo popup opens."""
        try:
            with self._lock:
                ts = datetime.now().strftime("%H:%M:%S")
                cmd_preview = _truncate(self._redact(_collapse_ws(command)), 52)
                reason_preview = _truncate(self._redact(_collapse_ws(reason)), 70)
                ws_lbl = f"{workspace} # " if workspace else "# "
                risk_txt = " [HIGH RISK]" if warnings else ""
                if self._tui is not None:
                    body: list[str] = [
                        self._c(_YELLOW + _BOLD, "  ⏳ Waiting for native desktop approval + OS authentication…"),
                        self._c(_YELLOW, f"  Reason: {reason_preview}"),
                    ]
                    if warnings:
                        for w in warnings:
                            body.append(self._c(_RED + _BOLD, f"  ⚠ {w}"))
                    ev = TuiEvent(
                        0,
                        ts,
                        " SUDO ",
                        _BG_SUDO_WAIT_TAG,
                        f"⏳ Awaiting popup • {ws_lbl}{cmd_preview}",
                        "",
                        "",
                        f"PENDING{risk_txt}",
                        body,
                        expanded=False,
                        row_bg=_BG_SUDO_WAIT_ROW,
                        border_color=_YELLOW,
                    )
                    self._tui.push_event(ev)
                    return
                ts_c = self._c(_GRAY, ts)
                tag_c = self._c(_BG_SUDO_WAIT_TAG, " SUDO ")
                msg = (
                    f"{ts_c}   · {tag_c} {self._c(_YELLOW + _BOLD, '⏳ Awaiting desktop approval')} "
                    f"{self._c(_RED, ws_lbl)}{self._c(_BOLD, cmd_preview)}"
                    f"{self._c(_RED + _BOLD, risk_txt)}\n"
                )
                sys.stdout.write(msg)
                sys.stdout.flush()
        except Exception:
            pass

    def _build_tui_event(
        self,
        eid: int,
        tool_name: str,
        args: dict[str, Any] | None,
        result_text: str,
        is_error: bool,
        duration_ms: float,
    ) -> TuiEvent:
        a = args if isinstance(args, dict) else {}
        ts = datetime.now().strftime("%H:%M:%S")
        dur = f"{int(round(duration_ms))}ms"
        ws = str(a.get("workspace") or "").strip()
        rel = str(a.get("path") or a.get("source_path") or "").strip().lstrip("/")
        abs_path = self._resolve_abs_path(ws, rel) if rel else ""
        file_lbl = self._format_path(a, max_len=56) if (ws or rel) else ""

        if tool_name == "batch_ops":
            ops = a.get("operations") if isinstance(a.get("operations"), list) else []
            cls = classify_batch([op for op in ops if isinstance(op, dict)])
            pill_col, row_bg, border_col = _BATCH_STYLES.get(cls.kind, _BATCH_STYLES["batch_mixed"])
            hdr_line, snap_line, rows = _parse_batch_manifest(result_text)
            ok_n = sum(1 for r in rows if r[2] == "OK")
            err_n = sum(1 for r in rows if r[2] == "ERR")
            skip_n = sum(1 for r in rows if r[2] == "SKIP")
            total_n = len(rows) or len(ops)
            if is_error and not rows:
                badge = "✗ REJECTED"
                border_col = _RED
            elif err_n == 0 and skip_n == 0:
                badge = f"✓ {ok_n}/{total_n}"
            elif ok_n == 0:
                badge = f"✗ 0/{total_n}"
                border_col = _RED
            else:
                badge = f"⚠ {ok_n}/{total_n} ({err_n} err)"
                border_col = _YELLOW

            budget_part = ""
            if "chars" in hdr_line:
                for seg in hdr_line.split("|"):
                    if "chars" in seg:
                        budget_part = f"  {seg.strip()}"
                        break

            body: list[str] = []
            children: list[TuiEvent] = []
            if snap_line:
                body.append(self._c(_CYAN, f"  ↺ {self._redact(snap_line)}"))
            if rows:
                sections = _parse_batch_sections(result_text)
                for idx_s, tot_s, st, tname, rest in rows:
                    op_idx = int(idx_s)
                    raw_op = ops[op_idx - 1] if 1 <= op_idx <= len(ops) and isinstance(ops[op_idx - 1], dict) else {}
                    raw_op_args = raw_op.get("args") if isinstance(raw_op.get("args"), dict) else {}
                    merged_args = dict(raw_op_args)
                    if ws and not merged_args.get("workspace") and tname not in ("list_workspaces", "list_snapshots"):
                        merged_args["workspace"] = ws
                    sec = sections.get(op_idx)
                    op_text = sec[2] if sec is not None else rest
                    ms_match = _BATCH_MS_RE.search(rest)
                    op_ms = float(ms_match.group(1)) if ms_match else 0.0
                    if st == "SKIP":
                        child_ev = TuiEvent(
                            0,
                            ts,
                            "Skip  ",
                            _YELLOW,
                            f"{tname} {self._redact(rest)}",
                            "",
                            "",
                            "",
                            [self._c(_YELLOW, self._redact(op_text))] if op_text else [],
                            expanded=False,
                        )
                    else:
                        child_ev = self._build_tui_event(
                            0,
                            tname,
                            merged_args,
                            op_text,
                            st == "ERR",
                            op_ms,
                        )
                        if st == "ERR":
                            child_ev.expanded = True
                    child_ev.index_label = f"[{idx_s}/{tot_s}]"
                    children.append(child_ev)
            elif is_error:
                for eln in (result_text or "error").splitlines()[:30]:
                    body.append(self._c(_RED, "  " + self._redact(eln)))

            ws_prefix = f"({ws}) " if ws else ""
            return TuiEvent(
                eid,
                ts,
                f" {cls.tag.strip():<7}",
                pill_col,
                f"{ws_prefix}{cls.summary}",
                "",
                "",
                f"{badge}{budget_part}  {dur}",
                body,
                expanded=(err_n > 0 or is_error),
                row_bg=row_bg,
                border_color=border_col,
                children=children,
            )

        if tool_name == "read_batch_overflow":
            oid = str(a.get("overflow_id") or "")
            sl = a.get("start_line", 1)
            raw_lines = (result_text or "").splitlines()
            body = [_highlight_code(self._redact(ln), color=self._color) for ln in raw_lines[:200]]
            return TuiEvent(eid, ts, "More  ", _CYAN, f"overflow={oid} (L{sl}+)", "", "", f"{len(raw_lines)}L  {dur}", body)

        if tool_name == "run_sudo_command":
            raw_cmd = str(a.get("command") or "").strip()
            reason = _collapse_ws(str(a.get("reason") or ""))
            cmd_preview = _truncate(self._redact(_collapse_ws(raw_cmd)), 54)
            _c_badge, plain_badge = self._sudo_outcome_badge(result_text, is_error)
            body: list[str] = []
            if reason:
                body.append(self._c(_YELLOW + _BOLD, " Reason  ") + self._c(_YELLOW, self._redact(reason)))
            script_lines = raw_cmd.splitlines() or [raw_cmd]
            line_lbl = "line" if len(script_lines) == 1 else "lines"
            body.append(self._c(_BG_SUDO_TAG, f" # Root Script ({len(script_lines)} {line_lbl}) "))
            for idx, cln in enumerate(script_lines[:80], start=1):
                lno = self._c(_RED, f"{idx:>3} ")
                body.append(
                    self._c(_BG_SUDO_SCRIPT, " ")
                    + lno
                    + _highlight_code(self._redact(cln), color=self._color, bg=_BG_SUDO_SCRIPT)
                )
            if len(script_lines) > 80:
                body.append(self._c(_GRAY, f"  … (+{len(script_lines) - 80} more script lines)"))
            if is_error:
                body.append(self._c(_BG_DEL + _RED + _BOLD, " ✗ Outcome "))
                for eln in (result_text or "error").splitlines()[:40]:
                    body.append(self._c(_RED, "  " + self._redact(eln)))
            else:
                _code, out_lines = _parse_exec_output(result_text)
                if out_lines:
                    body.append(self._c(_BG_OUT + _YELLOW + _BOLD, " ↳ Output  "))
                    for oln in out_lines[:300]:
                        body.append(self._c(_BG_OUT, "  ") + _highlight_code(self._redact(oln), color=self._color, bg=_BG_OUT))
                    if len(out_lines) > 300:
                        body.append(self._c(_GRAY, f"  … (+{len(out_lines) - 300} more lines)"))
            ws_lbl = f"{ws} # " if ws else "# "
            return TuiEvent(
                eid,
                ts,
                " SUDO ",
                _BG_SUDO_TAG,
                f"{ws_lbl}{cmd_preview}",
                "",
                "",
                f"{plain_badge}  {dur}",
                body,
                expanded=True,
                row_bg=_BG_SUDO_ROW,
                border_color=_RED,
            )

        if is_error:
            body = [self._c(_RED, self._redact(ln)) for ln in (result_text or "error").splitlines()]
            return TuiEvent(eid, ts, "Error ", _RED + _BOLD, tool_name, file_lbl, abs_path, dur, body)

        if tool_name == "list_workspaces":
            body, count_meta = self._format_list_workspaces_body(result_text)
            return TuiEvent(eid, ts, "List  ", _CYAN, "workspaces", "", "", f"{count_meta}  {dur}", body)
        if tool_name == "list_files":
            body, count_meta = self._format_list_files_body(result_text)
            return TuiEvent(eid, ts, "List  ", _CYAN, "", file_lbl or "/", abs_path, f"{count_meta}  {dur}", body)
        if tool_name == "list_snapshots":
            raw_lines = [ln for ln in (result_text or "").splitlines() if ln.strip()]
            body = [self._redact(ln) for ln in raw_lines[:200]]
            if len(raw_lines) > 200:
                body.append(self._c(_GRAY, f"  … (+{len(raw_lines) - 200} more lines)"))
            return TuiEvent(eid, ts, "Snaps ", _CYAN, "snapshots", "", "", f"{len(raw_lines)}L  {dur}", body)
        if tool_name == "read_media":
            raw_lines = [ln for ln in (result_text or "").splitlines() if ln.strip()]
            meta_line = raw_lines[1] if len(raw_lines) > 1 else (raw_lines[0] if raw_lines else "")
            body = [self._c(_CYAN, self._redact(ln)) if i == 0 else self._redact(ln) for i, ln in enumerate(raw_lines[:30])]
            return TuiEvent(eid, ts, "Media ", _MAGENTA + _BOLD, "", file_lbl, abs_path, f"{_truncate(meta_line, 44)}  {dur}", body)
        if tool_name == "read_file":
            start, end = a.get("start_line"), a.get("end_line")
            span = f"(L{start or 1}-{end or 'end'})" if (start is not None or end is not None) else ""
            raw_lines = (result_text or "").splitlines()
            # Cap stored TUI preview lines at 200 for speed while keeping full readability
            shown = raw_lines[:200]
            start_num = int(start) if isinstance(start, int) and start > 0 else 1
            body = [
                f"{self._c(_GRAY, f'{start_num + i:>4} ')} {_highlight_code(self._redact(ln), color=self._color)}"
                for i, ln in enumerate(shown)
            ]
            if len(raw_lines) > 200:
                body.append(self._c(_GRAY, f"  … (+{len(raw_lines) - 200} more lines)"))
            return TuiEvent(eid, ts, "Read  ", _BLUE, span, file_lbl, abs_path, f"{len(raw_lines)}L  {dur}", body)
        if tool_name == "search_text":
            q = _truncate(self._redact(str(a.get("query") or "")), 44)
            search_file_lbl = self._format_path(a, max_len=36) if (ws or rel) else ""
            raw_lines = [ln for ln in (result_text or "").splitlines() if ln.strip()]
            hit_lines = [ln for ln in raw_lines if _SEARCH_HIT_RE.match(ln)]
            body = [self._format_search_hit_line(ln, max_loc=40) for ln in raw_lines[:100]]
            if len(raw_lines) > 100:
                body.append(self._c(_GRAY, f"  … (+{len(raw_lines) - 100} more lines)"))
            hit_count = len(hit_lines) if hit_lines else (0 if (raw_lines and raw_lines[0].startswith("No matches")) else len(raw_lines))
            return TuiEvent(eid, ts, "Search", _CYAN, self._c(_YELLOW, f'"{q}"'), search_file_lbl, abs_path, f"{hit_count} hits  {dur}", body)
        if tool_name == "write_file":
            lines = str(a.get("content") or "").splitlines()
            body = [
                f"{self._c(_BG_ADD + _FG_ADD, f'{i:>4} + ')}{_highlight_code(self._redact(ln), color=self._color, bg=_BG_ADD, default_fg=_FG_ADD)}"
                for i, ln in enumerate(lines[:200], start=1)
            ]
            if len(lines) > 200:
                body.append(self._c(_GRAY, f"  … (+{len(lines) - 200} more lines)"))
            return TuiEvent(eid, ts, "Write ", _GREEN + _BOLD, "", file_lbl, abs_path, f"+{len(lines)} lines  {dur}", body)
        if tool_name == "replace_in_file":
            hunks = _collect_replace_hunks(a)
            added = 0
            removed = 0
            body = []
            for h_idx, (old_t, new_t) in enumerate(hunks, start=1):
                if len(hunks) > 1:
                    body.append(self._c(_GRAY, f"  ── hunk {h_idx}/{len(hunks)} ──"))
                diff = list(difflib.unified_diff(old_t.splitlines(), new_t.splitlines(), lineterm="", n=2))
                added += sum(1 for d in diff if d.startswith("+") and not d.startswith("+++"))
                removed += sum(1 for d in diff if d.startswith("-") and not d.startswith("---"))
                old_no, new_no = 1, 1
                for ln in diff:
                    if ln.startswith(("---", "+++", "@@")):
                        continue
                    if ln.startswith("-"):
                        body.append(
                            f"{self._c(_BG_DEL + _FG_DEL, f'{old_no:>4} - ')}{_highlight_code(self._redact(ln[1:]), color=self._color, bg=_BG_DEL, default_fg=_FG_DEL)}"
                        )
                        old_no += 1
                    elif ln.startswith("+"):
                        body.append(
                            f"{self._c(_BG_ADD + _FG_ADD, f'{new_no:>4} + ')}{_highlight_code(self._redact(ln[1:]), color=self._color, bg=_BG_ADD, default_fg=_FG_ADD)}"
                        )
                        new_no += 1
                    else:
                        body.append(
                            f"{self._c(_GRAY, f'{new_no:>4}   ')}{_highlight_code(self._redact(ln[1:]), color=self._color)}"
                        )
                        old_no += 1
                        new_no += 1
            hunk_meta = f" ({len(hunks)} hunks)" if len(hunks) > 1 else ""
            drift_meta = "  ⚡hint" if "[FolderPass hint:" in (result_text or "") else ""
            return TuiEvent(eid, ts, "Edit  ", _YELLOW + _BOLD, "", file_lbl, abs_path, f"+{added} -{removed}{hunk_meta}{drift_meta}  {dur}", body)
        if tool_name == "run_command":
            raw_cmd = str(a.get("command") or "").strip()
            cmd_preview = _truncate(self._redact(_collapse_ws(raw_cmd)), 60)
            code, out_lines = _parse_exec_output(result_text)
            badge = f"✓ {code if code is not None else 0}" if (code is None or code == 0) else f"✗ {code}"
            body: list[str] = [self._c(_BG_CMD + _CYAN + _BOLD, " $ Command ")]
            for cln in raw_cmd.splitlines()[:80]:
                body.append(self._c(_BG_CMD, "  ") + _highlight_code(self._redact(cln), color=self._color, bg=_BG_CMD))
            if out_lines:
                body.append(self._c(_BG_OUT + _YELLOW + _BOLD, " ↳ Output  "))
                for oln in out_lines[:300]:
                    body.append(self._c(_BG_OUT, "  ") + _highlight_code(self._redact(oln), color=self._color, bg=_BG_OUT))
                if len(out_lines) > 300:
                    body.append(self._c(_GRAY, f"  … (+{len(out_lines) - 300} more lines)"))
            ws_lbl = f"{ws} $ " if ws else "$ "
            return TuiEvent(eid, ts, "Exec  ", _MAGENTA + _BOLD, f"{ws_lbl}{cmd_preview}", "", "", f"{badge}  {dur}", body)
        if tool_name == "delete_path":
            return TuiEvent(eid, ts, "Delete", _RED, "", file_lbl, abs_path, dur)
        if tool_name == "move_or_rename":
            dst = str(a.get("destination_path") or "").strip().lstrip("/")
            return TuiEvent(eid, ts, "Move  ", _YELLOW, f"→ {dst}", file_lbl, abs_path, dur)
        if "__" in tool_name:
            srv, orig = tool_name.split("__", 1)
            raw_lines = (result_text or "").splitlines()
            body = [_highlight_code(self._redact(ln), color=self._color) for ln in raw_lines[:200]]
            if len(raw_lines) > 200:
                body.append(self._c(_GRAY, f"  … (+{len(raw_lines) - 200} more lines)"))
            return TuiEvent(eid, ts, "MCP   ", _CYAN + _BOLD, f"{srv}::{orig}", file_lbl, abs_path, f"{len(raw_lines)}L  {dur}", body)
        return TuiEvent(eid, ts, "Tool  ", _CYAN, tool_name, file_lbl, abs_path, dur)

    def log_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any] | None,
        result_text: str,
        is_error: bool,
        duration_ms: float,
        *,
        source_label: str = "",
        source_kind: str = "",
    ) -> None:
        try:
            with self._lock:
                self._seq += 1
                eid = self._seq
                if self._tui is not None:
                    ev = self._build_tui_event(eid, tool_name, args, result_text, is_error, duration_ms)
                    if source_label:
                        ev.source_label = source_label
                        ev.source_color = _source_color(source_kind)
                    self._tui.push_event(ev)
                    return
                rendered = self._build_tool_view(
                    eid, tool_name, args, result_text, is_error, duration_ms, full=False
                )
                full_rendered = self._build_tool_view(
                    eid, tool_name, args, result_text, is_error, duration_ms, full=True
                )
                self._history.append((eid, tool_name, full_rendered))
                sys.stdout.write(rendered)
                sys.stdout.flush()
        except Exception:
            # Never allow console formatting issues to disrupt MCP execution.
            pass

    def start_interactive_controls(self) -> None:
        """Start a lightweight daemon thread for collapse/expand shortcuts on TTY."""
        try:
            if not sys.stdin.isatty():
                return
        except Exception:
            return

        def _loop() -> None:
            for raw in sys.stdin:
                cmd = raw.strip().lower()
                if not cmd:
                    continue
                with self._lock:
                    if cmd == "c":
                        self._compact = not self._compact
                        state = "COMPACT (1-line)" if self._compact else "PREVIEW (cards)"
                        sys.stdout.write(self._c(_CYAN, f"· View mode -> {state}\n"))
                        sys.stdout.flush()
                    elif cmd == "e" or cmd.startswith("e "):
                        target_id: int | None = None
                        parts = cmd.split()
                        if len(parts) == 2 and parts[1].lstrip("#").isdigit():
                            target_id = int(parts[1].lstrip("#"))
                        match: str | None = None
                        if target_id is None and self._history:
                            match = self._history[-1][2]
                        elif target_id is not None:
                            for eid, _name, full_txt in reversed(self._history):
                                if eid == target_id:
                                    match = full_txt
                                    break
                        if match:
                            sys.stdout.write(match)
                        else:
                            sys.stdout.write(self._c(_GRAY, "· No matching event in recent history\n"))
                        sys.stdout.flush()
                    elif cmd in ("?", "help"):
                        sys.stdout.write(
                            self._c(_GRAY, "· Keys: [c]+Enter toggle compact/cards | [e]+Enter expand latest | [e <id>]+Enter expand #id\n")
                        )
                        sys.stdout.flush()

        t = threading.Thread(target=_loop, name="folderpass-console-keys", daemon=True)
        t.start()
