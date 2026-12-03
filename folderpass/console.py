"""Gemini CLI-style, thread-safe, bounded terminal activity logger for FolderPass MCP."""

from __future__ import annotations

from datetime import datetime
import difflib
import os
import re
import shutil
import sys
import threading
from typing import Any

from .redactor import SecretRedactor

_MAX_EDIT_LINES = 12
_MAX_WRITE_LINES = 10
_MAX_CMD_OUT_LINES = 6

# ANSI 256-color / bright palette (crisp on dark & semi-transparent terminals)
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_GRAY = "\033[38;5;244m"
_BORDER = "\033[38;5;240m"
_CYAN = "\033[38;5;81m"
_BLUE = "\033[38;5;75m"
_GREEN = "\033[38;5;114m"
_YELLOW = "\033[38;5;221m"
_MAGENTA = "\033[38;5;177m"
_RED = "\033[38;5;203m"

# Subtle diff background tints (like Gemini CLI / Claude Code)
_BG_DEL = "\033[48;5;52m\033[38;5;217m"
_BG_ADD = "\033[48;5;22m\033[38;5;157m"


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


def _truncate(text: str, limit: int) -> str:
    clean = text.replace("\r", "").replace("\t", "  ")
    if limit <= 1:
        return clean[:limit]
    if len(clean) <= limit:
        return clean
    return clean[: limit - 1] + "…"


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


class TerminalActivityLogger:
    """Formats concise, color-themed, redacted, thread-safe activity for stdout."""

    def __init__(self, redactor: SecretRedactor) -> None:
        self._redactor = redactor
        self._lock = threading.Lock()
        self._color = _use_color()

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
        if "/" not in full:
            return self._c(_BOLD, _truncate(full, max_len))

        dir_part, base = full.rsplit("/", 1)
        # Keep workspace prefix + filename visible when path is very long
        if len(full) > max_len and ws and len(base) + len(ws) + 5 < max_len:
            budget = max_len - len(ws) - len(base) - 4
            tail_dir = dir_part[len(ws) :].lstrip("/")
            if budget > 4 and len(tail_dir) > budget:
                dir_part = f"{ws}/…/{tail_dir[-(budget - 2):].lstrip('/')}"
            elif budget <= 4:
                dir_part = f"{ws}/…"
        else:
            dir_part = _truncate(dir_part, max(10, max_len - len(base) - 1))

        return self._c(_GRAY, dir_part + "/") + self._c(_BOLD, _truncate(base, max_len))

    def _card(self, header: str, body_lines: list[str], width: int) -> str:
        top = self._c(_BORDER, "╭─ ") + header
        bottom = self._c(_BORDER, "╰" + "─" * min(width - 2, 72))
        if not body_lines:
            return top + "\n" + bottom + "\n"
        mid = "\n".join(self._c(_BORDER, "│ ") + ln for ln in body_lines)
        return f"{top}\n{mid}\n{bottom}\n"

    def format_http(self, method: str, clean_path: str, status: str) -> str:
        ts = self._c(_GRAY, datetime.now().strftime("%H:%M:%S"))
        if clean_path == "/mcp" and method == "GET" and status == "405":
            return f"{ts} {self._c(_GRAY, '· Probe ')} {self._c(_GRAY, 'GET /mcp -> 405 (SSE ok)')}\n"
        if clean_path == "/mcp" and method == "POST" and status == "202":
            return f"{ts} {self._c(_GRAY, '· Event ')} {self._c(_GRAY, 'POST /mcp -> 202 (ack)')}\n"
        if clean_path.startswith(("/oauth", "/authorize", "/token", "/register", "/.well-known")):
            color = _GREEN if status.startswith("2") else _YELLOW
            return f"{ts} {self._c(color, '· Auth  ')} {method} {clean_path} -> {self._c(color, status)}\n"
        color = _RED if status.startswith(("4", "5")) else _GRAY
        return f"{ts} {self._c(color, '· HTTP  ')} {method} {clean_path} -> {self._c(color, status)}\n"

    def log_http(self, method: str, clean_path: str, status: str) -> None:
        try:
            rendered = self.format_http(method, clean_path, status)
            with self._lock:
                sys.stdout.write(rendered)
                sys.stdout.flush()
        except Exception:
            pass

    def format_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any] | None,
        result_text: str,
        is_error: bool,
        duration_ms: float,
    ) -> str:
        a = args if isinstance(args, dict) else {}
        width = _term_width()
        inner_w = max(40, width - 6)
        ts = self._c(_GRAY, datetime.now().strftime("%H:%M:%S"))
        dur = self._c(_GRAY, f"{int(round(duration_ms))}ms")
        path_lbl = self._format_path(a, max_len=max(24, width - 34))

        if is_error:
            first_err = _truncate(self._redact((result_text or "error").splitlines()[0]), inner_w)
            hdr = f"{ts} {self._c(_RED + _BOLD, '✗ Error ')} {tool_name} {path_lbl}  {dur}"
            return self._card(hdr, [self._c(_RED, first_err)], width)

        if tool_name == "list_workspaces":
            return f"{ts} {self._c(_CYAN, '● List  ')} {self._c(_BOLD, 'workspaces')}  {dur}\n"

        if tool_name == "list_files":
            return f"{ts} {self._c(_CYAN, '● List  ')} {path_lbl or '/'}  {dur}\n"

        if tool_name == "read_file":
            start = a.get("start_line")
            end = a.get("end_line")
            span = ""
            if start is not None or end is not None:
                span = self._c(_GRAY, f" (L{start or 1}-{end or 'end'})")
            return f"{ts} {self._c(_BLUE, '● Read  ')} {path_lbl}{span}  {dur}\n"

        if tool_name == "search_text":
            query = _truncate(self._redact(str(a.get("query") or "")), 48)
            q_lbl = self._c(_YELLOW, f'"{query}"')
            return f"{ts} {self._c(_CYAN, '● Search')} {path_lbl}  {q_lbl}  {dur}\n"

        if tool_name == "list_snapshots":
            return f"{ts} {self._c(_CYAN, '● Snaps ')} list snapshots  {dur}\n"

        if tool_name == "create_directory":
            return f"{ts} {self._c(_GREEN, '● Mkdir ')} {path_lbl}  {dur}\n"

        if tool_name == "move_or_rename":
            dst = str(a.get("destination_path") or "").strip().lstrip("/")
            return f"{ts} {self._c(_YELLOW, '● Move  ')} {path_lbl} → {self._c(_BOLD, _truncate(dst, 40))}  {dur}\n"

        if tool_name == "write_binary_file":
            return f"{ts} {self._c(_GREEN, '● Write ')} {path_lbl} {self._c(_GRAY, '(binary)')}  {dur}\n"

        if tool_name == "delete_path":
            return f"{ts} {self._c(_RED, '● Delete')} {path_lbl}  {dur}\n"

        if tool_name == "download_url_to_file":
            url = _truncate(str(a.get("url") or ""), 48)
            return f"{ts} {self._c(_MAGENTA, '● Fetch ')} {url} → {path_lbl}  {dur}\n"

        if tool_name == "write_file":
            lines = str(a.get("content") or "").splitlines()
            stat = self._c(_GREEN, f"+{len(lines)} lines")
            hdr = f"{ts} {self._c(_GREEN + _BOLD, '✎ Write ')} {path_lbl}  {stat}  {dur}"
            body: list[str] = []
            for idx, ln in enumerate(lines[:_MAX_WRITE_LINES], start=1):
                safe = _truncate(self._redact(ln), inner_w - 6)
                lno = self._c(_GRAY, f"{idx:>3} ")
                body.append(lno + self._c(_BG_ADD, f"+ {safe}"))
            if len(lines) > _MAX_WRITE_LINES:
                body.append(self._c(_GRAY, f"    … (+{len(lines) - _MAX_WRITE_LINES} more lines)"))
            return self._card(hdr, body, width)

        if tool_name == "replace_in_file":
            old_lines = str(a.get("old_text") or "").splitlines()
            new_lines = str(a.get("new_text") or "").splitlines()
            diff = list(difflib.unified_diff(old_lines, new_lines, lineterm="", n=1))
            added = sum(1 for d in diff if d.startswith("+") and not d.startswith("+++"))
            removed = sum(1 for d in diff if d.startswith("-") and not d.startswith("---"))
            stat = f"{self._c(_GREEN, f'+{added}')} {self._c(_RED, f'-{removed}')}"
            hdr = f"{ts} {self._c(_YELLOW + _BOLD, '✎ Edit  ')} {path_lbl}  {stat}  {dur}"

            body = []
            rendered_diff = [d for d in diff if not d.startswith(("---", "+++", "@@"))]
            for ln in rendered_diff[:_MAX_EDIT_LINES]:
                safe = _truncate(self._redact(ln[1:]), inner_w - 3)
                if ln.startswith("-"):
                    body.append(self._c(_BG_DEL, f"- {safe}"))
                elif ln.startswith("+"):
                    body.append(self._c(_BG_ADD, f"+ {safe}"))
                else:
                    body.append(self._c(_GRAY, f"  {safe}"))
            if len(rendered_diff) > _MAX_EDIT_LINES:
                body.append(self._c(_GRAY, f"… (+{len(rendered_diff) - _MAX_EDIT_LINES} more diff lines)"))
            return self._card(hdr, body, width)

        if tool_name == "run_command":
            ws = str(a.get("workspace") or "").strip()
            cmd = _truncate(self._redact(_collapse_ws(str(a.get("command") or ""))), max(24, width - 38))
            exit_code, out_lines = _parse_exec_output(result_text)
            if exit_code is None or exit_code == 0:
                badge = self._c(_GREEN, f"✓ {exit_code if exit_code is not None else 0}")
            else:
                badge = self._c(_RED, f"✗ {exit_code}")
            ws_lbl = self._c(_GRAY, f"{ws} $ ") if ws else "$ "
            hdr = f"{ts} {self._c(_MAGENTA + _BOLD, '▶ Exec  ')} {ws_lbl}{self._c(_BOLD, cmd)}  {badge}  {dur}"
            body = [
                _truncate(self._redact(ln), inner_w)
                for ln in out_lines[:_MAX_CMD_OUT_LINES]
            ]
            if len(out_lines) > _MAX_CMD_OUT_LINES:
                body.append(self._c(_GRAY, f"… (+{len(out_lines) - _MAX_CMD_OUT_LINES} more lines)"))
            return self._card(hdr, body, width)

        return f"{ts} {self._c(_CYAN, '● Tool  ')} {tool_name} {path_lbl}  {dur}\n"

    def log_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any] | None,
        result_text: str,
        is_error: bool,
        duration_ms: float,
    ) -> None:
        try:
            rendered = self.format_tool_call(tool_name, args, result_text, is_error, duration_ms)
            with self._lock:
                sys.stdout.write(rendered)
                sys.stdout.flush()
        except Exception:
            # Never allow console formatting issues to disrupt MCP execution.
            pass
