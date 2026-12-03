"""Thread-safe, bounded terminal activity logger for FolderPass MCP."""

from __future__ import annotations

from datetime import datetime
import os
import sys
import threading
from typing import Any

from .redactor import SecretRedactor

_MAX_PREVIEW_LINES = 6
_MAX_CMD_OUT_LINES = 4
_MAX_LINE_CHARS = 100

_RESET = "\033[0m"
_DIM = "\033[2m"
_CYAN = "\033[36m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_MAGENTA = "\033[35m"
_RED = "\033[31m"


def _use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def _truncate(text: str, limit: int = _MAX_LINE_CHARS) -> str:
    single = text.replace("\r", "").replace("\t", "  ")
    if len(single) <= limit:
        return single
    return single[: limit - 1] + "…"


def _target_label(args: dict[str, Any]) -> str:
    ws = str(args.get("workspace") or "").strip()
    rel = str(args.get("path") or args.get("source_path") or "").strip().lstrip("/")
    if ws and rel:
        return f"{ws}/{rel}"
    return ws or rel or ""


class TerminalActivityLogger:
    """Formats concise, redacted, thread-safe tool activity lines for stdout."""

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

    def _preview_block(self, lines: list[str], *, max_lines: int, prefix: str = "  │ ") -> list[str]:
        out: list[str] = []
        shown = lines[:max_lines]
        for line in shown:
            safe = _truncate(self._redact(line))
            out.append(self._c(_DIM, prefix) + safe)
        remaining = len(lines) - len(shown)
        if remaining > 0:
            out.append(self._c(_DIM, f"{prefix}… (+{remaining} more lines)"))
        return out

    def format_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any] | None,
        result_text: str,
        is_error: bool,
        duration_ms: float,
    ) -> str:
        a = args if isinstance(args, dict) else {}
        ts = datetime.now().strftime("%H:%M:%S")
        dur = f"{int(round(duration_ms))}ms"
        target = _target_label(a)

        if is_error:
            first_err = _truncate(self._redact((result_text or "error").splitlines()[0]))
            tag = self._c(_RED, "ERROR ")
            detail = f"{tool_name} {target}".strip()
            return f"{self._c(_DIM, f'[{ts}]')} {tag} {detail} {self._c(_DIM, f'[{dur}]')} — {first_err}\n"

        previews: list[str] = []

        if tool_name == "list_workspaces":
            tag = self._c(_CYAN, "LIST  ")
            summary = "workspaces"
        elif tool_name == "list_files":
            tag = self._c(_CYAN, "LIST  ")
            summary = target or "/"
        elif tool_name == "read_file":
            tag = self._c(_CYAN, "READ  ")
            start = a.get("start_line")
            end = a.get("end_line")
            span = ""
            if start is not None or end is not None:
                span = f" (L{start or 1}-{end or 'end'})"
            summary = f"{target}{span}"
        elif tool_name == "search_text":
            tag = self._c(_CYAN, "SEARCH")
            query = _truncate(self._redact(str(a.get("query") or "")), 60)
            summary = f'{target} "{query}"'.strip()
        elif tool_name == "list_snapshots":
            tag = self._c(_CYAN, "SNAP  ")
            summary = "list snapshots"
        elif tool_name == "create_directory":
            tag = self._c(_GREEN, "MKDIR ")
            summary = target
        elif tool_name == "write_file":
            tag = self._c(_GREEN, "WRITE ")
            content = str(a.get("content") or "")
            lines = content.splitlines()
            summary = f"{target} ({len(lines)} lines)"
            if lines:
                previews = self._preview_block(lines, max_lines=_MAX_PREVIEW_LINES)
        elif tool_name == "replace_in_file":
            tag = self._c(_YELLOW, "EDIT  ")
            old_lines = str(a.get("old_text") or "").splitlines()
            new_lines = str(a.get("new_text") or "").splitlines()
            summary = f"{target} (+{len(new_lines)}/-{len(old_lines)})"
            diff_lines: list[str] = []
            for ln in old_lines[:3]:
                diff_lines.append(self._c(_RED, "- ") + _truncate(self._redact(ln)))
            if len(old_lines) > 3:
                diff_lines.append(self._c(_DIM, f"  … (-{len(old_lines) - 3} more removed)"))
            for ln in new_lines[:3]:
                diff_lines.append(self._c(_GREEN, "+ ") + _truncate(self._redact(ln)))
            if len(new_lines) > 3:
                diff_lines.append(self._c(_DIM, f"  … (+{len(new_lines) - 3} more added)"))
            previews = [self._c(_DIM, "  │ ") + d for d in diff_lines]
        elif tool_name == "move_or_rename":
            tag = self._c(_YELLOW, "MOVE  ")
            dst = str(a.get("destination_path") or "").strip().lstrip("/")
            summary = f"{target} -> {dst}"
        elif tool_name == "write_binary_file":
            tag = self._c(_GREEN, "WRITE ")
            summary = f"{target} (binary)"
        elif tool_name == "delete_path":
            tag = self._c(_RED, "DELETE")
            summary = target
        elif tool_name == "download_url_to_file":
            tag = self._c(_MAGENTA, "FETCH ")
            url = _truncate(str(a.get("url") or ""), 60)
            summary = f"{url} -> {target}"
        elif tool_name == "run_command":
            tag = self._c(_MAGENTA, "EXEC  ")
            cmd = _truncate(self._redact(str(a.get("command") or "")), 80)
            ws = str(a.get("workspace") or "").strip()
            summary = f"{ws} $ {cmd}".strip()
            out_lines = [ln for ln in (result_text or "").splitlines() if ln.strip()]
            if out_lines:
                previews = self._preview_block(out_lines, max_lines=_MAX_CMD_OUT_LINES)
        else:
            tag = self._c(_CYAN, "TOOL  ")
            summary = f"{tool_name} {target}".strip()

        header = f"{self._c(_DIM, f'[{ts}]')} {tag} {summary} {self._c(_DIM, f'[{dur}]')}"
        if previews:
            return header + "\n" + "\n".join(previews) + "\n"
        return header + "\n"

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
