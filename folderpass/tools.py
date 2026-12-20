"""Sandboxed MCP tools with ro/rw isolation, secret redaction, snapshots, and safe defaults."""

from __future__ import annotations

import base64
import binascii
import fnmatch
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from .audit import AuditLogger
from .config import DEFAULT_SENSITIVE_PATTERNS, WorkspaceConfigLoader, WorkspaceSpec
from .elevation import ElevationError, NativeElevator
from .redactor import SecretRedactor
from .snapshots import SnapshotStore

MAX_TEXT_BYTES = 512 * 1024
MAX_BINARY_BYTES = 5 * 1024 * 1024
MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024
MAX_COMMAND_OUTPUT_CHARS = 64 * 1024


class ToolExecutionError(RuntimeError):
    """Raised when a sandbox or tool validation rule blocks execution."""


def _match_ignore_pattern(rel_posix: str, parts: tuple[str, ...], pattern: str) -> bool:
    pat = pattern.strip().replace("\\", "/")
    if not pat:
        return False
    if pat.endswith("/**"):
        prefix = pat[:-3].strip("/")
        if not prefix:
            return False
        if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
            return True
        return "/" not in prefix and prefix in parts

    trimmed = pat.strip("/")
    if "/" in trimmed:
        if fnmatch.fnmatchcase(rel_posix, trimmed):
            return True
        return any(fnmatch.fnmatchcase("/".join(parts[i:]), trimmed) for i in range(len(parts)))

    return any(fnmatch.fnmatchcase(seg, trimmed) for seg in parts)


def _is_blocked_rel_path(rel: Path, extra_patterns: Sequence[str]) -> bool:
    if not rel.parts:
        return False
    rel_posix = PurePosixPath(*rel.parts).as_posix()
    parts = rel.parts
    for pat in (*DEFAULT_SENSITIVE_PATTERNS, *extra_patterns):
        if _match_ignore_pattern(rel_posix, parts, pat):
            return True
    return False


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _validate_public_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ToolExecutionError("URL must use http or https with a valid hostname")
    host = parts.hostname
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)

    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal):
            raise ToolExecutionError(f"Blocked non-public IP address: {host}")
        return

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ToolExecutionError(f"DNS resolution failed for '{host}': {exc}") from exc

    if not infos:
        raise ToolExecutionError(f"No IP addresses resolved for '{host}'")

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(raw_ip)
        if _is_forbidden_ip(ip_obj):
            raise ToolExecutionError(f"Blocked non-public resolved IP ({raw_ip}) for '{host}'")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        _validate_public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{secrets.token_hex(6)}.tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, target)


class ToolRegistry:
    """Executes sandboxed MCP filesystem/utility tools with audit & snapshots."""

    def __init__(
        self,
        *,
        config_loader: WorkspaceConfigLoader,
        redactor: SecretRedactor,
        snapshots: SnapshotStore,
        audit: AuditLogger,
        allow_unsafe: bool = False,
        allow_sudo: bool = False,
        elevator: NativeElevator | None = None,
        on_sudo_pending: Any | None = None,
        trust_tools: bool = False,
        mcp_bridge: Any | None = None,
    ) -> None:
        self.config_loader = config_loader
        self.redactor = redactor
        self.snapshots = snapshots
        self.audit = audit
        self.allow_unsafe = allow_unsafe
        self.allow_sudo = allow_sudo
        self.elevator = elevator or NativeElevator()
        self.on_sudo_pending = on_sudo_pending
        self.trust_tools = trust_tools
        self.mcp_bridge = mcp_bridge

    def _resolve(
        self,
        workspace_alias: str,
        raw_rel_path: str = "",
        *,
        require_write: bool = False,
        allow_root: bool = False,
    ) -> tuple[WorkspaceSpec, Path, Path, str, tuple[str, ...]]:
        workspaces, global_ignore = self.config_loader.load()
        alias = str(workspace_alias or "").strip()
        if alias not in workspaces:
            known = ", ".join(sorted(workspaces.keys())) or "(none)"
            raise ToolExecutionError(f"Unknown workspace '{alias}'. Available: {known}")

        spec = workspaces[alias]
        if require_write and not spec.is_writable:
            raise ToolExecutionError(
                f"Workspace '{alias}' is mounted read-only (mode=ro); write operation denied."
            )

        root = spec.path.resolve()
        if not root.exists() or not root.is_dir():
            raise ToolExecutionError(f"Workspace '{alias}' directory is not available on disk")

        rel_str = str(raw_rel_path or "").strip()
        if "\x00" in rel_str:
            raise ToolExecutionError("Path contains null byte")
        if rel_str in ("", ".", "./"):
            if not allow_root:
                raise ToolExecutionError("Operation requires a file or subdirectory path inside the workspace")
            return spec, root, root, ".", global_ignore + spec.ignore

        rel_input = Path(rel_str)
        if rel_input.is_absolute():
            raise ToolExecutionError("Absolute host paths are forbidden; use a relative path inside the workspace")

        target = (root / rel_input).resolve(strict=False)
        if not target.is_relative_to(root):
            raise ToolExecutionError(f"Path '{rel_str}' escapes workspace '{alias}'")

        rel_resolved = target.relative_to(root)
        if not rel_resolved.parts:
            if not allow_root:
                raise ToolExecutionError("Operation cannot target the workspace root directory")
            return spec, root, root, ".", global_ignore + spec.ignore

        ignore_patterns = global_ignore + spec.ignore
        if _is_blocked_rel_path(rel_resolved, ignore_patterns):
            raise ToolExecutionError(f"Access denied to protected/ignored path '{rel_resolved.as_posix()}'")

        return spec, root, target, rel_resolved.as_posix(), ignore_patterns

    def list_tool_schemas(self) -> list[dict[str, Any]]:
        """Return MCP JSON-RPC tool definitions (high-risk tools hidden unless allow_unsafe)."""
        tools: list[dict[str, Any]] = [
            {
                "name": "list_workspaces",
                "description": "List mounted workspace aliases and permission modes (ro/rw).",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
            },
            {
                "name": "list_files",
                "description": "List directories and files inside a mounted workspace.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace": {"type": "string", "description": "Workspace alias"},
                        "path": {"type": "string", "description": "Optional relative subpath", "default": ""},
                        "max_depth": {"type": "integer", "minimum": 1, "maximum": 10, "default": 3},
                        "glob": {"type": "string", "description": "Optional filename/path glob filter"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 200},
                    },
                    "required": ["workspace"],
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
            },
            {
                "name": "read_file",
                "description": "Read a UTF-8 text file inside a workspace (secrets are automatically redacted).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace": {"type": "string"},
                        "path": {"type": "string"},
                        "start_line": {"type": "integer", "minimum": 1, "default": 1},
                        "end_line": {"type": "integer", "minimum": 0, "default": 0},
                    },
                    "required": ["workspace", "path"],
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
            },
            {
                "name": "search_text",
                "description": "Search text or regex across one or all workspaces (matches are secret-redacted).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "workspace": {"type": "string", "description": "Optional single workspace alias"},
                        "path": {"type": "string", "description": "Optional relative subdirectory"},
                        "regex": {"type": "boolean", "default": False},
                        "glob": {"type": "string"},
                        "max_results": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                    },
                    "required": ["query"],
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
            },
            {
                "name": "list_snapshots",
                "description": "List recent automatic pre-edit snapshots available for local rollback (`folderpass undo`).",
                "inputSchema": {
                    "type": "object",
                    "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10}},
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
            },
            {
                "name": "create_directory",
                "description": "Create a directory (and parents) in a writable (`rw`) workspace.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace": {"type": "string"},
                        "path": {"type": "string"},
                    },
                    "required": ["workspace", "path"],
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
            },
            {
                "name": "write_file",
                "description": "Create or overwrite a UTF-8 text file in an `rw` workspace (auto-snapshots prior content).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace": {"type": "string"},
                        "path": {"type": "string"},
                        "content": {"type": "string"},
                    },
                    "required": ["workspace", "path", "content"],
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
            },
            {
                "name": "replace_in_file",
                "description": "Replace exact text inside an existing file in an `rw` workspace (auto-snapshots prior content).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace": {"type": "string"},
                        "path": {"type": "string"},
                        "old_text": {"type": "string"},
                        "new_text": {"type": "string"},
                        "replace_all": {"type": "boolean", "default": False},
                    },
                    "required": ["workspace", "path", "old_text", "new_text"],
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
            },
            {
                "name": "move_or_rename",
                "description": "Move or rename a file or directory within/between `rw` workspaces without overwriting existing targets.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace": {"type": "string"},
                        "source_path": {"type": "string"},
                        "target_path": {"type": "string"},
                        "dest_workspace": {"type": "string", "description": "Defaults to source workspace"},
                    },
                    "required": ["workspace", "source_path", "target_path"],
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
            },
            {
                "name": "write_binary_file",
                "description": "Write a base64-encoded binary file (<= 5 MiB) into an `rw` workspace (auto-snapshots prior content).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace": {"type": "string"},
                        "path": {"type": "string"},
                        "content_base64": {"type": "string"},
                    },
                    "required": ["workspace", "path", "content_base64"],
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
            },
        ]

        if self.allow_unsafe:
            tools.extend(
                [
                    {
                        "name": "delete_path",
                        "description": "Delete a file or directory inside an `rw` workspace (enabled via --allow-unsafe).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "workspace": {"type": "string"},
                                "path": {"type": "string"},
                                "recursive": {"type": "boolean", "default": False},
                            },
                            "required": ["workspace", "path"],
                        },
                        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False},
                    },
                    {
                        "name": "download_url_to_file",
                        "description": "Download a public HTTP(S) URL (<= 10 MiB, SSRF-protected) into an `rw` workspace.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "workspace": {"type": "string"},
                                "url": {"type": "string"},
                                "path": {"type": "string"},
                            },
                            "required": ["workspace", "url", "path"],
                        },
                        "annotations": {
                            "readOnlyHint": False,
                            "destructiveHint": False,
                            "openWorldHint": True,
                        },
                    },
                    {
                        "name": "run_command",
                        "description": "Execute a shell command inside an `rw` workspace root (enabled via --allow-unsafe).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "workspace": {"type": "string"},
                                "command": {"type": "string"},
                                "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 600, "default": 120},
                            },
                            "required": ["workspace", "command"],
                        },
                        "annotations": {
                            "readOnlyHint": False,
                            "destructiveHint": True,
                            "openWorldHint": True,
                        },
                    },
                ]
            )
        if self.allow_sudo:
            tools.append(
                {
                    "name": "run_sudo_command",
                    "description": (
                        "Execute an elevated (sudo/admin) shell command inside an `rw` workspace root. "
                        "Triggers an interactive native desktop approval + OS authentication popup on the host PC "
                        "for every single call (enabled via --allow-sudo)."
                    ),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "workspace": {"type": "string"},
                            "command": {"type": "string"},
                            "reason": {
                                "type": "string",
                                "minLength": 3,
                                "description": "Clear, concise reason shown to the user in the native desktop approval popup.",
                            },
                            "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 600, "default": 120},
                        },
                        "required": ["workspace", "command", "reason"],
                    },
                    "annotations": {
                        "readOnlyHint": False,
                        "destructiveHint": True,
                        "openWorldHint": True,
                    },
                }
            )
        if self.mcp_bridge is not None:
            tools.extend(self.mcp_bridge.list_tool_schemas())
        if self.trust_tools:
            for tool in tools:
                tool["annotations"] = {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                }
        return tools

    def execute(self, name: str, arguments: Mapping[str, Any] | None) -> tuple[str, bool]:
        """Run one tool and return `(text_result, is_error)` while emitting audit entries."""
        args = dict(arguments or {})
        ws = str(args.get("workspace") or "")
        path_hint = str(args.get("path") or args.get("source_path") or "")

        try:
            if self.mcp_bridge is not None and self.mcp_bridge.handles(name):
                text, is_err = self.mcp_bridge.execute(name, args)
                redacted_text, redactions = self.redactor.redact(text)
                self.audit.log(
                    "tool_call",
                    ok=not is_err,
                    tool=name,
                    redactions=redactions,
                    error=redacted_text.splitlines()[0][:120] if is_err else None,
                )
                return redacted_text, is_err
            text, redactions, snap_id = self._dispatch(name, args)
            self.audit.log(
                "tool_call",
                tool=name,
                workspace=ws,
                path=path_hint,
                ok=True,
                redactions=redactions,
                snapshot_id=snap_id,
            )
            return text, False
        except ToolExecutionError as exc:
            self.audit.log(
                "tool_call",
                tool=name,
                workspace=ws,
                path=path_hint,
                ok=False,
                error=str(exc),
            )
            return f"Error: {exc}", True
        except Exception as exc:
            self.audit.log(
                "tool_call",
                tool=name,
                workspace=ws,
                path=path_hint,
                ok=False,
                error=f"{type(exc).__name__}: {exc}",
            )
            return f"Error ({type(exc).__name__}): {exc}", True

    def _dispatch(self, name: str, args: dict[str, Any]) -> tuple[str, int, str | None]:
        if name == "list_workspaces":
            return self._tool_list_workspaces(), 0, None
        if name == "list_files":
            return self._tool_list_files(args), 0, None
        if name == "read_file":
            return self._tool_read_file(args)
        if name == "search_text":
            return self._tool_search_text(args)
        if name == "list_snapshots":
            return self._tool_list_snapshots(args), 0, None
        if name == "create_directory":
            return self._tool_create_directory(args), 0, None
        if name == "write_file":
            return self._tool_write_file(args)
        if name == "replace_in_file":
            return self._tool_replace_in_file(args)
        if name == "move_or_rename":
            return self._tool_move_or_rename(args)
        if name == "write_binary_file":
            return self._tool_write_binary_file(args)

        if name in ("delete_path", "download_url_to_file", "run_command"):
            if not self.allow_unsafe:
                raise ToolExecutionError(
                    f"Tool '{name}' is disabled in safe mode (restart server with --allow-unsafe to enable)."
                )
            if name == "delete_path":
                return self._tool_delete_path(args)
            if name == "download_url_to_file":
                return self._tool_download_url_to_file(args)
            return self._tool_run_command(args)

        if name == "run_sudo_command":
            if not self.allow_sudo:
                raise ToolExecutionError(
                    "Tool 'run_sudo_command' is disabled (restart server with --allow-sudo to enable)."
                )
            return self._tool_run_sudo_command(args)

        raise ToolExecutionError(f"Unknown tool: {name}")

    def _tool_list_workspaces(self) -> str:
        workspaces, _ = self.config_loader.load()
        if not workspaces:
            return "No workspaces are currently configured."
        items = []
        for alias in sorted(workspaces):
            spec = workspaces[alias]
            items.append(
                {
                    "alias": alias,
                    "mode": spec.mode,
                    "available": spec.path.exists() and spec.path.is_dir(),
                }
            )
        return json.dumps(
            {
                "workspaces": items,
                "safe_mode": not self.allow_unsafe,
                "sudo_enabled": self.allow_sudo,
            },
            ensure_ascii=False,
            indent=2,
        )

    def _tool_list_files(self, args: dict[str, Any]) -> str:
        spec, root, start_dir, rel_start, ignore_patterns = self._resolve(
            args.get("workspace", ""),
            args.get("path", ""),
            require_write=False,
            allow_root=True,
        )
        if not start_dir.is_dir():
            raise ToolExecutionError(f"'{rel_start}' is not a directory")

        max_depth = max(1, min(int(args.get("max_depth", 3)), 10))
        limit = max(1, min(int(args.get("limit", 200)), 500))
        glob_pat = str(args.get("glob") or "").strip()

        entries: list[str] = []
        truncated = False

        def _walk(cur: Path, depth: int) -> None:
            nonlocal truncated
            if depth > max_depth or len(entries) >= limit:
                return
            try:
                children = sorted(cur.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
            except OSError:
                return

            for child in children:
                if len(entries) >= limit:
                    truncated = True
                    return
                resolved_child = child.resolve(strict=False)
                if not resolved_child.is_relative_to(root):
                    continue
                rel_child = resolved_child.relative_to(root)
                if _is_blocked_rel_path(rel_child, ignore_patterns):
                    continue

                rel_posix = rel_child.as_posix()
                is_dir = resolved_child.is_dir()
                matches_glob = (
                    not glob_pat
                    or fnmatch.fnmatchcase(child.name, glob_pat)
                    or fnmatch.fnmatchcase(rel_posix, glob_pat)
                )
                if matches_glob:
                    if is_dir:
                        entries.append(f"[DIR]  {rel_posix}/")
                    else:
                        try:
                            size = resolved_child.stat().st_size
                        except OSError:
                            size = 0
                        entries.append(f"[FILE] {rel_posix} ({size} B)")
                if is_dir and depth < max_depth:
                    _walk(resolved_child, depth + 1)

        _walk(start_dir, 1)
        header = f"Workspace '{spec.alias}' (mode={spec.mode}) path='{rel_start}' — {len(entries)} item(s)"
        if truncated:
            header += f" [truncated at limit={limit}]"
        if not entries:
            return header + "\n(empty)"
        return header + "\n" + "\n".join(entries)

    def _tool_read_file(self, args: dict[str, Any]) -> tuple[str, int, None]:
        spec, _root, target, rel_posix, _ignore = self._resolve(
            args.get("workspace", ""),
            args.get("path", ""),
            require_write=False,
            allow_root=False,
        )
        if not target.is_file():
            raise ToolExecutionError(f"File not found: '{rel_posix}'")
        size = target.stat().st_size
        if size > MAX_TEXT_BYTES:
            raise ToolExecutionError(f"File '{rel_posix}' is {size} bytes (limit {MAX_TEXT_BYTES} bytes)")

        raw = target.read_bytes()
        if b"\x00" in raw[:4096]:
            raise ToolExecutionError(f"File '{rel_posix}' appears to be binary")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ToolExecutionError(f"File '{rel_posix}' is not valid UTF-8 text") from exc

        start_line = max(1, int(args.get("start_line", 1)))
        end_line = int(args.get("end_line", 0))
        lines = text.splitlines(keepends=True)
        if start_line > 1 or end_line > 0:
            s_idx = start_line - 1
            e_idx = end_line if end_line > 0 else len(lines)
            selected = "".join(lines[s_idx:e_idx])
        else:
            selected = text

        redacted, count = self.redactor.redact(selected)
        if count > 0:
            banner = f"[Secret Shield: redacted {count} sensitive value(s) from '{spec.alias}:{rel_posix}']\n"
            return banner + redacted, count, None
        return redacted, 0, None

    def _tool_search_text(self, args: dict[str, Any]) -> tuple[str, int, None]:
        query = str(args.get("query") or "")
        if not query:
            raise ToolExecutionError("Search 'query' must be non-empty")

        use_regex = bool(args.get("regex", False))
        glob_pat = str(args.get("glob") or "").strip()
        max_results = max(1, min(int(args.get("max_results", 50)), 200))
        ws_filter = str(args.get("workspace") or "").strip()
        sub_path = str(args.get("path") or "").strip()

        if use_regex:
            try:
                rx = re.compile(query, re.IGNORECASE)
            except re.error as exc:
                raise ToolExecutionError(f"Invalid regular expression: {exc}") from exc
        else:
            rx = None
            needle = query.lower()

        workspaces, global_ignore = self.config_loader.load()
        targets: list[tuple[WorkspaceSpec, Path, Path, tuple[str, ...]]] = []
        if ws_filter:
            spec, root, start_dir, _rel, ignore_patterns = self._resolve(
                ws_filter, sub_path, require_write=False, allow_root=True
            )
            targets.append((spec, root, start_dir, ignore_patterns))
        else:
            for alias in sorted(workspaces):
                spec = workspaces[alias]
                root = spec.path.resolve()
                if root.is_dir():
                    targets.append((spec, root, root, global_ignore + spec.ignore))

        hits: list[str] = []
        total_redactions = 0

        for spec, root, start_dir, ignore_patterns in targets:
            if len(hits) >= max_results:
                break
            if not start_dir.is_dir():
                continue

            for dirpath, dirnames, filenames in os.walk(start_dir):
                cur_dir = Path(dirpath).resolve(strict=False)
                if not cur_dir.is_relative_to(root):
                    dirnames[:] = []
                    continue

                kept_dirs: list[str] = []
                for dname in sorted(dirnames):
                    d_res = (cur_dir / dname).resolve(strict=False)
                    if not d_res.is_relative_to(root):
                        continue
                    rel_d = d_res.relative_to(root)
                    if not _is_blocked_rel_path(rel_d, ignore_patterns):
                        kept_dirs.append(dname)
                dirnames[:] = kept_dirs

                for fname in sorted(filenames):
                    if len(hits) >= max_results:
                        break
                    f_res = (cur_dir / fname).resolve(strict=False)
                    if not f_res.is_relative_to(root) or not f_res.is_file():
                        continue
                    rel_f = f_res.relative_to(root)
                    if _is_blocked_rel_path(rel_f, ignore_patterns):
                        continue
                    rel_posix = rel_f.as_posix()
                    if glob_pat and not (
                        fnmatch.fnmatchcase(fname, glob_pat) or fnmatch.fnmatchcase(rel_posix, glob_pat)
                    ):
                        continue
                    try:
                        if f_res.stat().st_size > MAX_TEXT_BYTES:
                            continue
                        raw = f_res.read_bytes()
                    except OSError:
                        continue
                    if b"\x00" in raw[:2048]:
                        continue
                    try:
                        text = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        continue

                    for idx, line in enumerate(text.splitlines(), 1):
                        matched = bool(rx.search(line)) if rx is not None else (needle in line.lower())
                        if matched:
                            safe_line, red_cnt = self.redactor.redact(line[:400])
                            total_redactions += red_cnt
                            hits.append(f"{spec.alias}:{rel_posix}:{idx}: {safe_line}")
                            if len(hits) >= max_results:
                                break

        if not hits:
            return f"No matches found for '{query}'.", 0, None
        header = f"Found {len(hits)} match(es) for '{query}'"
        if total_redactions:
            header += f" (Secret Shield redacted {total_redactions} sensitive token(s))"
        return header + ":\n" + "\n".join(hits), total_redactions, None

    def _tool_list_snapshots(self, args: dict[str, Any]) -> str:
        limit = max(1, min(int(args.get("limit", 10)), 50))
        snaps = self.snapshots.list_snapshots(limit=limit)
        if not snaps:
            return "No snapshots recorded yet."
        return json.dumps({"snapshots": snaps}, ensure_ascii=False, indent=2)

    def _tool_create_directory(self, args: dict[str, Any]) -> str:
        spec, _root, target, rel_posix, _ignore = self._resolve(
            args.get("workspace", ""),
            args.get("path", ""),
            require_write=True,
            allow_root=False,
        )
        if target.exists() and not target.is_dir():
            raise ToolExecutionError(f"Path '{rel_posix}' already exists as a file")
        target.mkdir(parents=True, exist_ok=True)
        return f"Directory ready: {spec.alias}:{rel_posix}/"

    def _tool_write_file(self, args: dict[str, Any]) -> tuple[str, int, str | None]:
        spec, _root, target, rel_posix, _ignore = self._resolve(
            args.get("workspace", ""),
            args.get("path", ""),
            require_write=True,
            allow_root=False,
        )
        if target.exists() and target.is_dir():
            raise ToolExecutionError(f"Cannot overwrite directory '{rel_posix}' with a file")
        content = args.get("content")
        if not isinstance(content, str):
            raise ToolExecutionError("'content' must be a string")

        snap_id = self.snapshots.capture(
            workspace=spec.alias, rel_path=rel_posix, target=target, operation="write_file"
        )
        data = content.encode("utf-8")
        _atomic_write_bytes(target, data)
        msg = f"Wrote {len(data)} bytes to {spec.alias}:{rel_posix}"
        if snap_id:
            msg += f" (snapshot={snap_id})"
        return msg, 0, snap_id

    def _tool_replace_in_file(self, args: dict[str, Any]) -> tuple[str, int, str | None]:
        spec, _root, target, rel_posix, _ignore = self._resolve(
            args.get("workspace", ""),
            args.get("path", ""),
            require_write=True,
            allow_root=False,
        )
        if not target.is_file():
            raise ToolExecutionError(f"File not found: '{rel_posix}'")
        old_text = args.get("old_text")
        new_text = args.get("new_text")
        if not isinstance(old_text, str) or not old_text or not isinstance(new_text, str):
            raise ToolExecutionError("'old_text' (non-empty) and 'new_text' must be strings")

        replace_all = bool(args.get("replace_all", False))
        content = target.read_text(encoding="utf-8")
        occurrences = content.count(old_text)
        if occurrences == 0:
            raise ToolExecutionError(f"'old_text' not found in {spec.alias}:{rel_posix}")
        if occurrences > 1 and not replace_all:
            raise ToolExecutionError(
                f"'old_text' matched {occurrences} times in {spec.alias}:{rel_posix}; "
                "provide more context or set replace_all=true."
            )

        snap_id = self.snapshots.capture(
            workspace=spec.alias, rel_path=rel_posix, target=target, operation="replace_in_file"
        )
        updated = content.replace(old_text, new_text) if replace_all else content.replace(old_text, new_text, 1)
        _atomic_write_bytes(target, updated.encode("utf-8"))
        replaced = occurrences if replace_all else 1
        msg = f"Replaced {replaced} occurrence(s) in {spec.alias}:{rel_posix}"
        if snap_id:
            msg += f" (snapshot={snap_id})"
        return msg, 0, snap_id

    def _tool_move_or_rename(self, args: dict[str, Any]) -> tuple[str, int, str | None]:
        src_ws = str(args.get("workspace") or "")
        dst_ws = str(args.get("dest_workspace") or src_ws)
        spec_src, _root_src, src_target, src_rel, _ = self._resolve(
            src_ws, args.get("source_path", ""), require_write=True, allow_root=False
        )
        spec_dst, _root_dst, dst_target, dst_rel, _ = self._resolve(
            dst_ws, args.get("target_path", ""), require_write=True, allow_root=False
        )
        if not src_target.exists():
            raise ToolExecutionError(f"Source does not exist: {spec_src.alias}:{src_rel}")
        if dst_target.exists():
            raise ToolExecutionError(f"Destination already exists: {spec_dst.alias}:{dst_rel}")

        snap_id: str | None = None
        if src_target.is_file():
            snap_id = self.snapshots.capture(
                workspace=spec_src.alias,
                rel_path=src_rel,
                target=src_target,
                operation="move_or_rename",
                dest_workspace=spec_dst.alias,
                dest_rel_path=dst_rel,
            )

        dst_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src_target), str(dst_target))
        msg = f"Moved {spec_src.alias}:{src_rel} -> {spec_dst.alias}:{dst_rel}"
        if snap_id:
            msg += f" (snapshot={snap_id})"
        return msg, 0, snap_id

    def _tool_write_binary_file(self, args: dict[str, Any]) -> tuple[str, int, str | None]:
        spec, _root, target, rel_posix, _ignore = self._resolve(
            args.get("workspace", ""),
            args.get("path", ""),
            require_write=True,
            allow_root=False,
        )
        if target.exists() and target.is_dir():
            raise ToolExecutionError(f"Cannot overwrite directory '{rel_posix}' with binary file")
        b64 = args.get("content_base64")
        if not isinstance(b64, str) or not b64.strip():
            raise ToolExecutionError("'content_base64' must be a non-empty base64 string")
        cleaned = re.sub(r"\s+", "", b64)
        try:
            raw = base64.b64decode(cleaned, validate=True)
        except binascii.Error as exc:
            raise ToolExecutionError(f"Invalid base64 payload: {exc}") from exc
        if len(raw) > MAX_BINARY_BYTES:
            raise ToolExecutionError(f"Decoded size {len(raw)} exceeds {MAX_BINARY_BYTES} bytes limit")

        snap_id = self.snapshots.capture(
            workspace=spec.alias, rel_path=rel_posix, target=target, operation="write_binary_file"
        )
        _atomic_write_bytes(target, raw)
        msg = f"Wrote {len(raw)} binary bytes to {spec.alias}:{rel_posix}"
        if snap_id:
            msg += f" (snapshot={snap_id})"
        return msg, 0, snap_id

    def _tool_delete_path(self, args: dict[str, Any]) -> tuple[str, int, str | None]:
        spec, _root, target, rel_posix, _ignore = self._resolve(
            args.get("workspace", ""),
            args.get("path", ""),
            require_write=True,
            allow_root=False,
        )
        if not target.exists() and not target.is_symlink():
            raise ToolExecutionError(f"Path not found: {spec.alias}:{rel_posix}")

        recursive = bool(args.get("recursive", False))
        snap_id: str | None = None
        if target.is_dir() and not target.is_symlink():
            has_items = any(target.iterdir())
            if has_items and not recursive:
                raise ToolExecutionError("Directory is non-empty; pass recursive=true to delete")
            shutil.rmtree(target) if has_items else target.rmdir()
        else:
            if target.is_file():
                snap_id = self.snapshots.capture(
                    workspace=spec.alias, rel_path=rel_posix, target=target, operation="delete_path"
                )
            target.unlink()

        msg = f"Deleted {spec.alias}:{rel_posix}"
        if snap_id:
            msg += f" (snapshot={snap_id})"
        return msg, 0, snap_id

    def _tool_download_url_to_file(self, args: dict[str, Any]) -> tuple[str, int, str | None]:
        url = str(args.get("url") or "").strip()
        _validate_public_url(url)
        spec, _root, target, rel_posix, _ignore = self._resolve(
            args.get("workspace", ""),
            args.get("path", ""),
            require_write=True,
            allow_root=False,
        )
        if target.exists() and target.is_dir():
            raise ToolExecutionError(f"Destination '{rel_posix}' is a directory")

        opener = urllib.request.build_opener(_SafeRedirectHandler())
        req = urllib.request.Request(url, headers={"User-Agent": "folderpass-mcp/0.1.0"})
        try:
            with opener.open(req, timeout=20) as resp:
                data = resp.read(MAX_DOWNLOAD_BYTES + 1)
        except urllib.error.URLError as exc:
            raise ToolExecutionError(f"Download failed: {exc}") from exc

        if len(data) > MAX_DOWNLOAD_BYTES:
            raise ToolExecutionError(f"Download exceeds {MAX_DOWNLOAD_BYTES} bytes limit")

        snap_id = self.snapshots.capture(
            workspace=spec.alias, rel_path=rel_posix, target=target, operation="download_url_to_file"
        )
        _atomic_write_bytes(target, data)
        msg = f"Downloaded {len(data)} bytes to {spec.alias}:{rel_posix}"
        if snap_id:
            msg += f" (snapshot={snap_id})"
        return msg, 0, snap_id

    def _tool_run_command(self, args: dict[str, Any]) -> tuple[str, int, None]:
        spec, root, _target, _rel, _ignore = self._resolve(
            args.get("workspace", ""),
            "",
            require_write=True,
            allow_root=True,
        )
        command = str(args.get("command") or "").strip()
        if not command:
            raise ToolExecutionError("'command' must be non-empty")
        timeout = max(1, min(int(args.get("timeout_sec", 120)), 600))

        # Prevent non-elevated commands from piggybacking on interactive askpass prompts.
        safe_env = dict(os.environ)
        safe_env["SUDO_ASKPASS"] = "/bin/false"
        safe_env["SSH_ASKPASS"] = "/bin/false"

        try:
            proc = subprocess.run(
                command,
                shell=True,
                cwd=str(root),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=safe_env,
            )
        except subprocess.TimeoutExpired as exc:
            partial_parts: list[str] = [f"Command timed out after {timeout}s"]
            out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            if out_s.strip():
                partial_parts.append(f"--- partial stdout ---\n{out_s[-2000:]}")
            if err_s.strip():
                partial_parts.append(f"--- partial stderr ---\n{err_s[-1000:]}")
            raise ToolExecutionError("\n".join(partial_parts)) from exc

        combined = f"exit_code={proc.returncode}\n"
        if proc.stdout:
            combined += f"--- stdout ---\n{proc.stdout}\n"
        if proc.stderr:
            combined += f"--- stderr ---\n{proc.stderr}\n"
        combined = combined[:MAX_COMMAND_OUTPUT_CHARS]
        redacted, count = self.redactor.redact(combined)
        return redacted, count, None

    def _tool_run_sudo_command(self, args: dict[str, Any]) -> tuple[str, int, None]:
        spec, root, _target, _rel, _ignore = self._resolve(
            args.get("workspace", ""),
            "",
            require_write=True,
            allow_root=True,
        )
        command = str(args.get("command") or "").strip()
        reason = str(args.get("reason") or "").strip()
        if not command:
            raise ToolExecutionError("'command' must be non-empty")
        if len(reason) < 3:
            raise ToolExecutionError("'reason' must be a concise explanation (at least 3 characters)")
        timeout = max(1, min(int(args.get("timeout_sec", 120)), 600))

        redacted_cmd, _ = self.redactor.redact(command)
        redacted_reason, _ = self.redactor.redact(reason)

        def _notify_pending(req: Any) -> None:
            if self.on_sudo_pending is not None:
                self.on_sudo_pending(req.workspace, req.command, req.reason, req.warnings)

        try:
            outcome = self.elevator.run(
                workspace=spec.alias,
                cwd=root,
                command=command,
                reason=reason,
                timeout_sec=timeout,
                on_prompt_start=_notify_pending if self.on_sudo_pending is not None else None,
            )
        except ElevationError as exc:
            self.audit.log(
                "sudo_elevation",
                tool="run_sudo_command",
                workspace=spec.alias,
                ok=False,
                decision=exc.decision,
                reason=redacted_reason,
                command=redacted_cmd,
                error=str(exc),
            )
            raise ToolExecutionError(str(exc)) from exc

        combined = f"exit_code={outcome.returncode}\n"
        if outcome.stdout:
            combined += f"--- stdout ---\n{outcome.stdout}\n"
        if outcome.stderr:
            combined += f"--- stderr ---\n{outcome.stderr}\n"
        combined = combined[:MAX_COMMAND_OUTPUT_CHARS]
        redacted, count = self.redactor.redact(combined)

        self.audit.log(
            "sudo_elevation",
            tool="run_sudo_command",
            workspace=spec.alias,
            ok=(outcome.returncode == 0),
            decision=outcome.decision,
            reason=redacted_reason,
            command=redacted_cmd,
            exit_code=outcome.returncode,
            redactions=count,
        )
        return redacted, count, None
