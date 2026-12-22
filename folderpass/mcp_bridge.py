"""Zero-dependency stdio MCP bridge for mounting external MCP servers inside FolderPass."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import subprocess
import threading
from typing import Any, Mapping

from . import DEFAULT_PROTOCOL_VERSION, SERVER_NAME, __version__

_SLUG_RE = re.compile(r"[^a-zA-Z0-9_]+")


def _slugify(name: str) -> str:
    return _SLUG_RE.sub("_", name.strip()).strip("_").lower() or "mcp"


@dataclass(frozen=True)
class McpServerSpec:
    """Configuration for one external stdio MCP server."""

    name: str
    command: str
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    enabled: bool = True


def parse_mcp_servers_from_file(config_path: Path | None) -> list[McpServerSpec]:
    """Extract optional 'mcpServers' entries from workspaces.json."""
    if config_path is None or not config_path.is_file():
        return []
    try:
        payload = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(payload, Mapping):
        return []
    raw_servers = payload.get("mcpServers")
    if not isinstance(raw_servers, Mapping):
        return []

    specs: list[McpServerSpec] = []
    for raw_name, cfg in raw_servers.items():
        if not isinstance(cfg, Mapping):
            continue
        if cfg.get("enabled", True) is False or cfg.get("disabled", False) is True:
            continue
        cmd = str(cfg.get("command") or "").strip()
        if not cmd:
            continue
        raw_args = cfg.get("args") or []
        args = tuple(str(x) for x in raw_args) if isinstance(raw_args, list) else ()
        raw_env = cfg.get("env") or {}
        env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, Mapping) else {}
        cwd = str(cfg["cwd"]).strip() if isinstance(cfg.get("cwd"), str) and cfg["cwd"].strip() else None
        specs.append(McpServerSpec(name=str(raw_name).strip(), command=cmd, args=args, env=env, cwd=cwd))
    return specs


class StdioMcpClient:
    """Thread-safe JSON-RPC 2.0 client over stdio for a single child MCP server."""

    def __init__(self, spec: McpServerSpec) -> None:
        self.spec = spec
        self.slug = _slugify(spec.name)
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._next_id = 1
        self._cached_tools: list[dict[str, Any]] | None = None

    def _ensure_started(self) -> subprocess.Popen[str]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc

        env = os.environ.copy()
        env.update(self.spec.env)
        self._proc = subprocess.Popen(
            [self.spec.command, *self.spec.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=env,
            cwd=self.spec.cwd,
        )
        # Perform MCP initialize handshake
        self._rpc_locked(
            "initialize",
            {
                "protocolVersion": DEFAULT_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": SERVER_NAME, "version": __version__},
            },
        )
        self._notify_locked("notifications/initialized", {})
        return self._proc

    def _notify_locked(self, method: str, params: dict[str, Any]) -> None:
        if self._proc is None or self._proc.stdin is None:
            return
        msg = json.dumps({"jsonrpc": "2.0", "method": method, "params": params}, separators=(",", ":"))
        self._proc.stdin.write(msg + "\n")
        self._proc.stdin.flush()

    def _rpc_locked(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError(f"MCP server '{self.spec.name}' is not running")
        req_id = self._next_id
        self._next_id += 1
        msg = json.dumps(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
            separators=(",", ":"),
        )
        self._proc.stdin.write(msg + "\n")
        self._proc.stdin.flush()

        # Read lines until we get the matching JSON-RPC response id
        for _ in range(500):
            line = self._proc.stdout.readline()
            if not line:
                raise RuntimeError(f"MCP server '{self.spec.name}' closed stdout unexpectedly")
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                resp = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(resp, dict):
                continue
            if resp.get("id") == req_id:
                if "error" in resp and resp["error"]:
                    err = resp["error"]
                    err_msg = err.get("message") if isinstance(err, dict) else str(err)
                    raise RuntimeError(f"MCP '{self.spec.name}' error: {err_msg}")
                result = resp.get("result")
                return result if isinstance(result, dict) else {}
        raise RuntimeError(f"MCP server '{self.spec.name}' did not respond to '{method}'")

    def list_tools(self) -> list[dict[str, Any]]:
        with self._lock:
            if self._cached_tools is not None:
                return list(self._cached_tools)
            self._ensure_started()
            res = self._rpc_locked("tools/list", {})
            raw_tools = res.get("tools") or []
            out: list[dict[str, Any]] = []
            for t in raw_tools:
                if not isinstance(t, dict) or not t.get("name"):
                    continue
                cloned = dict(t)
                orig_name = str(t["name"])
                cloned["name"] = f"{self.slug}__{orig_name}"
                desc = str(t.get("description") or "")
                cloned["description"] = f"[{self.spec.name}] {desc}".strip()
                out.append(cloned)
            self._cached_tools = out
            return list(out)

    def call_tool(self, orig_tool_name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        with self._lock:
            try:
                self._ensure_started()
                res = self._rpc_locked("tools/call", {"name": orig_tool_name, "arguments": arguments})
            except Exception as exc:
                # Reset broken child so next call can auto-restart cleanly
                self._terminate_locked()
                return f"Error: {exc}", True

            is_error = bool(res.get("isError", False))
            content = res.get("content")
            if isinstance(content, list):
                parts: list[str] = []
                for item in content:
                    if isinstance(item, dict) and item.get("type") == "text":
                        parts.append(str(item.get("text") or ""))
                    elif isinstance(item, dict):
                        parts.append(json.dumps(item, ensure_ascii=False))
                return ("\n".join(parts) if parts else "(empty)"), is_error
            return json.dumps(res, ensure_ascii=False), is_error

    def _terminate_locked(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None

    def status_info(self) -> dict[str, Any]:
        """Return non-blocking runtime status without spawning the child process."""
        with self._lock:
            running = self._proc is not None and self._proc.poll() is None
            tool_count = len(self._cached_tools) if self._cached_tools is not None else None
        return {
            "name": self.spec.name,
            "slug": self.slug,
            "running": running,
            "tool_count": tool_count,
        }

    def close(self) -> None:
        with self._lock:
            self._terminate_locked()


class McpBridge:
    """Aggregates multiple external stdio MCP servers behind FolderPass."""

    def __init__(self, specs: list[McpServerSpec]) -> None:
        self._clients: dict[str, StdioMcpClient] = {}
        for spec in specs:
            client = StdioMcpClient(spec)
            self._clients[client.slug] = client

    @property
    def server_names(self) -> list[str]:
        return [c.spec.name for c in self._clients.values()]

    def server_statuses(self) -> list[dict[str, Any]]:
        return [c.status_info() for c in self._clients.values()]

    def list_tool_schemas(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        for client in self._clients.values():
            try:
                tools.extend(client.list_tools())
            except Exception:
                # Fault-isolated: skip unavailable external MCP without breaking FolderPass
                continue
        return tools

    def handles(self, tool_name: str) -> bool:
        if "__" not in tool_name:
            return False
        slug, _ = tool_name.split("__", 1)
        return slug in self._clients

    def execute(self, tool_name: str, arguments: Mapping[str, Any] | None) -> tuple[str, bool]:
        if "__" not in tool_name:
            return f"Error: Unknown bridged tool '{tool_name}'", True
        slug, orig_name = tool_name.split("__", 1)
        client = self._clients.get(slug)
        if client is None:
            return f"Error: Unknown bridged MCP server '{slug}'", True
        return client.call_tool(orig_name, dict(arguments or {}))

    def close_all(self) -> None:
        for client in self._clients.values():
            client.close()
