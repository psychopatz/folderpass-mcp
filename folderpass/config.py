"""Configuration loading, workspace specs, and safe defaults for FolderPass MCP."""

from __future__ import annotations

import json
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

# Unambiguous alphanumeric alphabet (excludes 0/O, 1/I/l).
PIN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
ALIAS_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787

DEFAULT_SENSITIVE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "credentials.json",
    "secrets.json",
    ".ssh",
    ".ssh/**",
    ".aws",
    ".aws/**",
    ".gnupg",
    ".gnupg/**",
    ".kube",
    ".kube/**",
    ".git/config",
)


class ConfigError(ValueError):
    """Raised when workspace or server configuration is invalid."""


@dataclass(frozen=True)
class WorkspaceSpec:
    """Single mounted workspace directory with access mode and ignore rules."""

    alias: str
    path: Path
    mode: str = "rw"  # "ro" or "rw"
    ignore: tuple[str, ...] = ()

    @property
    def is_writable(self) -> bool:
        return self.mode == "rw"


@dataclass
class ServerSettings:
    """Runtime settings for the FolderPass HTTP + MCP server."""

    config_path: Path | None = None
    cli_workspaces: dict[str, WorkspaceSpec] = field(default_factory=dict)
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    pin: str = ""
    public_url: str = ""
    ngrok_domain: str = ""
    state_dir: Path = field(default_factory=lambda: Path.home() / ".local" / "state" / "folderpass")
    allow_unsafe: bool = False
    allow_sudo: bool = False
    sudo_approval_timeout: int = 60
    sudo_deny_cooldown: int = 20
    max_batch_chars: int = 80_000
    redact_secrets: bool = True
    enable_snapshots: bool = True
    max_snapshots: int = 200
    ephemeral_tokens: bool = False
    show_paths_on_auth: bool = False
    verbose_http: bool = False
    trust_tools: bool = False
    global_ignore: tuple[str, ...] = ()

    @property
    def safe_mode(self) -> bool:
        return not self.allow_unsafe


def generate_strong_pin(length: int = 16) -> str:
    """Generate a high-entropy alphanumeric PIN using the OS CSPRNG."""
    if length < 6:
        raise ConfigError("PIN length must be at least 6 characters")
    return "".join(secrets.choice(PIN_ALPHABET) for _ in range(length))


def resolve_pin(cli_pin: str | None = None) -> tuple[str, bool]:
    """Resolve PIN from CLI flag or environment, or generate a 16-char random PIN."""
    for candidate in (
        cli_pin,
        os.environ.get("FOLDERPASS_PIN"),
        os.environ.get("MCP_PIN"),
    ):
        if candidate and candidate.strip():
            return candidate.strip(), False
    return generate_strong_pin(16), True


def resolve_public_url(cli_url: str | None = None) -> str:
    """Resolve optional public base URL from CLI flag or environment."""
    for candidate in (
        cli_url,
        os.environ.get("FOLDERPASS_PUBLIC_URL"),
        os.environ.get("MCP_PUBLIC_URL"),
    ):
        if candidate and candidate.strip():
            return candidate.strip().rstrip("/")
    return ""


def resolve_ngrok_domain(cli_domain: str | None = None) -> str:
    """Resolve optional static ngrok domain from CLI flag or environment."""
    for candidate in (
        cli_domain,
        os.environ.get("FOLDERPASS_NGROK_DOMAIN"),
        os.environ.get("NGROK_DOMAIN"),
    ):
        if candidate and candidate.strip():
            val = candidate.strip()
            if "://" in val:
                val = val.split("://", 1)[1]
            return val.split("/", 1)[0].strip().lower()
    return ""


def resolve_state_dir(cli_state_dir: str | Path | None = None) -> Path:
    """Resolve persistent local state directory (outside workspace mounts)."""
    if cli_state_dir:
        return Path(cli_state_dir).expanduser().resolve()
    env_dir = os.environ.get("FOLDERPASS_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".local" / "state" / "folderpass").resolve()


def parse_workspace_flag(raw: str) -> WorkspaceSpec:
    """Parse `--workspace alias=/abs/path[:ro|rw]` CLI specification."""
    if "=" not in raw:
        raise ConfigError(f"Invalid --workspace '{raw}': expected alias=/path[:ro|rw]")
    alias, rest = raw.split("=", 1)
    alias = alias.strip()
    if not ALIAS_RE.match(alias):
        raise ConfigError(f"Invalid workspace alias '{alias}'")

    mode = "rw"
    path_str = rest.strip()
    if path_str.endswith(":ro"):
        mode = "ro"
        path_str = path_str[:-3]
    elif path_str.endswith(":rw"):
        mode = "rw"
        path_str = path_str[:-3]

    if not path_str:
        raise ConfigError(f"Workspace '{alias}' path cannot be empty")
    return WorkspaceSpec(alias=alias, path=Path(path_str).expanduser().resolve(), mode=mode)


def _normalize_ignore(raw_ignore: Any, context: str) -> tuple[str, ...]:
    if raw_ignore is None:
        return ()
    if not isinstance(raw_ignore, list) or not all(isinstance(x, str) for x in raw_ignore):
        raise ConfigError(f"'{context}.ignore' must be an array of glob strings")
    return tuple(x.strip() for x in raw_ignore if x.strip())


def parse_workspaces_payload(payload: Any) -> tuple[dict[str, WorkspaceSpec], tuple[str, ...]]:
    """Parse workspaces JSON object supporting concise string or object entries."""
    if not isinstance(payload, Mapping):
        raise ConfigError("Workspaces config must be a JSON object")

    global_ignore: tuple[str, ...] = ()
    if "workspaces" in payload and isinstance(payload["workspaces"], Mapping):
        entries: Mapping[str, Any] = payload["workspaces"]
        if "ignore" in payload:
            global_ignore = _normalize_ignore(payload["ignore"], "config")
    else:
        entries = payload
        if "ignore" in payload and isinstance(payload["ignore"], list):
            global_ignore = _normalize_ignore(payload["ignore"], "config")

    parsed: dict[str, WorkspaceSpec] = {}
    for raw_alias, value in entries.items():
        if raw_alias == "ignore" and isinstance(value, list) and "workspaces" not in payload:
            continue
        if raw_alias == "mcpServers" and isinstance(value, Mapping):
            continue
        alias = str(raw_alias).strip()
        if not ALIAS_RE.match(alias):
            raise ConfigError(f"Invalid workspace alias '{alias}' (use letters, digits, ., _, -)")

        if isinstance(value, str):
            raw_path = value.strip()
            mode = "rw"
            ignore: tuple[str, ...] = ()
        elif isinstance(value, Mapping):
            raw_path_obj = value.get("path")
            if not isinstance(raw_path_obj, str) or not raw_path_obj.strip():
                raise ConfigError(f"Workspace '{alias}' must specify a non-empty string 'path'")
            raw_path = raw_path_obj.strip()
            mode = str(value.get("mode", "rw")).strip().lower()
            if mode not in ("ro", "rw"):
                raise ConfigError(f"Workspace '{alias}' mode must be 'ro' or 'rw', got '{mode}'")
            ignore = _normalize_ignore(value.get("ignore"), alias)
        else:
            raise ConfigError(f"Workspace '{alias}' must be a path string or object")

        if not raw_path:
            raise ConfigError(f"Workspace '{alias}' path cannot be empty")
        resolved = Path(raw_path).expanduser().resolve()
        parsed[alias] = WorkspaceSpec(alias=alias, path=resolved, mode=mode, ignore=ignore)

    return parsed, global_ignore


def load_workspaces_file(config_path: Path) -> tuple[dict[str, WorkspaceSpec], tuple[str, ...]]:
    """Read and parse a workspaces JSON config file from disk."""
    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Cannot read workspaces config '{config_path}': {exc}") from exc
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in '{config_path}': {exc}") from exc
    return parse_workspaces_payload(payload)


class WorkspaceConfigLoader:
    """Hot-reloading view of mounted workspaces and global ignore rules."""

    def __init__(
        self,
        config_path: Path | None = None,
        static_workspaces: Mapping[str, WorkspaceSpec] | None = None,
        global_ignore: Sequence[str] = (),
    ) -> None:
        self.config_path = config_path
        self._static = dict(static_workspaces or {})
        self._base_ignore = tuple(global_ignore)
        self._cached_mtime_ns: int | None = None
        self._cached_specs: dict[str, WorkspaceSpec] = {}
        self._cached_ignore: tuple[str, ...] = ()

    def load(self) -> tuple[dict[str, WorkspaceSpec], tuple[str, ...]]:
        """Return current workspaces and merged global ignore patterns."""
        merged: dict[str, WorkspaceSpec] = {}
        file_ignore: tuple[str, ...] = ()

        if self.config_path is not None and self.config_path.is_file():
            try:
                st = self.config_path.stat()
                if self._cached_mtime_ns != st.st_mtime_ns:
                    specs, file_ignore = load_workspaces_file(self.config_path)
                    self._cached_specs = specs
                    self._cached_ignore = file_ignore
                    self._cached_mtime_ns = st.st_mtime_ns
                merged.update(self._cached_specs)
                file_ignore = self._cached_ignore
            except (OSError, ConfigError):
                if self._cached_specs:
                    merged.update(self._cached_specs)
                    file_ignore = self._cached_ignore
                else:
                    raise

        merged.update(self._static)
        return merged, self._base_ignore + file_ignore

    def get_workspaces(self) -> dict[str, WorkspaceSpec]:
        specs, _ = self.load()
        return specs
