"""Configuration loading, workspace specs, and safe defaults for FolderPass MCP."""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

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


def normalize_public_url(raw: str | None) -> str:
    """Normalize an optional public base URL (strips trailing `/` and `/mcp`)."""
    val = str(raw or "").strip()
    if not val:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
        raise ConfigError("public_url contains invalid control characters")
    parsed = urlsplit(val)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ConfigError("public_url must start with http:// or https:// and include a host")
    cleaned = val.rstrip("/")
    if cleaned.lower().endswith("/mcp"):
        cleaned = cleaned[:-4].rstrip("/")
    return cleaned


def normalize_ngrok_domain(raw: str | None) -> str:
    """Normalize an optional static ngrok hostname (accepts full URL or bare host)."""
    val = str(raw or "").strip()
    if not val:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in val):
        raise ConfigError("ngrok_domain cannot contain whitespace or control characters")
    if "://" in val:
        parsed = urlsplit(val)
        host = (parsed.hostname or "").strip().lower()
    else:
        host = val.split("/", 1)[0].split(":", 1)[0].strip().lower()
    if not host:
        raise ConfigError("ngrok_domain must be a valid hostname (e.g. my-app.ngrok-free.dev)")
    return host


def validate_pin(raw: str) -> str:
    """Validate an auth PIN (at least 6 non-whitespace printable chars)."""
    val = str(raw or "").strip()
    if len(val) < 6:
        raise ConfigError("Auth PIN must be at least 6 characters")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in val):
        raise ConfigError("Auth PIN cannot contain spaces or control characters")
    return val


def resolve_pin(cli_pin: str | None = None, *, saved_pin: str | None = None) -> tuple[str, bool]:
    """Resolve PIN from CLI flag, environment, or saved settings, else generate a 16-char random PIN."""
    for candidate in (
        cli_pin,
        os.environ.get("FOLDERPASS_PIN"),
        os.environ.get("MCP_PIN"),
        saved_pin,
    ):
        if candidate and str(candidate).strip():
            return str(candidate).strip(), False
    return generate_strong_pin(16), True


def resolve_public_url(cli_url: str | None = None, *, saved_url: str | None = None) -> str:
    """Resolve optional public base URL from CLI flag, environment, or saved settings."""
    for candidate in (
        cli_url,
        os.environ.get("FOLDERPASS_PUBLIC_URL"),
        os.environ.get("MCP_PUBLIC_URL"),
        saved_url,
    ):
        if candidate is not None and str(candidate).strip():
            return str(candidate).strip().rstrip("/")
    return ""


def resolve_ngrok_domain(cli_domain: str | None = None, *, saved_domain: str | None = None) -> str:
    """Resolve optional static ngrok domain from CLI flag, environment, or saved settings."""
    for candidate in (
        cli_domain,
        os.environ.get("FOLDERPASS_NGROK_DOMAIN"),
        os.environ.get("NGROK_DOMAIN"),
        saved_domain,
    ):
        if candidate is not None and str(candidate).strip():
            val = str(candidate).strip()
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


@dataclass(frozen=True)
class SettingSpec:
    """Metadata and validation bounds for one editable FolderPass setting."""

    key: str
    label: str
    group: str  # "security" | "ingress" | "advanced"
    value_type: str  # "bool" | "str" | "secret" | "int"
    default: Any
    description: str
    restart_required: bool = False
    min_value: int | None = None
    max_value: int | None = None
    aliases: tuple[str, ...] = ()


EDITABLE_SETTINGS: tuple[SettingSpec, ...] = (
    SettingSpec(
        key="allow_unsafe",
        label="Mode",
        group="security",
        value_type="bool",
        default=False,
        description="FULL mode enables delete_path, download_url_to_file, and run_command (OFF = SAFE)",
        aliases=("mode", "allow-unsafe", "unsafe", "full"),
    ),
    SettingSpec(
        key="allow_sudo",
        label="Sudo",
        group="security",
        value_type="bool",
        default=False,
        description="Enable run_sudo_command (native desktop review + OS auth popup)",
        aliases=("sudo", "allow-sudo"),
    ),
    SettingSpec(
        key="redact_secrets",
        label="Secret Shield",
        group="security",
        value_type="bool",
        default=True,
        description="Automatically redact credentials/tokens from outbound tool results",
        aliases=("shield", "redact", "redact-secrets", "secret-shield"),
    ),
    SettingSpec(
        key="enable_snapshots",
        label="Snapshots",
        group="security",
        value_type="bool",
        default=True,
        description="Capture automatic pre-edit file backups for `folderpass undo`",
        aliases=("snapshots", "enable-snapshots"),
    ),
    SettingSpec(
        key="pin",
        label="Auth PIN",
        group="ingress",
        value_type="secret",
        default="",
        description="OAuth 2.1 authorization PIN (min 6 chars; rotating signs out active OAuth sessions)",
        aliases=("auth-pin", "auth_pin", "key"),
    ),
    SettingSpec(
        key="ngrok_domain",
        label="ngrok Domain",
        group="ingress",
        value_type="str",
        default="",
        description="Optional static ngrok hostname (empty = dynamic URL; auto-restarts ngrok if active)",
        aliases=("ngrok-domain", "ngrok-url", "ngrok_url", "ngrok"),
    ),
    SettingSpec(
        key="public_url",
        label="Public URL",
        group="ingress",
        value_type="str",
        default="",
        description="Optional external HTTPS origin override (e.g. Tailscale Funnel / custom reverse proxy)",
        aliases=("public-url",),
    ),
    SettingSpec(
        key="trust_tools",
        label="Trust Tools",
        group="advanced",
        value_type="bool",
        default=False,
        description="Mark MCP tool annotations non-destructive so web clients skip extra confirmation popups",
        aliases=("trust-tools", "trust"),
    ),
    SettingSpec(
        key="max_batch_chars",
        label="Max Batch Chars",
        group="advanced",
        value_type="int",
        default=80_000,
        description="Default max outbound characters for batch_ops (4000-160000)",
        min_value=4_000,
        max_value=160_000,
        aliases=("max-batch-chars", "batch-chars"),
    ),
    SettingSpec(
        key="max_snapshots",
        label="Max Snapshots",
        group="advanced",
        value_type="int",
        default=200,
        description="Maximum retained pre-edit snapshots on disk (1-10000)",
        min_value=1,
        max_value=10_000,
        aliases=("max-snapshots",),
    ),
    SettingSpec(
        key="sudo_approval_timeout",
        label="Sudo Timeout (s)",
        group="advanced",
        value_type="int",
        default=60,
        description="Seconds before native sudo approval dialog auto-denies (10-300)",
        min_value=10,
        max_value=300,
        aliases=("sudo-timeout", "sudo-approval-timeout"),
    ),
    SettingSpec(
        key="sudo_deny_cooldown",
        label="Sudo Cooldown (s)",
        group="advanced",
        value_type="int",
        default=20,
        description="Cooldown seconds after a denied/cancelled sudo prompt (0-600)",
        min_value=0,
        max_value=600,
        aliases=("sudo-cooldown", "sudo-deny-cooldown"),
    ),
    SettingSpec(
        key="show_paths_on_auth",
        label="Show Auth Paths",
        group="advanced",
        value_type="bool",
        default=False,
        description="Display absolute host workspace paths on the /authorize page",
        aliases=("show-paths-on-auth", "auth-paths"),
    ),
    SettingSpec(
        key="verbose_http",
        label="Verbose HTTP",
        group="advanced",
        value_type="bool",
        default=False,
        description="Log routine /mcp HTTP POST request lines",
        aliases=("verbose-http",),
    ),
    SettingSpec(
        key="host",
        label="Bind Host",
        group="advanced",
        value_type="str",
        default=DEFAULT_HOST,
        description="Local bind address (takes effect on next restart)",
        restart_required=True,
        aliases=("bind-host",),
    ),
    SettingSpec(
        key="port",
        label="Bind Port",
        group="advanced",
        value_type="int",
        default=DEFAULT_PORT,
        description="Local listen port 1-65535 (takes effect on next restart)",
        restart_required=True,
        min_value=1,
        max_value=65535,
        aliases=("bind-port",),
    ),
)

SETTINGS_BY_KEY: dict[str, SettingSpec] = {spec.key: spec for spec in EDITABLE_SETTINGS}
_SETTING_ALIAS_MAP: dict[str, str] = {}
for _spec in EDITABLE_SETTINGS:
    _SETTING_ALIAS_MAP[_spec.key] = _spec.key
    _SETTING_ALIAS_MAP[_spec.key.replace("_", "-")] = _spec.key
    for _al in _spec.aliases:
        _SETTING_ALIAS_MAP[_al.lower()] = _spec.key
        _SETTING_ALIAS_MAP[_al.lower().replace("-", "_")] = _spec.key


def normalize_setting_key(raw_key: str) -> str:
    """Resolve a user-facing setting name or alias to its canonical ServerSettings key."""
    cleaned = str(raw_key or "").strip().lower()
    canonical = _SETTING_ALIAS_MAP.get(cleaned)
    if canonical is None:
        known = ", ".join(spec.key for spec in EDITABLE_SETTINGS)
        raise ConfigError(f"Unknown setting '{raw_key}'. Available: {known}, autorun")
    return canonical


def _parse_bool_value(raw: Any, *, key: str) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int) and raw in (0, 1):
        return bool(raw)
    text = str(raw or "").strip().lower()
    if key == "allow_unsafe":
        if text in ("full", "unsafe", "true", "on", "yes", "1", "enabled"):
            return True
        if text in ("safe", "false", "off", "no", "0", "disabled"):
            return False
        raise ConfigError(f"Invalid value '{raw}' for mode/allow_unsafe (use full/safe or on/off)")
    if text in ("true", "on", "yes", "1", "enabled"):
        return True
    if text in ("false", "off", "no", "0", "disabled"):
        return False
    raise ConfigError(f"Invalid boolean value '{raw}' for '{key}' (use on/off or true/false)")


def parse_setting_value(raw_key: str, raw_value: Any) -> tuple[str, Any]:
    """Validate and normalize `(key, value)` for any editable FolderPass setting."""
    key = normalize_setting_key(raw_key)
    spec = SETTINGS_BY_KEY[key]

    if spec.value_type == "bool":
        return key, _parse_bool_value(raw_value, key=key)

    if spec.value_type == "int":
        try:
            if isinstance(raw_value, bool):
                raise ValueError("bool is not int")
            val = int(str(raw_value).strip())
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Setting '{key}' must be an integer, got '{raw_value}'") from exc
        if spec.min_value is not None and val < spec.min_value:
            raise ConfigError(f"Setting '{key}' must be >= {spec.min_value}")
        if spec.max_value is not None and val > spec.max_value:
            raise ConfigError(f"Setting '{key}' must be <= {spec.max_value}")
        return key, val

    if key == "pin":
        return key, validate_pin(str(raw_value))
    if key == "ngrok_domain":
        return key, normalize_ngrok_domain(str(raw_value))
    if key == "public_url":
        return key, normalize_public_url(str(raw_value))
    if key == "host":
        host = str(raw_value or "").strip()
        if not host or any(ch.isspace() or ord(ch) < 32 for ch in host):
            raise ConfigError("Setting 'host' must be a non-empty bind address (e.g. 127.0.0.1)")
        return key, host

    return key, str(raw_value or "").strip()


class SettingsStore:
    """Thread-safe atomic store for `<state_dir>/settings.json` (both autorun and server settings)."""

    def __init__(self, state_dir: Path | None) -> None:
        self._state_dir = state_dir
        self._path = (state_dir / "settings.json") if state_dir is not None else None
        self._lock = threading.RLock()
        self._memory_payload: dict[str, Any] = {}

    @property
    def path(self) -> Path | None:
        return self._path

    def _read_payload_locked(self) -> dict[str, Any]:
        if self._path is None:
            return dict(self._memory_payload)
        if not self._path.is_file():
            return {}
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            return dict(raw) if isinstance(raw, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _write_payload_locked(self, payload: dict[str, Any]) -> None:
        if self._path is None or self._state_dir is None:
            self._memory_payload = dict(payload)
            return
        self._state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._state_dir, 0o700)
        except OSError:
            pass

        raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        tmp = self._path.parent / f".settings.{secrets.token_hex(6)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self._path)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def get_autorun(self) -> list[str] | None:
        """Return persisted autorun provider list, or None if never explicitly configured."""
        with self._lock:
            payload = self._read_payload_locked()
            raw = payload.get("autorun")
            if not isinstance(raw, list):
                return None
            out: list[str] = []
            for item in raw:
                if isinstance(item, str) and item.strip():
                    norm = item.strip().lower()
                    if norm not in out:
                        out.append(norm)
            return out

    def set_autorun(self, providers: Sequence[str]) -> list[str]:
        """Persist startup autorun providers while preserving all other settings."""
        cleaned: list[str] = []
        for item in providers:
            norm = str(item or "").strip().lower()
            if norm and norm not in cleaned:
                cleaned.append(norm)
        with self._lock:
            payload = self._read_payload_locked()
            payload["autorun"] = cleaned
            self._write_payload_locked(payload)
        return cleaned

    def get_settings(self) -> dict[str, Any]:
        """Return validated persisted server setting overrides from `settings.json`."""
        with self._lock:
            payload = self._read_payload_locked()
            raw_settings = payload.get("settings")
            if not isinstance(raw_settings, dict):
                return {}
            valid: dict[str, Any] = {}
            for raw_k, raw_v in raw_settings.items():
                if not isinstance(raw_k, str):
                    continue
                try:
                    k, v = parse_setting_value(raw_k, raw_v)
                    valid[k] = v
                except ConfigError:
                    continue
            return valid

    def get(self, key: str, default: Any = None) -> Any:
        canonical = normalize_setting_key(key)
        return self.get_settings().get(canonical, default)

    def set(self, raw_key: str, raw_value: Any) -> tuple[str, Any]:
        """Validate and persist a single server setting override."""
        key, val = parse_setting_value(raw_key, raw_value)
        with self._lock:
            payload = self._read_payload_locked()
            cur_settings = payload.get("settings")
            settings_map = dict(cur_settings) if isinstance(cur_settings, dict) else {}
            settings_map[key] = val
            payload["settings"] = settings_map
            self._write_payload_locked(payload)
        return key, val

    def unset(self, raw_key: str) -> str:
        """Remove a persisted setting override so it reverts to its default."""
        key = normalize_setting_key(raw_key)
        with self._lock:
            payload = self._read_payload_locked()
            cur_settings = payload.get("settings")
            if isinstance(cur_settings, dict) and key in cur_settings:
                settings_map = dict(cur_settings)
                del settings_map[key]
                if settings_map:
                    payload["settings"] = settings_map
                else:
                    payload.pop("settings", None)
                self._write_payload_locked(payload)
        return key

    def reset(self, *, include_autorun: bool = False) -> None:
        """Clear persisted server setting overrides (optionally clearing autorun too)."""
        with self._lock:
            payload = self._read_payload_locked()
            payload.pop("settings", None)
            if include_autorun:
                payload.pop("autorun", None)
            self._write_payload_locked(payload)
