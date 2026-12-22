"""OAuth 2.1 Dynamic Client Registration + Authorization Code (PKCE S256) + PIN lock."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit


from .config import PIN_ALPHABET


def normalize_host(raw: str) -> str:
    """Normalize a Host / X-Forwarded-Host header value to lowercase hostname without port."""
    if not isinstance(raw, str):
        return ""
    first = raw.split(",", 1)[0].strip().replace("\r", "").replace("\n", "")
    if not first:
        return ""
    if first.startswith("["):
        end = first.find("]")
        return first[1:end].strip().lower() if end > 0 else first.lower()
    if ":" in first:
        return first.split(":", 1)[0].strip().lower()
    return first.lower()


def validate_redirect_uri(uri: str) -> bool:
    """Strictly allow only http/https redirect URIs with a host and no control chars."""
    if not isinstance(uri, str):
        return False
    candidate = uri.strip()
    if not candidate or len(candidate) > 2048:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        return False
    parts = urlsplit(candidate)
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def verify_pkce_s256(verifier: str, challenge: str) -> bool:
    """Verify RFC 7636 PKCE S256 challenge using constant-time comparison."""
    if not verifier or not challenge:
        return False
    digest = hashlib.sha256(verifier.encode("ascii", errors="strict")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return secrets.compare_digest(computed, challenge)


@dataclass(frozen=True)
class PinCheckResult:
    ok: bool
    locked: bool = False
    retry_after_sec: int = 0
    remaining_attempts: int = 5


class OAuthStore:
    """Thread-safe OAuth 2.1 state with optional PIN-bound token persistence."""

    ACCESS_TOKEN_TTL_SEC = 86400
    REFRESH_TOKEN_TTL_SEC = 86400 * 30
    AUTH_CODE_TTL_SEC = 300
    MAX_PIN_FAILURES = 5
    LOCKOUT_SEC = 300

    def __init__(
        self,
        *,
        pin: str,
        state_dir: Path | None = None,
        ephemeral: bool = False,
        now_fn: Any = None,
    ) -> None:
        self._pin = pin
        self._pin_hash = hashlib.sha256(f"folderpass-pin-v1:{pin}".encode("utf-8")).hexdigest()
        self._ephemeral = ephemeral or state_dir is None
        self._state_dir = state_dir
        self._tokens_path = (state_dir / "tokens.json") if state_dir is not None else None
        self._now = now_fn or time.time
        self._lock = threading.Lock()

        self._clients: dict[str, dict[str, Any]] = {}
        self._auth_codes: dict[str, dict[str, Any]] = {}
        self._access_tokens: dict[str, dict[str, Any]] = {}
        self._refresh_tokens: dict[str, dict[str, Any]] = {}
        # RAM-only dynamic exposure tokens (active gate for both bearer and local_path).
        self._ephemeral_tokens: dict[str, dict[str, Any]] = {}
        # Persisted local/LAN path tokens (keyed by exposure label; inactive until activated).
        self._saved_local_tokens: dict[str, dict[str, Any]] = {}
        self._pin_failures = 0
        self._locked_until = 0.0

        if not self._ephemeral:
            self._load_locked()

    def _load_locked(self) -> None:
        if self._tokens_path is None or not self._tokens_path.is_file():
            return
        try:
            data = json.loads(self._tokens_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return
        # Rotating the PIN automatically invalidates previously persisted tokens.
        if data.get("pin_hash") != self._pin_hash:
            self._save_locked()
            return

        now = self._now()
        clients = data.get("clients")
        if isinstance(clients, dict):
            self._clients = {str(k): v for k, v in clients.items() if isinstance(v, dict)}

        access = data.get("access_tokens")
        if isinstance(access, dict):
            self._access_tokens = {
                str(k): v
                for k, v in access.items()
                if isinstance(v, dict) and float(v.get("expires_at", 0)) > now
            }

        refresh = data.get("refresh_tokens")
        if isinstance(refresh, dict):
            self._refresh_tokens = {
                str(k): v
                for k, v in refresh.items()
                if isinstance(v, dict) and float(v.get("expires_at", 0)) > now
            }

        saved_local = data.get("saved_local_tokens")
        if isinstance(saved_local, dict):
            self._saved_local_tokens = {
                str(k): {
                    "token": str(v.get("token") or ""),
                    "allowed_host": normalize_host(str(v.get("allowed_host") or "")),
                    "created_at": float(v.get("created_at", now)),
                }
                for k, v in saved_local.items()
                if isinstance(v, dict) and isinstance(v.get("token"), str) and str(v.get("token")).strip()
            }

    def _save_locked(self) -> None:
        if self._ephemeral or self._tokens_path is None:
            return
        assert self._state_dir is not None
        self._state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._state_dir, 0o700)
        except OSError:
            pass

        payload = {
            "pin_hash": self._pin_hash,
            "clients": self._clients,
            "access_tokens": self._access_tokens,
            "refresh_tokens": self._refresh_tokens,
            "saved_local_tokens": self._saved_local_tokens,
        }
        raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        tmp = self._tokens_path.parent / f".tokens.{secrets.token_hex(6)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self._tokens_path)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def register_client(self, metadata: Mapping[str, Any]) -> dict[str, Any]:
        """RFC 7591 dynamic client registration."""
        client_id = "fp_" + secrets.token_urlsafe(12)
        auth_method = str(metadata.get("token_endpoint_auth_method") or "none").strip()
        if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            auth_method = "none"

        raw_redirects = metadata.get("redirect_uris")
        redirect_uris = (
            [u for u in raw_redirects if isinstance(u, str) and validate_redirect_uri(u)]
            if isinstance(raw_redirects, list)
            else []
        )

        record: dict[str, Any] = {
            "client_id": client_id,
            "client_id_issued_at": int(self._now()),
            "redirect_uris": redirect_uris,
            "grant_types": metadata.get("grant_types") or ["authorization_code", "refresh_token"],
            "response_types": metadata.get("response_types") or ["code"],
            "token_endpoint_auth_method": auth_method,
        }
        if isinstance(metadata.get("client_name"), str) and metadata["client_name"].strip():
            record["client_name"] = metadata["client_name"].strip()[:120]
        if auth_method != "none":
            record["client_secret"] = secrets.token_urlsafe(24)
            record["client_secret_expires_at"] = 0

        with self._lock:
            self._clients[client_id] = record
            self._save_locked()
        return dict(record)

    def update_pin(self, new_pin: str) -> None:
        """Rotate the active OAuth PIN at runtime (invalidates active OAuth sessions, preserves Local/LAN token)."""
        cleaned = str(new_pin or "").strip()
        if len(cleaned) < 6:
            raise ValueError("PIN must be at least 6 characters")
        new_hash = hashlib.sha256(f"folderpass-pin-v1:{cleaned}".encode("utf-8")).hexdigest()
        with self._lock:
            if cleaned == self._pin:
                return
            self._pin = cleaned
            self._pin_hash = new_hash
            self._pin_failures = 0
            self._locked_until = 0.0
            self._auth_codes.clear()
            self._access_tokens.clear()
            self._refresh_tokens.clear()
            self._save_locked()

    def check_pin(self, candidate: str) -> PinCheckResult:
        """Verify user PIN with constant-time compare and 5-failure lockout."""
        now = self._now()
        with self._lock:
            if self._locked_until > now:
                return PinCheckResult(
                    ok=False,
                    locked=True,
                    retry_after_sec=max(1, int(self._locked_until - now)),
                    remaining_attempts=0,
                )

            if secrets.compare_digest(candidate.strip(), self._pin):
                self._pin_failures = 0
                return PinCheckResult(ok=True, locked=False, remaining_attempts=self.MAX_PIN_FAILURES)

            self._pin_failures += 1
            if self._pin_failures >= self.MAX_PIN_FAILURES:
                self._locked_until = now + self.LOCKOUT_SEC
                self._pin_failures = 0
                return PinCheckResult(
                    ok=False,
                    locked=True,
                    retry_after_sec=self.LOCKOUT_SEC,
                    remaining_attempts=0,
                )

            return PinCheckResult(
                ok=False,
                locked=False,
                remaining_attempts=self.MAX_PIN_FAILURES - self._pin_failures,
            )

    def create_auth_code(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        scope: str,
    ) -> str:
        """Issue a one-time short-lived authorization code."""
        code = secrets.token_urlsafe(24)
        with self._lock:
            self._auth_codes[code] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": code_challenge,
                "code_challenge_method": code_challenge_method or "S256",
                "scope": scope or "mcp:tools",
                "expires_at": self._now() + self.AUTH_CODE_TTL_SEC,
            }
        return code

    def exchange_authorization_code(
        self,
        *,
        code: str,
        code_verifier: str,
        redirect_uri: str = "",
        client_id: str = "",
        client_secret: str = "",
    ) -> tuple[dict[str, Any] | None, str]:
        """Exchange one-time authorization code + PKCE verifier for OAuth tokens."""
        now = self._now()
        with self._lock:
            info = self._auth_codes.pop(code, None)
            if not info or float(info.get("expires_at", 0)) < now:
                return None, "Invalid or expired authorization code"

            expected_redirect = str(info.get("redirect_uri") or "")
            if redirect_uri and expected_redirect and redirect_uri != expected_redirect:
                return None, "redirect_uri mismatch"

            expected_client = str(info.get("client_id") or "")
            if client_id and expected_client and client_id != expected_client:
                return None, "client_id mismatch"

            if expected_client and expected_client in self._clients:
                client_rec = self._clients[expected_client]
                expected_secret = str(client_rec.get("client_secret") or "")
                if expected_secret and client_secret and not secrets.compare_digest(client_secret, expected_secret):
                    return None, "Invalid client_secret"

            challenge = str(info.get("code_challenge") or "")
            method = str(info.get("code_challenge_method") or "S256").upper()
            if challenge:
                if method != "S256":
                    return None, "Unsupported code_challenge_method"
                try:
                    ok = verify_pkce_s256(code_verifier, challenge)
                except UnicodeEncodeError:
                    ok = False
                if not ok:
                    return None, "PKCE check failed"

            scope = str(info.get("scope") or "mcp:tools")
            access_token = secrets.token_urlsafe(32)
            refresh_token = secrets.token_urlsafe(32)
            self._access_tokens[access_token] = {
                "expires_at": now + self.ACCESS_TOKEN_TTL_SEC,
                "scope": scope,
            }
            self._refresh_tokens[refresh_token] = {
                "expires_at": now + self.REFRESH_TOKEN_TTL_SEC,
                "scope": scope,
            }
            self._save_locked()
            return {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": self.ACCESS_TOKEN_TTL_SEC,
                "refresh_token": refresh_token,
                "scope": scope,
            }, ""

    def exchange_refresh_token(self, *, refresh_token: str) -> tuple[dict[str, Any] | None, str]:
        """Mint a new access token from an active refresh token."""
        now = self._now()
        with self._lock:
            info = self._refresh_tokens.get(refresh_token)
            if not info or float(info.get("expires_at", 0)) < now:
                return None, "Invalid or expired refresh_token"

            scope = str(info.get("scope") or "mcp:tools")
            access_token = secrets.token_urlsafe(32)
            self._access_tokens[access_token] = {
                "expires_at": now + self.ACCESS_TOKEN_TTL_SEC,
                "scope": scope,
            }
            self._save_locked()
            return {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": self.ACCESS_TOKEN_TTL_SEC,
                "refresh_token": refresh_token,
                "scope": scope,
            }, ""

    def _new_local_path_token(self) -> str:
        """Generate a short, unambiguous alphanumeric token (~46 bits) for Local/LAN URLs."""
        return "".join(secrets.choice(PIN_ALPHABET) for _ in range(8))

    def activate_saved_local_token(self, *, allowed_host: str = "", label: str = "exposure:local") -> str:
        """Reuse and activate the persisted Local/LAN token for `label`, or mint and save one on first use."""
        key = str(label or "exposure:local")
        norm_host = normalize_host(allowed_host)
        with self._lock:
            existing = self._saved_local_tokens.get(key)
            changed = False
            if existing and isinstance(existing.get("token"), str) and existing["token"].strip():
                token = str(existing["token"]).strip()
                if existing.get("allowed_host") != norm_host:
                    existing["allowed_host"] = norm_host
                    changed = True
                created_at = float(existing.get("created_at", self._now()))
            else:
                token = self._new_local_path_token()
                created_at = self._now()
                self._saved_local_tokens[key] = {
                    "token": token,
                    "allowed_host": norm_host,
                    "created_at": created_at,
                }
                changed = True

            # Activate in memory so /local/<token>/mcp answers only while Local/LAN is turned ON.
            self._ephemeral_tokens[token] = {
                "allowed_host": norm_host,
                "label": key,
                "mode": "local_path",
                "created_at": created_at,
            }
            if changed:
                self._save_locked()
            return token

    def delete_saved_local_token(self, label: str = "exposure:local") -> bool:
        """Permanently delete a persisted Local/LAN token (and deactivate it if active)."""
        key = str(label or "exposure:local")
        with self._lock:
            rec = self._saved_local_tokens.pop(key, None)
            if rec is None:
                return False
            old_tok = str(rec.get("token") or "")
            if old_tok:
                self._ephemeral_tokens.pop(old_tok, None)
            self._save_locked()
            return True

    def mint_ephemeral_token(
        self,
        *,
        allowed_host: str = "",
        label: str = "exposure",
        mode: str = "bearer",
    ) -> str:
        """Mint a RAM-only token isolated by mode ('bearer' or 'local_path')."""
        norm_mode = "local_path" if mode == "local_path" else "bearer"
        if norm_mode == "local_path":
            token = self._new_local_path_token()
        else:
            token = "fp_exp_" + secrets.token_urlsafe(32)
        with self._lock:
            self._ephemeral_tokens[token] = {
                "allowed_host": normalize_host(allowed_host),
                "label": str(label or "exposure"),
                "mode": norm_mode,
                "created_at": self._now(),
            }
        return token

    def revoke_ephemeral_token(self, token: str) -> bool:
        """Immediately revoke an in-memory ephemeral token."""
        if not token:
            return False
        with self._lock:
            return self._ephemeral_tokens.pop(token, None) is not None

    def revoke_all_ephemeral_tokens(self) -> int:
        """Immediately revoke every in-memory ephemeral token."""
        with self._lock:
            count = len(self._ephemeral_tokens)
            self._ephemeral_tokens.clear()
            return count

    def is_valid_local_token(self, token: str) -> bool:
        """Check whether a loopback path token matches an active 'local_path' ephemeral token."""
        candidate_in = str(token or "").strip()
        if not candidate_in:
            return False
        with self._lock:
            for candidate, meta in self._ephemeral_tokens.items():
                if meta.get("mode") != "local_path":
                    continue
                if secrets.compare_digest(candidate_in, candidate):
                    return True
            return False

    def is_valid_bearer(self, auth_header: str, *, request_host: str = "") -> bool:
        """Check whether an HTTP Authorization header carries an active OAuth or host-bound bearer token."""
        if not auth_header:
            return False
        parts = auth_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        token = parts[1].strip()
        if not token:
            return False

        now = self._now()
        norm_req_host = normalize_host(request_host)
        with self._lock:
            info = self._access_tokens.get(token)
            if info:
                if float(info.get("expires_at", 0)) < now:
                    self._access_tokens.pop(token, None)
                    self._save_locked()
                    return False
                return True

            for candidate, meta in self._ephemeral_tokens.items():
                if meta.get("mode", "bearer") != "bearer":
                    continue
                if secrets.compare_digest(token, candidate):
                    allowed = str(meta.get("allowed_host") or "")
                    if allowed and norm_req_host != allowed:
                        return False
                    return True
            return False
