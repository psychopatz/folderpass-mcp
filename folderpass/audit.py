"""Secret-free JSONL audit logging for tool calls and authorization events."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLogger:
    """Thread-safe append-only JSONL audit trail in `<state_dir>/audit.jsonl`."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.log_path = state_dir / "audit.jsonl"
        self._lock = threading.Lock()

    def log(
        self,
        event: str,
        *,
        tool: str = "",
        workspace: str = "",
        path: str = "",
        ok: bool = True,
        error: str = "",
        redactions: int = 0,
        snapshot_id: str | None = None,
        decision: str = "",
        reason: str = "",
        command: str = "",
        exit_code: int | None = None,
        batch_id: str = "",
        batch_kind: str = "",
        media_kind: str = "",
        block_count: int = 0,
        payload_bytes: int = 0,
        provider: str = "",
        host: str = "",
        key: str = "",
        value: Any = None,
    ) -> None:
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "ok": bool(ok),
        }
        if tool:
            record["tool"] = tool
        if workspace:
            record["workspace"] = workspace
        if path:
            record["path"] = path
        if batch_id:
            record["batch_id"] = batch_id
        if batch_kind:
            record["batch_kind"] = batch_kind
        if media_kind:
            record["media_kind"] = media_kind
        if block_count:
            record["block_count"] = int(block_count)
        if payload_bytes:
            record["payload_bytes"] = int(payload_bytes)
        if provider:
            record["provider"] = provider[:64]
        if host:
            record["host"] = host[:255]
        if key:
            record["key"] = key[:64]
        if value is not None:
            record["value"] = value if isinstance(value, (bool, int, float)) else str(value)[:240]
        if decision:
            record["decision"] = decision
        if reason:
            record["reason"] = reason[:240]
        if command:
            record["command"] = command[:400]
        if exit_code is not None:
            record["exit_code"] = int(exit_code)
        if error:
            record["error"] = error[:300]
        if redactions:
            record["redactions"] = int(redactions)
        if snapshot_id:
            record["snapshot_id"] = snapshot_id

        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.state_dir, 0o700)
            except OSError:
                pass
            fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)

    def read_recent(self, limit: int = 20) -> list[dict[str, Any]]:
        """Read the newest `limit` audit records in chronological order."""
        with self._lock:
            if not self.log_path.is_file():
                return []
            raw_lines = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        selected = raw_lines[-limit:] if limit > 0 else raw_lines
        out: list[dict[str, Any]] = []
        for line in selected:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    out.append(item)
            except json.JSONDecodeError:
                continue
        return out
