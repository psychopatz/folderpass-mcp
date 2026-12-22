"""Automatic pre-edit shadow snapshots and `folderpass undo` rollback support."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .config import WorkspaceSpec


class SnapshotError(RuntimeError):
    """Raised when a snapshot cannot be captured or restored."""


def _atomic_write_bytes(target: Path, data: bytes, mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class SnapshotStore:
    """Stores pre-mutation file backups in `<state_dir>/snapshots/`."""

    def __init__(self, state_dir: Path, max_snapshots: int = 200, enabled: bool = True) -> None:
        self.enabled = enabled
        self.max_snapshots = max(1, int(max_snapshots))
        self.snapshots_dir = state_dir / "snapshots"
        self.index_path = self.snapshots_dir / "index.jsonl"
        self._lock = threading.Lock()

    def _ensure_dirs(self) -> None:
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.snapshots_dir, 0o700)
        except OSError:
            pass

    def _read_entries_locked(self) -> list[dict[str, Any]]:
        if not self.index_path.is_file():
            return []
        entries: list[dict[str, Any]] = []
        for line in self.index_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict) and item.get("id"):
                    entries.append(item)
            except json.JSONDecodeError:
                continue
        return entries

    def _write_entries_locked(self, entries: list[dict[str, Any]]) -> None:
        self._ensure_dirs()
        lines = "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in entries)
        _atomic_write_bytes(self.index_path, lines.encode("utf-8"), mode=0o600)

    def capture(
        self,
        *,
        workspace: str,
        rel_path: str,
        target: Path,
        operation: str,
        dest_workspace: str = "",
        dest_rel_path: str = "",
        batch_id: str = "",
    ) -> str | None:
        """Capture pre-mutation state of `target` and return a snapshot ID."""
        if not self.enabled:
            return None

        with self._lock:
            self._ensure_dirs()
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            snap_id = f"snap_{stamp}_{secrets.token_hex(4)}"
            existed = target.exists() and target.is_file()
            backup_name = ""
            size_bytes = 0

            if existed:
                backup_name = f"{snap_id}.bak"
                backup_path = self.snapshots_dir / backup_name
                data = target.read_bytes()
                size_bytes = len(data)
                _atomic_write_bytes(backup_path, data, mode=0o600)

            entry: dict[str, Any] = {
                "id": snap_id,
                "ts": datetime.now(timezone.utc).isoformat(),
                "operation": operation,
                "workspace": workspace,
                "rel_path": rel_path,
                "existed": existed,
                "size_bytes": size_bytes,
                "backup_file": backup_name,
                "undone": False,
            }
            if dest_rel_path:
                entry["dest_workspace"] = dest_workspace or workspace
                entry["dest_rel_path"] = dest_rel_path
            if batch_id:
                entry["batch_id"] = batch_id

            entries = self._read_entries_locked()
            entries.append(entry)

            if len(entries) > self.max_snapshots:
                overflow = len(entries) - self.max_snapshots
                for old in entries[:overflow]:
                    old_bak = old.get("backup_file")
                    if old_bak:
                        (self.snapshots_dir / old_bak).unlink(missing_ok=True)
                entries = entries[overflow:]

            self._write_entries_locked(entries)
            return snap_id

    def list_snapshots(self, limit: int = 20, include_undone: bool = True) -> list[dict[str, Any]]:
        """Return newest-first snapshot metadata."""
        with self._lock:
            entries = self._read_entries_locked()
        if not include_undone:
            entries = [e for e in entries if not e.get("undone")]
        return list(reversed(entries[-limit:] if limit > 0 else entries))

    def undo(
        self,
        workspaces: Mapping[str, WorkspaceSpec],
        snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        """Restore a file to its pre-mutation state and mark snapshot as undone."""
        with self._lock:
            entries = self._read_entries_locked()
            if not entries:
                raise SnapshotError("No snapshots available to undo")

            target_idx: int | None = None
            if snapshot_id:
                for i in range(len(entries) - 1, -1, -1):
                    if entries[i].get("id") == snapshot_id:
                        target_idx = i
                        break
                if target_idx is None:
                    raise SnapshotError(f"Snapshot '{snapshot_id}' not found")
                if entries[target_idx].get("undone"):
                    raise SnapshotError(f"Snapshot '{snapshot_id}' was already undone")
            else:
                for i in range(len(entries) - 1, -1, -1):
                    if not entries[i].get("undone"):
                        target_idx = i
                        break
                if target_idx is None:
                    raise SnapshotError("All recorded snapshots have already been undone")

            entry = dict(entries[target_idx])
            ws_alias = str(entry["workspace"])
            if ws_alias not in workspaces:
                raise SnapshotError(f"Workspace '{ws_alias}' is no longer configured")

            root = workspaces[ws_alias].path.resolve()
            rel_path = str(entry["rel_path"])
            dest = (root / rel_path).resolve()
            if not dest.is_relative_to(root):
                raise SnapshotError(f"Snapshot target '{rel_path}' escapes workspace '{ws_alias}'")

            # If operation was move_or_rename, remove the moved destination copy when restoring source.
            moved_dest_rel = str(entry.get("dest_rel_path") or "")
            if entry.get("operation") == "move_or_rename" and moved_dest_rel:
                dest_ws_alias = str(entry.get("dest_workspace") or ws_alias)
                if dest_ws_alias in workspaces:
                    dest_root = workspaces[dest_ws_alias].path.resolve()
                    moved_target = (dest_root / moved_dest_rel).resolve()
                    if moved_target.is_relative_to(dest_root) and moved_target.is_file():
                        moved_target.unlink()

            if entry.get("existed"):
                bak_name = str(entry.get("backup_file") or "")
                bak_path = self.snapshots_dir / bak_name
                if not bak_name or not bak_path.is_file():
                    raise SnapshotError(f"Snapshot backup data missing for '{entry['id']}'")
                dest.parent.mkdir(parents=True, exist_ok=True)
                tmp = dest.parent / f".{dest.name}.{secrets.token_hex(6)}.restore"
                shutil.copyfile(bak_path, tmp)
                os.replace(tmp, dest)
                action = "restored"
            else:
                if dest.exists() and dest.is_file():
                    dest.unlink()
                    action = "removed_created_file"
                else:
                    action = "already_absent"

            entries[target_idx]["undone"] = True
            entries[target_idx]["undone_at"] = datetime.now(timezone.utc).isoformat()
            self._write_entries_locked(entries)

            return {
                "snapshot_id": entry["id"],
                "action": action,
                "workspace": ws_alias,
                "rel_path": rel_path,
                "operation": entry.get("operation"),
            }

    def undo_batch(
        self,
        workspaces: Mapping[str, WorkspaceSpec],
        batch_id: str,
    ) -> list[dict[str, Any]]:
        """Restore all active snapshots created during `batch_id` in reverse order."""
        bid = str(batch_id or "").strip()
        if not bid:
            raise SnapshotError("batch_id must be non-empty")
        with self._lock:
            entries = self._read_entries_locked()
            matching_ids = [
                str(e["id"])
                for e in reversed(entries)
                if e.get("batch_id") == bid and not e.get("undone")
            ]
        if not matching_ids:
            raise SnapshotError(f"No active snapshots found for batch '{bid}'")
        results: list[dict[str, Any]] = []
        for sid in matching_ids:
            results.append(self.undo(workspaces, snapshot_id=sid))
        return results
