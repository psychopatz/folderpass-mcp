"""Robust multi-operation batching, fair output budgeting, overflow paging, and LLM drift guard."""

from __future__ import annotations

from collections import OrderedDict, Counter
from dataclasses import dataclass
import secrets
import threading
import time
from typing import Any, Callable, Mapping, Sequence

DEFAULT_MAX_BATCH_OPS = 20
HARD_MAX_BATCH_OPS = 30
DEFAULT_MAX_BATCH_CHARS = 80_000
HARD_MAX_BATCH_CHARS = 160_000
MIN_BATCH_CHARS = 4_000
MIN_OP_BUDGET_CHARS = 600
DEFAULT_BATCH_TIMEOUT_SEC = 90
HARD_BATCH_TIMEOUT_SEC = 240
MIN_REMAINING_WALL_SEC = 2.0
DRIFT_LARGE_ARG_CHARS = 2_000
MAX_BATCH_MUTATING_PAYLOAD_CHARS = 24_000

BATCH_EXCLUDED_TOOLS = frozenset({"batch_ops", "run_sudo_command", "read_batch_overflow", "read_media"})

READ_ONLY_TOOLS = frozenset(
    {
        "list_workspaces",
        "list_files",
        "read_file",
        "search_text",
        "list_snapshots",
    }
)

MUTATING_TOOLS = frozenset(
    {
        "create_directory",
        "write_file",
        "replace_in_file",
        "move_or_rename",
        "write_binary_file",
        "delete_path",
        "download_url_to_file",
        "run_command",
    }
)

DRIFT_TRACKED_TOOLS = frozenset(
    {
        "list_files",
        "read_file",
        "search_text",
        "create_directory",
        "replace_in_file",
        "move_or_rename",
        "delete_path",
        "run_command",
    }
)


def estimate_mutating_payload_chars(tool_name: str, args: Mapping[str, Any] | None) -> int:
    """Return total character length of bulk text/binary payload fields for a mutating tool call."""
    if not isinstance(args, Mapping):
        return 0
    if tool_name == "write_file":
        content = args.get("content")
        return len(content) if isinstance(content, str) else 0
    if tool_name == "write_binary_file":
        b64 = args.get("content_base64")
        return len(b64) if isinstance(b64, str) else 0
    if tool_name == "replace_in_file":
        total = 0
        edits = args.get("edits")
        if isinstance(edits, list):
            for item in edits:
                if isinstance(item, Mapping):
                    old_t = item.get("old_text")
                    new_t = item.get("new_text")
                    if isinstance(old_t, str):
                        total += len(old_t)
                    if isinstance(new_t, str):
                        total += len(new_t)
        else:
            old_t = args.get("old_text")
            new_t = args.get("new_text")
            if isinstance(old_t, str):
                total += len(old_t)
            if isinstance(new_t, str):
                total += len(new_t)
        return total
    return 0


@dataclass(frozen=True)
class BatchClassification:
    """Human-readable classification of a batch's intent for logs/TUI/audit."""

    kind: str  # e.g. "batch_read", "batch_write", "batch_edit", "batch_scan", "batch_exec", "batch_mcp", "batch_mixed"
    tag: str  # 7-char fixed-ish pill label, e.g. "B·Read ", "B·Write", "B·Edit "
    summary: str  # Compact breakdown, e.g. "4 files" or "2 edit · 1 exec"


def classify_batch(operations: Sequence[Mapping[str, Any]]) -> BatchClassification:
    """Classify a list of batch operations into a clear intent label."""
    tools = [str(op.get("tool") or "").strip() for op in operations]
    total = len(tools)
    if total == 0:
        return BatchClassification("batch_mixed", "Batch ", "0 ops")

    tool_set = set(tools)
    if tool_set == {"read_file"}:
        unit = "file" if total == 1 else "files"
        return BatchClassification("batch_read", "B·Read", f"{total} {unit}")
    if tool_set <= {"write_file", "write_binary_file", "create_directory"}:
        unit = "file" if total == 1 else "files"
        return BatchClassification("batch_write", "B·Write", f"{total} {unit}")
    if tool_set == {"replace_in_file"}:
        unit = "edit" if total == 1 else "edits"
        return BatchClassification("batch_edit", "B·Edit", f"{total} {unit}")
    if tool_set <= {"search_text", "list_files", "list_workspaces", "list_snapshots"}:
        return BatchClassification("batch_scan", "B·Scan", _compact_counts(tools))
    if tool_set == {"run_command"}:
        unit = "cmd" if total == 1 else "cmds"
        return BatchClassification("batch_exec", "B·Exec", f"{total} {unit}")
    if all("__" in t for t in tools):
        unit = "call" if total == 1 else "calls"
        return BatchClassification("batch_mcp", "B·MCP ", f"{total} {unit}")

    return BatchClassification("batch_mixed", "Batch ", _compact_counts(tools))


def _compact_counts(tools: Sequence[str]) -> str:
    short_names = {
        "read_file": "read",
        "write_file": "write",
        "write_binary_file": "bin",
        "replace_in_file": "edit",
        "list_files": "list",
        "list_workspaces": "ws",
        "list_snapshots": "snaps",
        "search_text": "search",
        "create_directory": "mkdir",
        "move_or_rename": "move",
        "delete_path": "del",
        "download_url_to_file": "fetch",
        "run_command": "exec",
    }
    counts: Counter[str] = Counter()
    for t in tools:
        label = short_names.get(t)
        if label is None:
            label = "mcp" if "__" in t else t
        counts[label] += 1
    parts = [f"{cnt} {lbl}" for lbl, cnt in counts.most_common(4)]
    if len(counts) > 4:
        parts.append(f"+{len(counts) - 4} more")
    return " · ".join(parts)


def allocate_fair_budgets(
    lengths: Sequence[int],
    total_budget: int,
    *,
    min_share: int = MIN_OP_BUDGET_CHARS,
) -> list[int]:
    """Water-filling fair allocation so small op outputs are never starved by huge ones.

    Every op whose output fits inside its fair share keeps 100% of its chars;
    surplus budget is redistributed evenly among remaining larger outputs.
    """
    n = len(lengths)
    if n == 0:
        return []
    safe_lengths = [max(0, int(x)) for x in lengths]
    budget = max(n * 128, int(total_budget))
    if sum(safe_lengths) <= budget:
        return safe_lengths

    alloc = [0] * n
    remaining_indices = list(range(n))
    remaining_budget = budget

    while remaining_indices:
        share = max(128, remaining_budget // len(remaining_indices))
        small = [i for i in remaining_indices if safe_lengths[i] <= share]
        if not small:
            # Distribute evenly (with remainder to earliest ops)
            base = remaining_budget // len(remaining_indices)
            rem = remaining_budget % len(remaining_indices)
            floor = min(min_share, base) if base > 0 else base
            for pos, idx in enumerate(remaining_indices):
                alloc[idx] = max(floor, base + (1 if pos < rem else 0))
            break
        for idx in small:
            alloc[idx] = safe_lengths[idx]
            remaining_budget -= safe_lengths[idx]
        small_set = set(small)
        remaining_indices = [i for i in remaining_indices if i not in small_set]

    return alloc


@dataclass
class OverflowEntry:
    overflow_id: str
    tool: str
    label: str
    lines: list[str]
    created_at: float


class OverflowStore:
    """Thread-safe bounded in-memory store for truncated non-file batch outputs."""

    def __init__(
        self,
        *,
        max_entries: int = 24,
        ttl_sec: float = 900.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.max_entries = max(4, int(max_entries))
        self.ttl_sec = max(30.0, float(ttl_sec))
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, OverflowEntry] = OrderedDict()

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._entries.items() if (now - v.created_at) > self.ttl_sec]
        for k in expired:
            self._entries.pop(k, None)
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)

    def put(self, *, tool: str, label: str, text: str) -> str:
        now = self._clock()
        oid = f"ovf_{secrets.token_hex(4)}"
        lines = text.splitlines()
        entry = OverflowEntry(
            overflow_id=oid,
            tool=tool,
            label=label,
            lines=lines,
            created_at=now,
        )
        with self._lock:
            self._prune_locked(now)
            self._entries[oid] = entry
            self._prune_locked(now)
        return oid

    def read(
        self,
        overflow_id: str,
        *,
        start_line: int = 1,
        max_lines: int = 200,
        max_chars: int = 40_000,
    ) -> tuple[str, int, int, int]:
        """Return `(chunk_text, actual_start, actual_end, total_lines)` or raise KeyError."""
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.get(overflow_id)
            if entry is None:
                raise KeyError(overflow_id)
            self._entries.move_to_end(overflow_id)
            lines = entry.lines

        total = len(lines)
        s = max(1, int(start_line))
        limit = max(1, min(int(max_lines), 1000))
        if s > total:
            return "", s, total, total

        out_lines: list[str] = []
        used = 0
        end_idx = s - 1
        for idx in range(s - 1, min(total, s - 1 + limit)):
            ln = lines[idx]
            add = len(ln) + 1
            if out_lines and (used + add) > max_chars:
                break
            out_lines.append(ln)
            used += add
            end_idx = idx + 1

        return "\n".join(out_lines), s, end_idx, total


def truncate_line_aligned(
    text: str,
    max_chars: int,
    *,
    tool_name: str,
    args: Mapping[str, Any],
    overflow_store: OverflowStore | None = None,
) -> tuple[str, str]:
    """Truncate `text` on a clean line boundary and return `(truncated_text, resume_note)`.

    Returns `(text, "")` untouched if `len(text) <= max_chars`.
    """
    if len(text) <= max_chars:
        return text, ""

    lines = text.splitlines(keepends=True)
    total_lines = len(lines)
    # Reserve space for the continuation banner itself.
    banner_reserve = 220
    body_limit = max(120, max_chars - banner_reserve)

    kept: list[str] = []
    used = 0
    for ln in lines:
        if kept and (used + len(ln)) > body_limit:
            break
        if not kept and len(ln) > body_limit:
            kept.append(ln[:body_limit])
            used = body_limit
            break
        kept.append(ln)
        used += len(ln)

    kept_lines = len(kept)
    body = "".join(kept).rstrip("\n")

    if tool_name == "read_file":
        start_line = max(1, int(args.get("start_line", 1)))
        # Account for optional Secret Shield banner on line 1 of read_file output.
        banner_offset = 1 if body.startswith("[Secret Shield:") else 0
        shown_file_lines = max(1, kept_lines - banner_offset)
        last_shown = start_line + shown_file_lines - 1
        next_line = last_shown + 1
        ws = str(args.get("workspace") or "")
        path = str(args.get("path") or "")
        resume_note = f"truncated at L{last_shown} -> resume L{next_line}"
        footer = (
            f"\n...[truncated at line {last_shown} ({kept_lines}/{total_lines} lines shown) — "
            f'resume with read_file(workspace="{ws}", path="{path}", start_line={next_line})]'
        )
        return body + footer, resume_note

    if overflow_store is not None:
        ws = str(args.get("workspace") or "")
        label = str(args.get("path") or args.get("command") or args.get("query") or tool_name)[:80]
        oid = overflow_store.put(tool=tool_name, label=f"{ws}:{label}" if ws else label, text=text)
        next_line = min(total_lines, kept_lines + 1)
        resume_note = f"truncated {kept_lines}/{total_lines}L -> overflow={oid}"
        footer = (
            f"\n...[truncated at line {kept_lines}/{total_lines} — "
            f'fetch remainder with read_batch_overflow(overflow_id="{oid}", start_line={next_line})]'
        )
        return body + footer, resume_note

    resume_note = f"truncated {kept_lines}/{total_lines}L"
    footer = f"\n...[truncated at line {kept_lines}/{total_lines} to fit batch response budget]"
    return body + footer, resume_note


class DriftGuard:
    """Detects consecutive standalone batchable tool calls and emits a gentle, rate-limited hint.

    Zero token overhead when the caller batches properly or makes isolated calls.
    """

    def __init__(
        self,
        *,
        window_sec: float = 45.0,
        threshold: int = 3,
        cooldown_sec: float = 60.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.window_sec = max(5.0, float(window_sec))
        self.threshold = max(2, int(threshold))
        self.cooldown_sec = max(0.0, float(cooldown_sec))
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._recent: list[tuple[float, str]] = []
        self._last_hint_at: float = -1e9

    def record_batch(self) -> None:
        """Reset sequential drift streak whenever the caller uses batching."""
        with self._lock:
            self._recent.clear()

    def record_standalone(self, tool_name: str, args: Mapping[str, Any] | None = None) -> str:
        """Record a standalone call; return a 1-line hint if drift threshold is crossed.

        Excludes `write_file`, `write_binary_file`, and large `replace_in_file` payloads
        (> DRIFT_LARGE_ARG_CHARS) so LLMs are never nudged to pack huge writes into `batch_ops`.
        """
        if tool_name not in DRIFT_TRACKED_TOOLS:
            return ""
        if tool_name == "replace_in_file" and estimate_mutating_payload_chars(tool_name, args) > DRIFT_LARGE_ARG_CHARS:
            return ""
        now = self._clock()
        with self._lock:
            cutoff = now - self.window_sec
            self._recent = [(ts, name) for ts, name in self._recent if ts >= cutoff]
            self._recent.append((now, tool_name))
            streak = len(self._recent)
            if streak >= self.threshold and (now - self._last_hint_at) >= self.cooldown_sec:
                self._last_hint_at = now
                self._recent.clear()
                return (
                    f"[FolderPass hint: {streak} sequential standalone calls detected — "
                    "combine multiple reads, searches, listings, commands, or small targeted edits into one `batch_ops` call "
                    "(keep `write_file` and large multi-KB edits standalone) to conserve your per-turn tool limit.]"
                )
        return ""
