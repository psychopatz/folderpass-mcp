"""Unit and integration tests for robust `batch_ops`, fair budgeting, overflow paging, and drift guard."""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from folderpass.audit import AuditLogger
from folderpass.batch import (
    DriftGuard,
    OverflowStore,
    allocate_fair_budgets,
    classify_batch,
    truncate_line_aligned,
)
from folderpass.config import WorkspaceConfigLoader, WorkspaceSpec
from folderpass.console import TerminalActivityLogger
from folderpass.redactor import SecretRedactor
from folderpass.snapshots import SnapshotStore
from folderpass.tools import ToolRegistry
from folderpass.tui import FolderPassTUI


class FakeClock:
    def __init__(self, now: float = 100.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> None:
        self.now += delta


class BatchPrimitivesTests(unittest.TestCase):
    def test_classify_batch_intents(self) -> None:
        self.assertEqual(classify_batch([{"tool": "read_file"}, {"tool": "read_file"}]).tag.strip(), "B·Read")
        self.assertEqual(classify_batch([{"tool": "write_file"}, {"tool": "create_directory"}]).tag.strip(), "B·Write")
        self.assertEqual(classify_batch([{"tool": "replace_in_file"}]).tag.strip(), "B·Edit")
        self.assertEqual(classify_batch([{"tool": "search_text"}, {"tool": "list_files"}]).tag.strip(), "B·Scan")
        self.assertEqual(classify_batch([{"tool": "run_command"}]).tag.strip(), "B·Exec")
        self.assertEqual(classify_batch([{"tool": "codebase_memory__search_graph"}]).tag.strip(), "B·MCP")
        mixed = classify_batch([{"tool": "replace_in_file"}, {"tool": "run_command"}])
        self.assertEqual(mixed.kind, "batch_mixed")
        self.assertEqual(mixed.tag.strip(), "Batch")
        self.assertIn("1 edit", mixed.summary)
        self.assertIn("1 exec", mixed.summary)

    def test_water_filling_fair_budget_never_starves_small_ops(self) -> None:
        # Op 0 is tiny (80 chars), Op 1 is huge (50000), Op 2 is small (120), Op 3 is huge (40000)
        alloc = allocate_fair_budgets([80, 50_000, 120, 40_000], total_budget=10_200)
        # Tiny ops keep 100% of their output untouched
        self.assertEqual(alloc[0], 80)
        self.assertEqual(alloc[2], 120)
        # Remaining 10,000 is split evenly between the two huge ops (5,000 each)
        self.assertEqual(alloc[1], 5_000)
        self.assertEqual(alloc[3], 5_000)

    def test_line_aligned_truncation_for_read_file_and_overflow_store(self) -> None:
        big_file = "".join(f"line {i:03d}: some content here\n" for i in range(1, 201))
        out, note = truncate_line_aligned(
            big_file,
            max_chars=900,
            tool_name="read_file",
            args={"workspace": "rw", "path": "big.txt", "start_line": 10},
        )
        self.assertIn("resume with read_file", out)
        self.assertIn("resume L", note)
        # Must not cut mid-line
        first_body_lines = out.split("\n...[truncated")[0].splitlines()
        self.assertTrue(all(ln.endswith("some content here") for ln in first_body_lines))

        # Non-file output saves remainder into OverflowStore
        store = OverflowStore()
        out_cmd, note_cmd = truncate_line_aligned(
            big_file,
            max_chars=900,
            tool_name="run_command",
            args={"workspace": "rw", "command": "cat big.txt"},
            overflow_store=store,
        )
        self.assertIn("read_batch_overflow", out_cmd)
        m = re.search(r'overflow_id="(ovf_[0-9a-f]+)"', out_cmd)
        self.assertIsNotNone(m)
        assert m is not None
        chunk, s, e, total = store.read(m.group(1), start_line=150, max_lines=20)
        self.assertEqual(s, 150)
        self.assertEqual(e, 169)
        self.assertEqual(total, 200)
        self.assertIn("line 150:", chunk)

    def test_drift_guard_triggers_after_streak_and_resets_on_batch(self) -> None:
        clock = FakeClock()
        dg = DriftGuard(window_sec=45.0, threshold=3, cooldown_sec=60.0, clock=clock)
        self.assertEqual(dg.record_standalone("read_file"), "")
        self.assertEqual(dg.record_standalone("read_file"), "")
        hint = dg.record_standalone("replace_in_file")
        self.assertIn("batch_ops", hint)

        # Cooldown suppresses immediate repeat spam
        for _ in range(3):
            self.assertEqual(dg.record_standalone("read_file"), "")

        # After cooldown + reset via batch_ops, streak restarts cleanly
        clock.advance(65.0)
        dg.record_standalone("read_file")
        dg.record_standalone("read_file")
        dg.record_batch()
        self.assertEqual(dg.record_standalone("read_file"), "")


class BatchToolIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.rw_dir = self.base / "rw"
        self.ro_dir = self.base / "ro"
        self.state_dir = self.base / "state"
        self.rw_dir.mkdir()
        self.ro_dir.mkdir()

        (self.rw_dir / "a.txt").write_text("alpha 1\nalpha 2\nalpha 3\n", encoding="utf-8")
        (self.rw_dir / "b.txt").write_text("beta 1\nbeta 2\nbeta 3\n", encoding="utf-8")
        (self.rw_dir / "huge.txt").write_text(
            "".join(f"HUGE LINE {i:04d} " + ("x" * 60) + "\n" for i in range(1, 301)),
            encoding="utf-8",
        )
        (self.ro_dir / "locked.txt").write_text("cannot edit\n", encoding="utf-8")

        self.loader = WorkspaceConfigLoader(
            static_workspaces={
                "rw": WorkspaceSpec(alias="rw", path=self.rw_dir, mode="rw"),
                "ro": WorkspaceSpec(alias="ro", path=self.ro_dir, mode="ro"),
            }
        )
        self.redactor = SecretRedactor(enabled=True)
        self.snapshots = SnapshotStore(state_dir=self.state_dir)
        self.audit = AuditLogger(state_dir=self.state_dir)
        self.clock = FakeClock()
        self.reg = ToolRegistry(
            config_loader=self.loader,
            redactor=self.redactor,
            snapshots=self.snapshots,
            audit=self.audit,
            allow_unsafe=True,
            allow_sudo=True,
            max_batch_chars=8_000,
            drift_guard=DriftGuard(window_sec=45.0, threshold=3, cooldown_sec=60.0, clock=self.clock),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_batch_read_fair_budget_and_console_tui_rendering(self) -> None:
        args = {
            "workspace": "rw",
            "max_response_chars": 4_500,
            "operations": [
                {"tool": "read_file", "args": {"path": "a.txt"}},
                {"tool": "read_file", "args": {"path": "huge.txt"}},
                {"tool": "read_file", "args": {"path": "b.txt"}},
            ],
        }
        text, is_err = self.reg.execute("batch_ops", args)
        self.assertFalse(is_err)
        self.assertIn("B·Read (3 files)", text)
        self.assertIn("3/3 OK", text)
        # Small files a.txt & b.txt must remain 100% intact even though huge.txt is truncated
        self.assertIn("alpha 3", text)
        self.assertIn("beta 3", text)
        self.assertIn("resume with read_file", text)

        # Console & TUI display B·Read clearly
        logger = TerminalActivityLogger(redactor=self.redactor, config_loader=self.loader)
        card = logger._build_tool_view(1, "batch_ops", args, text, is_err, 18.0, full=False)
        self.assertIn("B·Read", card)
        self.assertIn("3 files", card)
        tui_ev = logger._build_tui_event(1, "batch_ops", args, text, is_err, 18.0)
        self.assertEqual(tui_ev.tag.strip(), "B·Read")
        self.assertIn("✓ 3/3", tui_ev.meta)
        self.assertEqual(len(tui_ev.children), 3)
        self.assertTrue(tui_ev.expandable)
        self.assertEqual(tui_ev.children[0].index_label, "[1/3]")
        self.assertEqual(tui_ev.children[0].tag.strip(), "Read")
        self.assertTrue(tui_ev.children[0].file_path.endswith("a.txt"))
        self.assertTrue(any("alpha 1" in ln for ln in tui_ev.children[0].body_lines))

    def test_tui_nested_batch_children_expand_with_unified_diffs_and_outputs(self) -> None:
        args = {
            "workspace": "rw",
            "operations": [
                {
                    "tool": "replace_in_file",
                    "args": {
                        "path": "a.txt",
                        "edits": [
                            {"old_text": "alpha 1", "new_text": "ALPHA 1"},
                            {"old_text": "alpha 3", "new_text": "ALPHA 3"},
                        ],
                    },
                },
                {
                    "tool": "write_file",
                    "args": {"path": "created.txt", "content": "hello\nworld\n"},
                },
                {
                    "tool": "run_command",
                    "args": {"command": "echo batch-nested-ok"},
                },
            ],
        }
        text, is_err = self.reg.execute("batch_ops", args)
        self.assertFalse(is_err)

        logger = TerminalActivityLogger(redactor=self.redactor, config_loader=self.loader)
        tui_ev = logger._build_tui_event(5, "batch_ops", args, text, is_err, 42.0)
        self.assertEqual(len(tui_ev.children), 3)

        edit_child, write_child, exec_child = tui_ev.children
        self.assertEqual(edit_child.tag.strip(), "Edit")
        self.assertEqual(edit_child.index_label, "[1/3]")
        self.assertIn("2 hunks", edit_child.meta)
        self.assertTrue(any("ALPHA 1" in ln for ln in edit_child.body_lines))
        self.assertTrue(any("alpha 1" in ln for ln in edit_child.body_lines))
        self.assertTrue(edit_child.file_path.endswith("a.txt"))

        self.assertEqual(write_child.tag.strip(), "Write")
        self.assertTrue(any("hello" in ln for ln in write_child.body_lines))
        self.assertTrue(write_child.file_path.endswith("created.txt"))

        self.assertEqual(exec_child.tag.strip(), "Exec")
        self.assertTrue(any("batch-nested-ok" in ln for ln in exec_child.body_lines))

        # Verify FolderPassTUI builds clickable rows for parent & nested children
        tui = FolderPassTUI(public_url="http://127.0.0.1:8787", pin_hint="PIN", workspaces=["rw"])
        tui.push_event(tui_ev)

        # Collapsed parent: 1 row
        rows_collapsed = tui._build_lines(120)
        self.assertEqual(len(rows_collapsed), 1)

        # Expand parent: parent header + snapshot note + 3 child headers + bottom border
        tui_ev.expanded = True
        rows_parent = tui._build_lines(120)
        hit_events = [r[1] for r in rows_parent if r[1] is not None]
        self.assertEqual(hit_events, [tui_ev, edit_child, write_child, exec_child])
        # Child file path hit bounds are computed for clickable xdg-open
        edit_row = next(r for r in rows_parent if r[1] is edit_child)
        self.assertGreater(edit_row[2], 0)
        self.assertGreaterEqual(edit_row[3], edit_row[2])

        # Expand edit_child: renders its unified diff lines nested inside the parent card
        edit_child.expanded = True
        rows_child_open = tui._build_lines(120)
        self.assertGreater(len(rows_child_open), len(rows_parent))
        self.assertTrue(any("ALPHA 1" in r[0] for r in rows_child_open))

        # Keyboard 'a' cycles: remaining closed children open -> next 'a' collapses all
        tui._process_input("a")
        self.assertTrue(all(c.expanded for c in tui_ev.children))
        tui._process_input("a")
        self.assertFalse(tui_ev.expanded)
        self.assertTrue(all(not c.expanded for c in tui_ev.children))

    def test_preflight_blocks_sudo_nested_batch_and_ro_before_any_mutation(self) -> None:
        # 1) Nested batch_ops rejected before touching a.txt
        text1, err1 = self.reg.execute(
            "batch_ops",
            {
                "workspace": "rw",
                "operations": [
                    {"tool": "write_file", "args": {"path": "should_not_exist.txt", "content": "x"}},
                    {"tool": "batch_ops", "args": {"operations": []}},
                ],
            },
        )
        self.assertTrue(err1)
        self.assertIn("cannot be invoked inside 'batch_ops'", text1)
        self.assertFalse((self.rw_dir / "should_not_exist.txt").exists())

        # 2) run_sudo_command rejected before touching disk
        text2, err2 = self.reg.execute(
            "batch_ops",
            {
                "workspace": "rw",
                "operations": [
                    {"tool": "write_file", "args": {"path": "should_not_exist.txt", "content": "x"}},
                    {"tool": "run_sudo_command", "args": {"command": "id", "reason": "nope"}},
                ],
            },
        )
        self.assertTrue(err2)
        self.assertFalse((self.rw_dir / "should_not_exist.txt").exists())

        # 3) Write targeting read-only workspace rejected pre-flight before op #1 runs
        text3, err3 = self.reg.execute(
            "batch_ops",
            {
                "workspace": "rw",
                "operations": [
                    {"tool": "write_file", "args": {"path": "should_not_exist.txt", "content": "x"}},
                    {"tool": "write_file", "args": {"workspace": "ro", "path": "locked.txt", "content": "hack"}},
                ],
            },
        )
        self.assertTrue(err3)
        self.assertIn("read-only", text3)
        self.assertFalse((self.rw_dir / "should_not_exist.txt").exists())

    def test_batch_edit_grouped_undo_and_stop_on_error(self) -> None:
        args = {
            "workspace": "rw",
            "operations": [
                {"tool": "replace_in_file", "args": {"path": "a.txt", "old_text": "alpha 1", "new_text": "ALPHA 1"}},
                {"tool": "replace_in_file", "args": {"path": "b.txt", "old_text": "beta 2", "new_text": "BETA 2"}},
            ],
        }
        text, is_err = self.reg.execute("batch_ops", args)
        self.assertFalse(is_err)
        self.assertIn("B·Edit (2 edits)", text)
        m = re.search(r"BATCH (batch_[0-9a-f]+)", text)
        self.assertIsNotNone(m)
        assert m is not None
        batch_id = m.group(1)

        self.assertIn("ALPHA 1", (self.rw_dir / "a.txt").read_text(encoding="utf-8"))
        self.assertIn("BETA 2", (self.rw_dir / "b.txt").read_text(encoding="utf-8"))

        # Roll back the entire batch in one call!
        restored = self.snapshots.undo_batch(self.loader.get_workspaces(), batch_id)
        self.assertEqual(len(restored), 2)
        self.assertIn("alpha 1", (self.rw_dir / "a.txt").read_text(encoding="utf-8"))
        self.assertIn("beta 2", (self.rw_dir / "b.txt").read_text(encoding="utf-8"))

        # Mutating batch defaults stop_on_error=True: failing op #1 skips op #2
        text_err, _ = self.reg.execute(
            "batch_ops",
            {
                "workspace": "rw",
                "operations": [
                    {"tool": "replace_in_file", "args": {"path": "a.txt", "old_text": "NONEXISTENT", "new_text": "x"}},
                    {"tool": "write_file", "args": {"path": "skipped.txt", "content": "nope"}},
                ],
            },
        )
        self.assertIn("SKIP", text_err)
        self.assertFalse((self.rw_dir / "skipped.txt").exists())

    def test_multi_hunk_replace_in_file_is_atomic(self) -> None:
        # If hunk #2 fails, hunk #1 must NOT be written to disk
        text_bad, err_bad = self.reg.execute(
            "replace_in_file",
            {
                "workspace": "rw",
                "path": "a.txt",
                "edits": [
                    {"old_text": "alpha 1", "new_text": "CHANGED 1"},
                    {"old_text": "DOES_NOT_EXIST", "new_text": "x"},
                ],
            },
        )
        self.assertTrue(err_bad)
        self.assertIn("edits[2]", text_bad)
        self.assertIn("alpha 1", (self.rw_dir / "a.txt").read_text(encoding="utf-8"))

        # Valid multi-hunk applies atomically in one call with one snapshot
        text_ok, err_ok = self.reg.execute(
            "replace_in_file",
            {
                "workspace": "rw",
                "path": "a.txt",
                "edits": [
                    {"old_text": "alpha 1", "new_text": "A1"},
                    {"old_text": "alpha 3", "new_text": "A3"},
                ],
            },
        )
        self.assertFalse(err_ok)
        self.assertIn("Applied 2 edits", text_ok)
        content = (self.rw_dir / "a.txt").read_text(encoding="utf-8")
        self.assertEqual(content, "A1\nalpha 2\nA3\n")

    def test_batch_command_overflow_can_be_paged_via_read_batch_overflow(self) -> None:
        text, is_err = self.reg.execute(
            "batch_ops",
            {
                "workspace": "rw",
                "max_response_chars": 4_000,
                "operations": [
                    {"tool": "run_command", "args": {"command": "seq 1 1500"}},
                ],
            },
        )
        self.assertFalse(is_err)
        m = re.search(r'overflow_id="(ovf_[0-9a-f]+)"', text)
        self.assertIsNotNone(m)
        assert m is not None
        ovf_text, ovf_err = self.reg.execute(
            "read_batch_overflow",
            {"overflow_id": m.group(1), "start_line": 1450, "max_lines": 100},
        )
        self.assertFalse(ovf_err)
        self.assertIn("1500", ovf_text)

    def test_drift_guard_appends_hint_on_3rd_standalone_call_and_resets_on_batch(self) -> None:
        t1, _ = self.reg.execute("read_file", {"workspace": "rw", "path": "a.txt"})
        t2, _ = self.reg.execute("read_file", {"workspace": "rw", "path": "b.txt"})
        t3, _ = self.reg.execute("read_file", {"workspace": "rw", "path": "a.txt"})
        self.assertNotIn("[FolderPass hint:", t1)
        self.assertNotIn("[FolderPass hint:", t2)
        self.assertIn("[FolderPass hint:", t3)
        self.assertIn("batch_ops", t3)

    def test_drift_guard_skips_write_file_and_large_replace_payloads(self) -> None:
        # 4 sequential standalone write_file calls must never trigger a batch_ops hint
        for i in range(4):
            txt, err = self.reg.execute(
                "write_file",
                {"workspace": "rw", "path": f"doc_{i}.md", "content": "x" * 3_000},
            )
            self.assertFalse(err)
            self.assertNotIn("[FolderPass hint:", txt)

        # 3 sequential large replace_in_file calls (>2 KB payload) must also stay hint-free
        (self.rw_dir / "big_edit.txt").write_text("START\n" + ("a" * 2_500) + "\nEND\n", encoding="utf-8")
        for idx, ch in enumerate(("b", "c", "d")):
            prev = ("a", "b", "c")[idx]
            txt, err = self.reg.execute(
                "replace_in_file",
                {
                    "workspace": "rw",
                    "path": "big_edit.txt",
                    "old_text": prev * 2_500,
                    "new_text": ch * 2_500,
                },
            )
            self.assertFalse(err)
            self.assertNotIn("[FolderPass hint:", txt)

    def test_preflight_validates_op_args_and_mutating_payload_before_op_1_runs(self) -> None:
        # 1) Malformed op #2 (replace_in_file passed 'content' instead of old_text/new_text)
        #    must fail pre-flight BEFORE op #1 (create_directory) touches disk.
        text_bad, err_bad = self.reg.execute(
            "batch_ops",
            {
                "workspace": "rw",
                "operations": [
                    {"tool": "create_directory", "args": {"path": "preflight_should_not_exist"}},
                    {"tool": "replace_in_file", "args": {"path": "a.txt", "content": "wrong key"}},
                ],
            },
        )
        self.assertTrue(err_bad)
        self.assertIn("unexpected 'content' key", text_bad)
        self.assertFalse((self.rw_dir / "preflight_should_not_exist").exists())

        # 2) Oversized mutating batch (> MAX_BATCH_MUTATING_PAYLOAD_CHARS) rejected atomically
        text_big, err_big = self.reg.execute(
            "batch_ops",
            {
                "workspace": "rw",
                "operations": [
                    {"tool": "create_directory", "args": {"path": "oversized_should_not_exist"}},
                    {"tool": "write_file", "args": {"path": "f1.md", "content": "A" * 13_000}},
                    {"tool": "write_file", "args": {"path": "f2.md", "content": "B" * 13_000}},
                ],
            },
        )
        self.assertTrue(err_big)
        self.assertIn("Batch mutating payload", text_big)
        self.assertIn("standalone", text_big)
        self.assertFalse((self.rw_dir / "oversized_should_not_exist").exists())
        self.assertFalse((self.rw_dir / "f1.md").exists())

    def test_tool_schemas_keep_large_writes_standalone(self) -> None:
        schemas = {item["name"]: item for item in self.reg.list_tool_schemas()}
        self.assertIn("Keep `write_file` and large multi-KB `replace_in_file` payloads standalone", schemas["batch_ops"]["description"])
        self.assertIn("standalone", schemas["write_file"]["description"])


if __name__ == "__main__":
    unittest.main()
