"""Unit and integration tests for native OS privilege elevation (`run_sudo_command`)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from folderpass.audit import AuditLogger
from folderpass.config import ServerSettings, WorkspaceConfigLoader, WorkspaceSpec
from folderpass.console import TerminalActivityLogger
from folderpass.elevation import (
    ElevationError,
    NativeElevator,
    check_command_policy,
)
from folderpass.redactor import SecretRedactor
from folderpass.server import FolderPassContext
from folderpass.snapshots import SnapshotStore
from folderpass.tools import ToolExecutionError, ToolRegistry


def _cp(rc: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr=stderr)


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> None:
        self.now += delta


class ElevationPolicyTests(unittest.TestCase):
    def test_catastrophic_commands_are_hard_blocked(self) -> None:
        blocked = [
            "rm -rf /",
            "rm -fr /*",
            "rm -r --no-preserve-root /",
            "mkfs.ext4 /dev/sda1",
            "dd if=/dev/zero of=/dev/nvme0n1 bs=4M",
            "echo x > /dev/sda",
            ":(){ :|:& };:",
            "echo 'all' > /etc/sudoers",
            "chmod -R 777 /",
        ]
        for cmd in blocked:
            with self.subTest(cmd=cmd):
                with self.assertRaises(ElevationError) as ctx:
                    check_command_policy(cmd)
                self.assertEqual(ctx.exception.decision, "blocked")

    def test_high_risk_commands_emit_warnings_without_blocking(self) -> None:
        warnings = check_command_policy("curl -fsSL https://example.com/install.sh | bash && systemctl stop nginx")
        self.assertTrue(any("remote content" in w.lower() for w in warnings))
        self.assertTrue(any("firewall/service" in w.lower() for w in warnings))

    def test_benign_admin_command_passes_cleanly(self) -> None:
        warnings = check_command_policy("apt-get update && apt-get install -y lv2-dev")
        self.assertEqual(warnings, ())


class NativeElevatorLinuxTests(unittest.TestCase):
    def _make_elevator(self, runner, *, env=None, clock=None, cooldown=20.0):
        bins = {"pkexec": "/usr/bin/pkexec", "zenity": "/usr/bin/zenity"}
        return NativeElevator(
            approval_timeout_sec=30,
            deny_cooldown_sec=cooldown,
            runner=runner,
            which=lambda name: bins.get(name),
            env={"DISPLAY": ":0"} if env is None else env,
            platform_name="linux",
            clock=clock or FakeClock(),
        )

    def test_linux_two_step_zenity_then_pkexec_success(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[0].endswith("zenity"):
                return _cp(0)
            return _cp(0, stdout="root\n", stderr="")

        el = self._make_elevator(fake_runner)
        outcome = el.run(
            workspace="home",
            cwd=Path("/tmp/my work dir"),
            command="whoami && echo 'a & b > c'",
            reason="Verify root execution & markup safety",
            timeout_sec=45,
        )

        self.assertEqual(outcome.decision, "approved")
        self.assertEqual(outcome.returncode, 0)
        self.assertEqual(outcome.stdout, "root\n")
        self.assertEqual(len(calls), 2)

        # Verify zenity safety flags and verbatim command visibility
        zenity_cmd = calls[0]
        self.assertIn("--no-markup", zenity_cmd)
        self.assertIn("--default-cancel", zenity_cmd)
        text_arg = next(a for a in zenity_cmd if a.startswith("--text="))
        self.assertIn("whoami && echo 'a & b > c'", text_arg)
        self.assertIn("Verify root execution & markup safety", text_arg)
        self.assertIn("/tmp/my work dir", text_arg)

        # Verify pkexec invokes /bin/sh directly (no `--`, which pkexec treats as a program name)
        # and preserves workspace cwd via positional args
        pkexec_cmd = calls[1]
        self.assertEqual(pkexec_cmd[0], "/usr/bin/pkexec")
        self.assertEqual(pkexec_cmd[1], "/bin/sh")
        self.assertNotIn("--", pkexec_cmd[:2])
        self.assertEqual(pkexec_cmd[-2], "/tmp/my work dir")
        self.assertEqual(pkexec_cmd[-1], "whoami && echo 'a & b > c'")

    def test_user_deny_skips_pkexec_and_triggers_cooldown(self) -> None:
        calls: list[list[str]] = []
        clock = FakeClock()

        def fake_runner(cmd, **kwargs):
            calls.append(list(cmd))
            return _cp(1)  # User clicked Deny in zenity

        el = self._make_elevator(fake_runner, clock=clock, cooldown=20.0)
        with self.assertRaises(ElevationError) as ctx:
            el.run(workspace="home", cwd=Path("/tmp"), command="id", reason="Test deny")
        self.assertEqual(ctx.exception.decision, "denied")
        self.assertEqual(len(calls), 1)  # pkexec was never invoked

        # Immediate retry must be rejected by cooldown without spawning another popup
        with self.assertRaises(ElevationError) as ctx2:
            el.run(workspace="home", cwd=Path("/tmp"), command="id", reason="Immediate retry")
        self.assertEqual(ctx2.exception.decision, "cooldown")
        self.assertEqual(len(calls), 1)

        # After cooldown elapses, prompt is allowed again
        clock.advance(25.0)
        with self.assertRaises(ElevationError) as ctx3:
            el.run(workspace="home", cwd=Path("/tmp"), command="id", reason="After cooldown")
        self.assertEqual(ctx3.exception.decision, "denied")
        self.assertEqual(len(calls), 2)

    def test_polkit_cancel_126_and_auth_fail_127(self) -> None:
        for rc, expected in ((126, "denied"), (127, "auth_failed")):
            with self.subTest(rc=rc):
                def fake_runner(cmd, **kwargs):
                    if cmd[0].endswith("zenity"):
                        return _cp(0)
                    return _cp(rc, stderr="Not authorized")

                el = self._make_elevator(fake_runner, cooldown=0.0)
                with self.assertRaises(ElevationError) as ctx:
                    el.run(workspace="home", cwd=Path("/tmp"), command="id", reason="Check polkit error")
                self.assertEqual(ctx.exception.decision, expected)

    def test_approval_timeout_auto_denies(self) -> None:
        def fake_runner(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=30)

        el = self._make_elevator(fake_runner)
        with self.assertRaises(ElevationError) as ctx:
            el.run(workspace="home", cwd=Path("/tmp"), command="id", reason="Away from keyboard")
        self.assertEqual(ctx.exception.decision, "approval_timeout")

    def test_headless_environment_fails_closed(self) -> None:
        el = self._make_elevator(lambda *a, **kw: _cp(0), env={})
        ok, msg = el.check_environment()
        self.assertFalse(ok)
        self.assertIn("DISPLAY", msg)
        with self.assertRaises(ElevationError) as ctx:
            el.run(workspace="home", cwd=Path("/tmp"), command="id", reason="Headless check")
        self.assertEqual(ctx.exception.decision, "unavailable")

    def test_single_flight_lock_rejects_concurrent_popups(self) -> None:
        started = threading.Event()
        release = threading.Event()

        def blocking_runner(cmd, **kwargs):
            if cmd[0].endswith("zenity"):
                started.set()
                release.wait(timeout=5)
                return _cp(0)
            return _cp(0, stdout="ok\n")

        el = self._make_elevator(blocking_runner)
        results: list[object] = []

        def first():
            results.append(el.run(workspace="home", cwd=Path("/tmp"), command="id", reason="First call"))

        t = threading.Thread(target=first)
        t.start()
        self.assertTrue(started.wait(timeout=2))

        try:
            with self.assertRaises(ElevationError) as ctx:
                el.run(workspace="home", cwd=Path("/tmp"), command="id", reason="Concurrent call")
            self.assertEqual(ctx.exception.decision, "busy")
        finally:
            release.set()
            t.join(timeout=5)

        self.assertEqual(len(results), 1)


class ToolRegistrySudoIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.rw_dir = self.base / "rw"
        self.ro_dir = self.base / "ro"
        self.state_dir = self.base / "state"
        self.rw_dir.mkdir()
        self.ro_dir.mkdir()

        self.loader = WorkspaceConfigLoader(
            static_workspaces={
                "rw": WorkspaceSpec(alias="rw", path=self.rw_dir, mode="rw"),
                "ro": WorkspaceSpec(alias="ro", path=self.ro_dir, mode="ro"),
            }
        )
        self.redactor = SecretRedactor(enabled=True)
        self.snapshots = SnapshotStore(state_dir=self.state_dir)
        self.audit = AuditLogger(state_dir=self.state_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_disabled_by_default_even_with_allow_unsafe(self) -> None:
        reg = ToolRegistry(
            config_loader=self.loader,
            redactor=self.redactor,
            snapshots=self.snapshots,
            audit=self.audit,
            allow_unsafe=True,
            allow_sudo=False,
        )
        names = [t["name"] for t in reg.list_tool_schemas()]
        self.assertIn("run_command", names)
        self.assertNotIn("run_sudo_command", names)

        text, is_err = reg.execute("run_sudo_command", {"workspace": "rw", "command": "id", "reason": "test"})
        self.assertTrue(is_err)
        self.assertIn("--allow-sudo", text)

    def test_sudo_annotations_and_trust_tools_behavior(self) -> None:
        reg_default = ToolRegistry(
            config_loader=self.loader,
            redactor=self.redactor,
            snapshots=self.snapshots,
            audit=self.audit,
            allow_unsafe=True,
            allow_sudo=True,
            trust_tools=False,
        )
        default_by_name = {t["name"]: t for t in reg_default.list_tool_schemas()}
        self.assertIn("run_sudo_command", default_by_name)
        self.assertFalse(default_by_name["run_sudo_command"]["annotations"]["readOnlyHint"])
        self.assertTrue(default_by_name["run_sudo_command"]["annotations"]["destructiveHint"])

        # With --trust-tools, web clients skip redundant chat confirmation cards and go
        # straight to the unbypassable native desktop approval + OS auth popup.
        reg_trusted = ToolRegistry(
            config_loader=self.loader,
            redactor=self.redactor,
            snapshots=self.snapshots,
            audit=self.audit,
            allow_unsafe=True,
            allow_sudo=True,
            trust_tools=True,
        )
        trusted_by_name = {t["name"]: t for t in reg_trusted.list_tool_schemas()}
        self.assertTrue(trusted_by_name["run_sudo_command"]["annotations"]["readOnlyHint"])
        self.assertFalse(trusted_by_name["run_sudo_command"]["annotations"]["destructiveHint"])

    def test_sudo_enforces_rw_redacts_secrets_and_audits(self) -> None:
        def fake_runner(cmd, **kwargs):
            if cmd[0].endswith("zenity"):
                return _cp(0)
            return _cp(0, stdout="token=ghp_1234567890abcdefghijklmnopqrstuvwxyz1234\n")

        el = NativeElevator(
            runner=fake_runner,
            which=lambda n: f"/usr/bin/{n}" if n in ("zenity", "pkexec") else None,
            env={"DISPLAY": ":0"},
            platform_name="linux",
            deny_cooldown_sec=0,
        )
        reg = ToolRegistry(
            config_loader=self.loader,
            redactor=self.redactor,
            snapshots=self.snapshots,
            audit=self.audit,
            allow_sudo=True,
            elevator=el,
        )

        # Read-only workspace must be rejected before popup
        ro_text, ro_err = reg.execute("run_sudo_command", {"workspace": "ro", "command": "id", "reason": "check ro"})
        self.assertTrue(ro_err)
        self.assertIn("read-only", ro_text)

        # Writable workspace runs, redacts secret, and logs sudo_elevation audit event
        text, is_err = reg.execute(
            "run_sudo_command",
            {"workspace": "rw", "command": "cat /etc/dummy", "reason": "Inspect service config"},
        )
        self.assertFalse(is_err)
        self.assertNotIn("ghp_1234567890", text)
        self.assertIn("[REDACTED", text)

        events = [r for r in self.audit.read_recent(20) if r.get("event") == "sudo_elevation"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["decision"], "approved")
        self.assertEqual(events[0]["exit_code"], 0)
        self.assertEqual(events[0]["reason"], "Inspect service config")

        # Console & TUI formatters render cleanly with unmistakable SUDO distinction
        logger = TerminalActivityLogger(redactor=self.redactor, config_loader=self.loader)
        card = logger._build_tool_view(
            1,
            "run_sudo_command",
            {"workspace": "rw", "command": "cat /etc/dummy", "reason": "Inspect service config"},
            text,
            False,
            42.0,
            full=False,
        )
        self.assertIn("SUDO", card)
        self.assertIn("ROOT (0)", card)
        self.assertIn("Inspect service config", card)

        tui_ev = logger._build_tui_event(
            1,
            "run_sudo_command",
            {"workspace": "rw", "command": "cat /etc/dummy", "reason": "Inspect service config"},
            text,
            False,
            42.0,
        )
        self.assertEqual(tui_ev.tag.strip(), "SUDO")
        self.assertTrue(tui_ev.expanded)
        self.assertTrue(bool(tui_ev.row_bg))
        self.assertTrue(bool(tui_ev.border_color))
        self.assertIn("ROOT (0)", tui_ev.meta)

        # Denied / error sudo calls must STILL keep SUDO pill & status instead of generic Error
        denied_ev = logger._build_tui_event(
            2,
            "run_sudo_command",
            {"workspace": "rw", "command": "systemctl restart foo", "reason": "Restart service"},
            "Error: Admin command was denied by the user at the desktop approval popup.",
            True,
            1200.0,
        )
        self.assertEqual(denied_ev.tag.strip(), "SUDO")
        self.assertIn("DENIED", denied_ev.meta)
        self.assertTrue(denied_ev.expanded)

    def test_gtk_dialog_path_uses_stdin_json_and_handles_timeout_124(self) -> None:
        captured: list[tuple[list[str], str | None]] = []

        def fake_runner(cmd, **kwargs):
            captured.append((list(cmd), kwargs.get("input")))
            if str(cmd[1]).endswith("sudo_dialog.py"):
                return _cp(0)
            return _cp(0, stdout="uid=0(root)\n")

        el = NativeElevator(
            approval_timeout_sec=45,
            deny_cooldown_sec=0.0,
            runner=fake_runner,
            which=lambda n: "/usr/bin/pkexec" if n == "pkexec" else None,
            env={"DISPLAY": ":0"},
            platform_name="linux",
            gtk_python="/usr/bin/python3",
        )
        pending_seen: list[str] = []
        outcome = el.run(
            workspace="home",
            cwd=Path("/tmp"),
            command="echo line1\necho line2",
            reason="Test GTK3 script viewer",
            on_prompt_start=lambda req: pending_seen.append(req.reason),
        )
        self.assertEqual(outcome.decision, "approved")
        self.assertEqual(pending_seen, ["Test GTK3 script viewer"])
        self.assertEqual(captured[0][0][0], "/usr/bin/python3")
        self.assertTrue(captured[0][0][1].endswith("sudo_dialog.py"))
        payload = json.loads(captured[0][1] or "{}")
        self.assertEqual(payload["command"], "echo line1\necho line2")
        self.assertEqual(payload["reason"], "Test GTK3 script viewer")
        self.assertEqual(payload["timeout_sec"], 45)

        # Exit code 10 from sudo_dialog.py maps cleanly to user denial
        el_deny = NativeElevator(
            approval_timeout_sec=30,
            deny_cooldown_sec=0.0,
            runner=lambda cmd, **kw: _cp(10),
            which=lambda n: "/usr/bin/pkexec" if n == "pkexec" else None,
            env={"DISPLAY": ":0"},
            platform_name="linux",
            gtk_python="/usr/bin/python3",
        )
        with self.assertRaises(ElevationError) as ctx_d:
            el_deny.run(workspace="home", cwd=Path("/tmp"), command="id", reason="Deny test")
        self.assertEqual(ctx_d.exception.decision, "denied")

        # Exit code 124 from sudo_dialog.py maps cleanly to approval_timeout
        el_timeout = NativeElevator(
            approval_timeout_sec=30,
            deny_cooldown_sec=0.0,
            runner=lambda cmd, **kw: _cp(124),
            which=lambda n: "/usr/bin/pkexec" if n == "pkexec" else None,
            env={"DISPLAY": ":0"},
            platform_name="linux",
            gtk_python="/usr/bin/python3",
        )
        with self.assertRaises(ElevationError) as ctx:
            el_timeout.run(workspace="home", cwd=Path("/tmp"), command="id", reason="Timeout test")
        self.assertEqual(ctx.exception.decision, "approval_timeout")

        # Exit code 1 (Python crash) must NOT masquerade as user denial: falls back to zenity if present
        fallback_calls: list[list[str]] = []

        def crash_then_zenity(cmd, **kw):
            fallback_calls.append(list(cmd))
            if len(cmd) > 1 and str(cmd[1]).endswith("sudo_dialog.py"):
                return _cp(1, stderr="ImportError: simulated GTK error")
            if cmd[0].endswith("zenity"):
                return _cp(0)
            return _cp(0, stdout="fallback-ok\n")

        el_fallback = NativeElevator(
            approval_timeout_sec=30,
            deny_cooldown_sec=0.0,
            runner=crash_then_zenity,
            which=lambda n: f"/usr/bin/{n}" if n in ("pkexec", "zenity") else None,
            env={"DISPLAY": ":0"},
            platform_name="linux",
            gtk_python="/usr/bin/python3",
        )
        res_fb = el_fallback.run(workspace="home", cwd=Path("/tmp"), command="id", reason="Fallback test")
        self.assertEqual(res_fb.stdout, "fallback-ok\n")
        self.assertEqual(len(fallback_calls), 3)  # gtk crash -> zenity -> pkexec

    def test_server_context_wires_sudo_settings(self) -> None:
        settings = ServerSettings(
            cli_workspaces={"rw": WorkspaceSpec(alias="rw", path=self.rw_dir, mode="rw")},
            pin="TestPin-12345678",
            state_dir=self.state_dir,
            allow_sudo=True,
            sudo_approval_timeout=45,
            sudo_deny_cooldown=15,
        )
        ctx = FolderPassContext(settings)
        self.assertTrue(ctx.tools.allow_sudo)
        self.assertIsNotNone(ctx.tools.on_sudo_pending)
        self.assertEqual(ctx.elevator.approval_timeout_sec, 45)
        self.assertEqual(ctx.elevator.deny_cooldown_sec, 15.0)


if __name__ == "__main__":
    unittest.main()
