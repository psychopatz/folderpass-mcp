"""Secure native OS privilege elevation for FolderPass MCP.

Design goals:
- Passwords NEVER pass through the LLM, MCP payloads, Python memory, or audit logs.
- Every elevated command requires an explicit, out-of-band native desktop review
  showing the exact command, workspace/cwd, and AI-stated reason (with Deny/Cancel
  as the default focus), followed by OS-native admin authentication (Polkit/pkexec
  on Linux, osascript admin prompt on macOS, UAC on Windows).
- Zero credential caching across calls on Linux (pkexec uses one-shot Polkit auth).
- Fail-closed when no interactive graphical desktop session is present.
- Single-flight lock + deny cooldown to prevent prompt spam.
- Hard-deny guardrails for catastrophic commands + prominent warnings for high-risk ones.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence

DEFAULT_APPROVAL_TIMEOUT_SEC = 60
DEFAULT_DENY_COOLDOWN_SEC = 20.0
MAX_DIALOG_COMMAND_CHARS = 1600
MAX_DIALOG_REASON_CHARS = 400

# Catastrophic commands that should never be executed via an MCP admin tool.
HARD_DENY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "recursive delete targeting root filesystem",
        re.compile(
            r"(?:^|[;&|]\s*)rm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)*-[a-zA-Z]*r[a-zA-Z]*\s+(?:--no-preserve-root\s+)*/(?:\s*\*|\s|$|[;&|])",
            re.IGNORECASE,
        ),
    ),
    (
        "rm with --no-preserve-root",
        re.compile(r"\brm\b[^\n]*--no-preserve-root\b", re.IGNORECASE),
    ),
    (
        "filesystem formatting (mkfs)",
        re.compile(r"(?:^|[;&|\s])mkfs(?:\.[a-z0-9_+-]+)?\b", re.IGNORECASE),
    ),
    (
        "raw block device write via dd",
        re.compile(r"\bdd\b[^\n]*\bof=/dev/(?:sd|nvme|vd|hd|mmcblk|loop|disk)", re.IGNORECASE),
    ),
    (
        "direct shell redirection to block device",
        re.compile(r">{1,2}\s*/dev/(?:sd|nvme|vd|hd|mmcblk|disk)", re.IGNORECASE),
    ),
    (
        "shell fork bomb",
        re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"),
    ),
    (
        "direct write to critical auth/sudoers file",
        re.compile(
            r"(?:>{1,2}|\btee(?:\s+-a)?\b|\bcp\b[^\n]*|\bmv\b[^\n]*)\s*/etc/(?:sudoers(?:\s|$|[;&|])|shadow(?:\s|$|[;&|])|passwd(?:\s|$|[;&|]))",
            re.IGNORECASE,
        ),
    ),
    (
        "recursive world-writable permissions on root",
        re.compile(r"\bchmod\b[^\n]*-R[^\n]*\b(?:777|a\+rwx)\s+/(?:\s|$|[;&|])", re.IGNORECASE),
    ),
)

# High-risk patterns that are allowed if explicitly approved, but highlighted prominently.
WARNING_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Pipes remote content directly into a shell",
        re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:env\s+)?(?:ba|da|z|k)?sh\b", re.IGNORECASE),
    ),
    (
        "Recursive delete (rm -r)",
        re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*\b", re.IGNORECASE),
    ),
    (
        "Modifies system power or firewall/service state",
        re.compile(
            r"\b(?:reboot|shutdown|poweroff|halt|iptables|nft|ufw\s+disable|systemctl\s+(?:stop|disable|mask))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Recursive ownership or permission change",
        re.compile(r"\b(?:chmod|chown)\s+[^\n]*-R\b", re.IGNORECASE),
    ),
    (
        "Targets sensitive system directory (/etc, /boot, /usr, /sys)",
        re.compile(r"(?:^|[\s=:/'\"])/(?:etc|boot|usr|sys)/"),
    ),
)


class ElevationError(RuntimeError):
    """Raised when elevated execution is blocked, denied, timed out, or fails auth."""

    def __init__(self, message: str, *, decision: str) -> None:
        super().__init__(message)
        self.decision = decision


@dataclass(frozen=True)
class ElevationRequest:
    workspace: str
    cwd: Path
    command: str
    reason: str
    timeout_sec: int
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ElevationOutcome:
    decision: str
    returncode: int
    stdout: str
    stderr: str


def check_command_policy(
    command: str,
    extra_deny_patterns: Sequence[str] = (),
) -> tuple[str, ...]:
    """Validate a command against catastrophic deny rules and return warning labels."""
    cmd = command.strip()
    if not cmd:
        raise ElevationError("'command' must be non-empty", decision="blocked")

    for label, pattern in HARD_DENY_RULES:
        if pattern.search(cmd):
            raise ElevationError(
                f"Blocked catastrophic admin command ({label}). Run this manually in your local terminal if truly intended.",
                decision="blocked",
            )

    for raw_pat in extra_deny_patterns:
        pat = raw_pat.strip()
        if not pat:
            continue
        try:
            if re.search(pat, cmd, re.IGNORECASE):
                raise ElevationError(
                    f"Blocked admin command matching configured deny rule: {pat}",
                    decision="blocked",
                )
        except re.error:
            if pat.lower() in cmd.lower():
                raise ElevationError(
                    f"Blocked admin command matching configured deny rule: {pat}",
                    decision="blocked",
                )

    warnings: list[str] = []
    for label, pattern in WARNING_RULES:
        if pattern.search(cmd):
            warnings.append(label)
    return tuple(warnings)


def format_approval_prompt(req: ElevationRequest) -> str:
    """Build plain-text review body shown in the native desktop confirmation popup."""
    reason_disp = req.reason.strip()
    if len(reason_disp) > MAX_DIALOG_REASON_CHARS:
        reason_disp = reason_disp[:MAX_DIALOG_REASON_CHARS] + " ...[truncated]"

    cmd_disp = req.command.strip()
    if len(cmd_disp) > MAX_DIALOG_COMMAND_CHARS:
        cmd_disp = cmd_disp[:MAX_DIALOG_COMMAND_CHARS] + "\n...[command truncated in preview]"

    lines: list[str] = [
        "FolderPass MCP is requesting ADMINISTRATOR (root) privileges.",
        "",
        f"Workspace : {req.workspace}",
        f"Directory : {req.cwd}",
        f"Reason    : {reason_disp}",
        "",
        "Exact command to run as root:",
        "----------------------------------------",
        cmd_disp,
        "----------------------------------------",
    ]
    if req.warnings:
        lines.append("")
        lines.append("HIGH-RISK WARNINGS:")
        for w in req.warnings:
            lines.append(f"  ! {w}")

    lines.extend(
        [
            "",
            "Note: FolderPass pre-edit file snapshots do NOT automatically cover",
            "arbitrary root shell changes outside workspace write tools.",
            "",
            "Click 'Approve & Authenticate' only if you trust this exact command.",
        ]
    )
    return "\n".join(lines)


class NativeElevator:
    """Orchestrates native OS desktop approval + privilege elevation."""

    def __init__(
        self,
        *,
        approval_timeout_sec: int = DEFAULT_APPROVAL_TIMEOUT_SEC,
        deny_cooldown_sec: float = DEFAULT_DENY_COOLDOWN_SEC,
        extra_deny_patterns: Sequence[str] = (),
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        which: Callable[[str], str | None] | None = None,
        env: Mapping[str, str] | None = None,
        platform_name: str | None = None,
        clock: Callable[[], float] | None = None,
        gtk_python: str | None = "",
    ) -> None:
        self.approval_timeout_sec = max(10, min(int(approval_timeout_sec), 300))
        self.deny_cooldown_sec = max(0.0, float(deny_cooldown_sec))
        self.extra_deny_patterns = tuple(extra_deny_patterns)
        self._runner = runner or subprocess.run
        self._which = which or shutil.which
        self._env_override = dict(env) if env is not None else None
        self._platform = platform_name or sys.platform
        self._clock = clock or time.monotonic
        # "" means auto-detect; None explicitly disables GTK dialog (forces zenity/kdialog fallback).
        self._gtk_python_override: str | None = gtk_python
        self._gtk_python_checked: bool = gtk_python != ""
        self._gtk_python_cached: str | None = None if gtk_python in ("", None) else gtk_python
        self._dialog_script: Path = Path(__file__).resolve().parent / "sudo_dialog.py"

        self._active_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._cooldown_until: float = 0.0

    def _detect_gtk_python(self) -> str | None:
        if self._gtk_python_checked:
            return self._gtk_python_cached
        self._gtk_python_checked = True
        if not self._dialog_script.is_file():
            return None
        # When tests inject a custom runner without overriding gtk_python, avoid probing host python.
        if self._runner is not subprocess.run:
            return None
        candidates: list[str] = []
        for cand in ("/usr/bin/python3", sys.executable):
            if cand and Path(cand).is_file() and cand not in candidates:
                candidates.append(cand)
        for py in candidates:
            try:
                probe = subprocess.run(
                    [
                        py,
                        "-c",
                        "import gi; gi.require_version('Gdk', '3.0'); gi.require_version('Gtk', '3.0'); from gi.repository import Gdk, Gtk",
                    ],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if probe.returncode == 0:
                    self._gtk_python_cached = py
                    return py
            except Exception:
                continue
        return None

    def _current_env(self) -> dict[str, str]:
        if self._env_override is not None:
            return dict(self._env_override)
        return dict(os.environ)

    def _record_denial_cooldown(self) -> None:
        if self.deny_cooldown_sec <= 0:
            return
        with self._state_lock:
            self._cooldown_until = self._clock() + self.deny_cooldown_sec

    def _check_cooldown(self) -> None:
        with self._state_lock:
            remaining = self._cooldown_until - self._clock()
        if remaining > 0:
            secs = max(1, int(round(remaining)))
            raise ElevationError(
                f"Admin elevation is in cooldown for {secs}s after a recent denial/cancellation.",
                decision="cooldown",
            )

    def check_environment(self) -> tuple[bool, str]:
        """Inspect whether this host can show native elevation popups."""
        env = self._current_env()
        plat = self._platform.lower()
        if plat.startswith("linux"):
            has_display = bool(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"))
            pkexec = self._which("pkexec")
            gtk_py = self._detect_gtk_python()
            gui = self._which("zenity") or self._which("kdialog")
            if not has_display:
                return False, "No graphical session (DISPLAY/WAYLAND_DISPLAY unset)"
            if not pkexec:
                return False, "Missing 'pkexec' (install polkit/policykit-1)"
            if gtk_py:
                return True, "Linux native ready (GTK3 script dialog + pkexec)"
            if not gui:
                return False, "Missing GUI prompt helper (GTK3, 'zenity', or 'kdialog')"
            return True, f"Linux native ready ({Path(gui).name} + pkexec)"
        if plat == "darwin":
            if self._which("osascript"):
                return True, "macOS native ready (osascript administrator prompt)"
            return False, "Missing 'osascript'"
        if plat.startswith("win"):
            ps = self._which("powershell") or self._which("pwsh")
            if ps:
                return True, f"Windows native ready ({Path(ps).name} + UAC)"
            return False, "Missing PowerShell for UAC elevation"
        return False, f"Unsupported platform '{self._platform}' for native elevation"

    def run(
        self,
        *,
        workspace: str,
        cwd: Path,
        command: str,
        reason: str,
        timeout_sec: int = 120,
        on_prompt_start: Callable[[ElevationRequest], None] | None = None,
    ) -> ElevationOutcome:
        """Validate policy, prompt the desktop user, authenticate via OS, and execute."""
        clean_reason = str(reason or "").strip()
        if len(clean_reason) < 3:
            raise ElevationError(
                "'reason' must be a concise explanation (at least 3 characters) shown in the approval popup.",
                decision="blocked",
            )

        warnings = check_command_policy(command, self.extra_deny_patterns)
        self._check_cooldown()

        if not self._active_lock.acquire(blocking=False):
            raise ElevationError(
                "Another admin elevation request is already active on the desktop. Wait for it to finish.",
                decision="busy",
            )

        req = ElevationRequest(
            workspace=workspace,
            cwd=cwd,
            command=command.strip(),
            reason=clean_reason,
            timeout_sec=max(1, min(int(timeout_sec), 600)),
            warnings=warnings,
        )

        if on_prompt_start is not None:
            try:
                on_prompt_start(req)
            except Exception:
                pass

        try:
            plat = self._platform.lower()
            if plat.startswith("linux"):
                return self._run_linux(req)
            if plat == "darwin":
                return self._run_macos(req)
            if plat.startswith("win"):
                return self._run_windows(req)
            raise ElevationError(
                f"Native elevation is not supported on platform '{self._platform}'.",
                decision="unavailable",
            )
        finally:
            self._active_lock.release()

    def _run_linux(self, req: ElevationRequest) -> ElevationOutcome:
        env = self._current_env()
        if not (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")):
            raise ElevationError(
                "No graphical desktop session detected (DISPLAY/WAYLAND_DISPLAY unset); refusing headless sudo elevation.",
                decision="unavailable",
            )

        pkexec = self._which("pkexec")
        if not pkexec:
            raise ElevationError(
                "Missing 'pkexec' on host; cannot launch native OS authentication dialog.",
                decision="unavailable",
            )

        gtk_py = self._detect_gtk_python()
        zenity = self._which("zenity")
        kdialog = self._which("kdialog")
        if not gtk_py and not zenity and not kdialog:
            raise ElevationError(
                "Missing GUI prompt helper (GTK3, 'zenity', or 'kdialog'); cannot display command review dialog.",
                decision="unavailable",
            )

        # Step 1: Out-of-band native desktop review dialog (default focus on Deny/Cancel).
        used_gtk_ok = False
        if gtk_py and self._dialog_script.is_file():
            payload_json = json.dumps(
                {
                    "workspace": req.workspace,
                    "cwd": str(req.cwd),
                    "reason": req.reason,
                    "command": req.command,
                    "warnings": list(req.warnings),
                    "timeout_sec": self.approval_timeout_sec,
                },
                ensure_ascii=False,
            )
            try:
                review_proc = self._runner(
                    [gtk_py, str(self._dialog_script)],
                    input=payload_json,
                    capture_output=True,
                    text=True,
                    timeout=self.approval_timeout_sec + 5,
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                self._record_denial_cooldown()
                raise ElevationError(
                    f"Desktop approval prompt timed out after {self.approval_timeout_sec}s (auto-denied).",
                    decision="approval_timeout",
                ) from exc

            if review_proc.returncode == 0:
                used_gtk_ok = True
            elif review_proc.returncode == 10:
                self._record_denial_cooldown()
                raise ElevationError(
                    "Admin command was denied by the user at the desktop approval popup.",
                    decision="denied",
                )
            elif review_proc.returncode == 124:
                self._record_denial_cooldown()
                raise ElevationError(
                    f"Desktop approval prompt timed out after {self.approval_timeout_sec}s (auto-denied).",
                    decision="approval_timeout",
                )
            else:
                # Dialog crashed (e.g., GI version/display error) — fall back to zenity/kdialog if present,
                # otherwise report the actual dialog error instead of mislabeling it as user denial.
                if not zenity and not kdialog:
                    detail = (review_proc.stderr or "").strip().splitlines()
                    tail = detail[-1][:200] if detail else f"exit code {review_proc.returncode}"
                    raise ElevationError(
                        f"Native GTK approval dialog failed to launch ({tail}).",
                        decision="unavailable",
                    )

        if not used_gtk_ok:
            prompt_text = format_approval_prompt(req)
            title = "FolderPass MCP — Admin Privilege Request"

            if zenity:
                review_cmd = [
                    zenity,
                    "--question",
                    f"--title={title}",
                    f"--text={prompt_text}",
                    "--ok-label=Approve & Authenticate",
                    "--cancel-label=Deny",
                    "--no-markup",
                    "--default-cancel",
                    "--width=560",
                ]
            else:
                assert kdialog is not None
                review_cmd = [
                    kdialog,
                    "--title",
                    title,
                    "--yes-label",
                    "Approve & Authenticate",
                    "--no-label",
                    "Deny",
                    "--warningyesno",
                    prompt_text,
                ]

            try:
                review_proc = self._runner(
                    review_cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=self.approval_timeout_sec,
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                self._record_denial_cooldown()
                raise ElevationError(
                    f"Desktop approval prompt timed out after {self.approval_timeout_sec}s (auto-denied).",
                    decision="approval_timeout",
                ) from exc

            if review_proc.returncode != 0:
                self._record_denial_cooldown()
                raise ElevationError(
                    "Admin command was denied by the user at the desktop approval popup.",
                    decision="denied",
                )

        # Step 2: One-shot Polkit authentication + root execution in the workspace cwd.
        # pkexec stops parsing its own flags at the first non-option program path (it does NOT accept `--`),
        # and resets cwd to /root by default, so we safely chdir via positional args to /bin/sh.
        exec_cmd = [
            pkexec,
            "/bin/sh",
            "-c",
            'cd -- "$1" && shift && exec /bin/bash -c "$1"',
            "_",
            str(req.cwd),
            req.command,
        ]
        # Give the user up to approval_timeout_sec to type their password at the Polkit dialog
        # in addition to the requested command execution timeout.
        total_timeout = req.timeout_sec + self.approval_timeout_sec
        try:
            proc = self._runner(
                exec_cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=total_timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            partial_parts: list[str] = [f"Elevated command timed out after {total_timeout}s"]
            out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            if out_s.strip():
                partial_parts.append(f"--- partial stdout ---\n{out_s[-2000:]}")
            if err_s.strip():
                partial_parts.append(f"--- partial stderr ---\n{err_s[-1000:]}")
            raise ElevationError("\n".join(partial_parts), decision="exec_timeout") from exc

        # Polkit standard exit codes: 126 = dismissed by user, 127 = not authorized / auth error.
        if proc.returncode == 126:
            self._record_denial_cooldown()
            raise ElevationError(
                "OS authentication dialog (Polkit) was cancelled by the user.",
                decision="denied",
            )
        if proc.returncode == 127:
            self._record_denial_cooldown()
            detail = (proc.stderr or "").strip()
            msg = "OS authentication (Polkit) failed or was not authorized."
            if detail:
                msg += f" ({detail[:200]})"
            raise ElevationError(msg, decision="auth_failed")

        return ElevationOutcome(
            decision="approved",
            returncode=int(proc.returncode),
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )

    def _run_macos(self, req: ElevationRequest) -> ElevationOutcome:
        osascript = self._which("osascript")
        if not osascript:
            raise ElevationError("Missing 'osascript' on macOS host.", decision="unavailable")

        env = self._current_env()
        prompt_text = format_approval_prompt(req)
        review_script = (
            "on run argv\n"
            '  set msg to item 1 of argv\n'
            '  display dialog msg with title "FolderPass MCP — Admin Privilege Request" '
            'buttons {"Deny", "Approve & Authenticate"} default button "Deny" '
            'cancel button "Deny" with icon caution\n'
            "end run\n"
        )
        try:
            review_proc = self._runner(
                [osascript, "-e", review_script, prompt_text],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=self.approval_timeout_sec,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            self._record_denial_cooldown()
            raise ElevationError(
                f"Desktop approval prompt timed out after {self.approval_timeout_sec}s (auto-denied).",
                decision="approval_timeout",
            ) from exc

        if review_proc.returncode != 0:
            self._record_denial_cooldown()
            raise ElevationError(
                "Admin command was denied by the user at the desktop approval popup.",
                decision="denied",
            )

        shell_payload = f"cd -- {shlex.quote(str(req.cwd))} && /bin/bash -c {shlex.quote(req.command)}"
        elev_script = (
            "on run argv\n"
            "  set cmd to item 1 of argv\n"
            "  do shell script cmd with administrator privileges\n"
            "end run\n"
        )
        total_timeout = req.timeout_sec + self.approval_timeout_sec
        try:
            proc = self._runner(
                [osascript, "-e", elev_script, shell_payload],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=total_timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise ElevationError(
                f"Elevated command timed out after {total_timeout}s",
                decision="exec_timeout",
            ) from exc

        if proc.returncode != 0 and "User canceled" in (proc.stderr or ""):
            self._record_denial_cooldown()
            raise ElevationError(
                "macOS administrator authentication was cancelled by the user.",
                decision="denied",
            )

        return ElevationOutcome(
            decision="approved",
            returncode=int(proc.returncode),
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )

    def _run_windows(self, req: ElevationRequest) -> ElevationOutcome:
        ps = self._which("powershell") or self._which("pwsh")
        if not ps:
            raise ElevationError("Missing PowerShell on Windows host.", decision="unavailable")

        env = self._current_env()
        prompt_text = format_approval_prompt(req)
        with tempfile.TemporaryDirectory(prefix="folderpass-uac-") as tmp_dir:
            tmp_path = Path(tmp_dir)
            prompt_file = tmp_path / "prompt.txt"
            cmd_file = tmp_path / "cmd.ps1"
            out_file = tmp_path / "stdout.txt"
            err_file = tmp_path / "stderr.txt"
            code_file = tmp_path / "exitcode.txt"

            prompt_file.write_text(prompt_text, encoding="utf-8")
            review_ps = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                f"$msg = Get-Content -Raw -LiteralPath '{str(prompt_file).replace(chr(39), chr(39)*2)}'; "
                "$res = [System.Windows.Forms.MessageBox]::Show("
                "$msg, 'FolderPass MCP — Admin Privilege Request', "
                "[System.Windows.Forms.MessageBoxButtons]::YesNo, "
                "[System.Windows.Forms.MessageBoxIcon]::Warning, "
                "[System.Windows.Forms.MessageBoxDefaultButton]::Button2); "
                "if ($res -eq [System.Windows.Forms.DialogResult]::Yes) { exit 0 } else { exit 1 }"
            )
            try:
                review_proc = self._runner(
                    [ps, "-NoProfile", "-Command", review_ps],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=self.approval_timeout_sec,
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                self._record_denial_cooldown()
                raise ElevationError(
                    f"Desktop approval prompt timed out after {self.approval_timeout_sec}s (auto-denied).",
                    decision="approval_timeout",
                ) from exc

            if review_proc.returncode != 0:
                self._record_denial_cooldown()
                raise ElevationError(
                    "Admin command was denied by the user at the desktop approval popup.",
                    decision="denied",
                )

            def _ps_quote(s: str) -> str:
                return "'" + s.replace("'", "''") + "'"

            cmd_file.write_text(
                f"Set-Location -LiteralPath {_ps_quote(str(req.cwd))}\n"
                f"try {{\n"
                f"  & cmd.exe /c {_ps_quote(req.command)} 1> {_ps_quote(str(out_file))} 2> {_ps_quote(str(err_file))}\n"
                f"  $code = $LASTEXITCODE\n"
                f"}} catch {{\n"
                f"  $_ | Out-File -FilePath {_ps_quote(str(err_file))} -Append -Encoding utf8\n"
                f"  $code = 1\n"
                f"}}\n"
                f"Set-Content -LiteralPath {_ps_quote(str(code_file))} -Value $code\n",
                encoding="utf-8",
            )
            launch_ps = (
                f"Start-Process -FilePath {_ps_quote(ps)} "
                f"-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',{_ps_quote(str(cmd_file))}) "
                f"-Verb RunAs -Wait -WindowStyle Hidden"
            )
            total_timeout = req.timeout_sec + self.approval_timeout_sec
            try:
                proc = self._runner(
                    [ps, "-NoProfile", "-Command", launch_ps],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=total_timeout,
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                raise ElevationError(
                    f"Elevated command timed out after {total_timeout}s",
                    decision="exec_timeout",
                ) from exc

            if proc.returncode != 0 and not code_file.is_file():
                self._record_denial_cooldown()
                raise ElevationError(
                    "Windows UAC elevation was cancelled or denied.",
                    decision="denied",
                )

            rc = int(code_file.read_text(encoding="utf-8").strip()) if code_file.is_file() else proc.returncode
            stdout = out_file.read_text(encoding="utf-8", errors="replace") if out_file.is_file() else ""
            stderr = err_file.read_text(encoding="utf-8", errors="replace") if err_file.is_file() else ""
            return ElevationOutcome(decision="approved", returncode=rc, stdout=stdout, stderr=stderr)
