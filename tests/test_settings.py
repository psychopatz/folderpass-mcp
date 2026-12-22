"""Tests for unified SettingsStore, live settings updates, `folderpass config` CLI, and TUI controls."""

from __future__ import annotations

import io
import json
import re
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from folderpass import cli
from folderpass.config import ConfigError, ServerSettings, SettingsStore, parse_setting_value
from folderpass.exposure import (
    SUPERASSISTANT_SEARCH_URL,
    ExposureManager,
    ExposureSnapshot,
    TunnelHandle,
    TunnelProvider,
)
from folderpass.server import FolderPassContext
from folderpass.tui import FolderPassTUI, _strip_ansi


class _DummyNgrokProvider(TunnelProvider):
    name = "ngrok"
    label = "ngrok"
    auth_mode = "oauth"
    supports_rotate = False

    def __init__(self, started_domains: list[str]) -> None:
        self._domain = ""
        self._started_domains = started_domains

    def configure_ngrok(self, *, domain: str = "") -> None:
        self._domain = domain

    def check_available(self) -> tuple[bool, str]:
        return True, "/usr/bin/ngrok"

    def start(self, local_url: str, *, cancel_event: threading.Event, timeout_sec: float = 25.0) -> TunnelHandle:
        host = self._domain or "dynamic-test.ngrok-free.dev"
        self._started_domains.append(host)
        alive = [True]
        return TunnelHandle(
            provider="ngrok",
            public_url=f"https://{host}",
            host=host,
            stop=lambda: alive.__setitem__(0, False),
            is_alive=lambda: alive[0],
        )


class SettingsStoreAndContextTests(unittest.TestCase):
    def test_settings_store_preserves_autorun_and_settings_mutually(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            store = SettingsStore(state_dir)

            store.set("mode", "full")
            store.set("sudo", "on")
            store.set("ngrok-domain", "https://My-Hub.ngrok-free.dev/mcp")
            store.set("pin", "MyStrongPin123")
            store.set_autorun(["ngrok", "local"])

            raw = json.loads((state_dir / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(raw["autorun"], ["ngrok", "local"])
            self.assertEqual(raw["settings"]["allow_unsafe"], True)
            self.assertEqual(raw["settings"]["allow_sudo"], True)
            self.assertEqual(raw["settings"]["ngrok_domain"], "my-hub.ngrok-free.dev")
            self.assertEqual(raw["settings"]["pin"], "MyStrongPin123")

            # Updating autorun must not clobber saved server settings
            store.set_autorun(["local"])
            self.assertEqual(store.get("pin"), "MyStrongPin123")
            self.assertEqual(store.get("ngrok_domain"), "my-hub.ngrok-free.dev")
            self.assertEqual(store.get_autorun(), ["local"])

            # Unset reverts single key without disturbing others
            store.unset("ngrok_domain")
            self.assertIsNone(store.get("ngrok_domain"))
            self.assertEqual(store.get("pin"), "MyStrongPin123")

    def test_parse_setting_value_validation(self) -> None:
        self.assertEqual(parse_setting_value("mode", "full"), ("allow_unsafe", True))
        self.assertEqual(parse_setting_value("mode", "safe"), ("allow_unsafe", False))
        self.assertEqual(parse_setting_value("shield", "off"), ("redact_secrets", False))
        self.assertEqual(
            parse_setting_value("public-url", "https://demo.example.com/mcp/"),
            ("public_url", "https://demo.example.com"),
        )
        with self.assertRaises(ConfigError):
            parse_setting_value("pin", "short")
        with self.assertRaises(ConfigError):
            parse_setting_value("port", "99999")
        with self.assertRaises(ConfigError):
            parse_setting_value("max_batch_chars", "100")
        with self.assertRaises(ConfigError):
            parse_setting_value("public_url", "ftp://not-http.example")

    def test_context_update_setting_applies_live_rotates_pin_and_restarts_ngrok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_dir = base / "proj"
            ws_dir.mkdir()
            cfg = base / "workspaces.json"
            cfg.write_text(json.dumps({"proj": {"path": str(ws_dir), "mode": "rw"}}), encoding="utf-8")
            state_dir = base / "state"

            settings = ServerSettings(
                config_path=cfg,
                state_dir=state_dir,
                pin="InitialPin123456",
                ngrok_domain="first.ngrok-free.dev",
                allow_unsafe=False,
                allow_sudo=False,
                redact_secrets=True,
                enable_snapshots=True,
            )
            ctx = FolderPassContext(settings)
            started_domains: list[str] = []
            ctx.exposure = ExposureManager(
                local_url="http://127.0.0.1:8787",
                oauth_store=ctx.oauth,
                audit_logger=ctx.audit,
                settings_store=ctx.settings_store,
                managed_providers=("ngrok", "local"),
                ngrok_domain=settings.ngrok_domain,
                provider_factory=lambda name: _DummyNgrokProvider(started_domains) if name == "ngrok" else None,
            )
            try:
                # Issue an OAuth access token & saved local token before PIN rotation
                client = ctx.oauth.register_client({"client_name": "test"})
                code = ctx.oauth.create_auth_code(
                    client_id=client["client_id"],
                    redirect_uri="http://localhost/cb",
                    code_challenge="",
                    code_challenge_method="",
                    scope="mcp:tools",
                )
                tok_payload, err = ctx.oauth.exchange_authorization_code(
                    code=code,
                    code_verifier="",
                    redirect_uri="http://localhost/cb",
                    client_id=client["client_id"],
                )
                self.assertEqual(err, "")
                assert tok_payload is not None
                old_access = tok_payload["access_token"]
                self.assertTrue(ctx.oauth.is_valid_bearer(f"Bearer {old_access}"))
                local_tok = ctx.oauth.activate_saved_local_token(allowed_host="127.0.0.1", label="exposure:local")

                # Start ngrok on first domain
                snap1 = ctx.exposure.enable("ngrok", wait=True)
                self.assertTrue(snap1.is_active)
                self.assertEqual(snap1.host, "first.ngrok-free.dev")

                # Live toggle security flags
                ctx.update_setting("mode", "full")
                ctx.update_setting("sudo", "on")
                ctx.update_setting("shield", "off")
                ctx.update_setting("snapshots", "off")
                ctx.update_setting("trust-tools", "on")
                ctx.update_setting("max-batch-chars", 120000)
                ctx.update_setting("sudo-timeout", 45)
                ctx.update_setting("sudo-cooldown", 10)

                self.assertTrue(ctx.tools.allow_unsafe)
                self.assertTrue(ctx.tools.allow_sudo)
                self.assertFalse(ctx.redactor.enabled)
                self.assertFalse(ctx.snapshots.enabled)
                self.assertTrue(ctx.tools.trust_tools)
                self.assertEqual(ctx.tools.max_batch_chars, 120000)
                self.assertEqual(ctx.elevator.approval_timeout_sec, 45)
                self.assertEqual(ctx.elevator.deny_cooldown_sec, 10.0)

                # Rotate PIN live: invalidates old OAuth session, accepts new PIN, preserves saved local token
                res_pin = ctx.update_setting("pin", "RotatedPin987654")
                self.assertIn("OAuth", res_pin["note"])
                self.assertFalse(ctx.oauth.check_pin("InitialPin123456").ok)
                self.assertTrue(ctx.oauth.check_pin("RotatedPin987654").ok)
                self.assertFalse(ctx.oauth.is_valid_bearer(f"Bearer {old_access}"))
                self.assertEqual(
                    ctx.oauth.activate_saved_local_token(allowed_host="127.0.0.1", label="exposure:local"),
                    local_tok,
                )

                # Update ngrok_domain live -> restarts active ngrok on new domain
                res_ng = ctx.update_setting("ngrok_domain", "https://second.ngrok-free.dev/mcp")
                self.assertEqual(res_ng["value"], "second.ngrok-free.dev")
                self.assertIn("restarting ngrok", res_ng["note"])
                # Wait briefly for worker thread to finish restart
                for _ in range(50):
                    cur_ng = ctx.exposure.snapshot("ngrok")
                    if cur_ng.is_active and cur_ng.host == "second.ngrok-free.dev":
                        break
                    threading.Event().wait(0.02)
                self.assertEqual(ctx.exposure.snapshot("ngrok").host, "second.ngrok-free.dev")
                self.assertEqual(started_domains, ["first.ngrok-free.dev", "second.ngrok-free.dev"])

                # Persisted cleanly in settings.json without leaking PIN to audit log
                saved = ctx.settings_store.get_settings()
                self.assertEqual(saved["pin"], "RotatedPin987654")
                self.assertEqual(saved["ngrok_domain"], "second.ngrok-free.dev")
                audit_recs = ctx.audit.read_recent(limit=20)
                pin_rec = next(r for r in audit_recs if r.get("event") == "settings_updated" and r.get("key") == "pin")
                self.assertEqual(pin_rec.get("value"), "<redacted>")
            finally:
                ctx.exposure.close()


class CliConfigSubcommandTests(unittest.TestCase):
    def test_cli_config_set_show_generate_unset_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"

            def _run(argv: list[str]) -> tuple[int, str]:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli.main(argv)
                return rc, buf.getvalue()

            rc, out = _run(["config", "set", "mode", "full", "--state-dir", str(state_dir)])
            self.assertEqual(rc, 0)
            self.assertIn("allow_unsafe = True", out)

            rc, out = _run(["config", "set", "ngrok-domain", "custom-hub.ngrok-free.dev", "--state-dir", str(state_dir)])
            self.assertEqual(rc, 0)
            self.assertIn("custom-hub.ngrok-free.dev", out)

            rc, out = _run(["config", "set", "autorun", "ngrok,local", "--state-dir", str(state_dir)])
            self.assertEqual(rc, 0)
            self.assertIn("ngrok, local", out)

            rc, out = _run(["config", "generate-pin", "--state-dir", str(state_dir)])
            self.assertEqual(rc, 0)
            self.assertIn("Generated & saved", out)

            # JSON show masks PIN by default and reveals with --show-secrets
            rc, out_json = _run(["config", "show", "--json", "--state-dir", str(state_dir)])
            self.assertEqual(rc, 0)
            data = json.loads(out_json)
            self.assertEqual(data["settings"]["pin"], "••••••••")
            self.assertEqual(data["settings"]["allow_unsafe"], True)
            self.assertEqual(data["settings"]["ngrok_domain"], "custom-hub.ngrok-free.dev")
            self.assertEqual(data["autorun"], ["ngrok", "local"])

            rc, out_sec = _run(["config", "show", "--json", "--show-secrets", "--state-dir", str(state_dir)])
            self.assertEqual(rc, 0)
            sec_data = json.loads(out_sec)
            self.assertEqual(len(sec_data["settings"]["pin"]), 16)

            # Unset and reset
            rc, _ = _run(["config", "unset", "ngrok-domain", "--state-dir", str(state_dir)])
            self.assertEqual(rc, 0)
            self.assertIsNone(SettingsStore(state_dir).get("ngrok_domain"))

            rc, _ = _run(["config", "reset", "--state-dir", str(state_dir)])
            self.assertEqual(rc, 0)
            self.assertEqual(SettingsStore(state_dir).get_settings(), {})
            # autorun preserved unless --include-autorun
            self.assertEqual(SettingsStore(state_dir).get_autorun(), ["ngrok", "local"])

    def test_serve_cli_flags_default_to_none_and_override_saved_settings(self) -> None:
        parser = cli.build_parser()
        args_default = parser.parse_args(["serve"])
        self.assertIsNone(args_default.allow_unsafe)
        self.assertIsNone(args_default.allow_sudo)
        self.assertIsNone(args_default.redact_secrets)
        self.assertIsNone(args_default.enable_snapshots)
        self.assertIsNone(args_default.port)

        args_override = parser.parse_args(["serve", "--safe-mode", "--no-sudo", "--no-redact", "--port", "9090"])
        self.assertIs(args_override.allow_unsafe, False)
        self.assertIs(args_override.allow_sudo, False)
        self.assertIs(args_override.redact_secrets, False)
        self.assertEqual(args_override.port, 9090)


class TuiSettingsAndSuperAssistantLinkTests(unittest.TestCase):
    def test_local_lan_superassistant_link_only_when_active_and_opens_search(self) -> None:
        opened_urls: list[str] = []
        copied_urls: list[str] = []

        class _StaticExposure:
            def __init__(self, items):
                self._items = items

            def subscribe(self, _cb):
                pass

            def snapshots(self):
                return list(self._items)

            def snapshot(self, prov=None):
                for it in self._items:
                    if it.provider == prov:
                        return it
                return None

        # Hidden when OFF (avoid clutter)
        off_exp = _StaticExposure(
            [
                ExposureSnapshot(
                    provider="local",
                    label="Local/LAN",
                    state="off",
                    auth_mode="path",
                    supports_rotate=True,
                    helper_url=SUPERASSISTANT_SEARCH_URL,
                    helper_label="MCP SuperAssistant",
                )
            ]
        )
        tui_off = FolderPassTUI(
            public_url="",
            pin_hint="PinTest123456789",
            workspaces=["home"],
            clipboard_callback=lambda t: (copied_urls.append(t) or True, "test"),
            url_opener_callback=lambda u: (opened_urls.append(u) or True),
            exposure_manager=off_exp,
        )
        tui_off._render_frame(100, 24)
        self.assertNotIn("expose_open_helper:local", {h[3] for h in tui_off._action_hitmap})

        # Visible right beside ↻ when ACTIVE
        on_exp = _StaticExposure(
            [
                ExposureSnapshot(
                    provider="local",
                    label="Local/LAN",
                    state="active",
                    auth_mode="path",
                    supports_rotate=True,
                    public_url="http://192.168.1.50:8787",
                    mcp_url="http://192.168.1.50:8787/local/AbCdEf12/mcp",
                    display_url="http://192.168.1.50:8787/local/AbCdEf12/mcp",
                    host="192.168.1.50",
                    token="AbCdEf12",
                    helper_url=SUPERASSISTANT_SEARCH_URL,
                    helper_label="MCP SuperAssistant",
                )
            ]
        )
        tui_on = FolderPassTUI(
            public_url="",
            pin_hint="PinTest123456789",
            workspaces=["home"],
            clipboard_callback=lambda t: (copied_urls.append(t) or True, "test"),
            url_opener_callback=lambda u: (opened_urls.append(u) or True),
            exposure_manager=on_exp,
        )
        plain_on = _strip_ansi(tui_on._render_frame(100, 24))
        self.assertIn("↗", plain_on)
        link_hit = next(h for h in tui_on._action_hitmap if h[3] == "expose_open_helper:local")
        rot_hit = next(h for h in tui_on._action_hitmap if h[3] == "expose_rotate:local")
        self.assertEqual(link_hit[0], rot_hit[0])
        self.assertLess(link_hit[2], rot_hit[1])

        tui_on._handle_click(0, link_hit[1], link_hit[0], is_press=True)
        self.assertEqual(opened_urls, [SUPERASSISTANT_SEARCH_URL])
        self.assertIn("MCP SuperAssistant", tui_on._status_msg)

        # Fallback copies URL when browser opener fails
        tui_fb = FolderPassTUI(
            public_url="",
            pin_hint="PinTest123456789",
            workspaces=["home"],
            clipboard_callback=lambda t: (copied_urls.append(t) or True, "test"),
            url_opener_callback=lambda _u: False,
            exposure_manager=on_exp,
        )
        tui_fb._render_frame(100, 24)
        fb_hit = next(h for h in tui_fb._action_hitmap if h[3] == "expose_open_helper:local")
        tui_fb._handle_click(0, fb_hit[1], fb_hit[0], is_press=True)
        self.assertEqual(copied_urls[-1], SUPERASSISTANT_SEARCH_URL)

    def test_banner_front_toggles_and_settings_inline_editor(self) -> None:
        copied: list[str] = []
        state: dict[str, object] = {
            "allow_unsafe": True,
            "allow_sudo": True,
            "redact_secrets": True,
            "enable_snapshots": True,
            "pin": "SecretPin1234567",
            "ngrok_domain": "old-hub.ngrok-free.dev",
            "public_url": "",
            "trust_tools": False,
            "max_batch_chars": 80000,
            "max_snapshots": 200,
            "sudo_approval_timeout": 60,
            "sudo_deny_cooldown": 20,
            "show_paths_on_auth": False,
            "verbose_http": False,
            "host": "127.0.0.1",
            "port": 8787,
        }

        def _update(key: str, val: object) -> dict[str, object]:
            from folderpass.config import SETTINGS_BY_KEY

            canon, parsed = parse_setting_value(key, val)
            state[canon] = parsed
            return {
                "key": canon,
                "value": parsed,
                "note": "applies on restart" if SETTINGS_BY_KEY[canon].restart_required else "",
            }

        def _gen_pin() -> dict[str, object]:
            state["pin"] = "FreshGenPin98765"
            return {"key": "pin", "value": state["pin"], "note": "OAuth sessions cleared"}

        tui = FolderPassTUI(
            public_url="",
            pin_hint="SecretPin1234567",
            workspaces=["home"],
            safe_mode=False,
            allow_sudo=True,
            redact_secrets=True,
            enable_snapshots=True,
            clipboard_callback=lambda t: (copied.append(t) or True, "test"),
            settings_getter_callback=lambda: dict(state),
            setting_update_callback=_update,
            generate_pin_callback=_gen_pin,
        )

        # Front-of-banner clickable toggles: Mode, Sudo, Shield, Snapshots
        tui._render_frame(100, 24)
        for key in ("allow_unsafe", "allow_sudo", "redact_secrets", "enable_snapshots"):
            hit = next(h for h in tui._action_hitmap if h[3] == f"toggle_setting:{key}")
            tui._handle_click(0, hit[1], hit[0], is_press=True)
        self.assertFalse(state["allow_unsafe"])
        self.assertFalse(state["allow_sudo"])
        self.assertFalse(state["redact_secrets"])
        self.assertFalse(state["enable_snapshots"])
        self.assertTrue(tui._safe_mode)

        # Open Settings sub-view via clicking Settings button
        tui._render_frame(100, 24)
        cfg_hit = next(h for h in tui._action_hitmap if h[3] == "open_hub_settings")
        tui._handle_click(0, cfg_hit[1], cfg_hit[0], is_press=True)
        self.assertEqual(tui._hub_detail, "settings")

        # Edit ngrok_domain inline and save with Enter
        tui._render_frame(100, 24)
        ng_edit = next(h for h in tui._action_hitmap if h[3] == "edit_setting:ngrok_domain")
        tui._handle_click(0, ng_edit[1], ng_edit[0], is_press=True)
        self.assertEqual(tui._edit_key, "ngrok_domain")
        tui._process_input("\x15https://new-hub.ngrok-free.dev/mcp\r")
        self.assertEqual(tui._edit_key, "")
        self.assertEqual(state["ngrok_domain"], "new-hub.ngrok-free.dev")

        # Edit PIN: masked by default, Tab reveals, Ctrl+C cancels without quitting
        tui._render_frame(100, 24)
        pin_edit = next(h for h in tui._action_hitmap if h[3] == "edit_setting:pin")
        tui._handle_click(0, pin_edit[1], pin_edit[0], is_press=True)
        tui._process_input("MyNewPin999")
        self.assertNotIn("MyNewPin999", _strip_ansi(tui._render_frame(100, 24)))
        tui._process_input("\t")
        self.assertIn("MyNewPin999", _strip_ansi(tui._render_frame(100, 24)))
        tui._process_input("\x03")
        self.assertEqual(tui._edit_key, "")
        self.assertEqual(tui._confirm_quit_until, 0.0)
        self.assertEqual(state["pin"], "SecretPin1234567")

        # Generate PIN button rotates & copies new PIN
        tui._render_frame(100, 24)
        gen_hit = next(h for h in tui._action_hitmap if h[3] == "generate_pin")
        tui._handle_click(0, gen_hit[1], gen_hit[0], is_press=True)
        self.assertEqual(state["pin"], "FreshGenPin98765")
        self.assertEqual(copied[-1], "FreshGenPin98765")

        # Responsive layout check across narrow & wide sizes while editing
        tui._start_edit("ngrok_domain")
        ctrl_re = re.compile(r"\x1b\[\d*[HKJ]|\r")
        for w, h in ((30, 18), (52, 22), (80, 24), (100, 26)):
            plain = ctrl_re.sub("", _strip_ansi(tui._render_frame(w, h)))
            lines = plain.split("\n")
            self.assertLessEqual(len(lines), h)
            for idx, ln in enumerate(lines):
                self.assertLessEqual(len(ln), w, f"Settings overflow at {w}x{h} line {idx+1}: {ln!r}")


    def test_decluttered_header_footer_expandable_list_and_truncated_search_display(self) -> None:
        from folderpass.console import TerminalActivityLogger
        from folderpass.redactor import SecretRedactor

        # 1) Top header bar omits duplicate endpoint pills; bottom footer omits [b] Hub
        class _StaticExposure:
            def subscribe(self, _cb):
                pass

            def snapshots(self):
                return [
                    ExposureSnapshot(
                        provider="ngrok",
                        label="ngrok",
                        state="active",
                        auth_mode="oauth",
                        public_url="https://demo.ngrok-free.dev",
                        mcp_url="https://demo.ngrok-free.dev/mcp",
                        display_url="https://demo.ngrok-free.dev/mcp",
                        host="demo.ngrok-free.dev",
                    ),
                    ExposureSnapshot(
                        provider="local",
                        label="Local/LAN",
                        state="active",
                        auth_mode="path",
                        public_url="http://192.168.1.50:8787",
                        mcp_url="http://192.168.1.50:8787/local/AbCdEf12/mcp",
                        display_url="http://192.168.1.50:8787/local/AbCdEf12/mcp",
                        host="192.168.1.50",
                        token="AbCdEf12",
                    ),
                ]

            def snapshot(self, prov=None):
                return next((s for s in self.snapshots() if s.provider == prov), None)

        tui = FolderPassTUI(
            public_url="",
            pin_hint="PinTest123456789",
            workspaces=["home"],
            exposure_manager=_StaticExposure(),
        )
        lines = _strip_ansi(tui._render_frame(100, 24)).splitlines()
        self.assertNotIn("ngrok", lines[0])
        self.assertNotIn("Local/LAN", lines[0])
        self.assertIn("Hub", lines[0])
        self.assertNotIn("[b]", lines[-1])

        # 2) list_workspaces and list_files produce expandable bodies showing exact LLM content
        logger = TerminalActivityLogger(redactor=SecretRedactor(enabled=True))
        ws_json = json.dumps(
            {
                "workspaces": [
                    {"alias": "folderpass", "mode": "rw", "available": True},
                    {"alias": "docs", "mode": "ro", "available": True},
                ],
                "safe_mode": False,
                "sudo_enabled": True,
            }
        )
        ev_ws = logger._build_tui_event(1, "list_workspaces", {}, ws_json, False, 1.2)
        self.assertTrue(ev_ws.expandable)
        self.assertIn("2 ws", ev_ws.meta)
        ws_plain = _strip_ansi("\n".join(ev_ws.body_lines))
        self.assertIn("folderpass", ws_plain)
        self.assertIn("docs", ws_plain)
        self.assertIn("[ro]", ws_plain)

        list_out = (
            "Workspace 'folderpass' (mode=rw) path='folderpass' — 2 item(s)\n"
            "[DIR]  folderpass/sub/\n"
            "[FILE] folderpass/tui.py (85746 B)\n"
        )
        ev_ls = logger._build_tui_event(2, "list_files", {"workspace": "folderpass", "path": "folderpass"}, list_out, False, 2.0)
        self.assertTrue(ev_ls.expandable)
        self.assertIn("2 items", ev_ls.meta)
        ls_plain = _strip_ansi("\n".join(ev_ls.body_lines))
        self.assertIn("[DIR]", ls_plain)
        self.assertIn("tui.py", ls_plain)

        # 3) search_text visually truncates very long header paths and match locations
        deep_path = "packages/very-long-workspace-subdir/components/nested/deeply/buried/module"
        search_out = (
            "Found 1 match(es) for 'targetToken':\n"
            f"pbrainz:{deep_path}/super_long_controller_file.ts:42: const x = targetToken;\n"
        )
        ev_search = logger._build_tui_event(
            3,
            "search_text",
            {"workspace": "pbrainz", "path": deep_path, "query": "targetToken"},
            search_out,
            False,
            3.5,
        )
        self.assertIn("…", _strip_ansi(ev_search.file_label))
        self.assertLessEqual(len(_strip_ansi(ev_search.file_label)), 38)
        hit_plain = _strip_ansi(ev_search.body_lines[1])
        self.assertIn("…", hit_plain)
        self.assertIn("super_long_controller_file.ts:42:", hit_plain)
        self.assertIn("const x = targetToken;", hit_plain)


if __name__ == "__main__":
    unittest.main()
