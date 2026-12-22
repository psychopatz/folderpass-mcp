"""Unit tests for FolderPass TUI empty-state banner, visible URL / masked PIN click-to-copy, and Select mode."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from folderpass.tui import FolderPassTUI, TuiEvent, _strip_ansi, mask_pin


class FolderPassTuiLayoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.copied: list[str] = []

        def fake_copy(text: str) -> tuple[bool, str]:
            self.copied.append(text)
            return True, "test-clip"

        self.public_url = "https://example-tunnel.ngrok-free.dev"
        self.secret_pin = "SuperSecretPin1234"
        self.tui = FolderPassTUI(
            public_url=self.public_url,
            pin_hint=self.secret_pin,
            workspaces=["home", "workshop", "pbrainz"],
            version="0.1.0",
            safe_mode=False,
            allow_sudo=True,
            clipboard_callback=fake_copy,
        )

    def test_pin_mask_never_leaks_pin(self) -> None:
        masked = mask_pin(self.secret_pin)
        self.assertNotIn(self.secret_pin, masked)
        self.assertEqual(masked, "••••••••")

    def test_empty_state_shows_clean_banner_visible_url_and_masked_pin(self) -> None:
        frame = self.tui._render_frame(100, 24)
        plain = _strip_ansi(frame)
        # URL is visible openly inside the banner; PIN is masked inside the banner
        self.assertIn(self.public_url + "/mcp", plain)
        self.assertNotIn(self.secret_pin, plain)
        self.assertIn("Auth PIN", plain)
        self.assertIn("••••••••", plain)
        # Banner shows cleanly when empty, with clickable Hub in top bar and decluttered footer (no [b] Hub)
        self.assertIn("F O L D E R P A S S", plain)
        self.assertIn("Hub", plain.splitlines()[0])
        self.assertNotIn("[b]", plain.splitlines()[-1])
        # No broken box glyphs (⧉ / ✎)
        self.assertNotIn("⧉", plain)
        self.assertNotIn("✎", plain)

        actions = {action for _r, _c1, _c2, action in self.tui._action_hitmap}
        self.assertTrue({"toggle_banner", "copy_url", "copy_pin", "toggle_select", "toggle_filter", "clear"} <= actions)

    def test_click_top_bar_url_and_pin_copy_real_values(self) -> None:
        frame = _strip_ansi(self.tui._render_frame(100, 24))
        # Row 1 is streamlined (FolderPass brand + Hub toggle); URL & PIN live cleanly inside the banner overlay
        self.assertIn("ngrok", frame)
        self.assertIn("Auth PIN", frame)

        r_u, c1_u, _c2_u, _ = next(h for h in self.tui._action_hitmap if h[0] > 1 and h[3] == "copy_url")
        self.tui._handle_click(0, c1_u, r_u, is_press=True)
        self.assertEqual(self.copied[-1], self.public_url + "/mcp")
        self.assertEqual(self.tui._status_msg, "Copied URL")

        r_p, c1_p, _c2_p, _ = next(h for h in self.tui._action_hitmap if h[0] > 1 and h[3] == "copy_pin")
        self.tui._handle_click(0, c1_p, r_p, is_press=True)
        self.assertEqual(self.copied[-1], self.secret_pin)
        self.assertEqual(self.tui._status_msg, "Copied PIN")

        # Keyboard shortcuts 'y' and 'p' also copy URL & PIN
        self.tui._process_input("y")
        self.assertEqual(self.copied[-1], self.public_url + "/mcp")
        self.tui._process_input("p")
        self.assertEqual(self.copied[-1], self.secret_pin)

    def test_select_mode_toggle_via_key_and_footer_click(self) -> None:
        self.assertFalse(self.tui._select_mode)
        self.tui._process_input("m")
        self.assertTrue(self.tui._select_mode)
        frame = _strip_ansi(self.tui._render_frame(80, 24))
        self.assertIn("SELECT MODE", frame)

        self.tui._process_input("m")
        self.assertFalse(self.tui._select_mode)

        # Toggle via footer click
        self.tui._render_frame(90, 24)
        r_s, c1_s, _c2_s, _ = next(h for h in self.tui._action_hitmap if h[3] == "toggle_select")
        self.tui._handle_click(0, c1_s, r_s, is_press=True)
        self.assertTrue(self.tui._select_mode)

    def test_banner_shows_only_when_empty_and_returns_on_clear(self) -> None:
        ev = TuiEvent(
            1,
            "00:30:00",
            "Edit  ",
            "\033[33m",
            "",
            file_label="home/demo.py",
            file_path="/tmp/demo.py",
            meta="+1 -1  4ms",
            body_lines=["\033[31m- old_val\033[0m", "\033[32m+ new_val\033[0m"],
            expanded=True,
        )
        self.tui.push_event(ev)
        self.assertFalse(self.tui._showing_banner())

        # Pressing 'b' or clicking FolderPass on Row 1 overlays the banner over logs; Esc/b closes it
        self.tui._process_input("b")
        self.assertTrue(self.tui._showing_banner())
        self.tui._process_input("\033")
        self.assertFalse(self.tui._showing_banner())

        # Clicking FolderPass brand on Row 1 also toggles the banner overlay
        self.tui._render_frame(100, 24)
        brand_hit = next(h for h in self.tui._action_hitmap if h[0] == 1 and h[1] == 1 and h[3] == "toggle_banner")
        self.tui._handle_click(0, brand_hit[1], brand_hit[0], is_press=True)
        self.assertTrue(self.tui._showing_banner())
        self.tui._handle_click(0, brand_hit[1], brand_hit[0], is_press=True)
        self.assertFalse(self.tui._showing_banner())

        # Copy button on expanded event copies plain text
        self.tui._render_frame(100, 24)
        hit_row, hit_data = next((r, data) for r, data in self.tui._row_hitmap.items() if data[0] is ev)
        _ev, _fc1, _fc2, cp1, cp2 = hit_data
        self.assertGreater(cp1, 0)
        self.assertGreaterEqual(cp2, cp1)
        self.tui._handle_click(0, cp1, hit_row, is_press=True)
        self.assertIn("home/demo.py", self.copied[-1])
        self.assertIn("+ new_val", self.copied[-1])
        self.assertNotIn("\033[", self.copied[-1])

        # Clearing events automatically brings the empty-state banner back
        self.tui._process_input("c")
        self.assertTrue(self.tui._showing_banner())

    def test_hub_aligns_right_action_buttons_and_displays_mounts_and_mcps(self) -> None:
        from folderpass.exposure import ExposureSnapshot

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

        exps = [
            ExposureSnapshot(
                provider="ngrok",
                label="ngrok",
                state="error",
                auth_mode="oauth",
                supports_rotate=False,
                autorun=True,
                error="Already online elsewhere (ERR_NGROK_334)",
            ),
            ExposureSnapshot(
                provider="cloudflare",
                label="Cloudflare",
                state="off",
                auth_mode="header",
                supports_rotate=True,
                autorun=False,
            ),
            ExposureSnapshot(
                provider="local",
                label="Local/LAN",
                state="active",
                auth_mode="path",
                supports_rotate=True,
                autorun=False,
                public_url="http://192.168.254.107:8787",
                mcp_url="http://192.168.254.107:8787/local/T6mCtkXu/mcp",
                display_url="http://192.168.254.107:8787/local/T6mCtkXu/mcp",
                host="192.168.254.107",
                token="T6mCtkXu",
            ),
        ]
        tui = FolderPassTUI(
            public_url="",
            pin_hint=self.secret_pin,
            workspaces=[
                "folderpass",
                "home",
                "pbrainz",
                "pbrainz-auth-backend",
                "pz-runtime-harness",
                "voxforge",
                "workshop",
                "zomboid-skills",
            ],
            workspace_modes={"workshop": "ro"},
            workspace_missing=["voxforge"],
            mcp_statuses_callback=lambda: [
                {"name": "codebase-memory", "running": True, "tool_count": 12},
                {"name": "notebooklm", "running": False, "tool_count": None},
            ],
            version="0.1.0",
            safe_mode=False,
            allow_sudo=True,
            clipboard_callback=lambda _t: (True, "test"),
            exposure_manager=_StaticExposure(exps),
        )
        plain = _strip_ansi(tui._render_frame(100, 28))

        for alias in (
            "folderpass",
            "home",
            "pbrainz",
            "pbrainz-auth-backend",
            "pz-runtime-harness",
            "!voxforge",
            "workshop[ro]",
            "zomboid-skills",
        ):
            self.assertIn(alias, plain)
        self.assertIn("Mounts (8)", plain)
        self.assertIn("MCPs (2)", plain)
        self.assertIn("codebase-memory (12)", plain)
        self.assertIn("notebooklm", plain)

        end_cols: dict[str, int] = {}
        for _r, _c1, c2, act in tui._action_hitmap:
            if act in ("expose_revoke:ngrok", "expose_enable:cloudflare", "expose_revoke:local"):
                end_cols[act] = c2
        self.assertEqual(len(end_cols), 3)
        self.assertEqual(len(set(end_cols.values())), 1, f"Misaligned right-edge buttons: {end_cols}")

    def test_narrow_terminal_never_exceeds_width_and_large_lists_fold_to_detail_view(self) -> None:
        from folderpass.exposure import ExposureSnapshot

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

        exps = [
            ExposureSnapshot(
                provider="ngrok",
                label="ngrok",
                state="active",
                auth_mode="oauth",
                supports_rotate=False,
                autorun=True,
                public_url="https://aimlessly-ecdysial-serina.ngrok-free.dev",
                mcp_url="https://aimlessly-ecdysial-serina.ngrok-free.dev/mcp",
                display_url="https://aimlessly-ecdysial-serina.ngrok-free.dev/mcp",
                host="aimlessly-ecdysial-serina.ngrok-free.dev",
            ),
            ExposureSnapshot(
                provider="cloudflare",
                label="Cloudflare",
                state="active",
                auth_mode="header",
                supports_rotate=True,
                autorun=False,
                public_url="https://why-carroll-michelle-clusters.trycloudflare.com",
                mcp_url="https://why-carroll-michelle-clusters.trycloudflare.com/mcp",
                display_url="https://why-carroll-michelle-clusters.trycloudflare.com/mcp",
                host="why-carroll-michelle-clusters.trycloudflare.com",
                token="cf_tok_123456",
            ),
            ExposureSnapshot(
                provider="local",
                label="Local/LAN",
                state="active",
                auth_mode="path",
                supports_rotate=True,
                autorun=False,
                public_url="http://192.168.254.107:8787",
                mcp_url="http://192.168.254.107:8787/local/T6mCtkXu/mcp",
                display_url="http://192.168.254.107:8787/local/T6mCtkXu/mcp",
                host="192.168.254.107",
                token="T6mCtkXu",
            ),
        ]
        many_ws = [f"project-{i:03d}" for i in range(120)]
        many_mcps = [
            {"name": f"mcp-server-{i:02d}", "running": (i % 2 == 0), "tool_count": i + 1}
            for i in range(40)
        ]
        tui = FolderPassTUI(
            public_url="",
            pin_hint=self.secret_pin,
            workspaces=many_ws,
            workspace_modes={"project-001": "ro"},
            mcp_statuses_callback=lambda: many_mcps,
            version="0.1.0",
            safe_mode=False,
            allow_sudo=True,
            clipboard_callback=lambda _t: (True, "test"),
            exposure_manager=_StaticExposure(exps),
        )

        # Every single row must strictly stay within terminal width across narrow & wide sizes
        import re
        ctrl_re = re.compile(r"\x1b\[\d*[HKJ]|\r")
        for w, h in ((30, 18), (36, 20), (52, 22), (80, 24), (100, 26)):
            plain = ctrl_re.sub("", _strip_ansi(tui._render_frame(w, h)))
            lines = plain.split("\n")
            self.assertLessEqual(len(lines), h, f"Too many lines at {w}x{h}: {len(lines)}")
            for idx, ln in enumerate(lines):
                self.assertLessEqual(len(ln), w, f"Line {idx + 1} overflowed {w} cols ({len(ln)}): {ln!r}")
            # Endpoints remain visible even with 120 mounts and 40 MCPs
            self.assertIn("Mounts (120)", plain)
            self.assertIn("╰", plain, f"Bottom border clipped at {w}x{h}")
            if w >= 52:
                self.assertEqual(plain.count("project-000"), 1)
            self.assertIn("MCPs (40)", plain)
            self.assertIn("+", plain)
            self.assertIn("✕", plain)

        p80 = _strip_ansi(tui._render_frame(80, 24))
        body_lines = [ln.strip() for ln in p80.splitlines() if "project-" in ln or "mcp-server-" in ln]
        self.assertEqual(len(body_lines), len(set(body_lines)), f"Duplicate wrapped lines: {body_lines}")
        self.assertIn("more", p80)
        # Clicking Mounts (120) opens scrollable full detail view
        tui._render_frame(80, 24)
        m_hit = next(h for h in tui._action_hitmap if h[3] == "open_hub_mounts")
        tui._handle_click(0, m_hit[1], m_hit[0], is_press=True)
        detail_plain = _strip_ansi(tui._render_frame(80, 24))
        self.assertIn("MOUNTS (120)", detail_plain)
        self.assertIn("project-000", detail_plain)
        self.assertIn("of 120", detail_plain)

        # Scroll down reveals later entries
        tui._process_input("\x1b[6~")
        detail_scrolled = _strip_ansi(tui._render_frame(80, 24))
        self.assertIn("project-010", detail_scrolled)

        # Esc returns to Hub overview
        tui._process_input("\x1b")
        back_plain = _strip_ansi(tui._render_frame(80, 24))
        self.assertIn("F O L D E R P A S S", back_plain)

        # Double Ctrl+C quit confirmation guard
        self.assertFalse(tui._stop.is_set())
        tui._process_input("\x03")
        self.assertFalse(tui._stop.is_set())
        warn_frame = _strip_ansi(tui._render_frame(80, 24))
        self.assertIn("Ctrl+C again", warn_frame)
        self.assertIn("3 active tunnels", warn_frame)

        # Esc cancels exit warning
        tui._process_input("\x1b")
        self.assertFalse(tui._stop.is_set())
        self.assertEqual(tui._confirm_quit_until, 0.0)

        # Ctrl+D also shows warning with Ctrl+D label and requires confirmation
        tui._process_input("\x04")
        self.assertFalse(tui._stop.is_set())
        d_warn = _strip_ansi(tui._render_frame(80, 24))
        self.assertIn("Ctrl+D again", d_warn)
        tui._process_input("\x1b")
        self.assertFalse(tui._stop.is_set())

        # Two rapid Ctrl+C presses actually exit
        tui._process_input("\x03")
        self.assertFalse(tui._stop.is_set())
        tui._process_input("\x03")
        self.assertTrue(tui._stop.is_set())


if __name__ == "__main__":
    unittest.main()
