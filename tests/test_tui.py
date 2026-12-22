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
        # Banner shows cleanly when empty, with [b]Hub shortcut and clickable FolderPass brand
        self.assertIn("F O L D E R P A S S", plain)
        self.assertIn("[b]", plain)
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


if __name__ == "__main__":
    unittest.main()
