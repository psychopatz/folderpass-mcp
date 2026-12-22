"""Tests for FolderPass universal dynamic exposure pipeline, host-bound Bearer auth, and TUI controls."""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from folderpass.config import ServerSettings
from folderpass.exposure import (
    CloudflareQuickTunnelProvider,
    ExposureManager,
    TunnelHandle,
    TunnelProvider,
    get_exposure_provider,
    list_exposure_providers,
)
from folderpass.oauth import OAuthStore, normalize_host
from folderpass.server import FolderPassContext, FolderPassHTTPServer
from folderpass.tui import FolderPassTUI, TuiEvent, _strip_ansi


class _FakeTunnelProvider(TunnelProvider):
    name = "cloudflare"
    label = "Cloudflare"

    def __init__(self) -> None:
        self.counter = 0
        self.stopped: list[str] = []
        self.alive_map: dict[str, bool] = {}

    def check_available(self) -> tuple[bool, str]:
        return True, "fake-cloudflared"

    def start(
        self,
        local_url: str,
        *,
        cancel_event: threading.Event,
        timeout_sec: float = 25.0,
    ) -> TunnelHandle:
        self.counter += 1
        host = f"unit-test-{self.counter}.cf-tunnel.example"
        url = f"https://{host}"
        self.alive_map[host] = True

        def _stop() -> None:
            self.alive_map[host] = False
            self.stopped.append(host)

        def _is_alive() -> bool:
            return self.alive_map.get(host, False)

        return TunnelHandle(
            provider=self.name,
            public_url=url,
            host=host,
            stop=_stop,
            is_alive=_is_alive,
        )


class ExposureRegistryAndAuthTests(unittest.TestCase):
    def test_cloudflare_provider_is_self_registered(self) -> None:
        self.assertIn("cloudflare", list_exposure_providers())
        prov = get_exposure_provider("cloudflare")
        self.assertIsInstance(prov, CloudflareQuickTunnelProvider)
        with self.assertRaises(ValueError):
            get_exposure_provider("nonexistent_tunnel")

    def test_normalize_host_strips_ports_and_lists(self) -> None:
        self.assertEqual(normalize_host("Foo.Tunnel.Example:443, proxy.local"), "foo.tunnel.example")
        self.assertEqual(normalize_host("[::1]:8787"), "::1")
        self.assertEqual(normalize_host("127.0.0.1:8787"), "127.0.0.1")

    def test_ephemeral_token_is_ram_only_and_host_bound(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            store = OAuthStore(pin="TestPin123456789", state_dir=state_dir, ephemeral=False)
            tok = store.mint_ephemeral_token(allowed_host="alpha.tunnel.example")
            self.assertTrue(tok.startswith("fp_exp_"))

            # Accepted only on its bound host
            self.assertTrue(store.is_valid_bearer(f"Bearer {tok}", request_host="alpha.tunnel.example"))
            self.assertTrue(store.is_valid_bearer(f"Bearer {tok}", request_host="ALPHA.tunnel.example:443"))
            self.assertFalse(store.is_valid_bearer(f"Bearer {tok}", request_host="primary.tunnel.example"))
            self.assertFalse(store.is_valid_bearer(f"Bearer {tok}", request_host="127.0.0.1:8787"))
            self.assertFalse(store.is_valid_bearer(f"Bearer {tok}", request_host=""))

            # Never written to disk
            store.register_client({"client_name": "persist-check"})
            tokens_file = state_dir / "tokens.json"
            self.assertTrue(tokens_file.is_file())
            self.assertNotIn(tok, tokens_file.read_text(encoding="utf-8"))

            # Revocation is immediate
            self.assertTrue(store.revoke_ephemeral_token(tok))
            self.assertFalse(store.is_valid_bearer(f"Bearer {tok}", request_host="alpha.tunnel.example"))


class MultiIngressExposureServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self._tmp.name)
        self.ws_dir = self.base_dir / "proj"
        self.ws_dir.mkdir()
        (self.ws_dir / "hello.txt").write_text("hi from local pc\n", encoding="utf-8")
        self.cfg_file = self.base_dir / "workspaces.json"
        self.cfg_file.write_text(json.dumps({"proj": {"path": str(self.ws_dir), "mode": "rw"}}), encoding="utf-8")

        settings = ServerSettings(
            config_path=self.cfg_file,
            host="127.0.0.1",
            port=0,
            pin="SideBySidePin123",
            public_url="https://primary.tunnel.example",
            state_dir=self.base_dir / "state",
            allow_unsafe=True,
            redact_secrets=True,
            enable_snapshots=True,
        )
        self.ctx = FolderPassContext(settings)
        self.fake_provider = _FakeTunnelProvider()
        self.ctx.exposure = ExposureManager(
            local_url="http://127.0.0.1:8787",
            oauth_store=self.ctx.oauth,
            audit_logger=self.ctx.audit,
            provider_factory=lambda _name: self.fake_provider,
        )
        self.server = FolderPassHTTPServer(("127.0.0.1", 0), self.ctx)
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.ctx.exposure.close()
        self.server.shutdown()
        self.server.server_close()
        self._tmp.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        host, port = self.server.server_address[0], int(self.server.server_address[1])
        conn = http.client.HTTPConnection(host, port, timeout=5)
        try:
            conn.request(method, path, body=(body.encode("utf-8") if body is not None else None), headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
        finally:
            conn.close()

    def test_side_by_side_primary_and_cloudflare_respect_settings_rotate_and_revoke(self) -> None:
        # Mint a primary OAuth token directly to simulate an active Gemini Web session.
        code = self.ctx.oauth.create_auth_code(
            client_id="gemini",
            redirect_uri="https://client.example/cb",
            code_challenge="",
            code_challenge_method="S256",
            scope="mcp:tools",
        )
        oauth_toks, err = self.ctx.oauth.exchange_authorization_code(code=code, code_verifier="", client_id="gemini")
        self.assertEqual(err, "")
        assert oauth_toks is not None
        primary_bearer = oauth_toks["access_token"]

        # Enable dynamic Cloudflare exposure
        snap1 = self.ctx.exposure.enable("cloudflare", wait=True)
        self.assertTrue(snap1.is_active)
        self.assertEqual(snap1.host, "unit-test-1.cf-tunnel.example")
        self.assertEqual(snap1.mcp_url, "https://unit-test-1.cf-tunnel.example/mcp")

        # Host-aware OAuth protected-resource metadata works side-by-side
        st_ng, _, raw_ng = self._request(
            "GET",
            "/.well-known/oauth-protected-resource",
            headers={"X-Forwarded-Host": "primary.tunnel.example"},
        )
        self.assertEqual(st_ng, 200)
        self.assertEqual(json.loads(raw_ng)["resource"], "https://primary.tunnel.example/mcp")

        st_cf, _, raw_cf = self._request(
            "GET",
            "/.well-known/oauth-protected-resource",
            headers={"X-Forwarded-Host": snap1.host},
        )
        self.assertEqual(st_cf, 200)
        self.assertEqual(json.loads(raw_cf)["resource"], snap1.mcp_url)

        # CF Bearer works on CF host AND respects current non-safe settings (run_command exposed)
        st_list, _, raw_list = self._request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            headers={
                "Authorization": f"Bearer {snap1.token}",
                "Content-Type": "application/json",
                "X-Forwarded-Host": snap1.host,
            },
        )
        self.assertEqual(st_list, 200)
        tool_names = {t["name"] for t in json.loads(raw_list)["result"]["tools"]}
        self.assertIn("run_command", tool_names)
        self.assertIn("list_workspaces", tool_names)

        # Security: CF Bearer is REJECTED on the primary host
        st_cross, _, _ = self._request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}}),
            headers={
                "Authorization": f"Bearer {snap1.token}",
                "Content-Type": "application/json",
                "X-Forwarded-Host": "primary.tunnel.example",
            },
        )
        self.assertEqual(st_cross, 401)

        # Rotate generates brand-new URL + token and immediately revokes the old token
        snap2 = self.ctx.exposure.rotate(wait=True)
        self.assertTrue(snap2.is_active)
        self.assertNotEqual(snap2.host, snap1.host)
        self.assertNotEqual(snap2.token, snap1.token)
        self.assertIn(snap1.host, self.fake_provider.stopped)

        st_old, _, _ = self._request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {}}),
            headers={
                "Authorization": f"Bearer {snap1.token}",
                "Content-Type": "application/json",
                "X-Forwarded-Host": snap1.host,
            },
        )
        self.assertEqual(st_old, 401)

        st_new, _, _ = self._request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 4, "method": "ping", "params": {}}),
            headers={
                "Authorization": f"Bearer {snap2.token}",
                "Content-Type": "application/json",
                "X-Forwarded-Host": snap2.host,
            },
        )
        self.assertEqual(st_new, 200)

        # Revoke kills CF exposure while primary OAuth session remains untouched
        snap_off = self.ctx.exposure.revoke()
        self.assertEqual(snap_off.state, "off")
        self.assertIn(snap2.host, self.fake_provider.stopped)

        st_revoked, _, _ = self._request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 5, "method": "ping", "params": {}}),
            headers={
                "Authorization": f"Bearer {snap2.token}",
                "Content-Type": "application/json",
                "X-Forwarded-Host": snap2.host,
            },
        )
        self.assertEqual(st_revoked, 401)

        st_primary, _, _ = self._request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 6, "method": "ping", "params": {}}),
            headers={
                "Authorization": f"Bearer {primary_bearer}",
                "Content-Type": "application/json",
                "X-Forwarded-Host": "primary.tunnel.example",
            },
        )
        self.assertEqual(st_primary, 200)


class TuiExposureInteractionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.copied: list[str] = []

        def fake_copy(text: str) -> tuple[bool, str]:
            self.copied.append(text)
            return True, "test-clip"

        self.store = OAuthStore(pin="TuiPin1234567890", ephemeral=True)
        self.fake_provider = _FakeTunnelProvider()
        self.manager = ExposureManager(
            local_url="http://127.0.0.1:8787",
            oauth_store=self.store,
            provider_factory=lambda _name: self.fake_provider,
        )
        self.tui = FolderPassTUI(
            public_url="https://primary.tunnel.example",
            pin_hint="TuiPin1234567890",
            workspaces=["home", "folderpass"],
            version="0.1.0",
            safe_mode=False,
            allow_sudo=True,
            clipboard_callback=fake_copy,
            exposure_manager=self.manager,
        )

    def tearDown(self) -> None:
        self.manager.close()

    def _wait_active(self, expected_host: str | None = None) -> None:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            snap = self.manager.snapshot()
            if snap.is_active and (expected_host is None or snap.host == expected_host):
                return
            time.sleep(0.02)
        self.fail(f"Timed out waiting for exposure active (current={self.manager.snapshot()})")

    def test_banner_enable_auto_copies_url_masks_key_rotates_and_revokes(self) -> None:
        # Initially OFF: banner shows Enable & Copy button and Row 1 shows +Cloudflare
        frame_off = _strip_ansi(self.tui._render_frame(110, 24))
        self.assertIn("Enable & Copy", frame_off)
        self.assertIn("Cloudflare OFF", frame_off)
        self.assertIn("+Cloudflare", frame_off)

        # Click the banner button (not Row 1) to enable
        banner_hit = next(h for h in self.tui._action_hitmap if h[0] > 1 and h[3] == "expose_enable")
        self.tui._handle_click(0, banner_hit[1], banner_hit[0], is_press=True)
        self._wait_active("unit-test-1.cf-tunnel.example")

        snap1 = self.manager.snapshot()
        self.assertEqual(self.copied[-1], snap1.mcp_url)

        # Active frame shows Cloudflare URL in Row 2, NEVER leaks raw token
        frame_on = _strip_ansi(self.tui._render_frame(110, 24))
        self.assertIn("Cloudflare", frame_on)
        self.assertIn(snap1.mcp_url, frame_on)
        self.assertIn("Key: ••••••••", frame_on)
        self.assertNotIn(snap1.token, frame_on)

        # Click Key chip in Row 2 -> copies raw Bearer token
        key_hit = next(h for h in self.tui._action_hitmap if h[0] == 2 and h[3] == "expose_copy_key")
        self.tui._handle_click(0, key_hit[1], key_hit[0], is_press=True)
        self.assertEqual(self.copied[-1], snap1.token)

        # Click Rotate chip in Row 2 -> generates new URL + auto-copies new URL
        rot_hit = next(h for h in self.tui._action_hitmap if h[0] == 2 and h[3] == "expose_rotate")
        self.tui._handle_click(0, rot_hit[1], rot_hit[0], is_press=True)
        self._wait_active("unit-test-2.cf-tunnel.example")
        snap2 = self.manager.snapshot()
        self.assertNotEqual(snap2.token, snap1.token)
        self.assertEqual(self.copied[-1], snap2.mcp_url)

        # Event row hitmap accounts for Row 2 accurately (first event sits on Row 3)
        ev = TuiEvent(1, "17:00:00", "Read  ", "\033[36m", "ok", body_lines=["line1"], expanded=False)
        self.tui.push_event(ev)
        self.tui._render_frame(110, 24)
        self.assertIn(3, self.tui._row_hitmap)
        self.assertIs(self.tui._row_hitmap[3][0], ev)

        # Click Revoke chip in Row 2 -> stops tunnel & hides Row 2
        rev_hit = next(h for h in self.tui._action_hitmap if h[0] == 2 and h[3] == "expose_revoke")
        self.tui._handle_click(0, rev_hit[1], rev_hit[0], is_press=True)
        self.assertEqual(self.manager.snapshot().state, "off")
        self.tui._render_frame(110, 24)
        # First event moves back to Row 2 when exposure bar disappears
        self.assertIn(2, self.tui._row_hitmap)


if __name__ == "__main__":
    unittest.main()
