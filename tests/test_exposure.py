"""Tests for FolderPass universal dynamic exposure pipeline (Cloudflare + Local), security guards, and TUI controls."""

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
    LocalLoopbackProvider,
    NgrokTunnelProvider,
    TunnelHandle,
    TunnelProvider,
    get_exposure_provider,
    list_exposure_providers,
)
from folderpass.oauth import OAuthStore, normalize_host
from folderpass.server import (
    FolderPassContext,
    FolderPassHTTPServer,
    _redact_log_path,
    parse_local_mcp_path,
)
from folderpass.tui import FolderPassTUI, TuiEvent, _strip_ansi


class _FakeCloudflareProvider(TunnelProvider):
    name = "cloudflare"
    label = "Cloudflare"
    auth_mode = "header"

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


class _FakeNgrokProvider(TunnelProvider):
    name = "ngrok"
    label = "ngrok"
    auth_mode = "oauth"
    supports_rotate = False

    def __init__(self) -> None:
        self.domain = ""
        self.stopped: list[str] = []
        self.alive_map: dict[str, bool] = {}

    def configure_ngrok(self, *, domain: str = "") -> None:
        self.domain = domain

    def check_available(self) -> tuple[bool, str]:
        return True, "fake-ngrok"

    def start(
        self,
        local_url: str,
        *,
        cancel_event: threading.Event,
        timeout_sec: float = 25.0,
    ) -> TunnelHandle:
        host = self.domain or "fake-unit.ngrok-free.dev"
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


def _fake_factory(cf_provider: _FakeCloudflareProvider, ngrok_provider: _FakeNgrokProvider | None = None):
    def _factory(name: str) -> TunnelProvider:
        key = name.strip().lower()
        if key == "cloudflare":
            return cf_provider
        if key == "ngrok" and ngrok_provider is not None:
            return ngrok_provider
        return get_exposure_provider(key)

    return _factory


class ExposureRegistryAndAuthTests(unittest.TestCase):
    def test_cloudflare_and_local_providers_are_self_registered(self) -> None:
        providers = list_exposure_providers()
        self.assertIn("ngrok", providers)
        self.assertIn("cloudflare", providers)
        self.assertIn("local", providers)
        self.assertIsInstance(get_exposure_provider("ngrok"), NgrokTunnelProvider)
        self.assertIsInstance(get_exposure_provider("cloudflare"), CloudflareQuickTunnelProvider)
        self.assertIsInstance(get_exposure_provider("local"), LocalLoopbackProvider)
        with self.assertRaises(ValueError):
            get_exposure_provider("nonexistent_tunnel")

    def test_normalize_host_and_local_path_helpers(self) -> None:
        self.assertEqual(normalize_host("Foo.Tunnel.Example:443, proxy.local"), "foo.tunnel.example")
        self.assertEqual(normalize_host("[::1]:8787"), "::1")
        self.assertEqual(normalize_host("127.0.0.1:8787"), "127.0.0.1")

        self.assertEqual(parse_local_mcp_path("/local/fp_loc_abc123/mcp"), "fp_loc_abc123")
        self.assertIsNone(parse_local_mcp_path("/local/fp_loc_abc123/other"))
        self.assertIsNone(parse_local_mcp_path("/local//mcp"))
        self.assertIsNone(parse_local_mcp_path("/mcp"))

        self.assertEqual(_redact_log_path("/local/fp_loc_secret/mcp"), "/local/<redacted>/mcp")
        self.assertNotIn("fp_loc_secret", _redact_log_path("/local/fp_loc_secret/mcp"))
        self.assertEqual(_redact_log_path("/mcp"), "/mcp")

    def test_ephemeral_tokens_are_ram_only_host_bound_and_mode_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            store = OAuthStore(pin="TestPin123456789", state_dir=state_dir, ephemeral=False)
            bearer_tok = store.mint_ephemeral_token(allowed_host="alpha.tunnel.example", mode="bearer")
            local_tok = store.mint_ephemeral_token(allowed_host="127.0.0.1", mode="local_path")

            self.assertTrue(bearer_tok.startswith("fp_exp_"))
            self.assertEqual(len(local_tok), 8)
            self.assertTrue(local_tok.isalnum())

            # Bearer token accepted only on its bound host, NEVER as a local path token
            self.assertTrue(store.is_valid_bearer(f"Bearer {bearer_tok}", request_host="alpha.tunnel.example"))
            self.assertTrue(store.is_valid_bearer(f"Bearer {bearer_tok}", request_host="ALPHA.tunnel.example:443"))
            self.assertFalse(store.is_valid_bearer(f"Bearer {bearer_tok}", request_host="primary.tunnel.example"))
            self.assertFalse(store.is_valid_bearer(f"Bearer {bearer_tok}", request_host="127.0.0.1:8787"))
            self.assertFalse(store.is_valid_local_token(bearer_tok))

            # Local path token accepted ONLY by is_valid_local_token, NEVER as Authorization: Bearer
            self.assertTrue(store.is_valid_local_token(local_tok))
            self.assertFalse(store.is_valid_bearer(f"Bearer {local_tok}", request_host="127.0.0.1"))
            self.assertFalse(store.is_valid_bearer(f"Bearer {local_tok}", request_host="alpha.tunnel.example"))

            # Never written to disk
            store.register_client({"client_name": "persist-check"})
            tokens_file = state_dir / "tokens.json"
            self.assertTrue(tokens_file.is_file())
            raw_disk = tokens_file.read_text(encoding="utf-8")
            self.assertNotIn(bearer_tok, raw_disk)
            self.assertNotIn(local_tok, raw_disk)

            # Revocation is immediate and independent
            self.assertTrue(store.revoke_ephemeral_token(local_tok))
            self.assertFalse(store.is_valid_local_token(local_tok))
            self.assertTrue(store.is_valid_bearer(f"Bearer {bearer_tok}", request_host="alpha.tunnel.example"))

    def test_saved_local_token_persists_across_toggle_and_restart_and_rotates_on_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            pin = "PersistPin123456"

            # 1) First enable mints and persists an 8-char Local/LAN token in tokens.json
            store1 = OAuthStore(pin=pin, state_dir=state_dir, ephemeral=False)
            tok1 = store1.activate_saved_local_token(allowed_host="192.168.1.50", label="exposure:local")
            self.assertEqual(len(tok1), 8)
            self.assertTrue(tok1.isalnum())
            self.assertTrue(store1.is_valid_local_token(tok1))
            tokens_file = state_dir / "tokens.json"
            self.assertTrue(tokens_file.is_file())
            self.assertIn(tok1, tokens_file.read_text(encoding="utf-8"))

            # 2) Deactivating (turn off) makes it inactive right away, without erasing the saved token
            self.assertTrue(store1.revoke_ephemeral_token(tok1))
            self.assertFalse(store1.is_valid_local_token(tok1))
            self.assertEqual(store1.activate_saved_local_token(allowed_host="192.168.1.51", label="exposure:local"), tok1)
            self.assertTrue(store1.is_valid_local_token(tok1))

            # 3) Simulate server restart with the same PIN: loaded from disk, INACTIVE until turned ON
            store2 = OAuthStore(pin=pin, state_dir=state_dir, ephemeral=False)
            self.assertFalse(store2.is_valid_local_token(tok1))
            tok2 = store2.activate_saved_local_token(allowed_host="192.168.1.51", label="exposure:local")
            self.assertEqual(tok2, tok1)
            self.assertTrue(store2.is_valid_local_token(tok1))

            # 4) Explicit delete (rotate / retry) permanently wipes the saved token on disk & RAM
            self.assertTrue(store2.delete_saved_local_token("exposure:local"))
            self.assertFalse(store2.is_valid_local_token(tok1))
            self.assertNotIn(tok1, tokens_file.read_text(encoding="utf-8"))
            tok3 = store2.activate_saved_local_token(allowed_host="192.168.1.51", label="exposure:local")
            self.assertNotEqual(tok3, tok1)

            # 5) Rotating the server PIN automatically invalidates the saved Local/LAN token
            store3 = OAuthStore(pin="DifferentPin9999", state_dir=state_dir, ephemeral=False)
            tok4 = store3.activate_saved_local_token(allowed_host="192.168.1.51", label="exposure:local")
            self.assertNotEqual(tok4, tok3)

    def test_exposure_manager_reuses_local_token_on_off_on_and_replaces_on_rotate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            store = OAuthStore(pin="MgrPin1234567890", state_dir=state_dir, ephemeral=False)
            mgr = ExposureManager(
                local_url="http://127.0.0.1:8787",
                oauth_store=store,
                provider_factory=_fake_factory(_FakeCloudflareProvider()),
                lan_listener_factory=lambda _ip, _port: (lambda: None, lambda: True),
                lan_ip_detector=lambda: "192.168.50.25",
            )
            try:
                loc1 = mgr.enable("local", wait=True)
                mgr.revoke("local")
                self.assertFalse(store.is_valid_local_token(loc1.token))

                # Turning Local/LAN back ON reuses the exact same saved token & URL
                loc2 = mgr.enable("local", wait=True)
                self.assertEqual(loc2.token, loc1.token)
                self.assertEqual(loc2.mcp_url, loc1.mcp_url)

                # Rotate permanently revokes old token and mints a new saved one
                loc3 = mgr.rotate("local", wait=True)
                self.assertNotEqual(loc3.token, loc1.token)
                self.assertFalse(store.is_valid_local_token(loc1.token))
                self.assertTrue(store.is_valid_local_token(loc3.token))

                # Subsequent pause + enable keeps the new rotated token
                mgr.revoke("local")
                loc4 = mgr.enable("local", wait=True)
                self.assertEqual(loc4.token, loc3.token)
            finally:
                mgr.close()

    def test_autorun_preferences_persist_to_settings_json_and_start_ngrok_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            store = OAuthStore(pin="AutoPin123456789", state_dir=state_dir, ephemeral=False)
            fake_cf = _FakeCloudflareProvider()
            fake_ng = _FakeNgrokProvider()

            mgr1 = ExposureManager(
                local_url="http://127.0.0.1:8787",
                oauth_store=store,
                state_dir=state_dir,
                default_autorun=("ngrok",),
                ngrok_domain="demo-hub.ngrok-free.dev",
                provider_factory=_fake_factory(fake_cf, fake_ng),
                lan_listener_factory=lambda _ip, _port: (lambda: None, lambda: True),
                lan_ip_detector=lambda: "192.168.50.25",
            )
            try:
                self.assertEqual(mgr1.autorun_providers(), ["ngrok"])
                started = mgr1.start_autorun(wait=True)
                self.assertEqual(len(started), 1)
                self.assertEqual(started[0].provider, "ngrok")
                self.assertTrue(started[0].is_active)
                self.assertFalse(started[0].auto_copy)
                self.assertEqual(started[0].mcp_url, "https://demo-hub.ngrok-free.dev/mcp")
                self.assertIn("demo-hub.ngrok-free.dev", mgr1.active_hosts())

                # Toggle Local/LAN autorun ON and persist to settings.json
                mgr1.toggle_autorun("local")
                settings_file = state_dir / "settings.json"
                self.assertTrue(settings_file.is_file())
                self.assertEqual(json.loads(settings_file.read_text(encoding="utf-8"))["autorun"], ["ngrok", "local"])
            finally:
                mgr1.close()

            # Simulate restart: loads saved autorun ["ngrok", "local"] from settings.json
            mgr2 = ExposureManager(
                local_url="http://127.0.0.1:8787",
                oauth_store=store,
                state_dir=state_dir,
                default_autorun=(),
                ngrok_domain="demo-hub.ngrok-free.dev",
                provider_factory=_fake_factory(fake_cf, fake_ng),
                lan_listener_factory=lambda _ip, _port: (lambda: None, lambda: True),
                lan_ip_detector=lambda: "192.168.50.25",
            )
            try:
                self.assertEqual(mgr2.autorun_providers(), ["ngrok", "local"])
                restarted = mgr2.start_autorun(wait=True)
                self.assertEqual([s.provider for s in restarted], ["ngrok", "local"])
                self.assertTrue(all(s.is_active for s in restarted))
            finally:
                mgr2.close()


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
        self.fake_cf = _FakeCloudflareProvider()
        self.server = FolderPassHTTPServer(("127.0.0.1", 0), self.ctx)
        actual_port = int(self.server.server_address[1])
        self.lan_ip = None
        from folderpass.exposure import detect_lan_ipv4
        self.lan_ip = detect_lan_ipv4()
        self.ctx.exposure = ExposureManager(
            local_url=f"http://127.0.0.1:{actual_port}",
            oauth_store=self.ctx.oauth,
            audit_logger=self.ctx.audit,
            provider_factory=_fake_factory(self.fake_cf),
            lan_listener_factory=self.ctx._start_lan_listener,
        )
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

    def test_side_by_side_primary_cloudflare_and_local_with_independent_lifecycles(self) -> None:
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

        # While Local is OFF, /local/<anything>/mcp returns 404
        st_off, _, _ = self._request(
            "POST",
            "/local/fp_loc_nonexistent/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_off, 404)

        # Enable BOTH Cloudflare and Local/LAN simultaneously
        cf1 = self.ctx.exposure.enable("cloudflare", wait=True)
        loc1 = self.ctx.exposure.enable("local", wait=True)
        self.assertTrue(cf1.is_active)
        self.assertTrue(loc1.is_active)
        self.assertEqual(cf1.auth_mode, "header")
        self.assertEqual(loc1.auth_mode, "path")
        self.assertIn(f"/local/{loc1.token}/mcp", loc1.mcp_url)
        # Local/LAN URL is NOT masked in display_url so other LAN PCs can read it openly
        self.assertEqual(loc1.display_url, loc1.mcp_url)
        self.assertIn(loc1.token, loc1.display_url)
        if self.lan_ip:
            self.assertEqual(loc1.host, self.lan_ip)
            self.assertIn(f"//{self.lan_ip}:", loc1.mcp_url)
            # Verify live TCP connection directly over the LAN IPv4 interface!
            lan_port = int(self.server.server_address[1])
            lan_conn = http.client.HTTPConnection(self.lan_ip, lan_port, timeout=5)
            try:
                lan_conn.request(
                    "POST",
                    f"/local/{loc1.token}/mcp",
                    body=json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping", "params": {}}).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
                    },
                )
                lan_resp = lan_conn.getresponse()
                lan_resp.read()
                self.assertEqual(lan_resp.status, 200)
            finally:
                lan_conn.close()

        # Host-aware OAuth protected-resource metadata still works for primary and Cloudflare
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
            headers={"X-Forwarded-Host": cf1.host},
        )
        self.assertEqual(st_cf, 200)
        self.assertEqual(json.loads(raw_cf)["resource"], cf1.mcp_url)

        # Local Streamable HTTP works cleanly from a Chrome extension Origin (no Authorization header needed)
        local_path = f"/local/{loc1.token}/mcp"
        ext_headers = {
            "Content-Type": "application/json",
            "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
        }
        st_opt, hdrs_opt, _ = self._request("OPTIONS", local_path, headers=ext_headers)
        self.assertEqual(st_opt, 204)
        self.assertIn("Last-Event-ID", hdrs_opt.get("access-control-allow-headers", ""))

        st_get, hdrs_get, _ = self._request("GET", local_path, headers=ext_headers)
        self.assertEqual(st_get, 405)
        self.assertIn("POST", hdrs_get.get("allow", ""))

        st_loc_list, _, raw_loc_list = self._request(
            "POST",
            local_path,
            body=json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}}),
            headers=ext_headers,
        )
        self.assertEqual(st_loc_list, 200)
        loc_tools = {t["name"] for t in json.loads(raw_loc_list)["result"]["tools"]}
        self.assertIn("run_command", loc_tools)
        self.assertIn("batch_ops", loc_tools)

        st_del, _, _ = self._request("DELETE", local_path, headers=ext_headers)
        self.assertEqual(st_del, 200)

        # Cloudflare Bearer ALSO works simultaneously and respects non-safe settings
        st_cf_list, _, raw_cf_list = self._request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}}),
            headers={
                "Authorization": f"Bearer {cf1.token}",
                "Content-Type": "application/json",
                "X-Forwarded-Host": cf1.host,
            },
        )
        self.assertEqual(st_cf_list, 200)
        self.assertIn("run_command", {t["name"] for t in json.loads(raw_cf_list)["result"]["tools"]})

        # Security checks on Local endpoint:
        # 1) Reject proxy / tunnel forwarding headers (ngrok / Cloudflare cannot reach /local/...)
        for hdr_name, hdr_val in (
            ("X-Forwarded-For", "203.0.113.10"),
            ("X-Forwarded-Host", cf1.host),
            ("CF-Connecting-IP", "203.0.113.10"),
        ):
            st_p, hdrs_p, _ = self._request(
                "POST",
                local_path,
                body=json.dumps({"jsonrpc": "2.0", "id": 12, "method": "ping", "params": {}}),
                headers={"Content-Type": "application/json", hdr_name: hdr_val},
            )
            self.assertEqual(st_p, 403, f"Expected 403 when {hdr_name} is set")
            self.assertNotIn("access-control-allow-origin", hdrs_p)

        # 2) Reject non-loopback Host header (DNS rebinding guard)
        st_host, hdrs_host, _ = self._request(
            "POST",
            local_path,
            body=json.dumps({"jsonrpc": "2.0", "id": 13, "method": "ping", "params": {}}),
            headers={"Content-Type": "application/json", "Host": "attacker.example:8787"},
        )
        self.assertEqual(st_host, 403)
        self.assertNotIn("access-control-allow-origin", hdrs_host)

        # 3) Reject cross-origin website requests on both OPTIONS and POST
        for method in ("OPTIONS", "POST"):
            st_web, hdrs_web, _ = self._request(
                method,
                local_path,
                body=json.dumps({"jsonrpc": "2.0", "id": 14, "method": "ping", "params": {}}) if method == "POST" else None,
                headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
            )
            self.assertEqual(st_web, 403)
            self.assertNotIn("access-control-allow-origin", hdrs_web)

        # 4) Cross-mode token isolation: Cloudflare token rejected on /local/..., Local token rejected on /mcp
        st_cf_on_loc, _, _ = self._request(
            "POST",
            f"/local/{cf1.token}/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 15, "method": "ping", "params": {}}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_cf_on_loc, 404)

        st_loc_on_mcp, _, _ = self._request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 16, "method": "ping", "params": {}}),
            headers={"Authorization": f"Bearer {loc1.token}", "Content-Type": "application/json"},
        )
        self.assertEqual(st_loc_on_mcp, 401)

        # Rotate Local: old Local token dies (404), new Local works (200), Cloudflare stays completely untouched!
        loc2 = self.ctx.exposure.rotate("local", wait=True)
        self.assertTrue(loc2.is_active)
        self.assertNotEqual(loc2.token, loc1.token)

        st_old_loc, _, _ = self._request(
            "POST",
            local_path,
            body=json.dumps({"jsonrpc": "2.0", "id": 17, "method": "ping", "params": {}}),
            headers=ext_headers,
        )
        self.assertEqual(st_old_loc, 404)

        st_new_loc, _, _ = self._request(
            "POST",
            f"/local/{loc2.token}/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 18, "method": "ping", "params": {}}),
            headers=ext_headers,
        )
        self.assertEqual(st_new_loc, 200)

        # Revoke Cloudflare: Cloudflare dies (401), Local AND Primary OAuth both stay alive (200)!
        self.ctx.exposure.revoke("cloudflare")
        self.assertIn(cf1.host, self.fake_cf.stopped)
        st_cf_dead, _, _ = self._request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 19, "method": "ping", "params": {}}),
            headers={
                "Authorization": f"Bearer {cf1.token}",
                "Content-Type": "application/json",
                "X-Forwarded-Host": cf1.host,
            },
        )
        self.assertEqual(st_cf_dead, 401)

        st_loc_still_ok, _, _ = self._request(
            "POST",
            f"/local/{loc2.token}/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 20, "method": "ping", "params": {}}),
            headers=ext_headers,
        )
        self.assertEqual(st_loc_still_ok, 200)

        st_primary, _, _ = self._request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 21, "method": "ping", "params": {}}),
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

        self._tmp = tempfile.TemporaryDirectory()
        self.local_base = "http://" + "127.0.0.1:8787"
        self.store = OAuthStore(pin="TuiPin1234567890", ephemeral=True)
        self.fake_cf = _FakeCloudflareProvider()
        self.fake_ng = _FakeNgrokProvider()
        self.manager = ExposureManager(
            local_url=self.local_base,
            oauth_store=self.store,
            state_dir=Path(self._tmp.name) / "state",
            default_autorun=("ngrok",),
            ngrok_domain="swiss-hub.ngrok-free.dev",
            provider_factory=_fake_factory(self.fake_cf, self.fake_ng),
            lan_listener_factory=lambda _ip, _port: (lambda: None, lambda: True),
            lan_ip_detector=lambda: "192.168.50.10",
        )
        self.tui = FolderPassTUI(
            public_url="",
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
        self._tmp.cleanup()

    def _wait_active(self, provider: str, expected_token_not: str = "") -> None:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            snap = self.manager.snapshot(provider)
            if snap.is_active and (not expected_token_not or snap.token != expected_token_not):
                return
            time.sleep(0.02)
        self.fail(f"Timed out waiting for {provider} active (current={self.manager.snapshot(provider)})")

    def test_banner_and_header_support_ngrok_cloudflare_local_and_setup_autorun_drawer(self) -> None:
        # Initially all OFF: streamlined Row 1 (zero +Provider pills, zero cramped URLs); banner shows icon ▶ controls
        frame_off = _strip_ansi(self.tui._render_frame(110, 26))
        self.assertIn("ngrok", frame_off)
        self.assertIn("Cloudflare", frame_off)
        self.assertIn("Local/LAN", frame_off)
        self.assertIn("▶", frame_off)
        self.assertNotIn("Enable & Copy", frame_off)
        self.assertNotIn("Copy URL", frame_off)
        self.assertNotIn("+Cloudflare", frame_off)
        self.assertNotIn("+Local/LAN", frame_off)

        # Autorun starts ngrok cleanly WITHOUT clobbering the user's clipboard
        self.manager.start_autorun(wait=True)
        self.assertEqual(self.copied, [])
        frame_ng = _strip_ansi(self.tui._render_frame(110, 26))
        self.assertIn("ngrok", frame_ng)
        self.assertIn("https://swiss-hub.ngrok-free.dev/mcp", frame_ng)
        self.assertIn("★", frame_ng)

        # Local/LAN helper link is hidden while OFF to avoid clutter
        self.assertNotIn("expose_open_helper:local", {h[3] for h in self.tui._action_hitmap})

        # Click icon ▶ inside banner for Local/LAN
        loc_banner_hit = next(h for h in self.tui._action_hitmap if h[0] > 1 and h[3] == "expose_enable:local")
        self.tui._handle_click(0, loc_banner_hit[1], loc_banner_hit[0], is_press=True)
        self._wait_active("local")

        loc1 = self.manager.snapshot("local")
        self.assertEqual(self.copied[-1], loc1.mcp_url)
        self.assertIn("192.168.50.10:8787", loc1.mcp_url)

        # Banner renders FULL visible Local/LAN URL + ★/☆ autorun star + ↗ + ↻ + ✕ (omits Key chip)
        frame_loc = _strip_ansi(self.tui._render_frame(110, 26))
        self.assertIn(loc1.mcp_url, frame_loc)
        self.assertIn(loc1.token, frame_loc)
        self.assertIn("↗", frame_loc)
        self.assertNotIn("••••••••/mcp", frame_loc)
        loc_actions = {h[3] for h in self.tui._action_hitmap if h[3].endswith(":local")}
        self.assertEqual(
            loc_actions,
            {
                "expose_copy_url:local",
                "expose_autorun:local",
                "expose_open_helper:local",
                "expose_rotate:local",
                "expose_revoke:local",
            },
        )

        # Toggle autorun star on Local/LAN right inside the banner -> persists to settings.json
        star_hit = next(h for h in self.tui._action_hitmap if h[3] == "expose_autorun:local")
        self.tui._handle_click(0, star_hit[1], star_hit[0], is_press=True)
        self.assertTrue(self.manager.is_autorun("local"))

        # Enable Cloudflare via icon ▶ inside banner
        cf_hit = next(h for h in self.tui._action_hitmap if h[3] == "expose_enable:cloudflare")
        self.tui._handle_click(0, cf_hit[1], cf_hit[0], is_press=True)
        self._wait_active("cloudflare")

        cf1 = self.manager.snapshot("cloudflare")
        self.assertEqual(self.copied[-1], cf1.mcp_url)

        # Push an event -> logs take full vertical area starting cleanly on Row 2 (zero redundant top bars!)
        ev = TuiEvent(1, "18:00:00", "Read  ", "\033[36m", "ok", body_lines=["line1"], expanded=False)
        self.tui.push_event(ev)
        self.assertFalse(self.tui._showing_banner())
        self.tui._render_frame(110, 26)
        self.assertIn(2, self.tui._row_hitmap)
        self.assertIs(self.tui._row_hitmap[2][0], ev)

        # Click FolderPass on Row 1 to overlay the banner over logs -> all 3 URLs & icon controls appear
        brand_hit = next(h for h in self.tui._action_hitmap if h[0] == 1 and h[1] == 1 and h[3] == "toggle_banner")
        self.tui._handle_click(0, brand_hit[1], brand_hit[0], is_press=True)
        self.assertTrue(self.tui._showing_banner())
        frame_overlay = _strip_ansi(self.tui._render_frame(110, 26))
        self.assertIn(cf1.mcp_url, frame_overlay)
        self.assertIn("Key", frame_overlay)
        self.assertNotIn(cf1.token, frame_overlay)
        self.assertIn(loc1.token, frame_overlay)

        # Toggle ngrok autorun OFF inside the overlay
        ng_auto = next(h for h in self.tui._action_hitmap if h[3] == "expose_autorun:ngrok")
        self.tui._handle_click(0, ng_auto[1], ng_auto[0], is_press=True)
        self.assertFalse(self.manager.is_autorun("ngrok"))

        # Click Cloudflare Key chip inside the overlay -> copies Cloudflare Bearer token
        self.tui._render_frame(110, 26)
        key_hit = next(h for h in self.tui._action_hitmap if h[3] == "expose_copy_key:cloudflare")
        self.tui._handle_click(0, key_hit[1], key_hit[0], is_press=True)
        self.assertEqual(self.copied[-1], cf1.token)

        # Rotate Local inside the overlay -> generates new token + auto-copies new Local URL
        rot_loc = next(h for h in self.tui._action_hitmap if h[3] == "expose_rotate:local")
        self.tui._handle_click(0, rot_loc[1], rot_loc[0], is_press=True)
        self._wait_active("local", expected_token_not=loc1.token)
        loc2 = self.manager.snapshot("local")
        self.assertEqual(self.copied[-1], loc2.mcp_url)

        # Esc closes overlay -> logs immediately visible on Row 2 again
        self.tui._process_input("\033")
        self.assertFalse(self.tui._showing_banner())
        self.tui._render_frame(110, 26)
        self.assertIn(2, self.tui._row_hitmap)


class NgrokAutostartRecoveryTests(unittest.TestCase):
    def test_extract_ngrok_url_arg_and_error_formatting(self) -> None:
        from folderpass.exposure import _extract_ngrok_url_arg, _format_ngrok_error

        self.assertEqual(
            _extract_ngrok_url_arg(["http", "--url=Demo.Ngrok-Free.Dev", "8787"]),
            "demo.ngrok-free.dev",
        )
        self.assertEqual(
            _extract_ngrok_url_arg(["http", "--url", "https://demo.ngrok-free.dev/", "8787"]),
            "demo.ngrok-free.dev",
        )
        self.assertEqual(
            _extract_ngrok_url_arg(["http", "--domain=legacy.ngrok.io", "8787"]),
            "legacy.ngrok.io",
        )
        self.assertEqual(_extract_ngrok_url_arg(["http", "8787"]), "")

        msg_334 = _format_ngrok_error(["ERROR:  ERR_NGROK_334"], 1)
        self.assertIn("ERR_NGROK_334", msg_334)
        self.assertNotIn("ERROR:", msg_334)

        msg_other = _format_ngrok_error(["ERROR:  authentication failed"], 1)
        self.assertEqual(msg_other, "ngrok exited early: authentication failed")

    def test_start_reclaims_stale_ngrok_and_retries_after_err_ngrok_334(self) -> None:
        from unittest import mock

        prov = NgrokTunnelProvider()
        prov.configure_ngrok(domain="retry-demo.ngrok-free.dev")

        fake_proc_fail = mock.MagicMock(returncode=1)
        fake_proc_ok = mock.MagicMock(returncode=None)
        fake_proc_ok.poll.return_value = None

        reclaim_calls: list[str] = []

        def _fake_reclaim(domain: str) -> int:
            reclaim_calls.append(domain)
            return 1 if len(reclaim_calls) == 1 else 0

        with (
            mock.patch.object(prov, "_find_binary", return_value="/usr/local/bin/ngrok"),
            mock.patch("folderpass.exposure._reclaim_stale_ngrok", side_effect=_fake_reclaim),
            mock.patch.object(
                prov,
                "_wait_for_ngrok",
                side_effect=[
                    (fake_proc_fail, "", ["ERROR:  ERR_NGROK_334"]),
                    (fake_proc_ok, "https://retry-demo.ngrok-free.dev", []),
                ],
            ),
        ):
            handle = prov.start("http://127.0.0.1:8787", cancel_event=threading.Event(), timeout_sec=10.0)
            self.assertEqual(handle.public_url, "https://retry-demo.ngrok-free.dev")
            self.assertEqual(handle.host, "retry-demo.ngrok-free.dev")
            self.assertTrue(handle.is_alive())
            self.assertGreaterEqual(len(reclaim_calls), 2)
            self.assertEqual(reclaim_calls[0], "retry-demo.ngrok-free.dev")

    def test_mcp_bridge_server_statuses_is_non_blocking(self) -> None:
        from folderpass.mcp_bridge import McpBridge, McpServerSpec

        bridge = McpBridge([McpServerSpec(name="nonexistent-mcp", command="/does/not/exist")])
        statuses = bridge.server_statuses()
        self.assertEqual(
            statuses,
            [{"name": "nonexistent-mcp", "slug": "nonexistent_mcp", "running": False, "tool_count": None}],
        )


if __name__ == "__main__":
    unittest.main()
