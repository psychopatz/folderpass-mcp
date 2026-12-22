"""Tests for unified ingress ping health tracker, clean TUI feed deduplication, CORS caching, and footer health bar."""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from folderpass.config import ServerSettings
from folderpass.health import IngressHealthTracker, classify_ingress, format_age
from folderpass.server import FolderPassContext, FolderPassHTTPServer
from folderpass.tui import FolderPassTUI, TuiEvent, _strip_ansi


class HealthPrimitivesTests(unittest.TestCase):
    def test_classify_ingress_distinguishes_web_cloudflare_local_and_lan_peers(self) -> None:
        cf_hosts = {"random-demo.tunnel.example"}

        w = classify_ingress(path="/mcp", peer_ip="127.0.0.1", request_host="primary.tunnel.example", active_cloudflare_hosts=cf_hosts)
        self.assertEqual((w.channel_id, w.label, w.kind), ("web", "Web", "web"))

        ng = classify_ingress(
            path="/mcp",
            peer_ip="127.0.0.1",
            request_host="my-app.ngrok-free.dev",
            active_cloudflare_hosts=cf_hosts,
            active_ngrok_hosts={"my-app.ngrok-free.dev"},
        )
        self.assertEqual((ng.channel_id, ng.label, ng.kind), ("ngrok", "ngrok", "web"))

        cf = classify_ingress(path="/mcp", peer_ip="127.0.0.1", request_host="random-demo.tunnel.example", active_cloudflare_hosts=cf_hosts)
        self.assertEqual((cf.channel_id, cf.label, cf.kind), ("cloudflare", "Cloudflare", "cloudflare"))

        loc_lb = classify_ingress(path="/local/AbCd1234/mcp", peer_ip="127.0.0.1", local_lan_ip="192.168.1.50")
        self.assertEqual((loc_lb.channel_id, loc_lb.label, loc_lb.kind), ("local", "Local", "local"))

        loc_self = classify_ingress(path="/local/AbCd1234/mcp", peer_ip="192.168.1.50", local_lan_ip="192.168.1.50")
        self.assertEqual((loc_self.channel_id, loc_self.label, loc_self.kind), ("local", "Local", "local"))

        lan_peer = classify_ingress(path="/local/AbCd1234/mcp", peer_ip="::ffff:192.168.1.112", local_lan_ip="192.168.1.50")
        self.assertEqual((lan_peer.channel_id, lan_peer.label, lan_peer.kind), ("lan:192.168.1.112", "LAN .112", "lan"))

    def test_health_tracker_transitions_healthy_idle_error_and_recovery(self) -> None:
        clock = [1000.0]
        tracker = IngressHealthTracker(now_fn=lambda: clock[0])
        notified = [0]
        tracker.subscribe(lambda: notified.__setitem__(0, notified[0] + 1))

        loc = classify_ingress(path="/local/AbCd1234/mcp", peer_ip="127.0.0.1")
        tracker.record(loc, method="initialize", status_code=200, ok=True, duration_ms=1.5, client_name="MCP SuperAssistant")
        tracker.record(loc, method="tools/list", status_code=200, ok=True, duration_ms=0.8, quiet=True)
        self.assertEqual(notified[0], 2)

        snaps = tracker.snapshots()
        self.assertEqual(len(snaps), 1)
        self.assertEqual(snaps[0].status, "healthy")
        self.assertEqual(snaps[0].age_text, "now")
        self.assertEqual(snaps[0].client_name, "MCP SuperAssistant")
        self.assertEqual(snaps[0].quiet_heartbeats, 1)

        # Advance 75 seconds -> Local polling channel transitions to idle
        clock[0] += 75.0
        snaps_idle = tracker.snapshots()
        self.assertEqual(snaps_idle[0].status, "idle")
        self.assertEqual(snaps_idle[0].age_text, "1m")

        # Record an error -> flips to error immediately
        tracker.record(loc, method="tools/call:read_file", status_code=200, ok=False, error="Permission denied")
        snaps_err = tracker.snapshots()
        self.assertEqual(snaps_err[0].status, "error")
        self.assertEqual(snaps_err[0].error_count, 1)
        self.assertIn("Permission denied", snaps_err[0].last_error)

        # Next healthy ping clears error back to healthy
        tracker.record(loc, method="ping", status_code=200, ok=True, quiet=True)
        snaps_ok = tracker.snapshots()
        self.assertEqual(snaps_ok[0].status, "healthy")
        self.assertEqual(snaps_ok[0].last_error, "")
        self.assertEqual(format_age(3700), "1h")


class CleanFeedAndFooterIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self._tmp.name)
        self.ws_dir = self.base_dir / "proj"
        self.ws_dir.mkdir()
        (self.ws_dir / "demo.txt").write_text("hello health\n", encoding="utf-8")
        self.cfg_file = self.base_dir / "workspaces.json"
        self.cfg_file.write_text(json.dumps({"proj": {"path": str(self.ws_dir), "mode": "rw"}}), encoding="utf-8")

        settings = ServerSettings(
            config_path=self.cfg_file,
            host="127.0.0.1",
            port=0,
            pin="HealthTestPin123",
            public_url="https://very-long-tunnel-subdomain-name.tunnel.example",
            state_dir=self.base_dir / "state",
            allow_unsafe=True,
            redact_secrets=True,
            enable_snapshots=True,
        )
        self.ctx = FolderPassContext(settings)
        self.copied: list[str] = []
        self.tui = FolderPassTUI(
            public_url=settings.public_url,
            pin_hint=settings.pin,
            workspaces=["proj"],
            version="0.1.0",
            safe_mode=False,
            allow_sudo=False,
            clipboard_callback=lambda txt: (self.copied.append(txt), (True, "test"))[1],
            exposure_manager=self.ctx.exposure,
            health_tracker=self.ctx.health,
        )
        self.ctx.console.attach_tui(self.tui)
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

    def test_preflight_caching_quiet_heartbeats_dedup_and_footer_health_drawer(self) -> None:
        # Enable Local/LAN exposure
        loc = self.ctx.exposure.enable("local", wait=True)
        local_path = f"/local/{loc.token}/mcp"
        ext_headers = {
            "Content-Type": "application/json",
            "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
        }

        # 1) OPTIONS preflight caches for 2 hours and stays quiet (does NOT wipe welcome banner)
        st_opt, hdrs_opt, _ = self._request("OPTIONS", local_path, headers=ext_headers)
        self.assertEqual(st_opt, 204)
        self.assertEqual(hdrs_opt.get("access-control-max-age"), "7200")

        # Repeated GET probes, pings, and tools/list polls should NOT wipe the banner or inflate Clean count
        self._request("GET", local_path, headers=ext_headers)
        for i in range(4):
            self._request(
                "POST",
                local_path,
                body=json.dumps({"jsonrpc": "2.0", "id": i + 1, "method": "ping", "params": {}}),
                headers=ext_headers,
            )
            self._request(
                "POST",
                local_path,
                body=json.dumps({"jsonrpc": "2.0", "id": i + 10, "method": "tools/list", "params": {}}),
                headers=ext_headers,
            )

        self.assertTrue(self.tui._showing_banner())
        self.assertEqual(self.tui._visible_event_count(), 0)
        self.assertGreaterEqual(self.ctx.health.total_quiet_heartbeats(), 10)

        # Footer shows live Local health dot + age while banner stays clean!
        frame_banner = _strip_ansi(self.tui._render_frame(110, 24))
        self.assertIn("F O L D E R P A S S", frame_banner)
        self.assertIn("Local", frame_banner)
        self.assertIn("(0)", frame_banner)
        self.assertNotIn("OPTIONS /local", frame_banner)
        self.assertNotIn("POST /local", frame_banner)

        # 2) Initialize logs one clean Connect line; re-initializing after quiet pings coalesces to ×2
        init_payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "MCP SuperAssistant", "version": "0.3.4"}},
            }
        )
        st_i1, _, _ = self._request("POST", local_path, body=init_payload, headers=ext_headers)
        self.assertEqual(st_i1, 200)
        self._request(
            "POST",
            local_path,
            body=json.dumps({"jsonrpc": "2.0", "id": 21, "method": "ping", "params": {}}),
            headers=ext_headers,
        )
        st_i2, _, _ = self._request("POST", local_path, body=init_payload, headers=ext_headers)
        self.assertEqual(st_i2, 200)

        self.assertFalse(self.tui._showing_banner())
        self.assertEqual(self.tui._visible_event_count(), 1)

        # 3) Real tool call renders with Local source badge and increments tool count
        st_call, _, _ = self._request(
            "POST",
            local_path,
            body=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 30,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"workspace": "proj", "path": "demo.txt"}},
                }
            ),
            headers=ext_headers,
        )
        self.assertEqual(st_call, 200)
        self.assertEqual(self.tui._visible_event_count(), 2)

        frame_clean = _strip_ansi(self.tui._render_frame(110, 24))
        self.assertIn("Conn", frame_clean)
        self.assertIn("MCP SuperAssistant v0.3.4 connected", frame_clean)
        self.assertIn("×2", frame_clean)
        self.assertIn("Read", frame_clean)
        self.assertIn("Local", frame_clean)
        self.assertIn("demo.txt", frame_clean)
        self.assertIn("(2)", frame_clean)
        self.assertNotIn("OPTIONS /local", frame_clean)

        # 4) Toggle [f] to RAW mode reveals coalesced transport noise with RAW pill
        self.tui._process_input("f")
        frame_raw = _strip_ansi(self.tui._render_frame(110, 24))
        self.assertIn("RAW", frame_raw)
        self.assertIn("Sync", frame_raw)
        self.assertIn("Ping", frame_raw)
        self.tui._process_input("f")

        # 5) Toggle [h] opens the Connection & Ping Health drawer above footer
        self.tui._process_input("h")
        frame_health = _strip_ansi(self.tui._render_frame(110, 24))
        self.assertIn("Connection & Ping Health", frame_health)
        self.assertIn("MCP SuperAssistant", frame_health)
        self.assertIn("1 tools", frame_health)
        self.assertIn("pings", frame_health)
        # Esc closes health drawer
        self.tui._process_input("\033")
        self.assertFalse(self.tui._show_health)

        # 6) Narrow terminal visually strips https:// inside the banner overlay while click-to-copy copies full https:// URL
        self.tui._process_input("b")
        frame_narrow = _strip_ansi(self.tui._render_frame(74, 24))
        self.assertIn("very-long-tunnel", frame_narrow)
        url_hit = next(h for h in self.tui._action_hitmap if h[0] > 1 and h[3] == "copy_url")
        self.tui._handle_click(0, url_hit[1], url_hit[0], is_press=True)
        self.assertEqual(self.copied[-1], "https://very-long-tunnel-subdomain-name.tunnel.example/mcp")
        self.tui._process_input("\033")

        # 7) GET / exposes secret-free health JSON
        st_root, _, raw_root = self._request("GET", "/")
        self.assertEqual(st_root, 200)
        root_json = json.loads(raw_root)
        self.assertIn("health", root_json)
        self.assertEqual(root_json["health"]["active_channels"], 1)
        self.assertEqual(root_json["health"]["channels"][0]["label"], "Local")
        self.assertEqual(root_json["health"]["channels"][0]["tool_calls"], 1)
        self.assertNotIn(loc.token, raw_root.decode("utf-8"))

        # 8) OAuth 401 discovery/session-close probes and HTTP-200 tool-level isError do NOT flip channel to ERR
        st_401, _, _ = self._request("POST", "/mcp", body="{}", headers={"Content-Type": "application/json"})
        self.assertEqual(st_401, 401)
        st_del, _, _ = self._request("DELETE", "/mcp")
        self.assertEqual(st_del, 401)
        self.assertNotIn("error", [s.status for s in self.ctx.health.snapshots()])

        st_tool_err, _, _ = self._request(
            "POST",
            local_path,
            body=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 31,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"workspace": "proj", "path": "does_not_exist.txt"}},
                }
            ),
            headers=ext_headers,
        )
        self.assertEqual(st_tool_err, 200)
        loc_health = next(s for s in self.ctx.health.snapshots() if s.channel_id == "local")
        self.assertEqual(loc_health.status, "healthy")
        self.assertEqual(loc_health.last_error, "")


if __name__ == "__main__":
    unittest.main()
