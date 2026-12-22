"""Command-line interface for FolderPass MCP (`init`, `serve`, `doctor`, `undo`, `audit`)."""

from __future__ import annotations

import argparse
import io
import json
import signal
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Sequence

from . import SERVER_NAME, __version__
from .audit import AuditLogger
from .config import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    ConfigError,
    ServerSettings,
    WorkspaceConfigLoader,
    WorkspaceSpec,
    parse_workspace_flag,
    resolve_ngrok_domain,
    resolve_pin,
    resolve_public_url,
    resolve_state_dir,
)
from .elevation import NativeElevator
from .exposure import list_exposure_providers
from .server import FolderPassContext, FolderPassHTTPServer, decode_chunked_stream
from .snapshots import SnapshotError, SnapshotStore


def _build_workspaces_map(args: argparse.Namespace) -> tuple[Path | None, dict[str, WorkspaceSpec]]:
    cfg_path: Path | None = None
    if getattr(args, "config", None):
        cfg_path = Path(args.config).expanduser().resolve()
    elif not getattr(args, "workspace", None):
        default_cfg = Path("workspaces.json")
        if default_cfg.is_file():
            cfg_path = default_cfg.resolve()

    cli_ws: dict[str, WorkspaceSpec] = {}
    for raw in getattr(args, "workspace", None) or []:
        spec = parse_workspace_flag(raw)
        cli_ws[spec.alias] = spec
    return cfg_path, cli_ws


def _cmd_init(args: argparse.Namespace) -> int:
    output = Path(args.output).expanduser().resolve()
    if output.exists() and not args.force:
        raise ConfigError(f"'{output}' already exists (pass --force to overwrite)")

    payload: dict[str, object] = {}
    if args.workspace:
        for raw in args.workspace:
            spec = parse_workspace_flag(raw)
            payload[spec.alias] = {"path": str(spec.path), "mode": spec.mode}
    else:
        payload = {
            "notes": {"path": str((Path.home() / "Documents" / "notes").resolve()), "mode": "rw"},
            "code": {
                "path": str(Path.cwd().resolve()),
                "mode": "ro",
                "ignore": ["node_modules/**", "dist/**", ".venv/**"],
            },
        }

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Created {output}")
    print("Next: edit workspace paths/modes (ro or rw), then run:")
    print(f"  folderpass serve --config {output}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    cfg_path, cli_ws = _build_workspaces_map(args)
    if cfg_path is not None and not cfg_path.is_file():
        raise ConfigError(f"Config file not found: '{cfg_path}'")

    pin, generated_pin = resolve_pin(args.pin)
    public_url = resolve_public_url(args.public_url)
    ngrok_domain = resolve_ngrok_domain(getattr(args, "ngrok_domain", None))
    state_dir = resolve_state_dir(args.state_dir)

    settings = ServerSettings(
        config_path=cfg_path,
        cli_workspaces=cli_ws,
        host=args.host,
        port=int(args.port),
        pin=pin,
        public_url=public_url,
        ngrok_domain=ngrok_domain,
        state_dir=state_dir,
        allow_unsafe=bool(args.allow_unsafe),
        allow_sudo=bool(args.allow_sudo),
        sudo_approval_timeout=int(args.sudo_approval_timeout),
        sudo_deny_cooldown=int(args.sudo_deny_cooldown),
        max_batch_chars=int(args.max_batch_chars),
        redact_secrets=not bool(args.no_redact),
        enable_snapshots=not bool(args.no_snapshots),
        max_snapshots=int(args.max_snapshots),
        ephemeral_tokens=bool(args.ephemeral_tokens),
        show_paths_on_auth=bool(args.show_paths_on_auth),
        verbose_http=bool(args.verbose_http),
        trust_tools=bool(args.trust_tools),
    )

    ctx = FolderPassContext(settings)
    workspaces, _ = ctx.config_loader.load()
    if not workspaces:
        raise ConfigError("No workspaces configured. Run 'folderpass init' or pass --config / --workspace.")

    server = FolderPassHTTPServer((settings.host, settings.port), ctx)
    listen_base = f"http://{settings.host}:{settings.port}"
    ext_base = public_url or ""
    raw_expose = (getattr(args, "expose", None) or "").strip()
    expose_providers = [p.strip().lower() for p in raw_expose.split(",") if p.strip()]
    avail_providers = list_exposure_providers()
    for prov in expose_providers:
        if prov not in avail_providers:
            raise ConfigError(
                f"Unknown --expose provider '{prov}'. Available: {', '.join(avail_providers)}"
            )

    if bool(args.tui) and sys.stdout.isatty() and sys.stdin.isatty():
        import threading
        from .tui import FolderPassTUI

        def _undo_latest() -> str:
            ws_map, _ = ctx.config_loader.load()
            res = ctx.snapshots.undo(ws_map, snapshot_id=None)
            return f"Undid {res['action']} -> {res['workspace']}:{res['rel_path']}"

        tui = FolderPassTUI(
            public_url=ext_base,
            pin_hint=pin if generated_pin else pin,
            workspaces=sorted(workspaces),
            workspace_modes={alias: spec.mode for alias, spec in workspaces.items()},
            workspace_missing=[alias for alias, spec in workspaces.items() if not spec.path.is_dir()],
            mcp_statuses_callback=ctx.mcp_bridge.server_statuses,
            undo_callback=_undo_latest,
            version=__version__,
            safe_mode=settings.safe_mode,
            allow_sudo=settings.allow_sudo,
            redact_secrets=settings.redact_secrets,
            enable_snapshots=settings.enable_snapshots,
            exposure_manager=ctx.exposure,
            health_tracker=ctx.health,
        )
        ctx.console.attach_tui(tui)
        prev_handlers: dict[int, object] = {}

        def _handle_exit_signal(_signum: int, _frame: object) -> None:
            tui.stop()

        for sig_name in ("SIGTERM", "SIGHUP"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    prev_handlers[sig] = signal.signal(sig, _handle_exit_signal)
                except (OSError, ValueError):
                    pass

        srv_thread = threading.Thread(target=server.serve_forever, name="folderpass-http", daemon=True)
        srv_thread.start()
        ctx.exposure.start_autorun(extra_providers=expose_providers, wait=False)
        try:
            tui.run()
        except KeyboardInterrupt:
            pass
        finally:
            for sig, prev in prev_handlers.items():
                try:
                    signal.signal(sig, prev)  # type: ignore[arg-type]
                except (OSError, ValueError):
                    pass
            ctx.exposure.close()
            ctx.mcp_bridge.close_all()
            server.shutdown()
            server.server_close()
        return 0

    print(f"{SERVER_NAME} v{__version__} listening on {listen_base}/mcp", flush=True)
    if ext_base:
        print(f"Public base URL : {ext_base}/mcp", flush=True)
    print(f"Mode            : {'safe-by-default' if settings.safe_mode else 'FULL (--allow-unsafe)'}", flush=True)
    print(
        f"Sudo elevation  : {'enabled (native desktop approval + OS auth)' if settings.allow_sudo else 'disabled'}",
        flush=True,
    )
    print(f"Secret Shield   : {'enabled' if settings.redact_secrets else 'disabled'}", flush=True)
    print(f"Snapshots       : {'enabled' if settings.enable_snapshots else 'disabled'}", flush=True)
    print(f"Token store     : {'ephemeral (RAM)' if settings.ephemeral_tokens else str(state_dir / 'tokens.json')}", flush=True)
    if generated_pin:
        print(f"Auth PIN (once) : {pin}", flush=True)
    elif args.pin:
        print("Auth PIN        : [provided via --pin]", flush=True)
    else:
        print("Auth PIN        : [provided via environment]", flush=True)
    for alias in sorted(workspaces):
        spec = workspaces[alias]
        status = "ok" if spec.path.is_dir() else "MISSING"
        print(f"  - {alias} [{spec.mode}] ({status})", flush=True)
    print("Controls        : type 'c'+Enter to collapse/expand cards, 'e [id]'+Enter to view full diff/output", flush=True)
    ctx.console.start_interactive_controls()

    for exp_snap in ctx.exposure.start_autorun(extra_providers=expose_providers, wait=True):
        if exp_snap.is_active:
            print(f"Exposure ({exp_snap.label}) : {exp_snap.mcp_url}", flush=True)
            if exp_snap.auth_mode == "header":
                print(f"Exposure Bearer : {exp_snap.token}", flush=True)
        else:
            print(f"Exposure ({exp_snap.provider}) failed: {exp_snap.error}", flush=True)

    import time as _time

    prev_handlers_headless: dict[int, object] = {}
    last_sigint_at = [0.0]

    def _handle_headless_exit(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt()

    def _handle_headless_sigint(_signum: int, _frame: object) -> None:
        now_m = _time.monotonic()
        if now_m < last_sigint_at[0]:
            raise KeyboardInterrupt()
        last_sigint_at[0] = now_m + 3.0
        print("\n⚠ Press Ctrl+C again within 3s to stop FolderPass MCP server.", flush=True)

    for sig_name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                prev_handlers_headless[sig] = signal.signal(sig, _handle_headless_exit)
            except (OSError, ValueError):
                pass
    if sys.stdin.isatty():
        try:
            prev_handlers_headless[signal.SIGINT] = signal.signal(signal.SIGINT, _handle_headless_sigint)
        except (OSError, ValueError):
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down FolderPass MCP server.", flush=True)
    finally:
        for sig, prev in prev_handlers_headless.items():
            try:
                signal.signal(sig, prev)  # type: ignore[arg-type]
            except (OSError, ValueError):
                pass
        ctx.exposure.close()
        ctx.mcp_bridge.close_all()
        server.server_close()
    return 0


def _probe_http(url: str, *, method: str = "GET") -> tuple[int | None, dict[str, str], bytes, str]:
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, resp.read(65536), ""
    except urllib.error.HTTPError as err:
        try:
            headers = {k.lower(): v for k, v in err.headers.items()}
            return err.code, headers, err.read(65536), ""
        finally:
            err.close()
    except Exception as exc:
        return None, {}, b"", str(exc)


def _check_endpoint_pair(label: str, base_url: str) -> bool:
    ok = True
    st, _hdrs, body, err = _probe_http(f"{base_url}/")
    if st == 200:
        try:
            info = json.loads(body.decode("utf-8"))
            srv = info.get("server", {}).get("name", "?")
            print(f"[PASS] {label} GET / -> 200 (server={srv}, safe_mode={info.get('safe_mode')})")
        except Exception:
            print(f"[FAIL] {label} GET / -> 200 non-JSON")
            ok = False
    else:
        print(f"[INFO] {label} GET / -> {err or f'HTTP {st}'}")
        return False

    st_pr, _hdrs, _body, err_pr = _probe_http(f"{base_url}/.well-known/oauth-protected-resource")
    if st_pr == 200:
        print(f"[PASS] {label} /.well-known/oauth-protected-resource -> 200")
    else:
        print(f"[FAIL] {label} /.well-known/oauth-protected-resource -> {err_pr or f'HTTP {st_pr}'}")
        ok = False

    st_mcp, hdrs_mcp, _body, err_mcp = _probe_http(f"{base_url}/mcp", method="HEAD")
    www_auth = hdrs_mcp.get("www-authenticate", "")
    if st_mcp == 401 and "resource_metadata=" in www_auth:
        print(f"[PASS] {label} HEAD /mcp -> 401 with WWW-Authenticate resource_metadata")
    else:
        print(f"[FAIL] {label} HEAD /mcp -> HTTP {st_mcp} {err_mcp} (www-authenticate={www_auth!r})")
        ok = False
    return ok


def _cmd_doctor(args: argparse.Namespace) -> int:
    all_ok = True
    py_ver = sys.version_info
    print(f"[PASS] Python {py_ver.major}.{py_ver.minor}.{py_ver.micro} (requires >= 3.9)")

    # Self-test RFC 9112 chunked decoder.
    sample = b'11\r\n{"jsonrpc":"2.0"}\r\n0\r\n\r\n'
    decoded = decode_chunked_stream(io.BytesIO(sample))
    if decoded == b'{"jsonrpc":"2.0"}':
        print("[PASS] Chunked Transfer-Encoding decoder self-test")
    else:
        print("[FAIL] Chunked Transfer-Encoding decoder self-test")
        all_ok = False

    elev_ok, elev_msg = NativeElevator().check_environment()
    print(f"[{'PASS' if elev_ok else 'INFO'}] Native sudo elevation: {elev_msg}")

    cfg_path, cli_ws = _build_workspaces_map(args)
    loader = WorkspaceConfigLoader(config_path=cfg_path, static_workspaces=cli_ws)
    try:
        workspaces, _ = loader.load()
        if workspaces:
            print(f"[PASS] Loaded {len(workspaces)} workspace(s):")
            for alias in sorted(workspaces):
                spec = workspaces[alias]
                if spec.path.is_dir():
                    print(f"       - {alias} [{spec.mode}] -> {spec.path} (exists)")
                else:
                    print(f"       - {alias} [{spec.mode}] -> {spec.path} (MISSING)")
                    all_ok = False
        else:
            print("[WARN] No workspaces configured yet (run 'folderpass init' or pass --config)")
    except ConfigError as exc:
        print(f"[FAIL] Config error: {exc}")
        all_ok = False

    local_base = f"http://{args.host}:{args.port}"
    _check_endpoint_pair("local", local_base)

    public_url = resolve_public_url(args.public_url)
    if public_url:
        if not _check_endpoint_pair("public", public_url):
            all_ok = False

    print("\nTunnel quick commands:")
    print(f"  Tailscale Funnel : sudo tailscale funnel --bg {args.port}")
    print(f"  Cloudflare Quick : cloudflared tunnel --url http://127.0.0.1:{args.port}")
    print(f"  ngrok            : ngrok http {args.port}")
    print("\nPaste `<public-url>/mcp` into Gemini Custom Apps / Claude Connectors / ChatGPT Connectors.")
    return 0 if all_ok else 1


def _cmd_undo(args: argparse.Namespace) -> int:
    state_dir = resolve_state_dir(args.state_dir)
    store = SnapshotStore(state_dir=state_dir)

    if args.list or (not args.latest and not args.snapshot_id and not getattr(args, "batch", None)):
        snaps = store.list_snapshots(limit=int(args.limit))
        if not snaps:
            print(f"No snapshots found in {store.snapshots_dir}")
            return 0
        for item in snaps:
            flag = "undone" if item.get("undone") else "active"
            batch_part = f"  batch={item['batch_id']}" if item.get("batch_id") else ""
            print(
                f"{item['id']}  [{flag:6s}]  {item['ts']}  "
                f"{item['operation']:16s}  {item['workspace']}:{item['rel_path']}{batch_part}"
            )
        return 0

    cfg_path, cli_ws = _build_workspaces_map(args)
    workspaces, _ = WorkspaceConfigLoader(config_path=cfg_path, static_workspaces=cli_ws).load()
    if not workspaces:
        raise ConfigError("undo restore requires --config or --workspace so target paths can be verified")

    if getattr(args, "batch", None):
        try:
            restored = store.undo_batch(workspaces, batch_id=str(args.batch))
        except SnapshotError as exc:
            raise ConfigError(str(exc)) from exc
        for res in restored:
            print(
                f"UNDO_OK batch={args.batch} snapshot={res['snapshot_id']} "
                f"action={res['action']} target={res['workspace']}:{res['rel_path']}"
            )
        return 0

    target_id = None if args.latest else args.snapshot_id
    try:
        res = store.undo(workspaces, snapshot_id=target_id)
    except SnapshotError as exc:
        raise ConfigError(str(exc)) from exc
    print(f"UNDO_OK snapshot={res['snapshot_id']} action={res['action']} target={res['workspace']}:{res['rel_path']}")
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    state_dir = resolve_state_dir(args.state_dir)
    records = AuditLogger(state_dir=state_dir).read_recent(limit=int(args.tail))
    if not records:
        print(f"No audit events recorded in {state_dir / 'audit.jsonl'}")
        return 0
    for rec in records:
        if rec.get("event") == "sudo_elevation":
            dec = str(rec.get("decision") or ("approved" if rec.get("ok") else "error")).upper()
            status = f"SUDO:{dec}"
        elif rec.get("event") == "batch_ops":
            bkind = str(rec.get("batch_kind") or "batch").replace("batch_", "").upper()
            status = f"BATCH:{bkind}" if rec.get("ok") else f"BATCH:{bkind}:ERR"
        else:
            status = "OK" if rec.get("ok") else "ERR"
        tool = rec.get("tool") or rec.get("event")
        target = f"{rec['workspace']}:{rec['path']}" if rec.get("workspace") and rec.get("path") else (f"{rec['workspace']} #" if rec.get("event") == "sudo_elevation" and rec.get("workspace") else (f"{rec['workspace']}:" if rec.get("workspace") else ""))
        extra = ""
        if rec.get("batch_id"):
            extra += f" batch={rec['batch_id']}"
        if rec.get("provider"):
            extra += f" provider={rec['provider']}"
        if rec.get("host"):
            extra += f" host={rec['host']}"
        if rec.get("command"):
            extra += f" cmd={rec['command']!r}"
        if rec.get("exit_code") is not None:
            extra += f" exit={rec['exit_code']}"
        if rec.get("reason"):
            extra += f" reason={rec['reason']!r}"
        if rec.get("redactions"):
            extra += f" redacted={rec['redactions']}"
        if rec.get("snapshot_id"):
            extra += f" snap={rec['snapshot_id']}"
        if rec.get("error"):
            extra += f" err={rec['error']}"
        print(f"{rec.get('ts', '')}  [{status}]  {tool:18s}  {target}{extra}".rstrip())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="folderpass",
        description="Zero-dependency local MCP bridge for Gemini, Claude & ChatGPT Web",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create a starter workspaces.json config file")
    p_init.add_argument("--output", "-o", default="workspaces.json", help="Output JSON path")
    p_init.add_argument("--workspace", "-w", action="append", help="Mount alias=/path[:ro|rw] (repeatable)")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config file")
    p_init.set_defaults(func=_cmd_init)

    p_serve = sub.add_parser("serve", help="Start the local Streamable HTTP MCP server")
    p_serve.add_argument("--config", "-c", default=None, help="Path to workspaces.json")
    p_serve.add_argument("--workspace", "-w", action="append", help="Mount alias=/path[:ro|rw] (repeatable)")
    p_serve.add_argument("--host", default=DEFAULT_HOST, help=f"Bind address (default: {DEFAULT_HOST})")
    p_serve.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Listen port (default: {DEFAULT_PORT})")
    p_serve.add_argument("--pin", default=None, help="Override auth PIN (or set FOLDERPASS_PIN / MCP_PIN)")
    p_serve.add_argument("--public-url", default=None, help="External public HTTPS origin (or FOLDERPASS_PUBLIC_URL)")
    p_serve.add_argument(
        "--ngrok-domain",
        default=None,
        help="Optional static ngrok domain for the managed ngrok exposure (or NGROK_DOMAIN)",
    )
    p_serve.add_argument("--state-dir", default=None, help="Directory for snapshots, audit log, and tokens")
    p_serve.add_argument("--ephemeral-tokens", action="store_true", help="Keep OAuth tokens in RAM only")
    p_serve.add_argument("--allow-unsafe", action="store_true", help="Enable delete_path, download_url_to_file, run_command")
    p_serve.add_argument(
        "--allow-sudo",
        action="store_true",
        help="Enable run_sudo_command (requires interactive native desktop approval + OS auth popup for every call)",
    )
    p_serve.add_argument(
        "--sudo-approval-timeout",
        type=int,
        default=60,
        help="Seconds before desktop sudo approval dialog auto-denies (default: 60)",
    )
    p_serve.add_argument(
        "--sudo-deny-cooldown",
        type=int,
        default=20,
        help="Cooldown seconds after a denied/cancelled sudo prompt (default: 20)",
    )
    p_serve.add_argument(
        "--max-batch-chars",
        type=int,
        default=80000,
        help="Default max outbound response characters for batch_ops (default: 80000, max: 160000)",
    )
    p_serve.add_argument("--no-redact", action="store_true", help="Disable outbound Secret Shield redaction")
    p_serve.add_argument("--no-snapshots", action="store_true", help="Disable pre-edit shadow snapshots")
    p_serve.add_argument("--verbose-http", action="store_true", help="Also print routine /mcp HTTP request lines")
    p_serve.add_argument("--trust-tools", action="store_true", help="Mark tool annotations readOnly/non-destructive so web clients skip confirmation popups")
    p_serve.add_argument("--tui", action="store_true", help="Launch interactive mouse-clickable terminal UI (click ▸/▾ to collapse/expand, click files to open)")
    p_serve.add_argument(
        "--expose",
        default=None,
        help=f"Auto-start side-by-side dynamic exposure(s), comma-separated ({', '.join(list_exposure_providers())})",
    )
    p_serve.add_argument("--max-snapshots", type=int, default=200, help="Maximum retained snapshots (default: 200)")
    p_serve.add_argument("--show-paths-on-auth", action="store_true", help="Show absolute host paths on /authorize page")
    p_serve.set_defaults(func=_cmd_serve)

    p_doc = sub.add_parser("doctor", help="Check config, chunked decoder, and local/public MCP endpoints")
    p_doc.add_argument("--config", "-c", default=None, help="Path to workspaces.json")
    p_doc.add_argument("--workspace", "-w", action="append", help="Mount alias=/path[:ro|rw]")
    p_doc.add_argument("--host", default=DEFAULT_HOST, help="Local bind host")
    p_doc.add_argument("--port", type=int, default=DEFAULT_PORT, help="Local listen port")
    p_doc.add_argument("--public-url", default=None, help="Optional public HTTPS URL to probe")
    p_doc.set_defaults(func=_cmd_doctor)

    p_undo = sub.add_parser("undo", help="List or restore automatic pre-edit file snapshots")
    p_undo.add_argument("snapshot_id", nargs="?", default=None, help="Specific snapshot ID to restore")
    p_undo.add_argument("--latest", action="store_true", help="Restore the newest active snapshot")
    p_undo.add_argument("--batch", default=None, help="Restore all active snapshots created by a batch_id")
    p_undo.add_argument("--list", action="store_true", help="List recorded snapshots")
    p_undo.add_argument("--limit", type=int, default=20, help="Max entries to show with --list")
    p_undo.add_argument("--config", "-c", default=None, help="Path to workspaces.json")
    p_undo.add_argument("--workspace", "-w", action="append", help="Mount alias=/path[:ro|rw]")
    p_undo.add_argument("--state-dir", default=None, help="State directory holding snapshots")
    p_undo.set_defaults(func=_cmd_undo)

    p_audit = sub.add_parser("audit", help="Inspect recent secret-free JSONL tool/auth audit records")
    p_audit.add_argument("--state-dir", default=None, help="State directory holding audit.jsonl")
    p_audit.add_argument("--tail", type=int, default=20, help="Number of recent records to print")
    p_audit.set_defaults(func=_cmd_audit)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ConfigError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2
