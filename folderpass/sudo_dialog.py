#!/usr/bin/env python3
"""Native GTK 3 (+ optional GtkSourceView) dark approval dialog for FolderPass MCP.

Reads a JSON payload from stdin so sensitive command text is never exposed in
process command-line arguments (`ps`).

Exit codes:
  0   - User explicitly clicked "Approve & Authenticate"
  10  - User clicked "Deny", pressed Escape, or closed the window
  124 - Approval dialog timed out (auto-denied)
  (Any other non-zero exit code such as 1 indicates a runtime/import error,
   never a user denial.)
"""

from __future__ import annotations

import json
import sys
from typing import Any

import gi

gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
gi.require_version("Pango", "1.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

try:
    gi.require_version("GtkSource", "4")
    from gi.repository import GtkSource  # noqa: E402

    HAS_GTK_SOURCE = True
except (ValueError, ImportError):
    try:
        gi.require_version("GtkSource", "3.0")
        from gi.repository import GtkSource  # noqa: E402

        HAS_GTK_SOURCE = True
    except (ValueError, ImportError):
        GtkSource = None  # type: ignore[assignment]
        HAS_GTK_SOURCE = False


CSS = b"""
window.fp-sudo-window {
    background-color: #161922;
    color: #e6ebf5;
}
.fp-header {
    background-color: #1d212d;
    border-bottom: 1px solid #2b3142;
    padding: 16px 20px;
}
.fp-header-high {
    background-color: #291820;
    border-bottom: 1px solid #592635;
    padding: 16px 20px;
}
.fp-title {
    font-size: 15px;
    font-weight: 700;
    color: #f3f6fc;
}
.fp-subtitle {
    font-size: 11.5px;
    color: #9aa5be;
}
.fp-badge-elevated {
    background-color: #3d2c14;
    color: #f6c177;
    border: 1px solid #6b4c1d;
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 10.5px;
    font-weight: 700;
}
.fp-badge-high {
    background-color: #541d29;
    color: #ff8fa3;
    border: 1px solid #8a2c40;
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 10.5px;
    font-weight: 700;
}
.fp-body {
    padding: 16px 20px 14px 20px;
}
.fp-meta-card {
    background-color: #1c202b;
    border: 1px solid #2b3142;
    border-radius: 8px;
    padding: 12px 14px;
}
.fp-meta-key {
    color: #7f8ca8;
    font-size: 11px;
    font-weight: 700;
}
.fp-meta-val {
    color: #e6ebf5;
    font-size: 12px;
}
.fp-meta-mono {
    color: #a9b8d8;
    font-family: monospace;
    font-size: 11.5px;
}
.fp-ws-pill {
    background-color: #262e42;
    color: #82b1ff;
    border: 1px solid #384463;
    border-radius: 5px;
    padding: 1px 7px;
    font-family: monospace;
    font-size: 11px;
    font-weight: 700;
}
.fp-warn-card {
    background-color: #2e171e;
    border: 1px solid #752a3b;
    border-radius: 8px;
    padding: 10px 14px;
}
.fp-warn-title {
    color: #ff8fa3;
    font-size: 11.5px;
    font-weight: 700;
}
.fp-warn-item {
    color: #ffd0d9;
    font-size: 11.5px;
}
.fp-code-frame {
    background-color: #11141c;
    border: 1px solid #2d3448;
    border-radius: 8px;
}
.fp-code-bar {
    background-color: #1a1f2b;
    border-bottom: 1px solid #282f42;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
    padding: 6px 12px;
}
.fp-code-label {
    color: #93a3c2;
    font-size: 10.5px;
    font-weight: 700;
}
.fp-code-meta {
    color: #6c7a96;
    font-size: 10.5px;
}
button.fp-copy-btn {
    background-image: none;
    background-color: #252c3d;
    color: #cbd5eb;
    border: 1px solid #364059;
    border-radius: 5px;
    padding: 2px 9px;
    font-size: 10.5px;
    min-height: 22px;
}
button.fp-copy-btn:hover {
    background-color: #303950;
    color: #ffffff;
}
.fp-code-view {
    font-family: "JetBrains Mono", "Fira Code", "Ubuntu Mono", monospace;
    font-size: 12px;
}
.fp-code-view text {
    background-color: #11141c;
    color: #e6ebf5;
}
.fp-note {
    color: #7b87a1;
    font-size: 11px;
}
.fp-footer {
    background-color: #1a1e29;
    border-top: 1px solid #2b3142;
    padding: 12px 20px;
}
.fp-timer {
    color: #8f9bb5;
    font-size: 11.5px;
    font-family: monospace;
}
.fp-timer-urgent {
    color: #f6c177;
    font-weight: 700;
}
button.fp-btn-deny {
    background-image: none;
    background-color: #272d3d;
    color: #e6ebf5;
    border: 1px solid #414b66;
    border-radius: 6px;
    padding: 8px 18px;
    font-weight: 600;
}
button.fp-btn-deny:hover {
    background-color: #323a4f;
}
button.fp-btn-deny:focus {
    border-color: #82b1ff;
}
button.fp-btn-approve {
    background-image: none;
    background-color: #1f7a55;
    color: #ffffff;
    border: 1px solid #2ea373;
    border-radius: 6px;
    padding: 8px 18px;
    font-weight: 700;
}
button.fp-btn-approve:hover {
    background-color: #259165;
}
button.fp-btn-approve-high {
    background-image: none;
    background-color: #a8283b;
    color: #ffffff;
    border: 1px solid #d43d54;
    border-radius: 6px;
    padding: 8px 18px;
    font-weight: 700;
}
button.fp-btn-approve-high:hover {
    background-color: #c23046;
}
"""


class SudoApprovalWindow(Gtk.Window):
    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__(title="FolderPass MCP — Admin Privilege Request")
        self.decision_code = 10  # Fail-closed default: Denied

        workspace = str(payload.get("workspace") or "")
        cwd = str(payload.get("cwd") or "")
        reason = str(payload.get("reason") or "")
        command = str(payload.get("command") or "")
        warnings = [str(w) for w in (payload.get("warnings") or []) if str(w).strip()]
        self._remaining = max(10, int(payload.get("timeout_sec") or 60))
        self._command = command
        high_risk = bool(warnings)

        # Prefer dark GTK theme
        settings = Gtk.Settings.get_default()
        if settings is not None:
            settings.set_property("gtk-application-prefer-dark-theme", True)

        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        screen = Gdk.Screen.get_default()
        if screen is not None:
            Gtk.StyleContext.add_provider_for_screen(
                screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )

        self.get_style_context().add_class("fp-sudo-window")
        self.set_default_size(680, 440 if high_risk else 380)
        self.set_position(Gtk.WindowPosition.CENTER)
        self.set_keep_above(True)
        self.set_urgency_hint(True)
        self.set_resizable(True)
        self.set_icon_name("dialog-password")

        self.connect("delete-event", self._on_deny)
        self.connect("key-press-event", self._on_key_press)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.add(root)

        # ── Header Banner ─────────────────────────────────────────────────
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        header.get_style_context().add_class("fp-header-high" if high_risk else "fp-header")

        icon_name = "dialog-warning" if high_risk else "dialog-password"
        icon = Gtk.Image.new_from_icon_name(icon_name, Gtk.IconSize.DIALOG)
        header.pack_start(icon, False, False, 0)

        title_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        title_lbl = Gtk.Label(label="Administrator Privilege Request")
        title_lbl.set_xalign(0.0)
        title_lbl.get_style_context().add_class("fp-title")

        sub_lbl = Gtk.Label(label="FolderPass MCP is requesting root (uid 0) execution via OS authentication")
        sub_lbl.set_xalign(0.0)
        sub_lbl.get_style_context().add_class("fp-subtitle")

        title_box.pack_start(title_lbl, False, False, 0)
        title_box.pack_start(sub_lbl, False, False, 0)
        header.pack_start(title_box, True, True, 0)

        badge_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        badge_box.set_valign(Gtk.Align.CENTER)
        badge = Gtk.Label(label="HIGH RISK" if high_risk else "ELEVATED")
        badge.get_style_context().add_class("fp-badge-high" if high_risk else "fp-badge-elevated")
        badge_box.pack_start(badge, False, False, 0)
        header.pack_end(badge_box, False, False, 0)

        root.pack_start(header, False, False, 0)

        # ── Body ──────────────────────────────────────────────────────────
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        body.get_style_context().add_class("fp-body")
        root.pack_start(body, True, True, 0)

        # Metadata summary card
        meta_card = Gtk.Grid(column_spacing=14, row_spacing=7)
        meta_card.get_style_context().add_class("fp-meta-card")

        def _add_meta_row(row_idx: int, label_text: str, widget: Gtk.Widget) -> None:
            k = Gtk.Label(label=label_text)
            k.set_xalign(0.0)
            k.set_yalign(0.0)
            k.get_style_context().add_class("fp-meta-key")
            meta_card.attach(k, 0, row_idx, 1, 1)
            meta_card.attach(widget, 1, row_idx, 1, 1)

        ws_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        ws_pill = Gtk.Label(label=workspace or "(unknown)")
        ws_pill.get_style_context().add_class("fp-ws-pill")
        cwd_lbl = Gtk.Label(label=cwd)
        cwd_lbl.set_xalign(0.0)
        cwd_lbl.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        cwd_lbl.set_selectable(True)
        cwd_lbl.get_style_context().add_class("fp-meta-mono")
        ws_row.pack_start(ws_pill, False, False, 0)
        ws_row.pack_start(cwd_lbl, True, True, 0)
        _add_meta_row(0, "WORKSPACE", ws_row)

        reason_lbl = Gtk.Label(label=reason)
        reason_lbl.set_xalign(0.0)
        reason_lbl.set_line_wrap(True)
        reason_lbl.set_max_width_chars(68)
        reason_lbl.set_selectable(True)
        reason_lbl.set_hexpand(True)
        reason_lbl.get_style_context().add_class("fp-meta-val")
        _add_meta_row(1, "REASON", reason_lbl)

        body.pack_start(meta_card, False, False, 0)

        # High-risk warnings banner (optional)
        if warnings:
            warn_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            warn_box.get_style_context().add_class("fp-warn-card")
            w_hdr = Gtk.Label(label="⚠  High-Risk Patterns Detected")
            w_hdr.set_xalign(0.0)
            w_hdr.get_style_context().add_class("fp-warn-title")
            warn_box.pack_start(w_hdr, False, False, 0)
            for item in warnings:
                w_lbl = Gtk.Label(label=f"•  {item}")
                w_lbl.set_xalign(0.0)
                w_lbl.set_line_wrap(True)
                w_lbl.get_style_context().add_class("fp-warn-item")
                warn_box.pack_start(w_lbl, False, False, 0)
            body.pack_start(warn_box, False, False, 0)

        # Script viewer card
        code_frame = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        code_frame.get_style_context().add_class("fp-code-frame")

        code_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        code_bar.get_style_context().add_class("fp-code-bar")
        code_lbl = Gtk.Label(label="SCRIPT TO RUN AS ROOT")
        code_lbl.get_style_context().add_class("fp-code-label")
        line_count = max(1, len(command.splitlines()))
        unit = "line" if line_count == 1 else "lines"
        meta_lbl = Gtk.Label(label=f"bash  •  {line_count} {unit}")
        meta_lbl.get_style_context().add_class("fp-code-meta")

        self._copy_btn = Gtk.Button(label="Copy")
        self._copy_btn.set_can_focus(False)
        self._copy_btn.get_style_context().add_class("fp-copy-btn")
        self._copy_btn.connect("clicked", self._on_copy)

        code_bar.pack_start(code_lbl, False, False, 0)
        code_bar.pack_start(meta_lbl, False, False, 6)
        code_bar.pack_end(self._copy_btn, False, False, 0)
        code_frame.pack_start(code_bar, False, False, 0)

        scrolled = Gtk.ScrolledWindow()
        scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        desired_h = min(280, max(78, 24 + line_count * 21))
        scrolled.set_min_content_height(desired_h)
        scrolled.set_vexpand(True)

        if HAS_GTK_SOURCE and GtkSource is not None:
            buf = GtkSource.Buffer()
            lang_mgr = GtkSource.LanguageManager.get_default()
            sh_lang = lang_mgr.get_language("sh")
            if sh_lang is not None:
                buf.set_language(sh_lang)
                buf.set_highlight_syntax(True)
            scheme_mgr = GtkSource.StyleSchemeManager.get_default()
            for scheme_id in ("oblivion", "cobalt", "solarized-dark", "kate"):
                scheme = scheme_mgr.get_scheme(scheme_id)
                if scheme is not None:
                    buf.set_style_scheme(scheme)
                    break
            buf.set_text(command)
            view = GtkSource.View.new_with_buffer(buf)
            view.set_show_line_numbers(True)
            view.set_highlight_current_line(False)
        else:
            buf = Gtk.TextBuffer()
            buf.set_text(command)
            view = Gtk.TextView.new_with_buffer(buf)

        view.set_editable(False)
        view.set_cursor_visible(False)
        view.set_monospace(True)
        view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        view.set_left_margin(10)
        view.set_right_margin(10)
        view.set_top_margin(8)
        view.set_bottom_margin(8)
        view.get_style_context().add_class("fp-code-view")

        scrolled.add(view)
        code_frame.pack_start(scrolled, True, True, 0)
        body.pack_start(code_frame, True, True, 0)

        note = Gtk.Label(
            label="Note: FolderPass pre-edit file snapshots do not cover arbitrary root shell changes."
        )
        note.set_xalign(0.0)
        note.get_style_context().add_class("fp-note")
        body.pack_start(note, False, False, 0)

        # ── Footer Action Bar ─────────────────────────────────────────────
        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        footer.get_style_context().add_class("fp-footer")

        self._timer_lbl = Gtk.Label(label=f"Auto-denies in {self._remaining}s")
        self._timer_lbl.get_style_context().add_class("fp-timer")
        footer.pack_start(self._timer_lbl, False, False, 0)

        approve_btn = Gtk.Button(label="Approve & Authenticate →")
        approve_btn.get_style_context().add_class(
            "fp-btn-approve-high" if high_risk else "fp-btn-approve"
        )
        approve_btn.connect("clicked", self._on_approve)

        deny_btn = Gtk.Button(label="Deny (Esc)")
        deny_btn.get_style_context().add_class("fp-btn-deny")
        deny_btn.connect("clicked", self._on_deny)

        footer.pack_end(approve_btn, False, False, 0)
        footer.pack_end(deny_btn, False, False, 0)
        root.pack_end(footer, False, False, 0)

        self.show_all()
        # Keep Deny focused by default so accidental Enter/Space never approves.
        deny_btn.grab_focus()
        GLib.timeout_add_seconds(1, self._on_tick)

    def _on_copy(self, _btn: Gtk.Button) -> None:
        clip = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        clip.set_text(self._command, -1)
        self._copy_btn.set_label("Copied ✓")
        GLib.timeout_add(1400, self._reset_copy_label)

    def _reset_copy_label(self) -> bool:
        self._copy_btn.set_label("Copy")
        return False

    def _on_tick(self) -> bool:
        self._remaining -= 1
        if self._remaining <= 0:
            self.decision_code = 124
            Gtk.main_quit()
            return False
        self._timer_lbl.set_label(f"Auto-denies in {self._remaining}s")
        if self._remaining <= 10:
            self._timer_lbl.get_style_context().add_class("fp-timer-urgent")
        return True

    def _on_key_press(self, _widget: Gtk.Widget, event: Gdk.EventKey) -> bool:
        if event.keyval == Gdk.KEY_Escape:
            self._on_deny()
            return True
        return False

    def _on_approve(self, *_args: Any) -> None:
        self.decision_code = 0
        Gtk.main_quit()

    def _on_deny(self, *_args: Any) -> bool:
        self.decision_code = 10
        Gtk.main_quit()
        return False


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return 2
    if not isinstance(payload, dict):
        return 2

    win = SudoApprovalWindow(payload)
    Gtk.main()
    return int(win.decision_code)


if __name__ == "__main__":
    raise SystemExit(main())
