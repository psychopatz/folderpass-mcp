"""Tests verifying `read_media` is currently disabled/hidden from LLMs while keeping core media helpers intact."""

from __future__ import annotations

import base64
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from folderpass.audit import AuditLogger
from folderpass.config import WorkspaceConfigLoader, WorkspaceSpec
from folderpass.media import (
    MediaError,
    _parse_page_spec,
    _parse_timestamp_sec,
    _probe_image_dimensions_native,
    read_media_file,
)
from folderpass.redactor import SecretRedactor
from folderpass.snapshots import SnapshotStore
from folderpass.tools import ToolRegistry


def _make_png(width: int, height: int, rgb: tuple[int, int, int] = (40, 120, 220)) -> bytes:
    """Create a valid solid-color PNG using pure Python stdlib."""
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    row = b"\x00" + bytes(rgb) * width
    raw = row * height
    idat = zlib.compress(raw, level=6)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _make_minimal_pdf() -> bytes:
    """Create a minimal valid 1-page PDF using pure Python stdlib."""
    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 120] /Contents 4 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Length 38 >>\nstream\n0.1 0.5 0.9 rg\n10 10 180 100 re f\nendstream\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


class MediaDisabledAndHelpersTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws_dir = self.root / "ws"
        self.ws_dir.mkdir()
        self.state_dir = self.root / "state"
        self.state_dir.mkdir()

        (self.ws_dir / "small.png").write_bytes(_make_png(64, 48))
        (self.ws_dir / "large.png").write_bytes(_make_png(1400, 900))
        (self.ws_dir / "sample.pdf").write_bytes(_make_minimal_pdf())
        (self.ws_dir / "notes.txt").write_text("plain text", encoding="utf-8")

        self.loader = WorkspaceConfigLoader(
            config_path=None,
            static_workspaces={"ws": WorkspaceSpec(alias="ws", path=self.ws_dir, mode="ro")},
        )
        self.redactor = SecretRedactor(enabled=True)
        self.snapshots = SnapshotStore(self.state_dir / "snapshots", enabled=True)
        self.audit = AuditLogger(self.state_dir)
        self.reg = ToolRegistry(
            config_loader=self.loader,
            redactor=self.redactor,
            snapshots=self.snapshots,
            audit=self.audit,
            allow_unsafe=False,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_read_media_is_hidden_from_llm_and_rejected_when_called(self) -> None:
        tool_names = [t["name"] for t in self.reg.list_tool_schemas()]
        self.assertNotIn("read_media", tool_names)

        # Tool execution rejects `read_media` as unknown
        blocks, summary, is_err = self.reg.execute_content(
            "read_media", {"workspace": "ws", "path": "small.png"}
        )
        self.assertTrue(is_err)
        self.assertIn("Unknown tool: read_media", summary)
        self.assertEqual(blocks[0]["type"], "text")

        # Binary `read_file` error does not mention `read_media`
        rf_text, rf_err = self.reg.execute("read_file", {"workspace": "ws", "path": "small.png"})
        self.assertTrue(rf_err)
        self.assertNotIn("read_media", rf_text)

    def test_dormant_media_module_helpers_remain_healthy(self) -> None:
        self.assertEqual(_probe_image_dimensions_native(_make_png(321, 123)), (321, 123))
        self.assertEqual(_parse_page_spec("1,3-4"), [1, 3, 4])
        self.assertEqual(_parse_timestamp_sec("01:30"), 90.0)

        res = read_media_file(self.ws_dir / "small.png", "ws:small.png")
        self.assertEqual(res.media_kind, "image")
        self.assertEqual(res.content[1]["type"], "image")
        self.assertEqual(
            _probe_image_dimensions_native(base64.b64decode(res.content[1]["data"])),
            (64, 48),
        )

        with self.assertRaises(MediaError):
            read_media_file(self.ws_dir / "notes.txt", "ws:notes.txt")

        if shutil.which("pdftoppm"):
            pdf_res = read_media_file(self.ws_dir / "sample.pdf", "ws:sample.pdf", pages="1")
            self.assertEqual(pdf_res.media_kind, "pdf")
            self.assertEqual(pdf_res.block_count, 1)

        ffmpeg = shutil.which("ffmpeg")
        if ffmpeg:
            vid = self.ws_dir / "tiny.mp4"
            subprocess.run(
                [ffmpeg, "-v", "error", "-y", "-f", "lavfi", "-i", "color=c=blue:s=320x180:d=2", "-pix_fmt", "yuv420p", str(vid)],
                check=True,
                timeout=15,
            )
            v_res = read_media_file(vid, "ws:tiny.mp4", frames=2)
            self.assertEqual(v_res.media_kind, "video")
            self.assertEqual(v_res.block_count, 2)


if __name__ == "__main__":
    unittest.main()
