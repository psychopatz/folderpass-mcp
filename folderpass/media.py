"""Zero-Python-dependency multimodal media reader for FolderPass MCP.

Reads local images, PDFs, videos, and audio files inside sandboxed workspaces and
emits standard MCP `content` blocks (`text`, `image`, `audio`) while keeping
payloads compact and safe for remote HTTP/ngrok MCP transports.

Uses Python stdlib for fast native image dimension inspection and optional host
CLI tools (`convert`, `ffmpeg`, `ffprobe`, `pdftoppm`, `pdfinfo`) when resizing,
rasterizing PDF pages, extracting video keyframes, or transcoding audio.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import mimetypes
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from typing import Any, Sequence

IMAGE_EXTS: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".bmp": "image/bmp",
    ".tif": "image/tiff",
    ".tiff": "image/tiff",
    ".avif": "image/avif",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}

WEB_SAFE_IMAGE_MIMES = frozenset({"image/png", "image/jpeg", "image/webp", "image/gif"})

PDF_EXTS = frozenset({".pdf"})

VIDEO_EXTS = frozenset({".mp4", ".mkv", ".webm", ".mov", ".avi", ".m4v", ".flv", ".wmv"})

AUDIO_EXTS: dict[str, str] = {
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".ogg": "audio/ogg",
    ".oga": "audio/ogg",
    ".m4a": "audio/mp4",
    ".mp4a": "audio/mp4",
    ".flac": "audio/flac",
    ".opus": "audio/opus",
    ".aac": "audio/aac",
    ".weba": "audio/webm",
}

MAX_IMAGE_SOURCE_BYTES = 50 * 1024 * 1024
MAX_PDF_SOURCE_BYTES = 50 * 1024 * 1024
MAX_AUDIO_SOURCE_BYTES = 50 * 1024 * 1024
MAX_VIDEO_SOURCE_BYTES = 500 * 1024 * 1024

DEFAULT_MAX_IMAGE_DIM = 1600
DEFAULT_MAX_MULTI_DIM = 1280
MIN_DIMENSION = 256
HARD_MAX_DIMENSION = 3840

DEFAULT_MAX_PAYLOAD_BYTES = 2_500_000
MIN_PAYLOAD_BYTES = 100_000
HARD_MAX_PAYLOAD_BYTES = 4_500_000

DEFAULT_VIDEO_FRAMES = 4
HARD_MAX_FRAMES = 8
DEFAULT_PDF_DPI = 130
MIN_PDF_DPI = 72
HARD_MAX_PDF_DPI = 220


class MediaError(Exception):
    """Raised when a media file is unsupported, unreadable, or exceeds limits."""


@dataclass(frozen=True)
class MediaResult:
    """Multimodal tool response ready for MCP JSON-RPC `result.content`."""

    content: list[dict[str, Any]]
    summary_text: str
    media_kind: str  # "image" | "pdf" | "video" | "audio"
    block_count: int
    payload_bytes: int


def detect_media_kind(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in IMAGE_EXTS:
        return "image"
    if ext in PDF_EXTS:
        return "pdf"
    if ext in VIDEO_EXTS:
        return "video"
    if ext in AUDIO_EXTS:
        return "audio"
    guessed, _ = mimetypes.guess_type(path.name)
    if guessed:
        if guessed.startswith("image/"):
            return "image"
        if guessed == "application/pdf":
            return "pdf"
        if guessed.startswith("video/"):
            return "video"
        if guessed.startswith("audio/"):
            return "audio"
    raise MediaError(
        f"Unsupported media file '{path.name}'. Supported: images "
        "(png/jpg/webp/gif/bmp/tiff/avif/svg), pdf, video (mp4/mkv/webm/mov/avi), "
        "and audio (mp3/wav/ogg/m4a/flac/opus/aac)."
    )


def _probe_image_dimensions_native(raw: bytes) -> tuple[int, int] | None:
    """Fast zero-dependency header parser for PNG, GIF, JPEG, WEBP, and BMP."""
    n = len(raw)
    # PNG
    if n >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR":
        w, h = struct.unpack(">II", raw[16:24])
        if w > 0 and h > 0:
            return w, h
    # GIF
    if n >= 10 and raw[:6] in (b"GIF87a", b"GIF89a"):
        w, h = struct.unpack("<HH", raw[6:10])
        if w > 0 and h > 0:
            return w, h
    # BMP
    if n >= 26 and raw[:2] == b"BM":
        w, h = struct.unpack("<ii", raw[18:26])
        if w > 0 and h != 0:
            return w, abs(h)
    # WEBP
    if n >= 30 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        chunk = raw[12:16]
        if chunk == b"VP8X" and n >= 30:
            w = 1 + int.from_bytes(raw[24:27], "little")
            h = 1 + int.from_bytes(raw[27:30], "little")
            return w, h
        if chunk == b"VP8 " and n >= 30 and raw[23:26] == b"\x9d\x01\x2a":
            w, h = struct.unpack("<HH", raw[26:30])
            return w & 0x3FFF, h & 0x3FFF
        if chunk == b"VP8L" and n >= 25 and raw[20] == 0x2F:
            bits = struct.unpack("<I", raw[21:25])[0]
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            return w, h
    # JPEG
    if n >= 4 and raw[:2] == b"\xff\xd8":
        i = 2
        while i + 3 < n:
            if raw[i] != 0xFF:
                i += 1
                continue
            while i < n and raw[i] == 0xFF:
                i += 1
            if i >= n:
                break
            marker = raw[i]
            i += 1
            if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                continue
            if i + 2 > n:
                break
            seg_len = struct.unpack(">H", raw[i : i + 2])[0]
            if seg_len < 2 or i + seg_len > n:
                break
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                if i + 7 <= n:
                    h, w = struct.unpack(">HH", raw[i + 3 : i + 7])
                    if w > 0 and h > 0:
                        return w, h
                break
            i += seg_len
    return None


def _run_tool(cmd: Sequence[str], *, timeout_sec: float = 25.0) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            list(cmd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise MediaError(f"Media helper timed out after {int(timeout_sec)}s: {cmd[0]}") from exc
    except OSError as exc:
        raise MediaError(f"Failed to execute media helper '{cmd[0]}': {exc}") from exc


def _ffprobe_json(path: Path) -> dict[str, Any]:
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return {}
    proc = _run_tool(
        [
            ffprobe,
            "-v",
            "error",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
            str(path),
        ],
        timeout_sec=15.0,
    )
    if proc.returncode != 0 or not proc.stdout:
        return {}
    try:
        data = json.loads(proc.stdout.decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _format_bytes(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MiB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes} B"


def _format_duration(seconds: float | None) -> str:
    if seconds is None or seconds < 0:
        return "unknown"
    total = int(round(seconds))
    mins, secs = divmod(total, 60)
    hrs, mins = divmod(mins, 60)
    if hrs > 0:
        return f"{hrs:d}:{mins:02d}:{secs:02d}"
    return f"{mins:d}:{secs:02d}"


def _parse_page_spec(spec: str | None, *, max_pages: int = HARD_MAX_FRAMES) -> list[int]:
    """Parse 1-based page selection like '1-3' or '1,4-5' into sorted unique page ints."""
    raw = str(spec or "").strip()
    if not raw:
        return [1, 2, 3][:max_pages]
    pages: list[int] = []
    seen: set[int] = set()
    for part in raw.split(","):
        tok = part.strip()
        if not tok:
            continue
        if "-" in tok:
            pieces = tok.split("-", 1)
            try:
                lo = int(pieces[0].strip())
                hi = int(pieces[1].strip())
            except ValueError as exc:
                raise MediaError(f"Invalid page range '{tok}' in pages='{raw}'") from exc
            if lo < 1 or hi < lo:
                raise MediaError(f"Invalid page range '{tok}' (pages are 1-based)")
            for p in range(lo, hi + 1):
                if p not in seen:
                    seen.add(p)
                    pages.append(p)
                if len(pages) >= max_pages:
                    return pages
        else:
            try:
                p = int(tok)
            except ValueError as exc:
                raise MediaError(f"Invalid page number '{tok}' in pages='{raw}'") from exc
            if p < 1:
                raise MediaError(f"Page number must be >= 1 (got {p})")
            if p not in seen:
                seen.add(p)
                pages.append(p)
            if len(pages) >= max_pages:
                return pages
    if not pages:
        raise MediaError(f"No valid pages parsed from pages='{raw}'")
    return pages


def _parse_timestamp_sec(val: Any) -> float:
    if isinstance(val, (int, float)):
        sec = float(val)
        if sec < 0:
            raise MediaError(f"Timestamp must be >= 0 (got {val})")
        return sec
    s = str(val or "").strip()
    if not s:
        raise MediaError("Empty timestamp value")
    if ":" in s:
        parts = s.split(":")
        if len(parts) not in (2, 3):
            raise MediaError(f"Invalid timestamp '{s}' (use seconds or MM:SS / HH:MM:SS)")
        try:
            nums = [float(p) for p in parts]
        except ValueError as exc:
            raise MediaError(f"Invalid timestamp '{s}'") from exc
        if len(nums) == 2:
            sec = nums[0] * 60.0 + nums[1]
        else:
            sec = nums[0] * 3600.0 + nums[1] * 60.0 + nums[2]
        if sec < 0:
            raise MediaError(f"Timestamp must be >= 0 (got '{s}')")
        return sec
    try:
        sec = float(s)
    except ValueError as exc:
        raise MediaError(f"Invalid timestamp '{s}'") from exc
    if sec < 0:
        raise MediaError(f"Timestamp must be >= 0 (got '{s}')")
    return sec


def _transcode_image(
    src_path: Path,
    *,
    max_dim: int,
    max_bytes: int,
    prefer_png: bool,
) -> tuple[bytes, str, tuple[int, int] | None]:
    """Resize/re-encode an image via ImageMagick `convert` or `ffmpeg` to fit bounds."""
    convert = shutil.which("convert") or shutil.which("magick")
    ffmpeg = shutil.which("ffmpeg")
    if not convert and not ffmpeg:
        raise MediaError(
            "Image needs resizing or format conversion, but neither `convert` (ImageMagick) nor `ffmpeg` is installed."
        )

    with tempfile.TemporaryDirectory(prefix="folderpass-media-") as tmpdir:
        tmp = Path(tmpdir)
        attempts: list[tuple[str, str, int | None]] = []
        if prefer_png:
            attempts.append(("png", "image/png", None))
        attempts.extend(
            [
                ("jpg", "image/jpeg", 85),
                ("jpg", "image/jpeg", 70),
                ("jpg", "image/jpeg", 55),
            ]
        )

        last_data: bytes | None = None
        last_mime = "image/jpeg"
        for idx, (ext, mime, quality) in enumerate(attempts):
            out_path = tmp / f"out_{idx}.{ext}"
            ok = False
            if convert:
                # Use `[0]` so multi-frame GIF/TIFF/ICO files render cleanly to a single frame.
                src_spec = f"{src_path}[0]"
                cmd = [convert, src_spec, "-auto-orient", "-resize", f"{max_dim}x{max_dim}>", "-strip"]
                if ext == "jpg":
                    cmd.extend(["-background", "white", "-flatten", "-quality", str(quality or 85)])
                cmd.append(str(out_path))
                proc = _run_tool(cmd, timeout_sec=20.0)
                ok = proc.returncode == 0 and out_path.is_file() and out_path.stat().st_size > 0
            if not ok and ffmpeg:
                vf = f"scale='min({max_dim},iw)':'min({max_dim},ih)':force_original_aspect_ratio=decrease"
                cmd = [ffmpeg, "-v", "error", "-y", "-i", str(src_path), "-frames:v", "1", "-vf", vf]
                if ext == "jpg":
                    qscale = 3 if (quality or 85) >= 80 else (6 if (quality or 85) >= 65 else 10)
                    cmd.extend(["-q:v", str(qscale)])
                cmd.append(str(out_path))
                proc = _run_tool(cmd, timeout_sec=20.0)
                ok = proc.returncode == 0 and out_path.is_file() and out_path.stat().st_size > 0

            if ok:
                data = out_path.read_bytes()
                last_data = data
                last_mime = mime
                if len(data) <= max_bytes:
                    return data, mime, _probe_image_dimensions_native(data)

        if last_data is not None and len(last_data) <= HARD_MAX_PAYLOAD_BYTES:
            return last_data, last_mime, _probe_image_dimensions_native(last_data)
        raise MediaError(
            f"Unable to encode '{src_path.name}' within {_format_bytes(max_bytes)} payload limit "
            f"(try lowering max_dimension)."
        )


def _read_image(
    target: Path,
    rel_label: str,
    *,
    max_dim: int,
    max_bytes: int,
) -> MediaResult:
    src_size = target.stat().st_size
    if src_size == 0:
        raise MediaError(f"Image file is empty: '{rel_label}'")
    if src_size > MAX_IMAGE_SOURCE_BYTES:
        raise MediaError(
            f"Image '{rel_label}' is {_format_bytes(src_size)} (limit {_format_bytes(MAX_IMAGE_SOURCE_BYTES)})"
        )

    ext = target.suffix.lower()
    src_mime = IMAGE_EXTS.get(ext) or (mimetypes.guess_type(target.name)[0] or "image/png")
    raw = target.read_bytes()
    orig_dims = _probe_image_dimensions_native(raw)
    if orig_dims is None:
        probe = _ffprobe_json(target)
        for st in probe.get("streams") or []:
            if isinstance(st, dict) and st.get("width") and st.get("height"):
                orig_dims = (int(st["width"]), int(st["height"]))
                break

    needs_transform = src_mime not in WEB_SAFE_IMAGE_MIMES or src_size > max_bytes
    if orig_dims is not None and (orig_dims[0] > max_dim or orig_dims[1] > max_dim):
        needs_transform = True

    resized = False
    if needs_transform:
        prefer_png = src_mime in ("image/png", "image/svg+xml", "image/bmp", "image/x-icon", "image/gif")
        try:
            out_bytes, out_mime, out_dims = _transcode_image(
                target, max_dim=max_dim, max_bytes=max_bytes, prefer_png=prefer_png
            )
            resized = True
        except MediaError:
            # Graceful fallback when image is already web-safe and fits within max_bytes.
            if src_mime in WEB_SAFE_IMAGE_MIMES and src_size <= max_bytes:
                out_bytes, out_mime, out_dims = raw, src_mime, orig_dims
            else:
                raise
    else:
        out_bytes, out_mime, out_dims = raw, src_mime, orig_dims

    b64 = base64.b64encode(out_bytes).decode("ascii")
    dim_str = f"{out_dims[0]}x{out_dims[1]}" if out_dims else "unknown"
    orig_dim_str = f"{orig_dims[0]}x{orig_dims[1]}" if orig_dims else "unknown"
    meta_lines = [
        f"Media: image | {rel_label}",
        f"Format: {out_mime} | Dimensions: {dim_str} | Payload: {_format_bytes(len(out_bytes))}",
    ]
    if resized:
        meta_lines.append(
            f"Original: {src_mime} {orig_dim_str} ({_format_bytes(src_size)}) -> scaled/re-encoded to fit <= {max_dim}px"
        )
    summary = "\n".join(meta_lines)
    content = [
        {"type": "text", "text": summary},
        {"type": "image", "data": b64, "mimeType": out_mime},
    ]
    return MediaResult(
        content=content,
        summary_text=summary,
        media_kind="image",
        block_count=1,
        payload_bytes=len(out_bytes),
    )


def _pdf_page_count(target: Path) -> int | None:
    pdfinfo = shutil.which("pdfinfo")
    if not pdfinfo:
        return None
    proc = _run_tool([pdfinfo, str(target)], timeout_sec=10.0)
    if proc.returncode != 0:
        return None
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        if line.lower().startswith("pages:"):
            try:
                return int(line.split(":", 1)[1].strip())
            except ValueError:
                return None
    return None


def _read_pdf(
    target: Path,
    rel_label: str,
    *,
    pages_spec: str | None,
    max_dim: int,
    max_bytes: int,
    dpi: int,
) -> MediaResult:
    src_size = target.stat().st_size
    if src_size == 0:
        raise MediaError(f"PDF file is empty: '{rel_label}'")
    if src_size > MAX_PDF_SOURCE_BYTES:
        raise MediaError(
            f"PDF '{rel_label}' is {_format_bytes(src_size)} (limit {_format_bytes(MAX_PDF_SOURCE_BYTES)})"
        )
    pdftoppm = shutil.which("pdftoppm")
    if not pdftoppm:
        raise MediaError("PDF rendering requires `pdftoppm` (poppler-utils), which is not installed.")

    total_pages = _pdf_page_count(target)
    req_pages = _parse_page_spec(pages_spec, max_pages=HARD_MAX_FRAMES)
    if total_pages is not None:
        req_pages = [p for p in req_pages if p <= total_pages]
        if not req_pages:
            raise MediaError(f"Requested pages '{pages_spec}' out of range (PDF has {total_pages} page(s))")

    per_page_budget = max(120_000, max_bytes // max(1, len(req_pages)))
    image_blocks: list[dict[str, Any]] = []
    page_notes: list[str] = []
    total_payload = 0

    with tempfile.TemporaryDirectory(prefix="folderpass-pdf-") as tmpdir:
        tmp = Path(tmpdir)
        for pno in req_pages:
            prefix = tmp / f"page_{pno}"
            proc = _run_tool(
                [
                    pdftoppm,
                    "-png",
                    "-r",
                    str(dpi),
                    "-f",
                    str(pno),
                    "-l",
                    str(pno),
                    str(target),
                    str(prefix),
                ],
                timeout_sec=25.0,
            )
            if proc.returncode != 0:
                err = proc.stderr.decode("utf-8", errors="replace").strip()
                raise MediaError(f"pdftoppm failed on page {pno}: {err or 'unknown error'}")
            rendered = sorted(tmp.glob(f"page_{pno}*.png"))
            if not rendered:
                continue
            png_path = rendered[0]
            raw = png_path.read_bytes()
            dims = _probe_image_dimensions_native(raw)
            mime = "image/png"
            if (
                len(raw) > per_page_budget
                or (dims is not None and (dims[0] > max_dim or dims[1] > max_dim))
            ):
                try:
                    raw, mime, dims = _transcode_image(
                        png_path, max_dim=max_dim, max_bytes=per_page_budget, prefer_png=False
                    )
                except MediaError:
                    pass
            if total_payload + len(raw) > HARD_MAX_PAYLOAD_BYTES and image_blocks:
                page_notes.append(f"stopped before page {pno} (payload budget reached)")
                break
            total_payload += len(raw)
            d_str = f"{dims[0]}x{dims[1]}" if dims else "unknown"
            page_notes.append(f"p.{pno} ({d_str}, {_format_bytes(len(raw))})")
            image_blocks.append(
                {
                    "type": "image",
                    "data": base64.b64encode(raw).decode("ascii"),
                    "mimeType": mime,
                }
            )

    if not image_blocks:
        raise MediaError(f"No pages could be rendered from PDF '{rel_label}'")

    tot_str = f" of {total_pages}" if total_pages is not None else ""
    summary = "\n".join(
        [
            f"Media: pdf | {rel_label} ({_format_bytes(src_size)})",
            f"Rendered {len(image_blocks)} page(s){tot_str} at {dpi} DPI | Payload: {_format_bytes(total_payload)}",
            "Pages: " + ", ".join(page_notes),
        ]
    )
    return MediaResult(
        content=[{"type": "text", "text": summary}, *image_blocks],
        summary_text=summary,
        media_kind="pdf",
        block_count=len(image_blocks),
        payload_bytes=total_payload,
    )


def _read_video(
    target: Path,
    rel_label: str,
    *,
    frames: int,
    timestamps: Sequence[Any] | None,
    max_dim: int,
    max_bytes: int,
) -> MediaResult:
    src_size = target.stat().st_size
    if src_size == 0:
        raise MediaError(f"Video file is empty: '{rel_label}'")
    if src_size > MAX_VIDEO_SOURCE_BYTES:
        raise MediaError(
            f"Video '{rel_label}' is {_format_bytes(src_size)} (limit {_format_bytes(MAX_VIDEO_SOURCE_BYTES)})"
        )
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise MediaError("Video keyframe extraction requires `ffmpeg`, which is not installed.")

    probe = _ffprobe_json(target)
    fmt = probe.get("format") if isinstance(probe.get("format"), dict) else {}
    duration: float | None = None
    if fmt.get("duration") is not None:
        try:
            duration = float(fmt["duration"])
        except (TypeError, ValueError):
            duration = None

    v_stream = next(
        (s for s in (probe.get("streams") or []) if isinstance(s, dict) and s.get("codec_type") == "video"),
        {},
    )
    a_stream = next(
        (s for s in (probe.get("streams") or []) if isinstance(s, dict) and s.get("codec_type") == "audio"),
        None,
    )
    v_w = v_stream.get("width")
    v_h = v_stream.get("height")
    v_codec = str(v_stream.get("codec_name") or "unknown")

    if timestamps:
        pts = [_parse_timestamp_sec(t) for t in list(timestamps)[:HARD_MAX_FRAMES]]
    else:
        n_frames = max(1, min(int(frames), HARD_MAX_FRAMES))
        if duration is None or duration <= 0.5:
            pts = [0.0]
        elif n_frames == 1:
            pts = [round(duration * 0.25, 2)]
        else:
            start = duration * 0.05
            end = duration * 0.95
            step = (end - start) / (n_frames - 1)
            pts = [round(start + i * step, 2) for i in range(n_frames)]

    per_frame_budget = max(100_000, max_bytes // max(1, len(pts)))
    image_blocks: list[dict[str, Any]] = []
    frame_notes: list[str] = []
    total_payload = 0

    with tempfile.TemporaryDirectory(prefix="folderpass-video-") as tmpdir:
        tmp = Path(tmpdir)
        vf = f"scale='min({max_dim},iw)':'min({max_dim},ih)':force_original_aspect_ratio=decrease"
        for idx, sec in enumerate(pts):
            out_jpg = tmp / f"frame_{idx}.jpg"
            proc = _run_tool(
                [
                    ffmpeg,
                    "-v",
                    "error",
                    "-y",
                    "-ss",
                    f"{sec:.3f}",
                    "-i",
                    str(target),
                    "-frames:v",
                    "1",
                    "-vf",
                    vf,
                    "-q:v",
                    "4",
                    str(out_jpg),
                ],
                timeout_sec=20.0,
            )
            if proc.returncode != 0 or not out_jpg.is_file() or out_jpg.stat().st_size == 0:
                continue
            raw = out_jpg.read_bytes()
            if len(raw) > per_frame_budget:
                try:
                    raw, _mime, _dims = _transcode_image(
                        out_jpg, max_dim=max_dim, max_bytes=per_frame_budget, prefer_png=False
                    )
                except MediaError:
                    pass
            if total_payload + len(raw) > HARD_MAX_PAYLOAD_BYTES and image_blocks:
                break
            total_payload += len(raw)
            dims = _probe_image_dimensions_native(raw)
            d_str = f"{dims[0]}x{dims[1]}" if dims else "?"
            frame_notes.append(f"@{_format_duration(sec)} ({d_str}, {_format_bytes(len(raw))})")
            image_blocks.append(
                {
                    "type": "image",
                    "data": base64.b64encode(raw).decode("ascii"),
                    "mimeType": "image/jpeg",
                }
            )

    if not image_blocks:
        raise MediaError(f"Could not extract any keyframes from video '{rel_label}'")

    res_str = f"{v_w}x{v_h}" if (v_w and v_h) else "unknown"
    audio_str = str(a_stream.get("codec_name") or "yes") if isinstance(a_stream, dict) else "none"
    summary = "\n".join(
        [
            f"Media: video | {rel_label} ({_format_bytes(src_size)})",
            f"Stream: {res_str} {v_codec} | Duration: {_format_duration(duration)} | Audio: {audio_str}",
            f"Extracted {len(image_blocks)} keyframe(s) | Payload: {_format_bytes(total_payload)}",
            "Frames: " + ", ".join(frame_notes),
        ]
    )
    return MediaResult(
        content=[{"type": "text", "text": summary}, *image_blocks],
        summary_text=summary,
        media_kind="video",
        block_count=len(image_blocks),
        payload_bytes=total_payload,
    )


def _read_audio(
    target: Path,
    rel_label: str,
    *,
    max_bytes: int,
    start_sec: float = 0.0,
    duration_sec: float | None = None,
) -> MediaResult:
    src_size = target.stat().st_size
    if src_size == 0:
        raise MediaError(f"Audio file is empty: '{rel_label}'")
    if src_size > MAX_AUDIO_SOURCE_BYTES:
        raise MediaError(
            f"Audio '{rel_label}' is {_format_bytes(src_size)} (limit {_format_bytes(MAX_AUDIO_SOURCE_BYTES)})"
        )

    probe = _ffprobe_json(target)
    fmt = probe.get("format") if isinstance(probe.get("format"), dict) else {}
    duration: float | None = None
    if fmt.get("duration") is not None:
        try:
            duration = float(fmt["duration"])
        except (TypeError, ValueError):
            duration = None
    a_stream = next(
        (s for s in (probe.get("streams") or []) if isinstance(s, dict) and s.get("codec_type") == "audio"),
        {},
    )
    codec = str(a_stream.get("codec_name") or "unknown")
    sr = a_stream.get("sample_rate")
    ch = a_stream.get("channels")

    ext = target.suffix.lower()
    src_mime = AUDIO_EXTS.get(ext) or (mimetypes.guess_type(target.name)[0] or "audio/mpeg")
    needs_transcode = src_size > max_bytes or start_sec > 0.0 or duration_sec is not None
    transcoded = False

    if not needs_transcode:
        out_bytes = target.read_bytes()
        out_mime = src_mime
    else:
        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            raise MediaError(
                f"Audio '{rel_label}' ({_format_bytes(src_size)}) needs trimming or compression, "
                "but `ffmpeg` is not installed."
            )
        clip_dur = float(duration_sec) if duration_sec is not None else 90.0
        clip_dur = max(1.0, min(clip_dur, 300.0))
        with tempfile.TemporaryDirectory(prefix="folderpass-audio-") as tmpdir:
            out_mp3 = Path(tmpdir) / "clip.mp3"
            cmd = [ffmpeg, "-v", "error", "-y"]
            if start_sec > 0.0:
                cmd.extend(["-ss", f"{start_sec:.3f}"])
            cmd.extend(["-i", str(target), "-t", f"{clip_dur:.3f}", "-ac", "1", "-b:a", "64k", str(out_mp3)])
            proc = _run_tool(cmd, timeout_sec=25.0)
            if proc.returncode != 0 or not out_mp3.is_file() or out_mp3.stat().st_size == 0:
                err = proc.stderr.decode("utf-8", errors="replace").strip()
                raise MediaError(f"ffmpeg failed to transcode audio: {err or 'unknown error'}")
            out_bytes = out_mp3.read_bytes()
            if len(out_bytes) > HARD_MAX_PAYLOAD_BYTES:
                raise MediaError(
                    f"Transcoded audio still exceeds {_format_bytes(HARD_MAX_PAYLOAD_BYTES)} (pass a shorter duration_sec)."
                )
            out_mime = "audio/mpeg"
            transcoded = True

    sr_str = f"{sr}Hz" if sr else "?"
    ch_str = f"{ch}ch" if ch else "?"
    meta_lines = [
        f"Media: audio | {rel_label} ({_format_bytes(src_size)})",
        f"Format: {out_mime} ({codec}, {sr_str}, {ch_str}) | Duration: {_format_duration(duration)} | Payload: {_format_bytes(len(out_bytes))}",
    ]
    if transcoded:
        meta_lines.append(f"Clipped/transcoded from start={start_sec:.1f}s to fit payload cap.")
    summary = "\n".join(meta_lines)
    content = [
        {"type": "text", "text": summary},
        {"type": "audio", "data": base64.b64encode(out_bytes).decode("ascii"), "mimeType": out_mime},
    ]
    return MediaResult(
        content=content,
        summary_text=summary,
        media_kind="audio",
        block_count=1,
        payload_bytes=len(out_bytes),
    )


def read_media_file(
    target: Path,
    rel_label: str,
    *,
    max_dimension: int | None = None,
    max_bytes: int | None = None,
    pages: str | None = None,
    dpi: int | None = None,
    frames: int | None = None,
    timestamps: Sequence[Any] | None = None,
    start_sec: float = 0.0,
    duration_sec: float | None = None,
) -> MediaResult:
    """Read a local image, PDF, video, or audio file into MCP multimodal content blocks."""
    if not target.is_file():
        raise MediaError(f"File not found: '{rel_label}'")

    kind = detect_media_kind(target)
    eff_bytes = max(
        MIN_PAYLOAD_BYTES,
        min(int(max_bytes if max_bytes is not None else DEFAULT_MAX_PAYLOAD_BYTES), HARD_MAX_PAYLOAD_BYTES),
    )

    if kind == "image":
        eff_dim = max(
            MIN_DIMENSION,
            min(int(max_dimension if max_dimension is not None else DEFAULT_MAX_IMAGE_DIM), HARD_MAX_DIMENSION),
        )
        return _read_image(target, rel_label, max_dim=eff_dim, max_bytes=eff_bytes)

    if kind == "pdf":
        eff_dim = max(
            MIN_DIMENSION,
            min(int(max_dimension if max_dimension is not None else DEFAULT_MAX_MULTI_DIM), HARD_MAX_DIMENSION),
        )
        eff_dpi = max(MIN_PDF_DPI, min(int(dpi if dpi is not None else DEFAULT_PDF_DPI), HARD_MAX_PDF_DPI))
        return _read_pdf(target, rel_label, pages_spec=pages, max_dim=eff_dim, max_bytes=eff_bytes, dpi=eff_dpi)

    if kind == "video":
        eff_dim = max(
            MIN_DIMENSION,
            min(int(max_dimension if max_dimension is not None else DEFAULT_MAX_MULTI_DIM), HARD_MAX_DIMENSION),
        )
        eff_frames = int(frames if frames is not None else DEFAULT_VIDEO_FRAMES)
        return _read_video(
            target,
            rel_label,
            frames=eff_frames,
            timestamps=timestamps,
            max_dim=eff_dim,
            max_bytes=eff_bytes,
        )

    return _read_audio(
        target,
        rel_label,
        max_bytes=eff_bytes,
        start_sec=max(0.0, float(start_sec or 0.0)),
        duration_sec=float(duration_sec) if duration_sec is not None else None,
    )
