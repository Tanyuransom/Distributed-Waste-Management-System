"""Binary image signature & header verification, request-ID sanitisation, and S3 object keys."""

import re
import struct
import zlib
from typing import Literal
from uuid import UUID, uuid4

from app.problems import ProblemError

ImageMimeType = Literal["image/jpeg", "image/png", "image/webp"]
_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_REQUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PNG_COLOR_DEPTHS: dict[int, set[int]] = {
    0: {1, 2, 4, 8, 16},
    2: {8, 16},
    3: {1, 2, 4, 8},
    4: {8, 16},
    6: {8, 16},
}
_JPEG_SOF_MARKERS = {
    0xC0,
    0xC1,
    0xC2,
    0xC3,
    0xC5,
    0xC6,
    0xC7,
    0xC9,
    0xCA,
    0xCB,
    0xCD,
    0xCE,
    0xCF,
}


def sanitize_request_id(raw: str | None) -> str:
    """Return a bounded, header-safe correlation ID or generate a fresh one."""
    if raw is not None:
        candidate = raw.strip()
        if _SAFE_REQUEST_ID.match(candidate):
            return candidate
    return f"req-{uuid4().hex[:16]}"


def _unsupported_media() -> ProblemError:
    return ProblemError(
        415,
        "unsupported-media-type",
        "Unsupported media type",
        "Only valid JPEG, PNG and WebP images are accepted.",
    )


_PNG_CHANNELS: dict[int, int] = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_MAX_DECOMPRESSED_PNG_BYTES = 32 * 1024 * 1024


def _verify_png_idat_stream(
    idat_bytes: bytes,
    *,
    width: int,
    height: int,
    depth: int,
    color: int,
    interlace: int,
) -> bool:
    channels = _PNG_CHANNELS.get(color, 1)
    row_bytes = 1 + ((width * channels * depth + 7) // 8)
    expected_raw = height * row_bytes
    if expected_raw <= 0 or expected_raw > _MAX_DECOMPRESSED_PNG_BYTES:
        return False
    cap = expected_raw * 2 if interlace == 1 else expected_raw + 1
    cap = min(cap, _MAX_DECOMPRESSED_PNG_BYTES)
    decomp = zlib.decompressobj()
    try:
        raw = decomp.decompress(idat_bytes, cap)
        if decomp.unconsumed_tail:
            return False
        raw += decomp.flush()
    except zlib.error:
        return False
    if not decomp.eof or decomp.unused_data != b"" or len(raw) == 0:
        return False
    if interlace == 0:
        if len(raw) != expected_raw:
            return False
        if raw[0] not in {0, 1, 2, 3, 4}:
            return False
    return True


def _is_valid_png(data: bytes) -> bool:
    if len(data) < 33 or not data.startswith(_PNG_SIG):
        return False
    pos = 8
    saw_ihdr = False
    ihdr_meta: tuple[int, int, int, int, int] = (0, 0, 0, 0, 0)
    idat_parts: list[bytes] = []
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8]
        chunk_end = pos + 8 + length
        if chunk_end + 4 > len(data):
            return False
        chunk_data = data[pos + 8 : chunk_end]
        expected_crc = struct.unpack(">I", data[chunk_end : chunk_end + 4])[0]
        actual_crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            return False
        if not saw_ihdr:
            if chunk_type != b"IHDR" or length != 13:
                return False
            width, height, depth, color, comp, filt, interlace = struct.unpack(
                ">IIBBBBB", chunk_data
            )
            allowed_depths = _PNG_COLOR_DEPTHS.get(color)
            if (
                width == 0
                or height == 0
                or allowed_depths is None
                or depth not in allowed_depths
                or comp != 0
                or filt != 0
                or interlace not in {0, 1}
            ):
                return False
            saw_ihdr = True
            ihdr_meta = (width, height, depth, color, interlace)
        elif chunk_type == b"IDAT":
            if length > 0:
                idat_parts.append(chunk_data)
        elif chunk_type == b"IEND":
            if length != 0 or not saw_ihdr or not idat_parts:
                return False
            trailing = data[chunk_end + 4 :]
            if trailing.strip(b"\x00") != b"":
                return False
            w, h, d, c, inter = ihdr_meta
            return _verify_png_idat_stream(
                b"".join(idat_parts),
                width=w,
                height=h,
                depth=d,
                color=c,
                interlace=inter,
            )
        pos = chunk_end + 4
    return False


def _is_valid_jpeg(data: bytes) -> bool:
    n = len(data)
    if n < 20 or data[:3] != b"\xff\xd8\xff":
        return False
    i = 2
    saw_sof = False
    saw_sos = False
    while i < n:
        if data[i] != 0xFF:
            return False
        while i < n and data[i] == 0xFF:
            i += 1
        if i >= n:
            return False
        marker = data[i]
        i += 1
        if marker == 0x00:
            return False
        if marker == 0xD9:
            return saw_sof and saw_sos and data[i:].strip(b"\x00") == b""
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:
            continue
        if i + 2 > n:
            return False
        seg_len = struct.unpack(">H", data[i : i + 2])[0]
        if seg_len < 2 or i + seg_len > n:
            return False
        if marker in _JPEG_SOF_MARKERS:
            if seg_len < 8:
                return False
            precision = data[i + 2]
            height, width = struct.unpack(">HH", data[i + 3 : i + 7])
            components = data[i + 7]
            if (
                precision not in {8, 12, 16}
                or width == 0
                or height == 0
                or not (1 <= components <= 4)
            ):
                return False
            saw_sof = True
            i += seg_len
        elif marker == 0xDA:
            if not saw_sof:
                return False
            i += seg_len
            scan_start = i
            while i < n:
                if data[i] != 0xFF:
                    i += 1
                    continue
                ff_pos = i
                while i < n and data[i] == 0xFF:
                    i += 1
                if i >= n:
                    return False
                next_byte = data[i]
                if next_byte == 0x00 or 0xD0 <= next_byte <= 0xD7:
                    i += 1
                    continue
                if ff_pos == scan_start:
                    return False
                saw_sos = True
                i = ff_pos
                break
            else:
                return False
        else:
            i += seg_len
    return False


def _is_valid_webp(data: bytes) -> bool:
    if len(data) < 20 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return False
    riff_size = struct.unpack("<I", data[4:8])[0]
    if riff_size < 12:
        return False
    chunk_tag = data[12:16]
    chunk_size = struct.unpack("<I", data[16:20])[0]
    if 20 + chunk_size > len(data):
        return False
    if chunk_tag == b"VP8 ":
        if chunk_size < 10 or (data[20] & 0x01) != 0 or data[23:26] != b"\x9d\x01\x2a":
            return False
        w = int.from_bytes(data[26:28], "little")
        h = int.from_bytes(data[28:30], "little")
        return (w & 0x3FFF) > 0 and (h & 0x3FFF) > 0
    if chunk_tag == b"VP8L":
        return chunk_size >= 5 and data[20] == 0x2F
    if chunk_tag == b"VP8X":
        if chunk_size != 10:
            return False
        w_minus_1 = int.from_bytes(data[24:27], "little")
        h_minus_1 = int.from_bytes(data[27:30], "little")
        return w_minus_1 >= 0 and h_minus_1 >= 0 and len(data) > 30
    return False


def detect_image_type(data: bytes, *, max_bytes: int) -> tuple[ImageMimeType, str]:
    """Validate payload size, magic bytes and image header/container structure."""
    if len(data) == 0:
        raise ProblemError(400, "empty-file", "Empty file", "Uploaded image cannot be empty.")
    if len(data) > max_bytes:
        raise ProblemError(
            413,
            "payload-too-large",
            "File too large",
            f"Image exceeds the maximum size of {max_bytes} bytes.",
        )
    if data.startswith(b"\xff\xd8\xff"):
        if _is_valid_jpeg(data):
            return "image/jpeg", "jpg"
        raise _unsupported_media()
    if data.startswith(_PNG_SIG):
        if _is_valid_png(data):
            return "image/png", "png"
        raise _unsupported_media()
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        if _is_valid_webp(data):
            return "image/webp", "webp"
        raise _unsupported_media()
    raise _unsupported_media()


def build_object_key(tenant_id: str, photo_id: UUID, ext: str) -> str:
    """Build a collision-free, path-traversal-safe S3 object key."""
    if not _SAFE_SEGMENT.match(tenant_id):
        raise ProblemError(400, "invalid-tenant", "Invalid tenant identifier")
    return f"tenants/{tenant_id}/photos/{photo_id}.{ext}"
