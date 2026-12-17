"""Magic-byte image signature verification and tenant-scoped S3 object keys."""

import re
from typing import Literal
from uuid import UUID

from app.problems import ProblemError

ImageMimeType = Literal["image/jpeg", "image/png", "image/webp"]
_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def detect_image_type(data: bytes, *, max_bytes: int) -> tuple[ImageMimeType, str]:
    """Validate payload size and magic-byte header; return `(mime_type, extension)`."""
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
        return "image/jpeg", "jpg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", "png"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp", "webp"
    raise ProblemError(
        415,
        "unsupported-media-type",
        "Unsupported media type",
        "Only JPEG, PNG and WebP images are accepted.",
    )


def build_object_key(tenant_id: str, photo_id: UUID, ext: str) -> str:
    """Build a collision-free, path-traversal-safe S3 object key."""
    if not _SAFE_SEGMENT.match(tenant_id):
        raise ProblemError(400, "invalid-tenant", "Invalid tenant identifier")
    return f"tenants/{tenant_id}/photos/{photo_id}.{ext}"
