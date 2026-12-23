"""Opt-in offline QR / quishing detector (in-memory only, zero remote fetches).

Uses optional `opencv-python-headless` + `numpy` (`pip install -e ".[qr]"`).
Never downloads remote `<img src="http...">` images and never writes image bytes to disk.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from tetti.sanitize import (
    _DANGEROUS_SCHEMES,
    _URL_SHORTENERS,
    _has_embedded_url_param,
    defang_text,
    detect_homographs,
    format_url_for_display,
    strip_ansi,
)

_IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".tif", ".tiff"})
_DATA_URI_IMG_RE = re.compile(
    r"""(?is)src\s*=\s*['"]?data:(image/[a-z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)['"]?"""
)
_MAX_DATA_URI_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap


def extract_data_uri_images(html: str) -> list[tuple[str, bytes]]:
    """Extract inline `data:image/...;base64,...` images from HTML strictly offline."""
    if not html:
        return []
    images: list[tuple[str, bytes]] = []
    for match in _DATA_URI_IMG_RE.finditer(html):
        mime = match.group(1).lower()
        b64_data = "".join(match.group(2).split())
        if len(b64_data) > (_MAX_DATA_URI_BYTES * 4 // 3) + 4:
            continue
        try:
            raw = base64.b64decode(b64_data, validate=False)
        except Exception:
            continue
        if raw and len(raw) <= _MAX_DATA_URI_BYTES:
            images.append((f"inline_{len(images)} ({mime})", raw))
    return images


class QrDependencyError(RuntimeError):
    """Raised when optional QR decoding dependencies are not installed."""


@dataclass(frozen=True)
class QrFinding:
    raw_payload: str
    display_payload: str
    suspicious: bool
    reasons: tuple[str, ...]
    is_url: bool


def is_image_attachment(filename: str, content_type: str = "") -> bool:
    """Return True if an attachment/inline MIME part looks like an image."""
    ctype = (content_type or "").lower()
    if ctype.startswith("image/"):
        return True
    return Path(filename).suffix.lower() in _IMAGE_EXTENSIONS


def decode_qr_bytes(data: bytes) -> list[str]:
    """Decode one or more QR codes from raw image bytes strictly in memory."""
    try:
        import cv2
        import numpy as np
    except ImportError as exc:
        raise QrDependencyError(
            'QR decoding dependencies not installed. Run: pip install -e ".[qr]"'
        ) from exc

    if not data:
        return []

    arr = np.frombuffer(data, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return []

    detector = cv2.QRCodeDetector()
    payloads: list[str] = []

    try:
        ok, decoded_info, _points, _straight = detector.detectAndDecodeMulti(img)
        if ok and decoded_info:
            payloads.extend(p.strip() for p in decoded_info if p and p.strip())
    except Exception:
        pass

    if not payloads:
        single, _pts, _straight = detector.detectAndDecode(img)
        if single and single.strip():
            payloads.append(single.strip())

    # Deduplicate preserving order
    seen: list[str] = []
    for p in payloads:
        if p not in seen:
            seen.append(p)
    return seen


def analyze_qr_payload(raw_payload: str, *, full_urls: bool = False) -> QrFinding:
    """Sanitize and assess a decoded QR payload for quishing risk cues."""
    clean = strip_ansi(raw_payload).strip()
    parsed = urlparse(clean)
    scheme = parsed.scheme.lower()
    is_url = scheme in {"http", "https"}
    host = (parsed.hostname or "").lower()

    reasons: list[str] = []
    if scheme in _DANGEROUS_SCHEMES:
        reasons.append(f"dangerous URI scheme ({scheme}:)")
    if host and host in _URL_SHORTENERS:
        reasons.append(f"URL shortener hides destination ({host})")
    if host:
        hw = detect_homographs(host)
        if hw:
            reasons.extend(hw)
    if is_url and _has_embedded_url_param(parsed.query):
        reasons.append("redirector parameter wraps another URL")

    if is_url:
        display, _ = format_url_for_display(clean, full_urls=full_urls)
    else:
        display = defang_text(clean, full_urls=full_urls)

    return QrFinding(
        raw_payload=clean,
        display_payload=display,
        suspicious=bool(reasons),
        reasons=tuple(reasons),
        is_url=is_url,
    )
