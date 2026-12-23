"""Lightweight static attachment risk checks (pure stdlib, in-memory).

- PDF scanning checks both raw bytes and safely inflated `FlateDecode` streams
  (bounded per-stream and total size to prevent decompression-bomb DoS).
- ZIP and OOXML Office files are inspected via stdlib `zipfile` without
  extracting anything to disk.
"""

from __future__ import annotations

import io
import re
import zipfile
import zlib
from pathlib import Path

_MACRO_EXTENSIONS = frozenset({".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm"})
_EXEC_EXTENSIONS = frozenset(
    {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi", ".iso", ".lnk"}
)
_OOXML_EXTENSIONS = frozenset({".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"})
_JS_SHORT_RE = re.compile(rb"/JS(?:\s|\(|<|/|$)")
_AA_SHORT_RE = re.compile(rb"/AA(?:\s|<<|/|$)")
_PDF_STREAM_RE = None  # Removed in favor of linear bytes.find() loop (no ReDoS)

_MAX_PDF_STREAMS = 50
_MAX_DECOMPRESSED_PER_STREAM = 2 * 1024 * 1024  # 2 MiB safety cap


def _scan_pdf_markers(buf: bytes, *, in_compressed_stream: bool = False) -> list[str]:
    flags: list[str] = []
    suffix = "_COMPRESSED" if in_compressed_stream else ""
    if b"/JavaScript" in buf:
        flags.append(f"PDF_JAVASCRIPT{suffix}")
    elif _JS_SHORT_RE.search(buf):
        flags.append(f"PDF_JS_ACTION{suffix}")
    if b"/OpenAction" in buf:
        flags.append(f"PDF_OPEN_ACTION{suffix}")
    if _AA_SHORT_RE.search(buf):
        flags.append(f"PDF_ADDITIONAL_ACTION{suffix}")
    if b"/Launch" in buf:
        flags.append(f"PDF_LAUNCH_ACTION{suffix}")
    if b"/EmbeddedFile" in buf:
        flags.append(f"PDF_EMBEDDED_FILE{suffix}")
    return flags


def _iter_pdf_streams(data: bytes):
    """Linear-time scan for `stream ... endstream` blocks (no regex backtracking)."""
    pos = 0
    count = 0
    while count < _MAX_PDF_STREAMS:
        start = data.find(b"stream", pos)
        if start == -1:
            break
        body_start = start + 6
        if body_start < len(data) and data[body_start : body_start + 2] == b"\r\n":
            body_start += 2
        elif body_start < len(data) and data[body_start : body_start + 1] in (b"\n", b"\r"):
            body_start += 1
        else:
            pos = body_start
            continue
        end = data.find(b"endstream", body_start)
        if end == -1:
            break
        yield data[body_start:end].rstrip(b"\r\n")
        pos = end + 9
        count += 1


def _scan_pdf_flate_streams(data: bytes) -> list[str]:
    """Safely inflate FlateDecode-like zlib streams inside a PDF and scan for markers."""
    flags: list[str] = []
    for raw_stream in _iter_pdf_streams(data):
        if not raw_stream:
            continue
        try:
            decomp = zlib.decompressobj()
            inflated = decomp.decompress(raw_stream, _MAX_DECOMPRESSED_PER_STREAM + 1)
        except zlib.error:
            # Not a zlib/FlateDecode stream (e.g. raw image/binary)
            continue
        if len(inflated) > _MAX_DECOMPRESSED_PER_STREAM or decomp.unconsumed_tail:
            flags.append("PDF_STREAM_EXCEEDS_CAP")
            inflated = inflated[:_MAX_DECOMPRESSED_PER_STREAM]
        flags.extend(_scan_pdf_markers(inflated, in_compressed_stream=True))
    return flags


def _check_zip_contents(filename: str, data: bytes) -> list[str]:
    flags: list[str] = []
    lower = Path(filename).name.lower()
    is_ooxml = any(lower.endswith(ext) for ext in _OOXML_EXTENSIONS)
    if not (lower.endswith(".zip") or is_ooxml or data[:4] == b"PK\x03\x04"):
        return flags

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                entry = info.filename
                entry_low = entry.lower()
                if is_ooxml and entry_low.endswith("vbaproject.bin"):
                    flags.append(f"OFFICE_EMBEDDED_MACRO ({entry})")
                if not is_ooxml:
                    suffixes = [s.lower() for s in Path(entry).suffixes]
                    if len(suffixes) >= 2 and suffixes[-1] in _EXEC_EXTENSIONS:
                        flags.append(f"ZIP_DOUBLE_EXT_EXEC ({entry})")
                    elif suffixes and suffixes[-1] in _EXEC_EXTENSIONS:
                        flags.append(f"ZIP_CONTAINS_EXEC ({entry})")
                    elif suffixes and suffixes[-1] in _MACRO_EXTENSIONS:
                        flags.append(f"ZIP_CONTAINS_MACRO_DOC ({entry})")
                    if info.flag_bits & 0x1:
                        flags.append(f"ZIP_PASSWORD_PROTECTED ({entry})")
    except zipfile.BadZipFile:
        flags.append("CORRUPT_ZIP_ARCHIVE")
    return sorted(set(flags))


def inspect_attachment(filename: str, data: bytes) -> list[str]:
    """Return heuristic warning flags for an attachment inspected in memory."""
    flags: list[str] = []
    name = Path(filename).name
    lower = name.lower()
    suffixes = [s.lower() for s in Path(name).suffixes]

    if len(suffixes) >= 2 and suffixes[-1] in _EXEC_EXTENSIONS:
        flags.append(f"DOUBLE_EXTENSION_EXECUTABLE ({''.join(suffixes[-2:])})")
    elif suffixes and suffixes[-1] in _EXEC_EXTENSIONS:
        flags.append(f"EXECUTABLE_EXTENSION ({suffixes[-1]})")
    elif suffixes and suffixes[-1] in _MACRO_EXTENSIONS:
        flags.append(f"MACRO_ENABLED_OFFICE ({suffixes[-1]})")

    if data[:5] == b"%PDF-" or lower.endswith(".pdf"):
        flags.extend(_scan_pdf_markers(data, in_compressed_stream=False))
        flags.extend(_scan_pdf_flate_streams(data))

    flags.extend(_check_zip_contents(name, data))
    return sorted(set(flags))
