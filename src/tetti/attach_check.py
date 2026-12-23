"""Lightweight static attachment risk checks (pure stdlib, in-memory).

Note: PDF scanning uses raw byte markers only (compressed FlateDecode object
streams are not decompressed in v1). ZIP and OOXML Office files are inspected
via stdlib `zipfile` without extracting anything to disk.
"""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path

_MACRO_EXTENSIONS = frozenset({".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm"})
_EXEC_EXTENSIONS = frozenset(
    {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi", ".iso", ".lnk"}
)
_OOXML_EXTENSIONS = frozenset({".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"})
_JS_SHORT_RE = re.compile(rb"/JS(?:\s|\(|<|/|$)")
_AA_SHORT_RE = re.compile(rb"/AA(?:\s|<<|/|$)")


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

    # PDF magic header or .pdf suffix
    if data[:5] == b"%PDF-" or lower.endswith(".pdf"):
        if b"/JavaScript" in data:
            flags.append("PDF_JAVASCRIPT")
        elif _JS_SHORT_RE.search(data):
            flags.append("PDF_JS_ACTION")
        if b"/OpenAction" in data:
            flags.append("PDF_OPEN_ACTION")
        if _AA_SHORT_RE.search(data):
            flags.append("PDF_ADDITIONAL_ACTION")
        if b"/Launch" in data:
            flags.append("PDF_LAUNCH_ACTION")
        if b"/EmbeddedFile" in data:
            flags.append("PDF_EMBEDDED_FILE")

    flags.extend(_check_zip_contents(name, data))
    return flags
