"""Lightweight static attachment risk checks (pure stdlib, in-memory)."""

from __future__ import annotations

import re
from pathlib import Path

_MACRO_EXTENSIONS = frozenset({".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm"})
_EXEC_EXTENSIONS = frozenset({".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi", ".iso", ".lnk"})
_PDF_SUSPICIOUS_MARKERS: tuple[tuple[bytes, str], ...] = (
    (b"/JavaScript", "PDF contains /JavaScript"),
    (b"/JS", "PDF contains /JS"),
    (b"/OpenAction", "PDF contains /OpenAction"),
    (b"/AA", "PDF contains /AA (additional actions)"),
    (b"/Launch", "PDF contains /Launch"),
    (b"/EmbeddedFile", "PDF contains /EmbeddedFile"),
)
_JS_SHORT_RE = re.compile(rb"/JS(?:\s|\(|<|/|$)")
_AA_SHORT_RE = re.compile(rb"/AA(?:\s|<<|/|$)")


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

    return flags
