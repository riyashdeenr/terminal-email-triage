"""TETTI command-line entry point (`tetti`)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from tetti import __version__
from tetti.headers import DEFAULT_TRUSTED_AUTHSERV_ID, analyze_headers
from tetti.sanitize import (
    audit_html_links,
    defang_text,
    extract_urls_and_homographs,
    strip_ansi,
)
from tetti.sources.eml_file import ParsedMessage, load_eml


def format_report(parsed: ParsedMessage, trusted_authserv_id: str) -> str:
    """Render a sanitized, offline-only triage report for stdout."""
    h = analyze_headers(parsed.msg, trusted_authserv_id=trusted_authserv_id)
    html_links, html_homographs = audit_html_links(parsed.text_html)
    plain_homographs = extract_urls_and_homographs(parsed.text_plain)
    all_homographs = sorted(set(html_homographs + plain_homographs))

    flags = list(h.flags)
    flags.extend(all_homographs)
    for link in html_links:
        if link.suspicious:
            flags.append(f"HTML_LINK_MISMATCH ({link.reason})")

    lines: list[str] = [
        f"=== TETTI TRIAGE REPORT | {strip_ansi(parsed.message_id)} ===",
        "",
        "[HEADERS & AUTH]",
        f"  Subject:     {strip_ansi(h.subject)}",
        f"  Date:        {strip_ansi(h.date)}",
        f"  From:        {strip_ansi(h.from_raw)}",
        f"  Reply-To:    {strip_ansi(h.reply_to_raw) or '(none)'}",
        f"  Return-Path: {strip_ansi(h.return_path_raw) or '(none)'}",
        f"  Auth Server: {h.trusted_authserv_id} ({'found' if h.auth_header_found else 'NOT found'})",
        f"  SPF / DKIM / DMARC: {h.spf} / {h.dkim} / {h.dmarc}",
        "  Note: PASS proves domain control only, not benign intent.",
        f"  Origin IP:   {h.origin_ip or '(not determined)'}",
        "",
        "[FLAGS]",
    ]

    if flags:
        for flag in flags:
            lines.append(f"  [!] {strip_ansi(flag)}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("[ATTACHMENTS — NOT WRITTEN TO DISK]")
    if parsed.attachments:
        for att in parsed.attachments:
            lines.append(
                f"  - [{att.attachment_id}] {strip_ansi(att.filename)} ({att.content_type}, {att.size_bytes} bytes)"
            )
    else:
        lines.append("  (none)")

    if html_links:
        lines.append("")
        lines.append("[HTML LINK AUDIT — OFFLINE]")
        for link in html_links:
            tag = "[SUSPICIOUS] " if link.suspicious else ""
            extra = f"  <-- {link.reason}" if link.reason else ""
            lines.append(f"  - {tag}{link.anchor_text} -> {link.href_defanged}{extra}")

    lines.append("")
    lines.append("[SANITIZED BODY — DEFANGED]")
    if parsed.text_plain:
        lines.append(defang_text(parsed.text_plain))
    elif parsed.text_html:
        lines.append("(no text/plain part; HTML was NOT rendered — see [HTML LINK AUDIT] above)")
    else:
        lines.append("(empty body)")

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tetti",
        description="Terminal Email Triage & Threat Intelligence (offline-first).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--eml",
        metavar="PATH",
        help="Triage a local .eml file offline (Phase 0 adapter).",
    )
    parser.add_argument(
        "--trusted-authserv",
        default=DEFAULT_TRUSTED_AUTHSERV_ID,
        help=f"Trusted Authentication-Results authserv-id (default: {DEFAULT_TRUSTED_AUTHSERV_ID}).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.eml:
        eml_path = Path(args.eml)
        if not eml_path.is_file():
            print(f"tetti: error: file not found: {eml_path}", file=sys.stderr)
            return 2
        parsed = load_eml(eml_path)
        print(format_report(parsed, trusted_authserv_id=args.trusted_authserv))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
