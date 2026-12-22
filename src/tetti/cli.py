"""TETTI command-line entry point (`tetti`)."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

from tetti import __version__
from tetti.headers import DEFAULT_TRUSTED_AUTHSERV_ID, analyze_headers
from tetti.intel import check_hash, check_ip, check_url, strip_url_for_lookup
from tetti.sanitize import (
    audit_html_links,
    defang_url,
    extract_raw_urls,
    extract_urls_and_homographs,
    strip_ansi,
)
from tetti.sources.eml_file import ParsedMessage, load_eml
from tetti.sources.gmail_api import GmailSource
from tetti.ui import print_envelope_table, print_rich_report, render_plain_report

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_filename(name: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", Path(name).name).strip("._")
    return cleaned or "attachment.bin"


def _analyze_all(
    parsed: ParsedMessage,
    trusted_authserv_id: str,
    *,
    do_check_ip: bool = False,
    do_check_url: bool = False,
    full_urls: bool = False,
):
    h = analyze_headers(parsed.msg, trusted_authserv_id=trusted_authserv_id)
    html_links, html_homographs, shield = audit_html_links(parsed.text_html, full_urls=full_urls)
    plain_homographs = extract_urls_and_homographs(parsed.text_plain)
    all_homographs = sorted(set(html_homographs + plain_homographs))

    flags = list(h.flags)
    flags.extend(all_homographs)
    for link in html_links:
        if link.suspicious:
            flags.append(f"HTML_LINK_MISMATCH ({link.reason})")

    intel_lines: list[str] = []
    if do_check_ip:
        if h.origin_ip:
            for res in check_ip(h.origin_ip):
                intel_lines.append(f"  - IP {res.indicator} ({res.provider}): {res.summary}")
        else:
            intel_lines.append("  - IP: (no verified origin IP to query)")
    if do_check_url:
        raw_urls = extract_raw_urls(parsed.text_plain)
        if not raw_urls:
            intel_lines.append("  - URL: (no explicit http/https URLs in plain text)")
        seen_stripped: set[str] = set()
        for raw_url in raw_urls[:5]:
            stripped = strip_url_for_lookup(raw_url)
            if stripped in seen_stripped:
                continue
            seen_stripped.add(stripped)
            res = check_url(raw_url)
            intel_lines.append(f"  - URL {defang_url(stripped)} ({res.provider}): {res.summary}")

    return h, flags, html_links, intel_lines, shield


def format_report(
    parsed: ParsedMessage,
    trusted_authserv_id: str,
    *,
    do_check_ip: bool = False,
    do_check_url: bool = False,
    full_urls: bool = False,
) -> str:
    """Return plain-text triage report (kept stable for tests and `--plain`)."""
    h, flags, html_links, intel_lines, shield = _analyze_all(
        parsed,
        trusted_authserv_id,
        do_check_ip=do_check_ip,
        do_check_url=do_check_url,
        full_urls=full_urls,
    )
    return render_plain_report(parsed, h, flags, html_links, intel_lines, shield=shield)


def _emit_report(parsed: ParsedMessage, args: argparse.Namespace) -> None:
    if args.plain:
        print(
            format_report(
                parsed,
                trusted_authserv_id=args.trusted_authserv,
                do_check_ip=args.check_ip,
                do_check_url=args.check_url,
                full_urls=args.full_urls,
            )
        )
        return
    h, flags, html_links, intel_lines, shield = _analyze_all(
        parsed,
        args.trusted_authserv,
        do_check_ip=args.check_ip,
        do_check_url=args.check_url,
        full_urls=args.full_urls,
    )
    print_rich_report(parsed, h, flags, html_links, intel_lines, shield=shield)


def _cmd_list(query: str, max_results: int) -> int:
    source = GmailSource()
    envelopes = source.list_envelopes(query=query, max_results=max_results)
    print_envelope_table(envelopes, query=query)
    return 0


def _cmd_attach(args: argparse.Namespace) -> int:
    source = GmailSource()
    parsed = source.fetch_message(args.msg_id)
    if not parsed.attachments:
        print(f"No attachments on message {args.msg_id}.")
        return 0

    if args.hash is None and args.download is None:
        print(f"Attachments on {args.msg_id} (NOT downloaded):")
        for idx, att in enumerate(parsed.attachments):
            print(f"  [{idx}] {strip_ansi(att.filename)} ({att.content_type}, {att.size_bytes} bytes)")
        return 0

    target_idx = args.download if args.download is not None else args.hash
    if target_idx < 0 or target_idx >= len(parsed.attachments):
        print(f"tetti: error: attachment index {target_idx} out of range.", file=sys.stderr)
        return 2

    att = parsed.attachments[target_idx]
    data = source.fetch_attachment(args.msg_id, att.attachment_id)
    digest = hashlib.sha256(data).hexdigest()
    print(f"File:   {strip_ansi(att.filename)} ({len(data)} bytes)")
    print(f"SHA256: {digest}")

    if args.check_hash:
        res = check_hash(digest)
        print(f"Intel ({res.provider}): {res.summary}")

    if args.download is not None:
        quarantine_dir = Path("quarantine")
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        out_name = f"{_safe_filename(args.msg_id)}_{_safe_filename(att.filename)}.quarantine"
        out_path = quarantine_dir / out_name
        out_path.write_bytes(data)
        print(f"Saved:  {out_path} (quarantined with .quarantine extension)")

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tetti",
        description="Terminal Email Triage & Threat Intelligence (offline-first).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--eml", metavar="PATH", help="Triage a local .eml file offline.")
    parser.add_argument("--plain", action="store_true", help="Disable styled rich panels (plain text).")
    parser.add_argument("--full-urls", action="store_true", help="Show full tracking query strings in link audit.")
    parser.add_argument(
        "--trusted-authserv",
        default=DEFAULT_TRUSTED_AUTHSERV_ID,
        help=f"Trusted Authentication-Results authserv-id (default: {DEFAULT_TRUSTED_AUTHSERV_ID}).",
    )
    parser.add_argument("--check-ip", action="store_true", help="Opt-in IP lookup (AbuseIPDB/VT).")
    parser.add_argument("--check-url", action="store_true", help="Opt-in URL lookup (VT, query stripped).")
    parser.add_argument(
        "target",
        nargs="?",
        help="Command (`list`, `search`, `attach`) or Gmail message ID to triage.",
    )
    parser.add_argument("extra", nargs="*", help="Extra positional args (query for `search`, ID for `attach`).")
    parser.add_argument("-q", "--query", default="in:inbox", help="Gmail search query for `list`.")
    parser.add_argument("--max", type=int, default=10, help="Max results for `list`/`search` (default: 10).")
    parser.add_argument("--hash", type=int, default=None, help="Stream attachment index to SHA256 (in-memory).")
    parser.add_argument("--download", type=int, default=None, help="Save attachment index into ./quarantine/.")
    parser.add_argument("--check-hash", action="store_true", help="Opt-in VT hash-only lookup.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.eml:
            eml_path = Path(args.eml)
            if not eml_path.is_file():
                print(f"tetti: error: file not found: {eml_path}", file=sys.stderr)
                return 2
            _emit_report(load_eml(eml_path), args)
            return 0

        if args.target == "list":
            return _cmd_list(query=args.query, max_results=args.max)

        if args.target == "search":
            if not args.extra:
                print('tetti: error: usage: tetti search "<gmail query>" [--max N]', file=sys.stderr)
                return 2
            return _cmd_list(query=" ".join(args.extra), max_results=args.max)

        if args.target == "attach":
            if not args.extra:
                print("tetti: error: usage: tetti attach <msg_id> [--hash N | --download N] [--check-hash]", file=sys.stderr)
                return 2
            args.msg_id = args.extra[0]
            return _cmd_attach(args)

        if args.target:
            source = GmailSource()
            _emit_report(source.fetch_message(args.target), args)
            return 0

        parser.print_help()
        return 1
    except Exception as exc:
        print(f"tetti: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
