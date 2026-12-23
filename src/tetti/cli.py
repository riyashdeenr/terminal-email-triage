"""TETTI command-line entry point (`tetti`)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from tetti import __version__
from tetti.attach_check import inspect_attachment
from tetti.config import get_forward_domains
from tetti.headers import (
    DEFAULT_FORWARD_DOMAINS,
    DEFAULT_TRUSTED_AUTHSERV_ID,
    analyze_headers,
)
from tetti.intel import check_hash, check_ip, check_url, strip_url_for_lookup
from tetti.qr_check import (
    analyze_qr_payload,
    decode_qr_bytes,
    extract_data_uri_images,
    is_image_attachment,
)
from tetti.sanitize import (
    audit_html_links,
    check_body_divergence,
    defang_url,
    extract_raw_urls,
    extract_urls_and_homographs,
    strip_ansi,
)
from tetti.sources.eml_file import ParsedMessage, load_eml, read_eml_attachment_bytes
from tetti.sources.gmail_api import (
    DEFAULT_MODIFY_TOKEN_PATH,
    GMAIL_MODIFY_SCOPES,
    GmailSource,
)
from tetti.ui import (
    print_envelope_table,
    print_labels_table,
    print_rich_report,
    render_plain_report,
)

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
    use_cache: bool = True,
    forward_domains: tuple[str, ...] = DEFAULT_FORWARD_DOMAINS,
):
    h = analyze_headers(
        parsed.msg,
        trusted_authserv_id=trusted_authserv_id,
        trusted_forward_domains=forward_domains,
    )
    html_links, html_homographs, shield = audit_html_links(parsed.text_html, full_urls=full_urls)
    plain_homographs = extract_urls_and_homographs(parsed.text_plain)
    all_homographs = sorted(set(html_homographs + plain_homographs))

    flags = list(h.flags)
    flags.extend(all_homographs)
    div_flag = check_body_divergence(parsed.text_plain, parsed.text_html)
    if div_flag:
        flags.append(div_flag)
    for link in html_links:
        if link.suspicious:
            flags.append(f"HTML_LINK_MISMATCH ({link.reason})")

    intel_lines: list[str] = []
    if do_check_ip:
        if h.origin_ip:
            for res in check_ip(h.origin_ip, use_cache=use_cache):
                intel_lines.append(f"  - IP {res.indicator} ({res.provider}): {res.summary}")
        else:
            intel_lines.append("  - IP: (no verified origin IP to query)")
    if do_check_url:
        # Prioritize suspicious / redirector links before benign header/logo links
        prioritized: list[str] = []
        for link in html_links:
            if (link.suspicious or link.is_redirector) and link.href_raw.lower().startswith(("http://", "https://")):
                prioritized.append(link.href_raw)
        for u in extract_raw_urls(parsed.text_plain):
            if u not in prioritized:
                prioritized.append(u)
        for link in html_links:
            if link.href_raw.lower().startswith(("http://", "https://")) and link.href_raw not in prioritized:
                prioritized.append(link.href_raw)

        if not prioritized:
            intel_lines.append("  - URL: (no explicit http/https URLs found)")
        seen_stripped: set[str] = set()
        skipped_urls = 0
        for raw_url in prioritized:
            stripped = strip_url_for_lookup(raw_url)
            if stripped in seen_stripped:
                continue
            if len(seen_stripped) >= 5:
                skipped_urls += 1
                seen_stripped.add(stripped)
                continue
            seen_stripped.add(stripped)
            res = check_url(raw_url, use_cache=use_cache)
            intel_lines.append(f"  - URL {defang_url(stripped)} ({res.provider}): {res.summary}")
        if skipped_urls > 0:
            intel_lines.append(f"  - (... {skipped_urls} more unique URL(s) NOT checked; cap is 5)")

    return h, flags, html_links, intel_lines, shield


def build_json_payload(parsed: ParsedMessage, h, flags, html_links, shield) -> dict[str, Any]:
    """Structured machine-readable triage output (for piping to jq / Kali tools)."""
    raw_urls = extract_raw_urls(parsed.text_plain)
    sender_domain = h.from_addr.rsplit("@", 1)[-1] if "@" in h.from_addr else ""
    return {
        "message_id": parsed.message_id,
        "subject": strip_ansi(h.subject),
        "date": strip_ansi(h.date),
        "from": strip_ansi(h.from_raw),
        "sender_domain": sender_domain,
        "reply_to": strip_ansi(h.reply_to_raw),
        "return_path": strip_ansi(h.return_path_raw),
        "forwarded_via": h.forwarded_via,
        "auth": {
            "trusted_authserv_id": h.trusted_authserv_id,
            "spf": h.spf,
            "dkim": h.dkim,
            "dmarc": h.dmarc,
        },
        "origin_ip": h.origin_ip,
        "hops": [
            {
                "from": hop.from_host,
                "ip": hop.ip,
                "by": hop.by_host,
                "delay_seconds": hop.delay_seconds,
                "trusted_boundary": hop.trusted_boundary,
            }
            for hop in h.hops
        ],
        "flags": flags,
        "privacy_shield": {
            "remote_images": shield.remote_images,
            "likely_pixels": shield.likely_pixels,
            "external_css": shield.external_css,
            "total_links": shield.total_links,
            "tracked_links": shield.tracked_links,
            "tracking_params_hidden": shield.tracking_params_hidden,
            "redirectors": shield.redirectors,
            "tracker_vendors": list(shield.tracker_vendors),
        },
        "iocs": {
            "sender_domain": sender_domain,
            "origin_ip": h.origin_ip,
            "urls_defanged": [defang_url(strip_url_for_lookup(u)) for u in raw_urls],
            "attachments": [
                {"filename": a.filename, "content_type": a.content_type, "size_bytes": a.size_bytes}
                for a in parsed.attachments
            ],
        },
    }


def format_iocs(parsed: ParsedMessage, h) -> str:
    """Compact defanged IOC export for case notes / VirusTotal / AbuseIPDB."""
    sender_domain = h.from_addr.rsplit("@", 1)[-1] if "@" in h.from_addr else ""
    urls = [defang_url(strip_url_for_lookup(u)) for u in extract_raw_urls(parsed.text_plain)]
    lines = [
        f"# TETTI IOCs | {strip_ansi(parsed.message_id)}",
        f"sender_domain: {sender_domain.replace('.', '[.]') if sender_domain else '(none)'}",
        f"origin_ip:     {h.origin_ip or '(none)'}",
        f"forwarded_via: {h.forwarded_via or '(none)'}",
    ]
    lines.append("urls_defanged:")
    if urls:
        for u in urls:
            lines.append(f"  - {u}")
    else:
        lines.append("  (none)")
    lines.append("attachments:")
    if parsed.attachments:
        for a in parsed.attachments:
            lines.append(f"  - {strip_ansi(a.filename)} ({a.size_bytes} bytes)")
    else:
        lines.append("  (none)")
    return "\n".join(lines)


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
    return render_plain_report(
        parsed,
        h,
        flags,
        html_links,
        intel_lines,
        shield=shield,
        full_urls=full_urls,
    )


def _emit_report(parsed: ParsedMessage, args: argparse.Namespace) -> None:
    fwd_domains = (
        tuple(d.strip().lower() for d in args.forward_domain.split(",") if d.strip())
        if args.forward_domain
        else get_forward_domains()
    )
    h, flags, html_links, intel_lines, shield = _analyze_all(
        parsed,
        args.trusted_authserv,
        do_check_ip=args.check_ip,
        do_check_url=args.check_url,
        full_urls=args.full_urls,
        use_cache=not args.no_cache,
        forward_domains=fwd_domains,
    )
    if args.json:
        print(json.dumps(build_json_payload(parsed, h, flags, html_links, shield), indent=2))
        return
    if args.iocs:
        print(format_iocs(parsed, h))
        return
    if args.plain:
        print(
            render_plain_report(
                parsed,
                h,
                flags,
                html_links,
                intel_lines,
                shield=shield,
                full_urls=args.full_urls,
            )
        )
        return
    print_rich_report(
        parsed,
        h,
        flags,
        html_links,
        intel_lines,
        shield=shield,
        full_urls=args.full_urls,
    )


def _cmd_list(query: str, max_results: int) -> int:
    source = GmailSource()
    envelopes = source.list_envelopes(query=query, max_results=max_results)
    print_envelope_table(envelopes, query=query)
    return 0


def _scan_qr_attachments(
    parsed: ParsedMessage,
    fetch_bytes,
    *,
    full_urls: bool = False,
    do_check_url: bool = False,
    use_cache: bool = True,
) -> int:
    """Offline QR scan on MIME image attachments AND inline data:image base64 URIs."""
    img_atts = [
        (idx, att)
        for idx, att in enumerate(parsed.attachments)
        if is_image_attachment(att.filename, att.content_type)
    ]
    data_uri_imgs = extract_data_uri_images(parsed.text_html)

    if not img_atts and not data_uri_imgs:
        print(f"No image attachments or inline data:image URIs on {parsed.message_id} to scan for QR codes.")
        return 0

    total_imgs = len(img_atts) + len(data_uri_imgs)
    print(f"[QR SCAN — OFFLINE] Scanning {total_imgs} embedded image(s) (remote URLs NOT fetched):")
    found_any = False

    def _emit_payloads(label: str, data: bytes) -> None:
        nonlocal found_any
        payloads = decode_qr_bytes(data)
        if not payloads:
            print(f"  {label}: no QR code detected")
            return
        found_any = True
        print(f"  {label}: {len(payloads)} QR code(s) decoded")
        for raw in payloads:
            finding = analyze_qr_payload(raw, full_urls=full_urls)
            tag = "[SUSPICIOUS]" if finding.suspicious else "[QR]"
            print(f"      {tag} {finding.display_payload}")
            for reason in finding.reasons:
                print(f"          └─ {reason}")
            if do_check_url and finding.is_url:
                res = check_url(finding.raw_payload, use_cache=use_cache)
                print(f"          Intel ({res.provider}): {res.summary}")

    for idx, att in img_atts:
        _emit_payloads(f"[{idx}] {strip_ansi(att.filename)}", fetch_bytes(idx, att))
    for label, raw_bytes in data_uri_imgs:
        _emit_payloads(f"[HTML {label}]", raw_bytes)

    if not found_any:
        print("  (no QR payloads found)")
    return 0


def _cmd_attach(args: argparse.Namespace) -> int:
    source = GmailSource()
    parsed = source.fetch_message(args.msg_id)

    if args.scan_qr:
        return _scan_qr_attachments(
            parsed,
            lambda _idx, att: source.fetch_attachment(args.msg_id, att.attachment_id),
            full_urls=args.full_urls,
            do_check_url=args.check_url,
            use_cache=not args.no_cache,
        )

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
    static_flags = inspect_attachment(att.filename, data)

    print(f"File:   {strip_ansi(att.filename)} ({len(data)} bytes)")
    print(f"SHA256: {digest}")
    if static_flags:
        print("Static flags:")
        for sf in static_flags:
            print(f"  [!] {sf}")
    else:
        print("Static flags: (none)")

    if args.check_hash:
        res = check_hash(digest, use_cache=not args.no_cache)
        print(f"Intel ({res.provider}): {res.summary}")

    if args.download is not None:
        quarantine_dir = Path("quarantine")
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        stem = f"{_safe_filename(args.msg_id)}_{_safe_filename(att.filename)}"
        out_path = quarantine_dir / f"{stem}.quarantine"
        counter = 1
        while out_path.exists():
            out_path = quarantine_dir / f"{stem}_{counter}.quarantine"
            counter += 1
        out_path.write_bytes(data)
        print(f"Saved:  {out_path} (quarantined with .quarantine extension)")

    return 0


def _modify_source() -> GmailSource:
    # Separate token file so daily triage stays strictly gmail.readonly
    return GmailSource(token_path=DEFAULT_MODIFY_TOKEN_PATH, scopes=GMAIL_MODIFY_SCOPES)


def _cmd_labels() -> int:
    source = GmailSource()
    print_labels_table(source.list_labels())
    return 0


def _cmd_move(args: argparse.Namespace) -> int:
    if len(args.extra) < 2:
        print("tetti: error: usage: tetti move <msg_id> [msg_id ...] <LABEL> [--keep-inbox]", file=sys.stderr)
        return 2
    msg_ids = args.extra[:-1]
    label_name = args.extra[-1]
    source = _modify_source()
    count, resolved = source.move_to_label(
        msg_ids,
        label_name,
        remove_inbox=not args.keep_inbox,
    )
    action = f"Tagged {count} message(s) with" if args.keep_inbox else f"Moved {count} message(s) to"
    print(f"{action} '{resolved}'.")
    return 0


def _cmd_mark_read(msg_ids: list[str]) -> int:
    source = _modify_source()
    count = source.mark_read(msg_ids)
    print(f"Marked {count} message(s) as read (Gmail state only; sender NOT notified).")
    return 0


def _cmd_clean(args: argparse.Namespace) -> int:
    query = args.query
    if args.sender:
        query = f"from:{args.sender}"
    elif not query or query == "in:inbox":
        print('tetti: error: specify --from "<sender>" or -q "<gmail query>" for clean.', file=sys.stderr)
        return 2

    readonly = GmailSource()
    ids, truncated = readonly.list_all_message_ids(query=query, max_total=args.max_clean)
    if not ids:
        print(f"No messages matched query: {query}")
        return 0

    if not args.apply:
        print(f"[DRY RUN] Would move {len(ids)} message(s) to Trash for query: {query}")
        if truncated:
            print(f"[!] Hit --max-clean={args.max_clean} cap — MORE matching messages remain.")
        print(f"Sample IDs: {', '.join(ids[:10])}{' ...' if len(ids) > 10 else ''}")
        print("Re-run with --apply to move them to Trash (never permanently deletes).")
        return 0

    modifier = _modify_source()
    moved = modifier.move_to_trash(ids)
    print(f"Moved {moved} message(s) to Trash for query: {query}")
    if truncated:
        print(f"[!] Hit --max-clean={args.max_clean} cap — re-run to handle remaining matches.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tetti",
        description="Terminal Email Triage & Threat Intelligence (offline-first).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--eml", metavar="PATH", help="Triage a local .eml file offline.")
    parser.add_argument("--plain", action="store_true", help="Disable styled rich panels (plain text).")
    parser.add_argument("--full-urls", action="store_true", help="Show full tracking query strings.")
    parser.add_argument("--iocs", action="store_true", help="Print compact defanged IOCs only.")
    parser.add_argument("--json", action="store_true", help="Print structured JSON output.")
    parser.add_argument(
        "--trusted-authserv",
        default=DEFAULT_TRUSTED_AUTHSERV_ID,
        help=f"Trusted Authentication-Results authserv-id (default: {DEFAULT_TRUSTED_AUTHSERV_ID}).",
    )
    parser.add_argument(
        "--forward-domain",
        default=None,
        help="Comma-separated trusted forwarding domain(s) for Cloudflare cfbounces+ (or set in ~/.config/tetti/config.json).",
    )
    parser.add_argument("--no-cache", action="store_true", help="Bypass 24h local intel cache.")
    parser.add_argument("--check-ip", action="store_true", help="Opt-in IP lookup (AbuseIPDB/VT).")
    parser.add_argument("--check-url", action="store_true", help="Opt-in URL lookup (VT, query stripped).")
    parser.add_argument(
        "target",
        nargs="?",
        help="Command (`list`, `search`, `labels`, `move`, `attach`, `mark-read`, `clean`) or Gmail message ID.",
    )
    parser.add_argument("extra", nargs="*", help="Extra positional args.")
    parser.add_argument("-q", "--query", default="in:inbox", help="Gmail search query for `list`/`clean`.")
    parser.add_argument("--from", dest="sender", default=None, help="Sender filter for `clean`.")
    parser.add_argument("--max", type=int, default=10, help="Max results for `list`/`search` (default: 10).")
    parser.add_argument("--max-clean", type=int, default=500, help="Safety cap for `clean` (default: 500).")
    parser.add_argument("--apply", action="store_true", help="Actually move matched messages to Trash in `clean`.")
    parser.add_argument("--keep-inbox", action="store_true", help="Add label in `move` without removing INBOX.")
    parser.add_argument("--hash", type=int, default=None, help="Stream attachment index to SHA256 + static checks.")
    parser.add_argument("--download", type=int, default=None, help="Save attachment index into ./quarantine/.")
    parser.add_argument("--check-hash", action="store_true", help="Opt-in VT hash-only lookup.")
    parser.add_argument("--scan-qr", action="store_true", help="Opt-in offline QR scan on MIME image attachments.")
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
            parsed = load_eml(eml_path)
            _emit_report(parsed, args)
            if args.scan_qr:
                print()
                _scan_qr_attachments(
                    parsed,
                    lambda idx, _att: read_eml_attachment_bytes(eml_path, idx),
                    full_urls=args.full_urls,
                    do_check_url=args.check_url,
                    use_cache=not args.no_cache,
                )
            return 0

        if args.target == "list":
            return _cmd_list(query=args.query, max_results=args.max)

        if args.target == "search":
            if not args.extra:
                print('tetti: error: usage: tetti search "<gmail query>" [--max N]', file=sys.stderr)
                return 2
            return _cmd_list(query=" ".join(args.extra), max_results=args.max)

        if args.target == "labels":
            return _cmd_labels()

        if args.target == "move":
            return _cmd_move(args)

        if args.target == "attach":
            if not args.extra:
                print("tetti: error: usage: tetti attach <msg_id> [--hash N | --download N] [--check-hash]", file=sys.stderr)
                return 2
            args.msg_id = args.extra[0]
            return _cmd_attach(args)

        if args.target == "mark-read":
            if not args.extra:
                print("tetti: error: usage: tetti mark-read <msg_id> [msg_id ...]", file=sys.stderr)
                return 2
            return _cmd_mark_read(args.extra)

        if args.target == "clean":
            return _cmd_clean(args)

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
