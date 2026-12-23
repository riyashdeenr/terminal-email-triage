"""Retro-hacker styled terminal UI helpers for TETTI (using `rich`).

Falls back cleanly to plain text if `rich` is unavailable (e.g. minimal offline env).
"""

from __future__ import annotations

from email.utils import parseaddr, parsedate_to_datetime
from typing import TYPE_CHECKING

from tetti.headers import HeaderReport
from tetti.sanitize import (
    LinkFinding,
    PrivacyShield,
    clean_body_whitespace,
    defang_text,
    html_to_plain_text,
    strip_ansi,
)
from tetti.sources.eml_file import ParsedMessage

if TYPE_CHECKING:
    from tetti.intel import IntelResult
    from tetti.sources.gmail_api import EnvelopeSummary

try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    _HAS_RICH = True
except ImportError:
    _HAS_RICH = False


# Retro-hacker palette: phosphor green, amber, cyan, crisp red
C_GREEN = "bright_green"
C_CYAN = "bright_cyan"
C_AMBER = "yellow"
C_RED = "bright_red"
C_DIM = "dim"
C_BORDER = "green"


def _status_style(value: str) -> str:
    upper = value.upper()
    if upper == "PASS":
        return f"bold {C_GREEN}"
    if upper in {"FAIL", "SOFTFAIL"}:
        return f"bold {C_RED}"
    if upper in {"NONE", "MISSING", "NEUTRAL"}:
        return C_AMBER
    return C_CYAN


def _flag_style(flag: str) -> str:
    upper = flag.upper()
    if any(k in upper for k in ("FAIL", "HOMOGRAPH", "PUNYCODE", "MISMATCH")):
        return f"bold {C_RED}"
    if any(k in upper for k in ("UNTRUSTED", "UNVERIFIED", "NO_TRUSTED")):
        return C_AMBER
    return C_AMBER


def _risk_badge(flags: list[str], spf: str, dmarc: str) -> tuple[str, str]:
    joined = " ".join(flags).upper()
    if any(k in joined for k in ("HOMOGRAPH", "PUNYCODE", "HTML_LINK_MISMATCH", "DMARC_FAIL", "SPF_FAIL")) or dmarc == "FAIL" or spf == "FAIL":
        return "ELEVATED RISK", f"bold {C_RED}"
    if flags:
        return "REVIEW FLAGS", f"bold {C_AMBER}"
    return "CLEAR (VERIFY INTENT)", f"bold {C_GREEN}"


def _sender_domain(sender_raw: str) -> str:
    _, addr = parseaddr(strip_ansi(sender_raw))
    if "@" in addr:
        return addr.rsplit("@", 1)[-1].lower()
    return strip_ansi(sender_raw)


def _short_date(date_raw: str) -> str:
    if not date_raw:
        return ""
    try:
        dt = parsedate_to_datetime(date_raw)
        return dt.strftime("%b %d")
    except Exception:
        return date_raw[:6]


def print_labels_table(labels: list[dict[str, str]]) -> None:
    """Render Gmail labels/folders in a compact retro-hacker table."""
    if not _HAS_RICH:
        for lbl in labels:
            print(f"{lbl.get('name', ''):<30} ({lbl.get('type', '')})")
        return

    console = Console()
    header = Text()
    header.append("[ TETTI ]", style=f"bold {C_GREEN}")
    header.append(" :: ", style=C_DIM)
    header.append(f"{len(labels)} label(s)", style=C_CYAN)
    console.print(header)

    table = Table(
        box=box.SQUARE,
        border_style=C_BORDER,
        header_style=f"bold {C_GREEN}",
        show_lines=False,
        expand=False,
    )
    table.add_column("LABEL", style=C_CYAN, no_wrap=True)
    table.add_column("TYPE", style=C_DIM, no_wrap=True)
    for lbl in sorted(labels, key=lambda x: (x.get("type", ""), x.get("name", "").lower())):
        table.add_row(Text(strip_ansi(lbl.get("name", ""))), Text(lbl.get("type", "")))
    console.print(table)
    console.print(
        Text.assemble(
            ("  browse: ", C_DIM),
            ('tetti list -q "label:<NAME>"', C_CYAN),
            ("   move: ", C_DIM),
            ("tetti move <ID> <NAME>", C_CYAN),
        )
    )


def print_envelope_table(envelopes: list[EnvelopeSummary], query: str) -> None:
    """Render Gmail inbox / search results in a crisp 1-line-per-row retro-hacker table."""
    if not _HAS_RICH:
        if not envelopes:
            print("(no matching messages)")
            return
        print(f"{'ID':<18} {'F':<3} {'DATE':<7} {'FROM':<24} {'SUBJECT'}")
        print("-" * 92)
        for env in envelopes:
            flag = "@" if env.has_attachment else " "
            flag = ("*" if "UNREAD" in env.label_ids else " ") + flag
            print(
                f"{env.message_id:<18} {flag:<3} {_short_date(env.date):<7} "
                f"{_sender_domain(env.sender)[:22]:<24} {strip_ansi(env.subject)[:45]}"
            )
        return

    console = Console()
    header = Text()
    header.append("[ TETTI ]", style=f"bold {C_GREEN}")
    header.append(" :: ", style=C_DIM)
    header.append(f"query=\"{strip_ansi(query)}\"", style=C_CYAN)
    header.append(f" :: {len(envelopes)} hit(s)", style=C_DIM)
    console.print(header)

    if not envelopes:
        console.print(Panel("No matching messages.", border_style=C_AMBER, box=box.SQUARE))
        return

    table = Table(
        box=box.SQUARE,
        border_style=C_BORDER,
        header_style=f"bold {C_GREEN}",
        show_lines=False,
        pad_edge=True,
        expand=True,
    )
    table.add_column("ID", style=C_CYAN, no_wrap=True, width=16)
    table.add_column("FL", style=C_AMBER, no_wrap=True, width=2)
    table.add_column("DATE", style=C_DIM, no_wrap=True, width=6)
    table.add_column("FROM", style=C_CYAN, no_wrap=True, max_width=24, overflow="ellipsis")
    table.add_column("SUBJECT", ratio=1, no_wrap=True, overflow="ellipsis")

    for env in envelopes:
        is_unread = "UNREAD" in env.label_ids
        fl = ("*" if is_unread else " ") + ("@" if env.has_attachment else " ")
        subj_style = "bold white" if is_unread else ""
        table.add_row(
            Text(env.message_id),
            Text(fl),
            Text(_short_date(env.date)),
            Text(_sender_domain(env.sender)),
            Text(strip_ansi(env.subject), style=subj_style),
        )

    console.print(table)
    console.print(
        Text.assemble(
            ("  [*] ", C_AMBER),
            ("unread   ", C_DIM),
            ("[@] ", C_AMBER),
            ("attachment   ", C_DIM),
            ("next: ", C_DIM),
            ("tetti <ID>", C_CYAN),
            ("   search: ", C_DIM),
            ('tetti search "from:..."', C_CYAN),
        )
    )


def _format_delay(seconds: int | None) -> str:
    if seconds is None:
        return ""
    if seconds < 0:
        return f"({seconds}s)"
    if seconds < 60:
        return f"(+{seconds}s)"
    if seconds < 3600:
        return f"(+{seconds // 60}m{seconds % 60:02d}s)"
    return f"(+{seconds // 3600}h{(seconds % 3600) // 60:02d}m)"


def _format_hop_line(hop) -> str:
    src = f"{hop.from_host} [{hop.ip}]" if hop.ip else hop.from_host
    delay = _format_delay(hop.delay_seconds)
    arrow = f" --{delay}--> " if delay else " --> "
    return f"{src}{arrow}{hop.by_host}"


def _shield_summary_text(shield: PrivacyShield) -> str:
    parts: list[str] = []
    if shield.remote_images:
        px = f" ({shield.likely_pixels} likely pixel{'s' if shield.likely_pixels != 1 else ''})" if shield.likely_pixels else ""
        parts.append(f"{shield.remote_images} remote img{'s' if shield.remote_images != 1 else ''} NOT fetched{px}")
    if shield.external_css:
        parts.append(f"{shield.external_css} external CSS load{'s' if shield.external_css != 1 else ''} blocked")
    if shield.total_links:
        parts.append(f"{shield.total_links} link{'s' if shield.total_links != 1 else ''} defanged")
    if shield.tracking_params_hidden:
        parts.append(
            f"{shield.tracking_params_hidden} tracking param{'s' if shield.tracking_params_hidden != 1 else ''} "
            f"across {shield.tracked_links} link{'s' if shield.tracked_links != 1 else ''}"
        )
    if shield.redirectors:
        parts.append(f"{shield.redirectors} redirector{'s' if shield.redirectors != 1 else ''} flagged")
    if shield.hidden_text_blocks:
        reasons = ", ".join(shield.hidden_text_reasons)
        parts.append(f"{shield.hidden_text_blocks} hidden-text block{'s' if shield.hidden_text_blocks != 1 else ''} ({reasons})")
    if shield.tracker_vendors:
        parts.append(f"vendors: {', '.join(shield.tracker_vendors)}")
    if not parts:
        return "0 remote imgs / trackers detected  |  0 bytes leaked"
    return "  |  ".join(parts)


def render_plain_report(
    parsed: ParsedMessage,
    h: HeaderReport,
    flags: list[str],
    html_links: list[LinkFinding],
    intel_lines: list[str],
    shield: PrivacyShield | None = None,
    *,
    full_urls: bool = False,
) -> str:
    """Plain-text report formatter (used by tests and non-rich fallback)."""
    lines: list[str] = [
        f"=== TETTI TRIAGE REPORT | {strip_ansi(parsed.message_id)} ===",
        "",
        "[HEADERS & AUTH]",
        f"  Subject:     {strip_ansi(h.subject)}",
        f"  Date:        {strip_ansi(h.date)}",
        f"  From:        {strip_ansi(h.from_raw)}",
        f"  Reply-To:    {strip_ansi(h.reply_to_raw) or '(none)'}",
        f"  Return-Path: {strip_ansi(h.return_path_raw) or '(none)'}",
    ]
    if h.forwarded_via:
        lines.append(f"  Forwarded:   {strip_ansi(h.forwarded_via)}")
    lines.extend([
        f"  Auth Server: {h.trusted_authserv_id} ({'found' if h.auth_header_found else 'NOT found'})",
        f"  SPF / DKIM / DMARC: {h.spf} / {h.dkim} / {h.dmarc}",
        "  Note: PASS proves domain control only, not benign intent.",
        f"  Origin IP:   {h.origin_ip or '(not determined)'}",
    ])
    if h.relay_ip:
        lines.append(f"  Relay IP:    {h.relay_ip} (Cloudflare forwarding relay)")
    if h.hops:
        lines.append("  Hop Timeline (oldest -> trusted MX):")
        for hop in h.hops:
            lines.append(f"    {_format_hop_line(hop)}")
    lines.extend([
        "",
        "[FLAGS]",
    ])
    if flags:
        for flag in flags:
            lines.append(f"  [!] {strip_ansi(flag)}")
    else:
        lines.append("  (none)")

    if shield is not None:
        lines.append("")
        lines.append("[PRIVACY SHIELD]")
        lines.append(f"  {_shield_summary_text(shield)}")

    if intel_lines:
        lines.append("")
        lines.append("[THREAT INTEL — OPT-IN]")
        lines.extend(intel_lines)

    lines.append("")
    lines.append("[ATTACHMENTS — NOT WRITTEN TO DISK]")
    if parsed.attachments:
        for idx, att in enumerate(parsed.attachments):
            lines.append(
                f"  - [{idx}] {strip_ansi(att.filename)} ({att.content_type}, {att.size_bytes} bytes)"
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
    if parsed.text_plain:
        lines.append("[SANITIZED BODY — DEFANGED]")
        lines.append(clean_body_whitespace(defang_text(parsed.text_plain, full_urls=full_urls)))
    elif parsed.text_html:
        lines.append("[SANITIZED BODY — FROM HTML, OFFLINE, DEFANGED]")
        extracted = html_to_plain_text(parsed.text_html)
        lines.append(clean_body_whitespace(defang_text(extracted, full_urls=full_urls)) or "(no visible text)")
    else:
        lines.append("[SANITIZED BODY — DEFANGED]")
        lines.append("(empty body)")
    return "\n".join(lines)


def print_rich_report(
    parsed: ParsedMessage,
    h: HeaderReport,
    flags: list[str],
    html_links: list[LinkFinding],
    intel_lines: list[str],
    shield: PrivacyShield | None = None,
    *,
    full_urls: bool = False,
) -> None:
    """Render a retro-hacker triage report using `rich` panels."""
    if not _HAS_RICH:
        print(
            render_plain_report(
                parsed,
                h,
                flags,
                html_links,
                intel_lines,
                shield=shield,
                full_urls=full_urls,
            )
        )
        return

    console = Console()
    badge_text, badge_style = _risk_badge(flags, h.spf, h.dmarc)

    # Top banner
    banner = Text()
    banner.append("[ TETTI ] ", style=f"bold {C_GREEN}")
    banner.append(strip_ansi(parsed.message_id), style=C_CYAN)
    banner.append("  |  ", style=C_DIM)
    banner.append(badge_text, style=badge_style)
    console.print(Panel(banner, box=box.SQUARE, border_style=C_BORDER, padding=(0, 1)))

    # Headers & Auth grid
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=C_DIM, no_wrap=True)
    grid.add_column()
    grid.add_row("SUBJECT", Text(strip_ansi(h.subject), style="bold white"))
    grid.add_row("DATE", Text(strip_ansi(h.date)))
    # De-emphasize display name, highlight actual sender email/domain (anti-spoof cue)
    from_text = Text()
    clean_from = strip_ansi(h.from_raw)
    if "<" in clean_from and clean_from.endswith(">"):
        display_part, addr_part = clean_from.rsplit("<", 1)
        from_text.append(display_part, style=C_DIM)
        from_text.append("<", style=C_DIM)
        from_text.append(addr_part[:-1], style=f"bold {C_CYAN}")
        from_text.append(">", style=C_DIM)
    else:
        from_text.append(clean_from, style=f"bold {C_CYAN}")
    grid.add_row("FROM", from_text)
    grid.add_row("REPLY-TO", Text(strip_ansi(h.reply_to_raw)) if h.reply_to_raw else Text("(none)", style=C_DIM))
    grid.add_row("RETURN-PATH", Text(strip_ansi(h.return_path_raw)) if h.return_path_raw else Text("(none)", style=C_DIM))
    if h.forwarded_via:
        grid.add_row("FORWARDED", Text(strip_ansi(h.forwarded_via), style=C_AMBER))

    auth_line = Text()
    auth_line.append("SPF ", style=C_DIM)
    auth_line.append(h.spf, style=_status_style(h.spf))
    auth_line.append("  |  DKIM ", style=C_DIM)
    auth_line.append(h.dkim, style=_status_style(h.dkim))
    auth_line.append("  |  DMARC ", style=C_DIM)
    auth_line.append(h.dmarc, style=_status_style(h.dmarc))
    auth_line.append(f"   ({h.trusted_authserv_id})", style=C_DIM)
    grid.add_row("AUTH", auth_line)
    grid.add_row(
        "ORIGIN IP",
        Text(h.origin_ip, style=f"bold {C_CYAN}") if h.origin_ip else Text("(not determined)", style=C_DIM),
    )
    if h.relay_ip:
        grid.add_row("RELAY IP", Text(f"{h.relay_ip} (Cloudflare forwarding relay)", style=C_DIM))
    if h.hops:
        hop_text = Text()
        for i, hop in enumerate(h.hops):
            if i:
                hop_text.append("\n")
            hop_text.append(strip_ansi(hop.from_host), style="white")
            if hop.ip:
                hop_text.append(f" [{hop.ip}]", style=C_CYAN)
            delay = _format_delay(hop.delay_seconds)
            hop_text.append(f" --{delay}--> " if delay else " --> ", style=C_DIM)
            hop_text.append(
                strip_ansi(hop.by_host),
                style=C_GREEN if hop.trusted_boundary else "white",
            )
        grid.add_row("HOPS", hop_text)
    console.print(
        Panel(
            grid,
            title=f"[bold {C_GREEN}]HEADERS & AUTH[/]",
            title_align="left",
            box=box.SQUARE,
            border_style=C_BORDER,
            padding=(0, 1),
        )
    )

    # Flags panel
    if flags:
        flag_text = Text()
        for i, flag in enumerate(flags):
            if i:
                flag_text.append("\n")
            flag_text.append("[!] ", style=_flag_style(flag))
            flag_text.append(strip_ansi(flag), style=_flag_style(flag))
        flag_border = C_RED if "ELEVATED" in badge_text else C_AMBER
    else:
        flag_text = Text("No heuristic flags raised.", style=C_GREEN)
        flag_border = C_GREEN
    console.print(
        Panel(
            flag_text,
            title=f"[bold {C_GREEN}]FLAGS[/]",
            title_align="left",
            box=box.SQUARE,
            border_style=flag_border,
            padding=(0, 1),
        )
    )

    # Privacy Shield panel
    if shield is not None:
        shield_text = Text(_shield_summary_text(shield), style=f"bold {C_CYAN}")
        shield_border = C_AMBER if (shield.likely_pixels or shield.redirectors) else C_CYAN
        console.print(
            Panel(
                shield_text,
                title=f"[bold {C_CYAN}]PRIVACY SHIELD (OFFLINE)[/]",
                title_align="left",
                box=box.SQUARE,
                border_style=shield_border,
                padding=(0, 1),
            )
        )

    # Opt-in Threat Intel panel (wrap in Text to prevent Rich markup injection)
    if intel_lines:
        console.print(
            Panel(
                Text("\n".join(line.strip() for line in intel_lines)),
                title=f"[bold {C_CYAN}]THREAT INTEL (OPT-IN)[/]",
                title_align="left",
                box=box.SQUARE,
                border_style=C_CYAN,
                padding=(0, 1),
            )
        )

    # Attachments panel
    if parsed.attachments:
        att_text = Text()
        for idx, att in enumerate(parsed.attachments):
            if idx:
                att_text.append("\n")
            att_text.append(f"[{idx}] ", style=C_AMBER)
            att_text.append(strip_ansi(att.filename), style="bold white")
            att_text.append(f"  ({att.content_type}, {att.size_bytes} bytes)", style=C_DIM)
        att_text.append("\n    inspect: ", style=C_DIM)
        att_text.append(f"tetti attach {strip_ansi(parsed.message_id)} --hash 0 --check-hash", style=C_CYAN)
        console.print(
            Panel(
                att_text,
                title=f"[bold {C_AMBER}]ATTACHMENTS (NOT WRITTEN TO DISK)[/]",
                title_align="left",
                box=box.SQUARE,
                border_style=C_AMBER,
                padding=(0, 1),
            )
        )

    # Offline HTML Link Audit panel
    if html_links:
        link_text = Text()
        for i, link in enumerate(html_links):
            if i:
                link_text.append("\n")
            if link.is_redirector:
                link_text.append("[REDIR] ", style=f"bold {C_AMBER}")
            elif link.suspicious:
                link_text.append("[SUSP] ", style=f"bold {C_RED}")
            else:
                link_text.append("[LINK] ", style=C_DIM)
            link_text.append(link.anchor_text, style="white")
            link_text.append(" -> ", style=C_DIM)
            link_text.append(link.href_defanged, style=C_RED if link.suspicious else C_CYAN)
            if link.reason:
                link_text.append(f"\n       └─ {link.reason}", style=C_RED)
        console.print(
            Panel(
                link_text,
                title=f"[bold {C_GREEN}]HTML LINK AUDIT (OFFLINE)[/]",
                title_align="left",
                box=box.SQUARE,
                border_style=C_BORDER,
                padding=(0, 1),
            )
        )

    # Sanitized Body panel
    if parsed.text_plain:
        body_title = f"[bold {C_GREEN}]SANITIZED BODY (DEFANGED)[/]"
        body = clean_body_whitespace(defang_text(parsed.text_plain, full_urls=full_urls))
    elif parsed.text_html:
        body_title = f"[bold {C_GREEN}]SANITIZED BODY (FROM HTML — OFFLINE, DEFANGED)[/]"
        extracted = html_to_plain_text(parsed.text_html)
        body = clean_body_whitespace(defang_text(extracted, full_urls=full_urls)) or "(no visible text)"
    else:
        body_title = f"[bold {C_GREEN}]SANITIZED BODY (DEFANGED)[/]"
        body = "(empty body)"
    console.print(
        Panel(
            Text(body),
            title=body_title,
            title_align="left",
            box=box.SQUARE,
            border_style=C_BORDER,
            padding=(0, 1),
        )
    )
    console.print(
        Text("  PASS proves domain control only, not benign intent.  |  --full-urls  --iocs  --json  --check-ip  --check-url", style=C_DIM)
    )
