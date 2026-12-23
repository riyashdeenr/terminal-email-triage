"""Blue Team RFC 822 header and authentication triage (offline)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from email.message import EmailMessage
from email.utils import parseaddr, parsedate_to_datetime

DEFAULT_TRUSTED_AUTHSERV_ID = "mx.google.com"
DEFAULT_FORWARD_DOMAINS: tuple[str, ...] = ("rahmanr.com",)

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_IPV6_RE = re.compile(r"\b([0-9a-fA-F:]{2,39})\b")
_AUTH_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z0-9_-]+)", re.IGNORECASE)
_INTERNAL_GOOGLE_HOST_RE = re.compile(r"(?:^|\.)(?:google\.com|gmail\.com|googlemail\.com)$", re.IGNORECASE)
_CLOUDFLARE_EMAIL_HOST_RE = re.compile(r"(?:^|\.)cloudflare-email\.net$", re.IGNORECASE)
_INTERNAL_GOOGLE_IPV6_RE = re.compile(r"^2002:a05:", re.IGNORECASE)

# Common impersonated brands -> expected domain substrings
_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "google": ("google.com", "gmail.com", "youtube.com"),
    "apple": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "office.com", "outlook.com", "live.com"),
    "amazon": ("amazon.com", "amazon.sg", "amazonses.com", "aws.amazon.com"),
    "cloudflare": ("cloudflare.com",),
    "linkedin": ("linkedin.com",),
    "trezor": ("trezor.io",),
    "ledger": ("ledger.com",),
    "dbs": ("dbs.com", "dbs.com.sg"),
    "ocbc": ("ocbc.com",),
    "uob": ("uob.com.sg", "uobgroup.com"),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "singpost": ("singpost.com",),
}
_DISPLAY_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")


@dataclass(frozen=True)
class ReceivedHop:
    from_host: str
    by_host: str
    ip: str | None
    timestamp: datetime | None
    delay_seconds: int | None = None
    trusted_boundary: bool = False


@dataclass
class HeaderReport:
    from_raw: str
    from_addr: str
    reply_to_raw: str
    reply_to_addr: str
    return_path_raw: str
    return_path_addr: str
    subject: str
    date: str
    trusted_authserv_id: str
    auth_header_found: bool = False
    untrusted_auth_headers: int = 0
    spf: str = "MISSING"
    dkim: str = "MISSING"
    dmarc: str = "MISSING"
    origin_ip: str | None = None
    origin_received_hop: str | None = None
    relay_ip: str | None = None
    forwarded_via: str | None = None
    hops: list[ReceivedHop] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)


def _domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def _extract_public_ip(text: str) -> str | None:
    """Return the first globally routable IPv4 (or IPv6) address in text."""
    for match in _IPV4_RE.findall(text):
        try:
            ip = ipaddress.ip_address(match)
            if ip.is_global:
                return str(ip)
        except ValueError:
            continue
    for match in _IPV6_RE.findall(text):
        if ":" not in match:
            continue
        try:
            ip = ipaddress.ip_address(match)
            if ip.is_global:
                return str(ip)
        except ValueError:
            continue
    return None


def _is_trusted_by_host(received_line: str, trusted_authserv_id: str) -> bool:
    """Check if a Received header's `by <host>` belongs to our trusted MX boundary."""
    m = re.search(r"\bby\s+([^\s;()]+)", received_line, re.IGNORECASE)
    if not m:
        return False
    host = m.group(1).lower().rstrip(".")
    if host == trusted_authserv_id.lower():
        return True
    if trusted_authserv_id.lower() == "mx.google.com" and _INTERNAL_GOOGLE_HOST_RE.search(host):
        return True
    return False


def _domain_matches(domain: str, allowed: tuple[str, ...]) -> bool:
    d = domain.lower().rstrip(".")
    return any(d == a or d.endswith("." + a) for a in allowed)


def analyze_headers(
    msg: EmailMessage,
    trusted_authserv_id: str = DEFAULT_TRUSTED_AUTHSERV_ID,
    trusted_forward_domains: tuple[str, ...] = DEFAULT_FORWARD_DOMAINS,
) -> HeaderReport:
    """Analyze sender alignment, trusted Authentication-Results, and Received hops."""
    from_raw = str(msg.get("From", "")).strip()
    reply_to_raw = str(msg.get("Reply-To", "")).strip()
    return_path_raw = str(msg.get("Return-Path", "")).strip()

    from_display, from_addr = parseaddr(from_raw)
    _, reply_to_addr = parseaddr(reply_to_raw)
    _, return_path_addr = parseaddr(return_path_raw)
    from_addr = from_addr.lower()
    reply_to_addr = reply_to_addr.lower()
    return_path_addr = return_path_addr.lower()

    report = HeaderReport(
        from_raw=from_raw,
        from_addr=from_addr,
        reply_to_raw=reply_to_raw,
        reply_to_addr=reply_to_addr,
        return_path_raw=return_path_raw,
        return_path_addr=return_path_addr,
        subject=str(msg.get("Subject", "")).strip(),
        date=str(msg.get("Date", "")).strip(),
        trusted_authserv_id=trusted_authserv_id,
    )

    # 0. Duplicate header spoofing & malformed-header warnings
    all_from = msg.get_all("From", [])
    if len(all_from) > 1:
        report.flags.append(f"MULTIPLE_FROM_HEADERS ({len(all_from)})")
    all_reply_to = msg.get_all("Reply-To", [])
    if len(all_reply_to) > 1:
        report.flags.append(f"MULTIPLE_REPLY_TO_HEADERS ({len(all_reply_to)})")
    all_return_path = msg.get_all("Return-Path", [])
    if len(all_return_path) > 1:
        report.flags.append(f"MULTIPLE_RETURN_PATH_HEADERS ({len(all_return_path)})")
    malformed = msg.get_all("X-Tetti-Malformed-Header", [])
    if malformed:
        report.flags.append(f"MALFORMED_HEADERS_SKIPPED ({len(malformed)}: {', '.join(str(m) for m in malformed[:3])})")

    # 1. Sender alignment & display-name impersonation checks
    from_dom = _domain_of(from_addr)
    reply_dom = _domain_of(reply_to_addr)
    ret_dom = _domain_of(return_path_addr)

    if reply_to_addr and reply_to_addr != from_addr:
        if reply_dom != from_dom:
            report.flags.append(f"REPLY_TO_DOMAIN_MISMATCH ({from_dom} != {reply_dom})")
        else:
            report.flags.append(f"REPLY_TO_ADDRESS_DIFFERS ({from_addr} != {reply_to_addr})")

    # Only trust cfbounces+ SRS rewrite for configured user forwarding domains
    if return_path_addr.startswith("cfbounces+") and _domain_matches(ret_dom, trusted_forward_domains):
        report.forwarded_via = f"Cloudflare Email Routing ({ret_dom})"

    if return_path_addr and from_dom and ret_dom and ret_dom != from_dom:
        if not report.forwarded_via:
            report.flags.append(f"RETURN_PATH_DOMAIN_MISMATCH ({from_dom} != {ret_dom})")

    # Check display name for spoofed embedded email or known brand mismatch
    if from_display and from_dom:
        disp_low = from_display.lower()
        embedded_match = _DISPLAY_EMAIL_RE.search(from_display)
        if embedded_match:
            claimed_dom = embedded_match.group(1).lower()
            if claimed_dom != from_dom and not from_dom.endswith("." + claimed_dom):
                report.flags.append(
                    f"DISPLAY_NAME_EMAIL_MISMATCH (display claims {claimed_dom}, real sender {from_dom})"
                )
        for brand, expected in _BRAND_DOMAINS.items():
            if re.search(rf"\b{re.escape(brand)}\b", disp_low):
                if not _domain_matches(from_dom, expected):
                    report.flags.append(
                        f"DISPLAY_NAME_BRAND_MISMATCH (claims '{brand}', real domain '{from_dom}')"
                    )
                break

    # 2. Authentication-Results: trust ONLY the top-most header matching authserv-id
    auth_headers = msg.get_all("Authentication-Results", [])
    unexpected_untrusted = 0
    for raw_hdr in auth_headers:
        hdr = str(raw_hdr).strip()
        authserv = hdr.split(";", 1)[0].strip().lower()
        if authserv == trusted_authserv_id.lower() and not report.auth_header_found:
            report.auth_header_found = True
            for key, val in _AUTH_RESULT_RE.findall(hdr):
                k = key.lower()
                v = val.upper()
                if k == "spf" and report.spf == "MISSING":
                    report.spf = v
                elif k == "dkim" and report.dkim == "MISSING":
                    report.dkim = v
                elif k == "dmarc" and report.dmarc == "MISSING":
                    report.dmarc = v
        elif authserv != trusted_authserv_id.lower():
            report.untrusted_auth_headers += 1
            # Don't spam alert fatigue for Cloudflare's expected forwarding auth header
            if not (report.forwarded_via and _CLOUDFLARE_EMAIL_HOST_RE.search(authserv)):
                unexpected_untrusted += 1

    if not report.auth_header_found:
        report.flags.append(f"NO_TRUSTED_AUTH_RESULTS (expected {trusted_authserv_id})")
    if unexpected_untrusted > 0:
        report.flags.append(f"UNTRUSTED_AUTH_HEADERS_IGNORED ({unexpected_untrusted})")
    if report.spf in {"FAIL", "SOFTFAIL"}:
        report.flags.append(f"SPF_{report.spf}")
    if report.dkim == "FAIL":
        report.flags.append("DKIM_FAIL")
    if report.dmarc == "FAIL":
        report.flags.append("DMARC_FAIL")

    # 3. Parse Received headers into a chronological hop timeline (oldest -> newest)
    #    Filter Google internal 2002:a05:* routing noise.
    received_headers = msg.get_all("Received", [])
    raw_hops: list[ReceivedHop] = []
    for raw_rec in received_headers:
        rec = " ".join(str(raw_rec).split())
        from_m = re.search(r"\bfrom\s+([^\s;()]+)", rec, re.IGNORECASE)
        by_m = re.search(r"\bby\s+([^\s;()]+)", rec, re.IGNORECASE)
        from_host = from_m.group(1).rstrip(".") if from_m else "(unknown)"
        by_host = by_m.group(1).rstrip(".") if by_m else "(unknown)"
        ip = _extract_public_ip(rec)
        # Skip noisy Google internal IPv6 hops
        if from_host == "(unknown)" and ip and _INTERNAL_GOOGLE_IPV6_RE.match(ip):
            continue
        trusted = _is_trusted_by_host(rec, trusted_authserv_id)
        ts: datetime | None = None
        if ";" in rec:
            date_part = rec.rsplit(";", 1)[-1].strip()
            try:
                ts = parsedate_to_datetime(date_part)
            except Exception:
                ts = None
        raw_hops.append(
            ReceivedHop(
                from_host=from_host,
                by_host=by_host,
                ip=ip,
                timestamp=ts,
                trusted_boundary=trusted,
            )
        )
        if not report.origin_ip and trusted and ip:
            report.origin_ip = ip
            report.origin_received_hop = rec

    # Reverse to chronological order (sender -> ... -> trusted MX) and compute delays
    chrono_hops: list[ReceivedHop] = []
    prev_ts: datetime | None = None
    for hop in reversed(raw_hops):
        delay: int | None = None
        if prev_ts is not None and hop.timestamp is not None:
            try:
                delay = int((hop.timestamp - prev_ts).total_seconds())
            except Exception:
                delay = None
        chrono_hops.append(
            ReceivedHop(
                from_host=hop.from_host,
                by_host=hop.by_host,
                ip=hop.ip,
                timestamp=hop.timestamp,
                delay_seconds=delay,
                trusted_boundary=hop.trusted_boundary,
            )
        )
        if hop.timestamp is not None:
            prev_ts = hop.timestamp
    report.hops = chrono_hops

    # If forwarded via Cloudflare Email Routing, step one hop upstream so --check-ip
    # inspects the actual sender IP instead of Cloudflare's relay IP.
    if report.forwarded_via and len(chrono_hops) >= 2:
        last_hop = chrono_hops[-1]
        prev_hop = chrono_hops[-2]
        if (
            _CLOUDFLARE_EMAIL_HOST_RE.search(last_hop.from_host)
            and _CLOUDFLARE_EMAIL_HOST_RE.search(prev_hop.by_host)
            and prev_hop.ip
        ):
            report.relay_ip = last_hop.ip
            report.origin_ip = prev_hop.ip

    if not report.origin_ip and received_headers:
        top_rec = " ".join(str(received_headers[0]).split())
        ip = _extract_public_ip(top_rec)
        if ip and not _INTERNAL_GOOGLE_IPV6_RE.match(ip):
            report.origin_ip = ip
            report.origin_received_hop = top_rec
            report.flags.append("ORIGIN_IP_UNVERIFIED_BOUNDARY")

    return report
