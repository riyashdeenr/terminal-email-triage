"""Terminal sanitization, URL defanging, homograph checks, and offline HTML link audit."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlparse

# Strip OSC sequences (including OSC 8 clickable links), DCS/PM/APC, and CSI ANSI codes
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_OTHER_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Match explicit http(s) URLs (including Unicode/IDN hosts)
_URL_RE = re.compile(r"(?i)\b(https?)://([^\s<>'\"\)\]]+)")
# Match bare domains like evil.com/login or sub.payro1l.xyz (avoid trailing punctuation)
_BARE_DOMAIN_RE = re.compile(
    r"(?i)(?<![@/a-z0-9.\[])\b((?:[a-z0-9-]+\.)+(?:com|net|org|xyz|ru|io|co|info|biz|top|click|zip|mov|tk|ml|ga|cf|test|example)(?:/[^\s<>'\"\)\]]*)?)"
)


@dataclass(frozen=True)
class LinkFinding:
    anchor_text: str
    href_defanged: str
    href_raw_host: str
    suspicious: bool
    reason: str


def strip_ansi(text: str) -> str:
    """Remove ANSI/OSC terminal escape sequences (including OSC 8 hyperlinks)."""
    if not text:
        return ""
    cleaned = _OSC_RE.sub("", text)
    cleaned = _CSI_RE.sub("", cleaned)
    cleaned = _OTHER_ESC_RE.sub("", cleaned)
    cleaned = _CTRL_RE.sub("", cleaned)
    return cleaned


def defang_url(url: str) -> str:
    """Defang an explicit http/https URL so terminals will not auto-link it."""
    def _repl(m: re.Match[str]) -> str:
        scheme = m.group(1).lower()
        rest = m.group(2)
        defanged_scheme = "hxxps" if scheme == "https" else "hxxp"
        return f"{defanged_scheme}://{rest.replace('.', '[.]')}"

    return _URL_RE.sub(_repl, url)


def defang_text(text: str) -> str:
    """Strip ANSI escapes and defang explicit URLs and common bare domains."""
    safe = strip_ansi(text)
    safe = defang_url(safe)

    def _bare_repl(m: re.Match[str]) -> str:
        token = m.group(1)
        if "[.]" in token:
            return token
        return token.replace(".", "[.]")

    safe = _BARE_DOMAIN_RE.sub(_bare_repl, safe)
    return safe


def detect_homographs(host: str) -> list[str]:
    """Detect non-ASCII / mixed-script characters or punycode in a domain name."""
    warnings: list[str] = []
    if not host:
        return warnings
    lower = host.lower()
    if "xn--" in lower:
        warnings.append(f"PUNYCODE_DOMAIN ({lower})")
    scripts: set[str] = set()
    has_non_ascii = False
    for ch in host:
        if ord(ch) > 127:
            has_non_ascii = True
            name = unicodedata.name(ch, "")
            if name:
                scripts.add(name.split(" ", 1)[0])
        elif ch.isalpha():
            scripts.add("LATIN")
    if has_non_ascii:
        script_list = ", ".join(sorted(scripts)) or "NON_ASCII"
        try:
            puny = host.encode("idna").decode("ascii")
        except UnicodeError:
            puny = "<invalid-idna>"
        warnings.append(f"HOMOGRAPH_NON_ASCII ({host} -> {puny}; scripts: {script_list})")
    return warnings


class _LinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self._in_a = False
        self._current_href = ""
        self._current_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            href = ""
            for k, v in attrs:
                if k.lower() == "href" and v:
                    href = v.strip()
                    break
            self._in_a = True
            self._current_href = href
            self._current_text = []

    def handle_data(self, data: str) -> None:
        if self._in_a:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_a:
            text = " ".join("".join(self._current_text).split())
            if self._current_href:
                self.links.append((text, self._current_href))
            self._in_a = False
            self._current_href = ""
            self._current_text = []


def audit_html_links(html: str) -> tuple[list[LinkFinding], list[str]]:
    """Parse HTML strictly offline to detect deceptive anchor-vs-href mismatches and homographs."""
    if not html:
        return [], []

    parser = _LinkExtractor()
    parser.feed(html)
    parser.close()

    findings: list[LinkFinding] = []
    homograph_warnings: list[str] = []

    for anchor, href in parser.links:
        clean_anchor = strip_ansi(anchor)
        clean_href = strip_ansi(href)
        parsed = urlparse(clean_href)
        href_host = (parsed.hostname or "").lower()
        defanged = defang_url(clean_href)

        hw = detect_homographs(href_host)
        homograph_warnings.extend(hw)

        suspicious = False
        reasons: list[str] = []

        if hw:
            suspicious = True
            reasons.append("homograph/punycode host")

        # Check if anchor text looks like a URL/domain pointing elsewhere
        anchor_url_match = _URL_RE.search(clean_anchor)
        anchor_domain_match = _BARE_DOMAIN_RE.search(clean_anchor)
        claimed_host = ""
        if anchor_url_match:
            claimed_parsed = urlparse(anchor_url_match.group(0))
            claimed_host = (claimed_parsed.hostname or "").lower()
        elif anchor_domain_match:
            claimed_host = anchor_domain_match.group(1).split("/", 1)[0].lower()

        if claimed_host and href_host and claimed_host != href_host:
            if not href_host.endswith("." + claimed_host):
                suspicious = True
                reasons.append(f"anchor claims {claimed_host}, links to {href_host}")

        findings.append(
            LinkFinding(
                anchor_text=defang_text(clean_anchor) if clean_anchor else "(empty)",
                href_defanged=defanged,
                href_raw_host=href_host,
                suspicious=suspicious,
                reason="; ".join(reasons),
            )
        )

    return findings, sorted(set(homograph_warnings))


def extract_urls_and_homographs(text: str) -> list[str]:
    """Scan plain text for IDN/punycode homographs in URLs."""
    warnings: list[str] = []
    for m in _URL_RE.finditer(text or ""):
        host = m.group(2).split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]
        warnings.extend(detect_homographs(host))
    return sorted(set(warnings))


def extract_raw_urls(text: str) -> list[str]:
    """Extract unique explicit http/https URLs from text."""
    seen: list[str] = []
    for m in _URL_RE.finditer(text or ""):
        url = m.group(0).rstrip(".,;:")
        if url not in seen:
            seen.append(url)
    return seen


def clean_body_whitespace(text: str) -> str:
    """Collapse ugly HTML-to-plain runs of spaces and excess blank lines."""
    if not text:
        return ""
    lines = [re.sub(r"[ \t]{2,}", " ", line).strip() for line in text.replace("\r\n", "\n").splitlines()]
    collapsed: list[str] = []
    blank_run = 0
    for line in lines:
        if not line:
            blank_run += 1
            if blank_run <= 1:
                collapsed.append("")
        else:
            blank_run = 0
            collapsed.append(line)
    return "\n".join(collapsed).strip()
