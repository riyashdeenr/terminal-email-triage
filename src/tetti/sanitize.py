"""Terminal sanitization, URL defanging, homograph checks, and offline HTML link audit."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlsplit, urlunsplit

# Strip OSC sequences (including OSC 8 clickable links), DCS/PM/APC, and CSI ANSI codes
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_OTHER_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Match explicit http(s) URLs (including Unicode/IDN hosts)
_URL_RE = re.compile(r"(?i)\b(https?)://([^\s<>'\"\)\]]+)")
# Match bare domains like evil.com/login or sub.payro1l.xyz (expanded TLDs)
_BARE_DOMAIN_RE = re.compile(
    r"(?i)(?<![@/a-z0-9.\[])\b((?:[a-z0-9-]+\.)+(?:com|net|org|xyz|ru|io|co|info|biz|top|click|zip|mov|tk|ml|ga|cf|sg|ai|dev|app|bank|gov|uk|ph|cc|ws|me|shop|online|live|site|vip|icu|club|support|security|test|example)(?:/[^\s<>'\"\)\]]*)?)"
)
_URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "lnkd.in",
        "rb.gy",
        "is.gd",
        "ow.ly",
        "goo.gl",
        "shorturl.at",
        "cutt.ly",
    }
)
_DANGEROUS_SCHEMES = frozenset({"javascript", "data", "vbscript"})


_TRACKING_PARAM_PREFIXES = ("utm_", "mc_", "trk", "ga_", "pk_")
_TRACKING_PARAM_NAMES = frozenset(
    {
        "fbclid",
        "gclid",
        "dclid",
        "msclkid",
        "twclid",
        "yclid",
        "lipi",
        "midtoken",
        "midsig",
        "eid",
        "loid",
        "mkt_tok",
        "s_kwcid",
        "vero_id",
        "oly_anon_id",
        "oly_enc_id",
        "_hsenc",
        "_hsmi",
        "hsctatracking",
        "igshid",
    }
)
_PIXEL_PATH_RE = re.compile(r"(?i)(?:pixel|beacon|/open\b|track|1x1|/t\.gif|/o\.gif|wf/open)")
_CSS_EXT_URL_RE = re.compile(r"(?i)(?:@import\s+['\"]?https?://|url\(\s*['\"]?https?://)")


@dataclass(frozen=True)
class LinkFinding:
    anchor_text: str
    href_defanged: str
    href_raw_host: str
    suspicious: bool
    reason: str
    tracking_param_count: int = 0
    is_redirector: bool = False
    href_raw: str = ""


@dataclass(frozen=True)
class PrivacyShield:
    remote_images: int = 0
    likely_pixels: int = 0
    external_css: int = 0
    total_links: int = 0
    tracked_links: int = 0
    tracking_params_hidden: int = 0
    redirectors: int = 0
    tracker_vendors: tuple[str, ...] = ()
    hidden_text_blocks: int = 0
    hidden_text_reasons: tuple[str, ...] = ()


_CSS_PROP_RE = re.compile(r"([a-zA-Z-]+)\s*:\s*([^;]+)")


def _detect_inline_hidden_css(style_attr: str) -> str | None:
    """Return a short reason if inline CSS hides text (phishing / prompt-injection cue)."""
    if not style_attr:
        return None
    props: dict[str, str] = {}
    for k, v in _CSS_PROP_RE.findall(style_attr):
        props[k.strip().lower()] = v.strip().lower().replace("!important", "").strip()

    if props.get("display") == "none":
        return "display:none"
    if props.get("visibility") == "hidden":
        return "visibility:hidden"
    opacity = props.get("opacity", "")
    if opacity in {"0", "0.0", "0.00", ".0"}:
        return "opacity:0"
    font_size = props.get("font-size", "").replace(" ", "")
    if font_size in {"0", "0px", "0pt", "0em", "0rem", "1px", "1pt"}:
        return f"font-size:{font_size}"
    color = props.get("color", "").replace(" ", "")
    bg = (props.get("background-color") or props.get("background") or "").replace(" ", "")
    if color and bg and color == bg:
        return "color==background"
    if color in {"transparent"}:
        return "color:transparent"
    return None


_TRACKER_VENDOR_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("LinkedIn", re.compile(r"(?i)(?:^|\.)linkedin\.com$")),
    ("SendGrid", re.compile(r"(?i)(?:^|\.)(?:sendgrid\.net|ct\.sendgrid\.net)$")),
    ("Mailchimp", re.compile(r"(?i)(?:^|\.)(?:list-manage\.com|mailchi\.mp|mcsv\.net)$")),
    ("HubSpot", re.compile(r"(?i)(?:^|\.)(?:hs-analytics\.net|hubspotlinks\.com|hs-email\.net)$")),
    ("Mailgun", re.compile(r"(?i)(?:^|\.)mailgun\.(?:org|net)$")),
    ("Braze", re.compile(r"(?i)(?:^|\.)braze\.com$")),
    ("Klaviyo", re.compile(r"(?i)(?:^|\.)(?:klaviyo\.com|klclick\.com)$")),
    ("Amazon SES", re.compile(r"(?i)(?:^|\.)awstrack\.me$")),
    ("Salesforce", re.compile(r"(?i)(?:^|\.)(?:exacttarget\.com|force\.com)$")),
    ("Postmark", re.compile(r"(?i)(?:^|\.)pstmrk\.it$")),
]


def _detect_tracker_vendor(host: str) -> str | None:
    for label, pattern in _TRACKER_VENDOR_PATTERNS:
        if pattern.search(host):
            return label
    return None


def _is_tracking_param(name: str) -> bool:
    low = name.lower()
    if low in _TRACKING_PARAM_NAMES:
        return True
    return any(low.startswith(prefix) for prefix in _TRACKING_PARAM_PREFIXES)


def _has_embedded_url_param(query: str) -> bool:
    for _, val in parse_qsl(query, keep_blank_values=True):
        decoded = unquote(val)
        if re.match(r"(?i)^https?://", decoded):
            return True
    return False


def format_url_for_display(url: str, *, full_urls: bool = False) -> tuple[str, int]:
    """Defang a URL and optionally collapse known tracking query parameters.

    Returns (display_string, hidden_tracking_param_count).
    """
    if not url or not _URL_RE.match(url):
        return defang_url(url), 0

    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not pairs:
        return defang_url(url), 0

    kept: list[tuple[str, str]] = []
    hidden = 0
    for k, v in pairs:
        if _is_tracking_param(k):
            hidden += 1
        else:
            kept.append((k, v))

    if full_urls or hidden == 0:
        return defang_url(url), hidden

    rebuilt = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(kept), parts.fragment))
    label = "param" if hidden == 1 else "params"
    return f"{defang_url(rebuilt)}  [+{hidden} tracking {label}]", hidden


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


def defang_text(text: str, *, full_urls: bool = False) -> str:
    """Strip ANSI escapes and defang explicit URLs (optionally collapsing tracking params)."""
    safe = strip_ansi(text)

    def _url_repl(m: re.Match[str]) -> str:
        raw_url = m.group(0)
        display, _ = format_url_for_display(raw_url, full_urls=full_urls)
        return display

    safe = _URL_RE.sub(_url_repl, safe)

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
        self.remote_images: int = 0
        self.likely_pixels: int = 0
        self.external_css: int = 0
        self.hidden_text_blocks: int = 0
        self.hidden_text_reasons: set[str] = set()
        self._in_a = False
        self._in_style = False
        self._hidden_stack: list[str | None] = []
        self._hidden_has_text: list[bool] = []
        self._current_href = ""
        self._current_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        # Check inline CSS for remote loads
        style_attr = attr_map.get("style", "")
        if style_attr:
            self.external_css += len(_CSS_EXT_URL_RE.findall(style_attr))

        if t == "style":
            self._in_style = True
            return

        if t == "img":
            src = attr_map.get("src", "").strip()
            if re.match(r"(?i)^https?://", src):
                self.remote_images += 1
                width = attr_map.get("width", "").strip().lower().removesuffix("px")
                height = attr_map.get("height", "").strip().lower().removesuffix("px")
                tiny = (width in {"0", "1"}) or (height in {"0", "1"})
                hidden_style = "display:none" in style_attr.lower().replace(" ", "") or "visibility:hidden" in style_attr.lower().replace(" ", "")
                pixel_path = bool(_PIXEL_PATH_RE.search(src))
                if tiny or hidden_style or pixel_path:
                    self.likely_pixels += 1
            return

        if t not in {"br", "hr", "meta", "link", "input"}:
            reason = _detect_inline_hidden_css(style_attr)
            self._hidden_stack.append(reason)
            self._hidden_has_text.append(False)

        if t == "a":
            href = attr_map.get("href", "").strip()
            self._in_a = True
            self._current_href = href
            self._current_text = []

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self.external_css += len(_CSS_EXT_URL_RE.findall(data))
            return
        if data and data.strip():
            for idx in range(len(self._hidden_stack) - 1, -1, -1):
                if self._hidden_stack[idx] is not None:
                    self._hidden_has_text[idx] = True
                    break
        if self._in_a:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "style":
            self._in_style = False
            return
        if t == "a" and self._in_a:
            text = " ".join("".join(self._current_text).split())
            if self._current_href:
                self.links.append((text, self._current_href))
            self._in_a = False
            self._current_href = ""
            self._current_text = []
        if t not in {"br", "hr", "meta", "link", "input"} and self._hidden_stack:
            reason = self._hidden_stack.pop()
            has_text = self._hidden_has_text.pop()
            if reason and has_text:
                self.hidden_text_blocks += 1
                self.hidden_text_reasons.add(reason)


def audit_html_links(
    html: str,
    *,
    full_urls: bool = False,
) -> tuple[list[LinkFinding], list[str], PrivacyShield]:
    """Parse HTML strictly offline for link mismatches, homographs, and tracker counts."""
    if not html:
        return [], [], PrivacyShield()

    parser = _LinkExtractor()
    parser.feed(html)
    parser.close()

    findings: list[LinkFinding] = []
    homograph_warnings: list[str] = []
    tracked_links = 0
    total_hidden_params = 0
    redirectors = 0
    vendors: set[str] = set()

    for anchor, href in parser.links:
        clean_anchor = strip_ansi(anchor)
        clean_href = strip_ansi(href)
        parsed = urlparse(clean_href)
        href_host = (parsed.hostname or "").lower()
        display_href, hidden_count = format_url_for_display(clean_href, full_urls=full_urls)
        is_redirector = _has_embedded_url_param(parsed.query)

        if hidden_count > 0:
            tracked_links += 1
            total_hidden_params += hidden_count
            vendor = _detect_tracker_vendor(href_host)
            if vendor:
                vendors.add(vendor)
        if is_redirector:
            redirectors += 1
            vendor = _detect_tracker_vendor(href_host)
            if vendor:
                vendors.add(vendor)

        hw = detect_homographs(href_host)
        homograph_warnings.extend(hw)

        suspicious = False
        reasons: list[str] = []

        if parsed.scheme.lower() in _DANGEROUS_SCHEMES:
            suspicious = True
            reasons.append(f"dangerous URI scheme ({parsed.scheme.lower()}:)")

        if href_host in _URL_SHORTENERS:
            suspicious = True
            reasons.append(f"URL shortener hides destination ({href_host})")

        if hw:
            suspicious = True
            reasons.append("homograph/punycode host")

        # Always run mismatch check against the raw host, never the collapsed display string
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
                href_defanged=display_href,
                href_raw_host=href_host,
                suspicious=suspicious,
                reason="; ".join(reasons),
                tracking_param_count=hidden_count,
                is_redirector=is_redirector,
                href_raw=clean_href,
            )
        )

    shield = PrivacyShield(
        remote_images=parser.remote_images,
        likely_pixels=parser.likely_pixels,
        external_css=parser.external_css,
        total_links=len(findings),
        tracked_links=tracked_links,
        tracking_params_hidden=total_hidden_params,
        redirectors=redirectors,
        tracker_vendors=tuple(sorted(vendors)),
        hidden_text_blocks=parser.hidden_text_blocks,
        hidden_text_reasons=tuple(sorted(parser.hidden_text_reasons)),
    )
    return findings, sorted(set(homograph_warnings)), shield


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


_SKIP_TEXT_TAGS = frozenset({"head", "script", "style", "noscript", "title", "svg"})
_BLOCK_TAGS = frozenset({"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "hr", "table", "section"})


class _PlainTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _SKIP_TEXT_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth == 0 and t in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _SKIP_TEXT_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth == 0 and t in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._chunks.append(data)

    def get_text(self) -> str:
        return "".join(self._chunks)


def html_to_plain_text(html: str) -> str:
    """Safely extract text nodes from HTML strictly offline (no rendering, no fetches)."""
    if not html:
        return ""
    parser = _PlainTextExtractor()
    parser.feed(html)
    parser.close()
    return clean_body_whitespace(strip_ansi(parser.get_text()))


def check_body_divergence(text_plain: str, text_html: str) -> str | None:
    """Warn if text/plain and extracted text/html share suspiciously little vocabulary."""
    if not text_plain or not text_html:
        return None
    html_text = html_to_plain_text(text_html)
    plain_words = {w for w in re.findall(r"[a-zA-Z]{4,}", text_plain.lower())}
    html_words = {w for w in re.findall(r"[a-zA-Z]{4,}", html_text.lower())}
    # Only flag when both parts contain meaningful prose
    if len(plain_words) < 8 or len(html_words) < 8:
        return None
    overlap = len(plain_words & html_words) / min(len(plain_words), len(html_words))
    if overlap < 0.20:
        return f"BODY_DIVERGENCE_WARNING (text/plain vs text/html overlap={overlap:.0%})"
    return None
