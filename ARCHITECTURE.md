# TETTI Architecture & Security Specification

This document records the threat model, residual risks, decoupled adapter design, and implementation notes for **TETTI** (Terminal Email Triage & Threat Intelligence).

**v1 Target:** Single user, **Gmail first** (`trusted_authserv_id = "mx.google.com"`), cross-platform (**Windows & Kali Linux**).

---

## 1. Threat Model & Honest Boundaries

| Threat Vector | How Standard GUI Clients Fail | TETTI Mitigation | Residual Risk / Caveat |
| :--- | :--- | :--- | :--- |
| **Tracking Pixels & CSS Beacons** | Auto-loads remote `<img>`, `@import`, and external assets on open. | Renders text only; no HTML/CSS engine; zero remote fetches during triage. **Privacy Shield** counts remote images, likely 1x1 pixels, external CSS, tracking params, redirectors, and known ESP/tracker vendors. | If you opt in to `--check-url`, query strings/tokens are stripped before lookup so tracking links aren't triggered. |
| **HTML-Only Emails** | Requires browser-like rendering just to read receipts/alerts. | Offline `HTMLParser` text extractor drops `<head>`, `<script>`, `<style>`, `<noscript>`, `<title>`, `<svg>` and runs ANSI/defang cleanup. Clearly labeled `FROM HTML — OFFLINE, DEFANGED`. | Complex HTML layouts flatten to plain text; check `[HTML LINK AUDIT]` for exact hrefs. |
| **Terminal Escape Injection** | Malicious ANSI/OSC sequences (including OSC 8 clickable links, clipboard/title manipulation). | Strips all ANSI/OSC escape sequences **before** printing to stdout. | Never dump unsanitized raw message bodies to the terminal. |
| **Credential Phishing & Clicks** | Deceptive anchor text, homographs, URL shorteners, accidental clicks. | Defangs URLs, bare domains, and IPs; flags IDN/punycode & mixed-script homographs; offline HTML parser audits `anchor -> href` mismatches on raw hrefs; dims display name vs sender address. | Does **not** stop manual copy-paste into a browser or URL shortener resolution until checked. |
| **Header / Auth Spoofing** | Forged `Received:` lines at the bottom or fake `Authentication-Results:` headers. | Trusts only the top-most `Authentication-Results` matching `trusted_authserv_id` (`mx.google.com`); builds a chronological **hop timeline** with delay deltas; recognizes Cloudflare Email Routing (`cfbounces+...`) SRS forwarding. | `SPF/DKIM/DMARC = PASS` only proves **domain control**, not benign intent (compromised accounts and lookalike domains pass all three). |
| **Malicious Attachments** | Auto-synced locally or opened from GUI mail client. | Gmail API `format=metadata`/`full` keeps attachment bytes on Google's servers; explicit `tetti attach` fetches via `attachments.get`, computes SHA256 + static checks (double extensions, macros, PDF `/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`), optional hash-only VT lookup, and writes to `./quarantine/<id>_<name>.quarantine` only on explicit `--download`. | Local AV still scans bytes once written to `./quarantine/`. If Phase 2 (`himalaya.py`) is added later, verify IMAP partial-fetch behavior. |
| **Over-Privileged / Plaintext Credentials** | Hardcoded app passwords or single broad token. | Separate Gmail OAuth2 tokens: `token.json` (`gmail.readonly`) for daily triage and `token_modify.json` (`gmail.modify`) for `move`/`mark-read`/`clean`. Intel keys live in env vars or `~/.config/tetti/intel.json` (outside repo, UTF-8 BOM safe). | Personal OAuth apps in *Testing* mode expire refresh tokens every 7 days—publish consent screen to *In Production*. |
| **Metadata / Opsec Leak to TI APIs** | Auto-submitting every email's IPs, URLs, or attachments to third-party APIs. | Offline by default; `--check-ip`, `--check-url`, `--check-hash` are explicit opt-in; query strings stripped; never uploads file bytes; 24h local TTL cache. | Submitting a public IP/domain/hash still reveals to VT/AbuseIPDB that *someone* queried it. |

### Explicitly Out of Scope (Known Residual Risks)
- **Remote-image QR codes ("quishing"):** `--scan-qr` (optional `pip install -e ".[qr]"`) decodes **attached/inline MIME images strictly offline in memory**. Remote `<img src="http...">` images are intentionally never fetched to avoid triggering tracking pixels.
- **CSS hidden/invisible text (partial):** Inline styles (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`/`1px`, `color==background`, `color:transparent`) and `BODY_DIVERGENCE_WARNING` are flagged in **Privacy Shield**, but computed styles from external/complex `<style>` rules require a full layout engine and remain out of scope.
- **Non-FlateDecode PDF filters:** `attach_check.py` safely inflates `FlateDecode` (`zlib`) streams (capped at 2 MiB/stream, 50 streams), but does not decode exotic filters like `ASCIIHexDecode`/`LZWDecode` or encrypted PDFs.
- **OS-level disk artifacts:** Pagefile/swap, terminal scrollback, and shell transcript logs can still touch disk even when TETTI itself writes 0 bytes.
- **Full automated sandboxing:** TETTI flags risk and quarantines files; detonating or sanitizing suspicious PDFs/binaries belongs in Dangerzone or an isolated VM.
- **Full mail-client features (compose/reply/send/drafts):** Intentionally excluded from v1 (belongs in optional Phase 2 Himalaya).

---

## 2. Decoupled Component Architecture

```text
  [ Local .eml ]      [ Gmail API (Phase 1) ]      [ Himalaya (Phase 2, opt.) ]
        |                        |                              |
        v                        v                              v
 sources/eml_file.py    sources/gmail_api.py           sources/himalaya.py
        \                        |                              /
         +--------------( ParsedMessage / EmailMessage )-------+
                                 |
         +-----------------------+-----------------------+
         |                       |                       |
         v                       v                       v
   headers.py              sanitize.py             attach_check.py
   - mx.google.com auth    - ANSI/OSC strip        - Double-ext / exec
   - CF SRS forwarding     - Defang + homographs   - Macro Office ext
   - Hop timeline          - Privacy Shield        - PDF action markers
                           - HTML->text fallback
                                 |
                 +---------------+---------------+
                 | (default)                     | (opt-in flags)
                 v                               v
        ui.py (rich / --plain)             intel.py (24h TTL cache)
        --iocs  /  --json                  - AbuseIPDB / VirusTotal
        (0 external calls)                 - Query-stripped URLs
                                           - SHA256 hash only
```

### Licensing & Clean-Room Note
TETTI contains **zero copied third-party source code**. All heuristics (hop timeline, IOC export, static PDF/macro checks, Privacy Shield tracking-param collapsing, sender-domain highlighting) are original pure Python stdlib implementations. External dependencies are limited to `rich` (MIT) and the optional official Google API client libraries (Apache 2.0).

---

## 3. Cross-Platform Paths & Notes (Windows & Kali Linux)

- **Install:** `pip install -e ".[gmail]"` (Windows) | `pipx install -e ".[gmail]"` (Kali Linux, PEP 668 compatible).
- **Config directory:** `~/.config/tetti/` (`credentials.json`, `token.json`, `token_modify.json`, `intel.json`).
  - `intel.json` is parsed with `encoding="utf-8-sig"` to tolerate Windows PowerShell/Notepad UTF-8 BOMs.
- **Cache:** `~/.cache/tetti/intel_cache.json` (24h TTL).
- **Quarantine:** `./quarantine/` (git-ignored, `.quarantine` extension appended).
- **Read status privacy:** `tetti mark-read` removes Gmail's `UNREAD` label via API only—senders are **not** notified.
