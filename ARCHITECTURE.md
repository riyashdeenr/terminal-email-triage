# TETTI Architecture & Security Specification

This document records the honest threat model, explicit out-of-scope residual risks, decoupled adapter architecture, and known gotchas for **TETTI** (Terminal Email Triage & Threat Intelligence).

**v1 Target:** Single user, **Gmail first** (`trusted_authserv_id = "mx.google.com"`), cross-platform (**Windows & Kali Linux**).

---

## 1. Threat Model & Honest Boundaries

| Threat Vector | How Standard GUI Clients Fail | TETTI Mitigation | Residual Risk / Caveat |
| :--- | :--- | :--- | :--- |
| **Tracking Pixels & CSS Beacons** | Auto-loads remote `<img>`, `@import`, and external assets on open. | Renders text only; no HTML/CSS engine; zero remote fetches during triage. | If you opt in to `--check-url`, query strings/tokens are stripped before lookup so tracking links aren't triggered. |
| **Terminal Escape Injection** | Malicious ANSI/OSC sequences (including OSC 8 clickable links, clipboard/title manipulation). | Strips all ANSI/OSC escape sequences **before** printing to stdout. | Depends on thorough stripping; never dump unsanitized raw message bodies to the terminal. |
| **Credential Phishing & Clicks** | Deceptive anchor text, homographs, URL shorteners, accidental clicks. | Defangs URLs, bare domains, and IPs; flags IDN/punycode & mixed-script homographs; offline HTML parser audits `anchor -> href` mismatches. | Does **not** stop manual copy-paste into a browser or URL shortener resolution until checked. |
| **Header / Auth Spoofing** | Forged `Received:` lines at the bottom or fake `Authentication-Results:` headers. | Trusts only the top-most `Authentication-Results` matching `trusted_authserv_id` (`mx.google.com`); walks `Received:` **top-down** to the first external hop. | `SPF/DKIM/DMARC = PASS` only proves **domain control**, not benign intent (compromised accounts and lookalike domains pass all three). |
| **Malicious Attachments** | Auto-synced locally or opened from GUI mail client. | Gmail API `format=metadata`/`full` keeps attachment bytes on Google's servers; explicit `tetti attach` fetches via `attachments.get`, hashes SHA256 (hash-only VT lookup), and writes only to `./quarantine/` on consent. | Local AV still scans bytes once written to `./quarantine/`. If Phase 2 (`himalaya.py`) is added later, verify IMAP partial-fetch behavior. |
| **Plaintext Credentials** | Hardcoded app passwords in config files. | Phase 1 uses Gmail API OAuth2 (`gmail.readonly` → `gmail.modify`); Phase 2 Himalaya uses `backend.auth.cmd` (OS secret store); intel API keys via env vars or keyring. | Secret store setup differs between Windows and Kali. Personal OAuth apps in *Testing* mode expire refresh tokens every 7 days unless published to *In Production*. |
| **Metadata / Opsec Leak to TI APIs** | Auto-submitting every email's IPs, URLs, or attachments to third-party APIs. | Offline by default; `--check-ip`, `--check-url`, `--check-hash` are explicit opt-in; query strings stripped; never uploads file bytes; local TTL cache. | Submitting a public IP/domain/hash still reveals to VT/AbuseIPDB that *someone* queried it. |

### Explicitly Out of Scope (Known Residual Risks for v1)
- **QR codes in images ("quishing"):** Invisible in text mode unless you later opt in to downloading an image and decoding it offline.
- **OS-level disk artifacts:** Pagefile/swap, terminal scrollback, and shell transcript logs can still touch disk even when TETTI itself writes 0 bytes.
- **Full automated sandboxing:** TETTI flags risk and quarantines files; detonating or sanitizing suspicious PDFs/binaries belongs in Dangerzone or an isolated VM.
- **Multi-provider / multi-user support:** Gmail only in v1; other providers can be added later by configuring `trusted_authserv_id` and a Himalaya account (or a new source adapter).

---

## 2. Decoupled Component Architecture

```text
  [ Local .eml ]      [ Gmail API (Phase 1) ]      [ Himalaya (Phase 2, opt.) ]
        |                        |                              |
        v                        v                              v
 sources/eml_file.py    sources/gmail_api.py           sources/himalaya.py
        \                        |                              /
         +--------------( RFC 822 / Message )------------------+
                                 |
                                 v
                   +---------------------------+
                   |        tetti Core         |
                   |  - headers.py (auth/hops) |
                   |  - sanitize.py (defang,   |
                   |    ANSI strip, HTML audit)|
                   +-------------+-------------+
                                 |
                   +-------------+-------------+
                   | (default)                 | (opt-in flags)
                   v                           v
          Terminal Output              intel.py (TTL cache)
         (0 external calls)         - AbuseIPDB / VirusTotal
                                    - Query-stripped URLs
                                    - SHA256 hash only
```

### Adapter Contract (`src/tetti/sources/`)
Only files in `sources/` know how messages are retrieved. Swapping or adding a backend (`eml_file.py`, `gmail_api.py`, `himalaya.py`) requires implementing:
- `list_envelopes(...)`
- `fetch_message_headers_and_text(msg_id)` *(no attachment bytes in default triage)*
- `fetch_attachment(msg_id, attachment_id)` *(explicit opt-in only)*
- `move_to_trash(msg_ids)` *(never permanent delete; requires `gmail.modify` in Phase 1)*

---

## 3. Cross-Platform Notes (Windows & Kali Linux)

- **Packaging:** `pyproject.toml` exposes `tetti = "tetti.cli:main"`.
  - Windows: `pip install -e .`
  - Kali Linux (PEP 668): `pipx install -e .` (or a dedicated virtualenv).
- **Subprocess execution:** Python calls `himalaya` directly via `subprocess.run(..., capture_output=True)` and decodes UTF-8 bytes internally—avoids PowerShell pipe encoding issues and shell-quoting bugs.
- **Paths & dependencies:** Standard library first + `pathlib.Path` for portable paths across Windows and Kali.
- **Config locations:**
  - Himalaya: `%APPDATA%\himalaya\config.toml` (Windows) | `~/.config/himalaya/config.toml` (Kali).
  - TETTI cache: `~/.cache/tetti/intel_cache.json` (git-ignored).
  - Quarantine: `./quarantine/` (git-ignored).
- **Known gotcha (Phase 1 — Gmail API):** Personal OAuth2 Desktop apps left in *Testing* mode expire refresh tokens after 7 days. Publish the consent screen to *In Production* for your single personal account to avoid weekly re-auth (accept the one-time "App isn't verified" prompt during browser sign-in).
- **Known gotcha (Phase 2 — Himalaya):** If/when adding `sources/himalaya.py`, confirm whether the installed Himalaya version can fetch headers + `text/plain` separately from attachments over IMAP.
