# TETTI — Terminal Email Triage & Threat Intelligence

A cross-platform (Windows & Kali Linux), offline-first, terminal-native email triage and threat intelligence CLI. **TETTI** runs as a standalone Python command (`tetti`) with a thin, swappable source adapter—starting with local `.eml` files and the **Gmail API**, with **[Himalaya](https://pimalaya.org/himalaya/)** as an optional later backend.

---

## 1. Core Principles

1. **Offline-First & Plain-Text Safe:**
   - Default triage makes **zero external API calls** and renders zero HTML, CSS, or remote images.
   - Strips ANSI/OSC escape sequences (including OSC 8 clickable hyperlinks) before printing to the terminal.
   - Defangs URLs (`hxxps://target[.]com`), bare domains/IPs, and flags IDN/punycode homographs.
   - Parses HTML strictly **offline** (no rendering) to expose deceptive `anchor text -> actual href` mismatches.

2. **Lightweight Triage & Explicit Attachment Handling:**
   - Listing envelopes and triaging messages fetch headers and text only by default.
   - Attachments are **never** fetched, hashed, or saved to `./quarantine/` unless explicitly requested.

3. **Decoupled & Cross-Platform (Windows + Kali Linux):**
   - Pure Python 3 standard-library core packaged via `pyproject.toml` as the `tetti` CLI.
   - Only files under `src/tetti/sources/` know how messages are retrieved. Everything else operates on standard RFC 822 / `email.message.Message` objects.
   - Local `.eml` support (`tetti --eml sample.eml`) works out of the box with no mail client or network access.
   - Gmail API (`sources/gmail_api.py`) gives least-privilege OAuth2 (`gmail.readonly` → `gmail.modify`) and guaranteed attachment separation without pulling base64 payloads over IMAP.
   - Himalaya (`sources/himalaya.py`) can be added later via `subprocess.run(..., capture_output=True)` if non-Gmail IMAP or terminal compose/reply is needed.

4. **Opt-In Threat Intelligence (Day 1):**
   - Explicit flags (`--check-ip`, `--check-url`, `--check-hash`) query AbuseIPDB / VirusTotal only when you choose.
   - Strips query strings/fragments before URL lookups (prevents leaking tokens or triggering tracking links).
   - Hash-only for attachments (never uploads file bytes).
   - Local TTL cache to respect free-tier API rate limits (e.g., VirusTotal ~4 req/min).
   - API keys loaded from environment variables (`VT_API_KEY`, `ABUSEIPDB_API_KEY`) or OS keyring—never hardcoded.

5. **Safe Bulk Hygiene:**
   - Paginated across all pages (never silently stops at page 1).
   - Dry-run by default and **move-to-Trash only** (no silent permanent deletion).

---

## 2. CLI Preview

```text
tetti --eml sample.eml             # Phase 0: Triage a local .eml file (offline, no auth)
tetti list                         # Phase 1: List recent Gmail messages (headers only)
tetti 412                          # Phase 1: Offline triage of Gmail message
tetti 412 --check-ip --check-url   # Phase 1: Opt-in threat intel lookups
tetti attach 412                   # Phase 1: List / explicitly hash / quarantine attachments
tetti clean --from "promo@..."     # Phase 1: Paginated bulk move-to-Trash (dry-run by default)
```

---

## 3. Repository Layout

```text
terminal-email-triage/
├── README.md                   # Vision, CLI surface, and v1 roadmap
├── ARCHITECTURE.md             # Honest threat model, adapter design, and known gotchas
├── pyproject.toml              # Exposes the `tetti` CLI command
├── config/
│   └── himalaya.toml.example   # Gmail config template (auth command, no plaintext password)
├── src/
│   └── tetti/
│       ├── cli.py              # Entry point (`tetti ...`)
│       ├── headers.py          # Trusted authserv-id checks + top-down Received walk
│       ├── sanitize.py         # ANSI/OSC strip, defang, homographs, offline HTML href audit
│       ├── intel.py            # Opt-in AbuseIPDB / VirusTotal + local TTL cache
│       └── sources/
│           ├── eml_file.py     # Phase 0: Local .eml adapter
│           ├── gmail_api.py    # Phase 1: Primary Gmail API adapter (OAuth2)
│           └── himalaya.py     # Phase 2 (optional): Himalaya IMAP adapter
└── quarantine/                 # Git-ignored folder for explicitly downloaded attachments
```

---

## 4. Phased Execution Roadmap (v1 — Single User, Gmail First)

### Phase 0: Offline Core & Local `.eml` Proof
- [ ] Add `pyproject.toml` and install editable (`pip install -e .` on Windows, `pipx install -e .` on Kali for PEP 668 compatibility).
- [ ] Implement `sources/eml_file.py` (`tetti --eml sample.eml`).
- [ ] Implement `headers.py` (Gmail `trusted_authserv_id = "mx.google.com"`, top-down `Received:` walk, `From`/`Reply-To`/`Return-Path` mismatch flags).
- [ ] Implement `sanitize.py` (ANSI/OSC stripping, URL/domain/IP defanging, punycode/homograph detection, offline HTML `href` vs anchor mismatch audit).
- [ ] Verify against clean and phishing-style `.eml` test fixtures (zero network, zero auth).

### Phase 1: Gmail API Adapter (Read-Only → Modify) + Opt-In Intel
- [ ] Set up personal Google Cloud project, enable Gmail API, configure OAuth consent screen (**Desktop app**), and publish app to **In Production** (avoids 7-day Testing-mode refresh token expiry).
- [ ] Implement `sources/gmail_api.py` starting with **`gmail.readonly`** scope (`tetti list`, `tetti <id>`, `tetti attach` list/hash-only via `attachments.get`).
- [ ] Implement `intel.py` (`--check-ip`, `--check-url`, `--check-hash`) with query-string/fragment stripping, local TTL cache, and graceful fallback when API keys are unset.
- [ ] Once trusted, add `gmail.modify` scope for `tetti clean` (paginated, dry-run default, move-to-Trash only).

### Phase 2: Himalaya Adapter *(Optional / Trigger-Based)*
- [ ] Add `sources/himalaya.py` only if needed for non-Gmail IMAP mailboxes or terminal compose/reply/send.
- [ ] Configure `%APPDATA%\himalaya\config.toml` (Windows) or `~/.config/himalaya/config.toml` (Kali) from [himalaya.toml.example](config/himalaya.toml.example) using `backend.auth.cmd`.

### Phase 3: Deep Attachment Workflow *(Optional)*
- [ ] Document safe PDF/document handling (e.g., Dangerzone or isolated VM).
- [ ] Optional offline QR-code ("quishing") decoding on explicitly downloaded images.

---

## 5. Key References
- **Himalaya Documentation:** [https://pimalaya.org/himalaya/](https://pimalaya.org/himalaya/)
- **Himalaya GitHub Repo:** [https://github.com/pimalaya/himalaya](https://github.com/pimalaya/himalaya)
- **RFC 5322 (Internet Message Format):** Email headers & MIME structure.
- **Dangerzone (PDF Sanitization):** [https://dangerzone.rocks/](https://dangerzone.rocks/)
