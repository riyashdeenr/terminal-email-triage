# TETTI — Terminal Email Triage & Threat Intelligence

A cross-platform (Windows & Kali Linux), offline-first, terminal-native email triage and threat intelligence CLI with a retro-hacker `rich` interface. **TETTI** runs as a standalone Python command (`tetti`) with a thin, swappable source adapter—built for **local `.eml` files** and the **Gmail API**, with **[Himalaya](https://pimalaya.org/himalaya/)** reserved as an optional Phase 2 backend.

---

## 1. Core Principles

1. **Offline-First & Zero Remote Rendering:**
   - Default triage makes **zero external API calls** and renders zero HTML, CSS, or remote images.
   - Strips ANSI/OSC escape sequences (including OSC 8 clickable hyperlinks) before printing.
   - Defangs URLs (`hxxps://target[.]com`), bare domains/IPs, and flags IDN/punycode homographs.
   - Extracts visible text from HTML-only emails strictly **offline** via stdlib `HTMLParser` (drops `<head>`, `<script>`, `<style>`, `<noscript>`, `<title>`, `<svg>`).
   - Audits HTML `<a href>` vs anchor text mismatches and tracks **Privacy Shield** metrics (remote images not fetched, likely 1x1 pixels, external CSS loads blocked, tracking params collapsed, redirectors, known tracker/ESP vendors).

2. **Least-Privilege Gmail OAuth2 & Attachment Separation:**
   - Daily triage (`list`, `search`, `labels`, `<ID>`, `attach`) uses **`token.json`** (`gmail.readonly`).
   - Mutating hygiene commands (`move`, `mark-read`, `clean`) use a **separate `token_modify.json`** (`gmail.modify`).
   - Gmail API `format="metadata"` and `format="full"` keep attachment bytes on Google's servers until explicitly fetched via `tetti attach`.

3. **Opt-In Threat Intelligence:**
   - External lookups (`--check-ip`, `--check-url`, `--check-hash`) run **only** when explicitly requested.
   - Strips query strings/fragments from URLs before lookup (no leaked tokens or triggered tracking links).
   - Hash-only for attachments (never uploads file bytes).
   - Local 24h TTL cache (`~/.cache/tetti/intel_cache.json`) protects free-tier API quotas.
   - API keys loaded from env vars (`ABUSEIPDB_API_KEY`, `VT_API_KEY`) first, then `~/.config/tetti/intel.json` (UTF-8 BOM safe).

4. **Decoupled & Cross-Platform (Windows + Kali Linux):**
   - Pure Python 3 stdlib core + lightweight `rich` UI (with automatic plain-text fallback and `--plain`).
   - Only `src/tetti/sources/` knows how messages are retrieved (`eml_file.py`, `gmail_api.py`).

---

## 2. Install & Setup

### Windows
```powershell
git clone https://github.com/riyashdeenr/terminal-email-triage.git
cd terminal-email-triage
pip install -e ".[gmail]"
```

### Kali Linux (PEP 668 safe)
```bash
git clone https://github.com/riyashdeenr/terminal-email-triage.git
cd terminal-email-triage
pipx install -e ".[gmail]"
```

### Local Config (`~/.config/tetti/` — outside git)
```text
~/.config/tetti/
├── credentials.json      # Google Cloud Desktop OAuth client (publish app to "In Production" to avoid 7-day expiry)
├── token.json            # Auto-created on first readonly command (`tetti list`)
├── token_modify.json     # Auto-created on first modify command (`tetti move` / `mark-read` / `clean --apply`)
└── intel.json            # Optional: {"vt_api_key": "...", "abuseipdb_api_key": "..."}
```

*(Note: env vars `VT_API_KEY` and `ABUSEIPDB_API_KEY` override `intel.json` if set. On Windows, UTF-8 BOM in `intel.json` is handled automatically.)*

---

## 3. CLI Reference

```text
# Browse & search (gmail.readonly)
tetti list --max 10                        # 1-line domain-only inbox table
tetti search "from:cloudflare" --max 10    # Gmail search query
tetti labels                               # List all Gmail folders/labels
tetti list -q "label:LEGACY" --max 10      # Browse a specific label/folder

# Triage (offline by default)
tetti <MSG_ID>                             # Full retro-hacker triage report
tetti <MSG_ID> --full-urls                 # Show uncollapsed tracking query strings
tetti <MSG_ID> --plain                     # Plain-text output (no rich panels)
tetti <MSG_ID> --iocs                      # Compact defanged IOC export
tetti <MSG_ID> --json                      # Machine-readable JSON (pipe to jq)
tetti --eml path/to/sample.eml             # Offline local .eml triage (no auth)

# Opt-in threat intel
tetti <MSG_ID> --check-ip --check-url      # AbuseIPDB + VirusTotal (URLs query-stripped)

# Attachments (explicit opt-in only)
tetti attach <MSG_ID>                      # List attachment metadata ([0], [1], ...)
tetti attach <MSG_ID> --hash 0 --check-hash # Stream in-memory SHA256 + static PDF/macro checks + VT hash lookup
tetti attach <MSG_ID> --download 0         # Save to ./quarantine/<id>_<name>.quarantine

# Hygiene (uses separate token_modify.json / gmail.modify)
tetti move <MSG_ID> LEGACY                 # Move to label (removes INBOX)
tetti move <MSG_ID> LEGACY --keep-inbox    # Tag without removing INBOX
tetti mark-read <MSG_ID>                   # Remove UNREAD label (sender NOT notified)
tetti clean --from "marketing@..."         # Paginated dry-run scan
tetti clean --from "marketing@..." --apply # Move matches to Trash (never permanent delete)
```

---

## 4. Repository Layout

```text
terminal-email-triage/
├── README.md                   # Overview, setup, CLI reference, roadmap
├── ARCHITECTURE.md             # Threat model, adapter contract, known gotchas
├── pyproject.toml              # Exposes `tetti` CLI + optional `[gmail]` extras
├── config/
│   └── himalaya.toml.example   # Reserved for optional Phase 2 Himalaya backend
├── src/tetti/
│   ├── cli.py                  # Command parser & orchestration
│   ├── ui.py                   # Retro-hacker rich UI + plain-text fallback
│   ├── headers.py              # mx.google.com auth, CF forwarding, hop timeline
│   ├── sanitize.py             # ANSI strip, defang, homographs, Privacy Shield, HTML->text
│   ├── attach_check.py         # Static in-memory PDF / macro / double-ext checks
│   ├── intel.py                # Opt-in AbuseIPDB / VirusTotal + 24h TTL cache
│   └── sources/
│       ├── eml_file.py         # Local .eml adapter
│       └── gmail_api.py        # Gmail API adapter (readonly + modify tokens)
├── tests/                      # 22 stdlib unit tests + synthetic .eml fixtures
└── quarantine/                 # Git-ignored folder for explicitly downloaded files
```

---

## 5. Roadmap Status

- **Phase 0 — Offline Core & `.eml` Proof:** ✅ Complete
- **Phase 1 — Gmail API (`readonly` + `modify`), Opt-In Intel, Privacy Shield & Retro-Hacker UI:** ✅ Complete (22/22 unit tests passing, live-verified against Gmail, AbuseIPDB, and VirusTotal)
- **Phase 2 — Himalaya Adapter *(Optional / Deferred)*:** Add `sources/himalaya.py` only if needed for non-Gmail IMAP mailboxes or terminal compose/reply/send.
- **Phase 3 — Deep Attachment Workflow *(Optional / Deferred)*:** Dangerzone/VM viewing docs and offline QR-code ("quishing") decoding.

---

## 6. Key References
- **Gmail API Reference:** [https://developers.google.com/workspace/gmail/api](https://developers.google.com/workspace/gmail/api)
- **RFC 5322 (Internet Message Format):** Email headers & MIME structure.
- **Himalaya Documentation (optional Phase 2):** [https://pimalaya.org/himalaya/](https://pimalaya.org/himalaya/)
- **Dangerzone (PDF Sanitization):** [https://dangerzone.rocks/](https://dangerzone.rocks/)
