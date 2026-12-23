# TETTI — Terminal Email Triage & Threat Intelligence

A cross-platform (Windows & Kali Linux), offline-first, terminal-native email triage and threat intelligence CLI with a retro-hacker `rich` interface.

**Why TETTI exists:** Standard GUI mail clients load tracking pixels, render complex HTML/CSS/SVG, auto-sync attachments to disk, and expose clickable phishing links. **TETTI** lets you inspect suspicious emails, audit headers and trackers, check reputation on demand, scan attachments and QR codes in memory, and bulk-clean noise—all from the terminal without touching a browser engine.

> For a flag-by-flag mapping of **how each control works**, **what it prevents**, **MITRE ATT&CK**, and **illustrative CVE attack classes avoided**, see **[SECURITY.md](SECURITY.md)**.
> For module architecture and honest boundaries, see **[ARCHITECTURE.md](ARCHITECTURE.md)**.

---

## 1. Install & Setup

### Windows
```powershell
git clone https://github.com/riyashdeenr/terminal-email-triage.git
cd terminal-email-triage
pip install -e ".[gmail]"          # Core + Gmail API
# Optional offline QR/quishing scanner:
pip install -e ".[gmail,qr]"
```

### Kali Linux (PEP 668 safe)
```bash
git clone https://github.com/riyashdeenr/terminal-email-triage.git
cd terminal-email-triage
pipx install -e ".[gmail]"         # Or ".[gmail,qr]" for offline QR scanning
```

### Local Config (`~/.config/tetti/` — outside git)
```text
~/.config/tetti/
├── credentials.json      # Google Cloud Desktop OAuth client (publish app to "In Production")
├── token.json            # Auto-created on first readonly command (`tetti list`)
├── token_modify.json     # Auto-created on first modify command (`tetti move` / `mark-read` / `clean --apply`)
├── intel.json            # Optional: {"vt_api_key": "...", "abuseipdb_api_key": "..."}
└── config.json           # Optional: {"trusted_forward_domains": ["yourdomain.com"]}
```

- **Least privilege:** Daily triage uses `token.json` (`gmail.readonly`); `move`, `mark-read`, and `clean --apply` use a separate `token_modify.json` (`gmail.modify`). Both are `chmod 0600` on POSIX/Kali.
- **API keys:** Env vars `VT_API_KEY` and `ABUSEIPDB_API_KEY` override `intel.json` if set. Windows UTF-8 BOM in `intel.json` is handled automatically.
- **7-day token tip:** In Google Cloud Console → **Google Auth Platform → Audience**, click **Publish app** (*In Production*) so personal OAuth refresh tokens don't expire weekly.

---

## 2. CLI Reference

```text
# Browse & search (gmail.readonly, batched metadata)
tetti list --max 10                            # 1-line domain-only inbox table
tetti search "from:cloudflare" --max 10        # Gmail search query
tetti labels                                   # List all Gmail folders/labels
tetti list -q "label:LEGACY" --max 10          # Browse a specific label/folder

# Triage (offline by default — 0 external API calls, 0 remote fetches)
tetti <MSG_ID>                                 # Full retro-hacker triage report
tetti <MSG_ID> --full-urls                     # Show uncollapsed tracking query strings
tetti <MSG_ID> --plain                         # Plain-text output (no rich panels)
tetti <MSG_ID> --iocs                          # Compact defanged IOC export
tetti <MSG_ID> --json                          # Machine-readable JSON (pipe to jq)
tetti <MSG_ID> --forward-domain example.com    # Override trusted Cloudflare cfbounces+ domain
tetti --eml path/to/sample.eml                 # Offline local .eml triage (no auth)

# Opt-in threat intel (AbuseIPDB + VirusTotal, 24h local cache)
tetti <MSG_ID> --check-ip --check-url          # Prioritizes suspicious URLs; query strings stripped
tetti <MSG_ID> --check-ip --no-cache           # Force fresh API lookup

# Attachments & offline QR/quishing (explicit opt-in only)
tetti attach <MSG_ID>                          # List attachment metadata ([0], [1], ...)
tetti attach <MSG_ID> --hash 0 --check-hash    # In-memory SHA256 + PDF FlateDecode/ZIP/OOXML checks + VT hash
tetti attach <MSG_ID> --download 0             # Save to ./quarantine/<id>_<name>.quarantine (no overwrite)
tetti attach <MSG_ID> --scan-qr [--check-url]  # Offline QR scan on MIME + inline data:image base64
tetti --eml sample.eml --scan-qr               # Same offline QR scan on local .eml files

# Hygiene (uses separate token_modify.json / gmail.modify)
tetti move <MSG_ID> LEGACY                     # Move to label (removes INBOX)
tetti move <MSG_ID> LEGACY --keep-inbox        # Tag without removing INBOX
tetti mark-read <MSG_ID>                       # Remove UNREAD label (sender NOT notified)
tetti clean --from "marketing@..."             # Paginated dry-run scan (warns on --max-clean cap)
tetti clean --from "marketing@..." --apply     # Batch move matches to Trash (never permanent delete)
```

---

## 3. Repository Layout

```text
terminal-email-triage/
├── README.md                   # Purpose, install, CLI reference, roadmap
├── SECURITY.md                 # Flag-by-flag defense matrix, MITRE ATT&CK & CVE context
├── ARCHITECTURE.md             # Data flow, adapter boundary, residual risks
├── pyproject.toml              # Exposes `tetti` CLI + optional `[gmail]` and `[qr]` extras
├── config/
│   └── himalaya.toml.example   # Reserved for optional Phase 2 Himalaya backend
├── src/tetti/
│   ├── cli.py                  # Command parser & orchestration
│   ├── ui.py                   # Retro-hacker rich UI (Markup-safe Text) + plain fallback
│   ├── headers.py              # mx.google.com auth, CF forwarding, hop timeline, spoof checks
│   ├── sanitize.py             # ANSI strip, defang, homographs, Privacy Shield, CSS hidden text, HTML->text
│   ├── attach_check.py         # Static in-memory PDF FlateDecode, ZIP, OOXML macro checks
│   ├── qr_check.py             # Opt-in offline QR decoder (MIME + data:image base64)
│   ├── intel.py                # Opt-in AbuseIPDB / VirusTotal + 24h TTL cache
│   └── sources/
│       ├── eml_file.py         # Local .eml adapter
│       └── gmail_api.py        # Gmail API adapter (batched list, readonly + modify tokens)
├── tests/                      # 43 stdlib unit tests + synthetic .eml fixtures
└── quarantine/                 # Git-ignored folder for explicitly downloaded files
```

---

## 4. Roadmap Status

- **Phase 0 — Offline Core & `.eml` Proof:** ✅ Complete
- **Phase 1 — Gmail API, Opt-In Intel, Privacy Shield, Hardening & Offline QR:** ✅ Complete (**45/45 unit tests passing**, live-verified on Windows against Gmail, AbuseIPDB, and VirusTotal)
  - ⏳ *Pending:* Live smoke test on Linux (Kali).
- **Phase 2 — Himalaya Adapter *(Optional / Deferred)*:** Add `sources/himalaya.py` only if needed for non-Gmail IMAP mailboxes or terminal compose/reply/send.
- **Phase 3 — Extras *(Optional / Deferred)*:** Nested `message/rfc822` recursive triage, global quarantine directory, Dangerzone/VM viewing docs.

---

## 5. Run Tests
```powershell
python -m unittest discover -s tests -v
```

## 6. License & Key References
- **License:** GNU Affero General Public License v3.0 ([LICENSE](LICENSE))
- **Gmail API Reference:** [https://developers.google.com/workspace/gmail/api](https://developers.google.com/workspace/gmail/api)
- **MITRE ATT&CK Enterprise:** [https://attack.mitre.org/](https://attack.mitre.org/)
- **RFC 5322 (Internet Message Format):** Email headers & MIME structure.
- **Dangerzone (PDF Sanitization):** [https://dangerzone.rocks/](https://dangerzone.rocks/)
- **Himalaya (Optional Phase 2):** [https://pimalaya.org/himalaya/](https://pimalaya.org/himalaya/)
