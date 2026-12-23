"""Unit tests for Phase 1 Gmail API payload parsing and opt-in intel (mocked, offline)."""

from __future__ import annotations

import base64
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tetti import intel
from tetti.headers import analyze_headers
from tetti.sources.gmail_api import parse_gmail_payload


def _b64(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


class TestPhase1(unittest.TestCase):
    def test_parse_gmail_payload_skips_attachment_bytes(self) -> None:
        sample = {
            "id": "1a2b3c4d5e",
            "payload": {
                "mimeType": "multipart/mixed",
                "headers": [
                    {"name": "From", "value": "Sender <s@example.org>"},
                    {"name": "Subject", "value": "Test"},
                    {
                        "name": "Authentication-Results",
                        "value": "mx.google.com; spf=pass; dkim=pass; dmarc=pass",
                    },
                    {
                        "name": "Received",
                        "value": "from mail.example.org ([93.184.216.34]) by mx.google.com with ESMTPS",
                    },
                ],
                "parts": [
                    {
                        "mimeType": "text/plain",
                        "body": {"data": _b64("Hello from Gmail API https://example.org/doc?token=SECRET")},
                    },
                    {
                        "mimeType": "application/pdf",
                        "filename": "report.pdf",
                        "body": {"attachmentId": "ANGjdJ8_test", "size": 4096},
                    },
                ],
            },
        }
        parsed = parse_gmail_payload(sample)
        self.assertEqual(parsed.message_id, "1a2b3c4d5e")
        self.assertIn("Hello from Gmail API", parsed.text_plain)
        self.assertEqual(len(parsed.attachments), 1)
        self.assertEqual(parsed.attachments[0].filename, "report.pdf")
        self.assertEqual(parsed.attachments[0].attachment_id, "ANGjdJ8_test")
        self.assertEqual(parsed.attachments[0].size_bytes, 4096)

        h = analyze_headers(parsed.msg)
        self.assertEqual(h.spf, "PASS")
        self.assertEqual(h.origin_ip, "93.184.216.34")

    def test_strip_url_for_lookup(self) -> None:
        raw = "https://example.com/reset?token=SUPERSECRET&uid=42#frag"
        self.assertEqual(intel.strip_url_for_lookup(raw), "https://example.com/reset")

    def test_intel_no_keys_degrades_gracefully(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            res_ip = intel.check_ip("93.184.216.34")
            self.assertEqual(res_ip[0].status, "no_key")
            res_url = intel.check_url("https://example.com/a?x=1")
            self.assertEqual(res_url.status, "no_key")
            self.assertEqual(res_url.indicator, "https://example.com/a")
            res_hash = intel.check_hash("a" * 64)
            self.assertEqual(res_hash.status, "no_key")

    def test_intel_cache_hit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_file = Path(td) / "intel_cache.json"
            intel._cache_put(cache_file, "vt:ip:93.184.216.34", "malicious=0, suspicious=0, harmless=60")
            with mock.patch.dict(os.environ, {"VT_API_KEY": "fake-key"}, clear=True):
                results = intel.check_ip("93.184.216.34", cache_path=cache_file)
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0].status, "cached")
                self.assertIn("[cached]", results[0].summary)

    def test_load_api_keys_from_intel_json_with_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "intel.json"
            # Write with UTF-8 BOM to mimic Windows PowerShell / Notepad
            cfg.write_text('{"abuseipdb_api_key": "file-abuse", "vt_api_key": "file-vt"}', encoding="utf-8-sig")
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(intel._load_api_keys(cfg), ("file-abuse", "file-vt"))
            with mock.patch.dict(os.environ, {"VT_API_KEY": "env-vt"}, clear=True):
                self.assertEqual(intel._load_api_keys(cfg), ("file-abuse", "env-vt"))


if __name__ == "__main__":
    unittest.main()
