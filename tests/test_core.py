"""Offline unit tests for TETTI Phase 0 core."""

from __future__ import annotations

import unittest
from pathlib import Path

from tetti.cli import format_report
from tetti.headers import analyze_headers
from tetti.sanitize import audit_html_links, defang_text, strip_ansi
from tetti.sources.eml_file import load_eml

FIXTURES = Path(__file__).parent / "fixtures"


class TestTettiCore(unittest.TestCase):
    def test_clean_eml(self) -> None:
        parsed = load_eml(FIXTURES / "clean.eml")
        h = analyze_headers(parsed.msg)
        self.assertTrue(h.auth_header_found)
        self.assertEqual(h.spf, "PASS")
        self.assertEqual(h.dkim, "PASS")
        self.assertEqual(h.dmarc, "PASS")
        self.assertEqual(h.origin_ip, "93.184.216.34")
        self.assertEqual(h.flags, [])
        report = format_report(parsed, "mx.google.com")
        self.assertIn("hxxps://example[.]org/notes/q4", report)

    def test_phish_spoof_header_boundaries(self) -> None:
        parsed = load_eml(FIXTURES / "phish_spoof.eml")
        h = analyze_headers(parsed.msg)
        # Must trust mx.google.com (FAIL), NOT the forged fake-relay header (PASS)
        self.assertEqual(h.spf, "FAIL")
        self.assertEqual(h.dmarc, "FAIL")
        self.assertEqual(h.untrusted_auth_headers, 1)
        # Must pick top-down hop into mx.google.com, NOT forged bottom Received line
        self.assertEqual(h.origin_ip, "185.220.101.1")
        self.assertTrue(any("REPLY_TO_DOMAIN_MISMATCH" in f for f in h.flags))
        self.assertTrue(any("RETURN_PATH_DOMAIN_MISMATCH" in f for f in h.flags))
        report = format_report(parsed, "mx.google.com")
        self.assertIn("hxxps://payro1l-verify[.]xyz/login?uid=12345", report)
        self.assertIn("backup-login[.]ru/confirm", report)

    def test_html_mismatch_homograph_and_attachment(self) -> None:
        parsed = load_eml(FIXTURES / "phish_html_mismatch.eml")
        self.assertEqual(len(parsed.attachments), 1)
        self.assertEqual(parsed.attachments[0].filename, "invoice.pdf.exe")
        links, homographs, _ = audit_html_links(parsed.text_html)
        self.assertEqual(len(links), 2)
        self.assertTrue(links[0].suspicious)
        self.assertIn("bank.example", links[0].reason)
        self.assertIn("evil-login.example", links[0].reason)
        self.assertTrue(any("HOMOGRAPH_NON_ASCII" in w for w in homographs))
        report = format_report(parsed, "mx.google.com")
        self.assertIn("HTML_LINK_MISMATCH", report)
        self.assertIn("invoice.pdf.exe", report)

    def test_strip_ansi_and_osc8(self) -> None:
        dirty = "\x1b]8;;https://evil.example\x07Click Here\x1b]8;;\x07 \x1b[31mRED\x1b[0m"
        self.assertEqual(strip_ansi(dirty), "Click Here RED")
        self.assertEqual(defang_text("\x1b[31mhttps://evil.example/a\x1b[0m"), "hxxps://evil[.]example/a")


if __name__ == "__main__":
    unittest.main()
