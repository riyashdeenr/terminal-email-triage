"""Unit tests for Phase 1 completion features (100% original pure stdlib)."""

from __future__ import annotations

import json
import unittest
from email import policy
from email.parser import BytesParser
from pathlib import Path

from tetti.attach_check import inspect_attachment
from tetti.cli import build_json_payload, format_iocs
from tetti.headers import analyze_headers
from tetti.sanitize import audit_html_links, defang_text
from tetti.sources.eml_file import load_eml

FIXTURES = Path(__file__).parent / "fixtures"


class TestPhase1Complete(unittest.TestCase):
    def test_hop_timeline_and_delays(self) -> None:
        raw = (
            b"From: sender@example.org\r\n"
            b"Received: from cf.example ([104.30.8.43]) by mx.google.com with ESMTPS; Tue, 22 Dec 2026 10:00:05 +0000\r\n"
            b"Received: from mail.example.org ([93.184.216.34]) by cf.example with ESMTPS; Tue, 22 Dec 2026 10:00:00 +0000\r\n"
            b"\r\n"
            b"Hi\r\n"
        )
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        h = analyze_headers(msg)
        self.assertEqual(len(h.hops), 2)
        # Oldest first
        self.assertEqual(h.hops[0].from_host, "mail.example.org")
        self.assertIsNone(h.hops[0].delay_seconds)
        self.assertEqual(h.hops[1].by_host, "mx.google.com")
        self.assertTrue(h.hops[1].trusted_boundary)
        self.assertEqual(h.hops[1].delay_seconds, 5)

    def test_body_tracking_url_collapsing(self) -> None:
        body = "Visit https://www.linkedin.com/comm/feed/?lipi=abc&midToken=xyz&trk=foo now."
        collapsed = defang_text(body, full_urls=False)
        self.assertIn("hxxps://www[.]linkedin[.]com/comm/feed/", collapsed)
        self.assertIn("[+3 tracking params]", collapsed)
        self.assertNotIn("midToken=", collapsed)

        expanded = defang_text(body, full_urls=True)
        self.assertIn("midToken=xyz", expanded)

    def test_tracker_vendor_detection(self) -> None:
        html = (
            '<a href="https://www.linkedin.com/comm/feed/?lipi=1">LI</a>'
            '<a href="https://ct.sendgrid.net/ls/click?utm_source=email">SG</a>'
        )
        _, _, shield = audit_html_links(html)
        self.assertEqual(shield.tracker_vendors, ("LinkedIn", "SendGrid"))

    def test_iocs_and_json_output(self) -> None:
        parsed = load_eml(FIXTURES / "phish_spoof.eml")
        h = analyze_headers(parsed.msg)
        links, _, shield = audit_html_links(parsed.text_html)

        iocs_text = format_iocs(parsed, h)
        self.assertIn("company[.]example", iocs_text)
        self.assertIn("185.220.101.1", iocs_text)
        self.assertIn("hxxps://payro1l-verify[.]xyz/login", iocs_text)

        payload = build_json_payload(parsed, h, list(h.flags), links, shield)
        encoded = json.dumps(payload)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["origin_ip"], "185.220.101.1")
        self.assertEqual(decoded["auth"]["spf"], "FAIL")

    def test_static_attachment_inspection(self) -> None:
        self.assertTrue(
            any("DOUBLE_EXTENSION_EXECUTABLE" in f for f in inspect_attachment("invoice.pdf.exe", b"hi"))
        )
        self.assertTrue(
            any("MACRO_ENABLED_OFFICE" in f for f in inspect_attachment("budget.xlsm", b"pk"))
        )
        pdf_bytes = b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /JavaScript (app.alert(1)) >> endobj\n"
        pdf_flags = inspect_attachment("doc.pdf", pdf_bytes)
        self.assertIn("PDF_JAVASCRIPT", pdf_flags)
        self.assertIn("PDF_OPEN_ACTION", pdf_flags)


if __name__ == "__main__":
    unittest.main()
