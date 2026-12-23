"""Unit tests for offline HTML-to-text fallback, HTML URL intel, and attachment index display."""

from __future__ import annotations

import unittest
from email import policy
from email.message import EmailMessage
from unittest import mock

from tetti.cli import _analyze_all, format_report
from tetti.intel import IntelResult
from tetti.sanitize import html_to_plain_text
from tetti.sources.eml_file import AttachmentMeta, ParsedMessage


class TestHtmlFallback(unittest.TestCase):
    def test_html_to_plain_text_strips_scripts_and_styles(self) -> None:
        html = (
            "<html><head><title>Hidden</title><style>body{color:red}</style></head>"
            "<body><script>alert(1)</script><p>Order paid.</p>"
            "<div>Total: $100</div><p>Visit https://trezor.io/order/abc</p></body></html>"
        )
        text = html_to_plain_text(html)
        self.assertNotIn("Hidden", text)
        self.assertNotIn("color:red", text)
        self.assertNotIn("alert(1)", text)
        self.assertIn("Order paid.", text)
        self.assertIn("Total: $100", text)

    def test_html_only_message_renders_body_checks_urls_and_indexes_attachments(self) -> None:
        msg = EmailMessage(policy=policy.default)
        msg["From"] = "Trezor <noreply@trezor.io>"
        msg["Subject"] = "Order Paid"
        parsed = ParsedMessage(
            message_id="msg123",
            msg=msg,
            text_plain="",
            text_html='<p>Your order is confirmed.</p><a href="https://trezor.io/order/SECRET?utm_source=x">Follow</a>',
            attachments=[
                AttachmentMeta(
                    filename="invoice.pdf",
                    content_type="application/pdf",
                    size_bytes=19663,
                    attachment_id="ANGjdJ_HUGE_GMAIL_TOKEN",
                )
            ],
        )
        report = format_report(parsed, "mx.google.com")
        self.assertIn("FROM HTML, OFFLINE, DEFANGED", report)
        self.assertIn("Your order is confirmed.", report)
        self.assertIn("- [0] invoice.pdf", report)
        self.assertNotIn("ANGjdJ_HUGE_GMAIL_TOKEN", report)

        fake_res = IntelResult("https://trezor.io/order/SECRET", "VirusTotal", "ok", "malicious=0, harmless=60")
        with mock.patch("tetti.cli.check_url", return_value=fake_res) as mocked:
            _, _, _, intel_lines, _ = _analyze_all(parsed, "mx.google.com", do_check_url=True)
        mocked.assert_called_once()
        self.assertTrue(any("trezor[.]io/order/SECRET" in line for line in intel_lines))


if __name__ == "__main__":
    unittest.main()
