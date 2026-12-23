"""Security audit regression tests."""

from __future__ import annotations

import base64
import unittest
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from unittest import mock

from tetti.attach_check import _iter_pdf_streams
from tetti.cli import _analyze_all
from tetti.headers import analyze_headers
from tetti.intel import IntelResult
from tetti.qr_check import extract_data_uri_images
from tetti.sources.eml_file import ParsedMessage
from tetti.sources.gmail_api import GmailSource, _build_email_message


class TestSecurityAuditFixes(unittest.TestCase):
    def test_duplicate_from_headers_and_malformed_warning(self) -> None:
        raw = (
            b"From: Trusted <a@example.org>\r\n"
            b"From: Evil <b@attacker.example>\r\n"
            b"Reply-To: one@example.org\r\n"
            b"Reply-To: two@attacker.example\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"\r\nHi\r\n"
        )
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        h = analyze_headers(msg)
        self.assertTrue(any("MULTIPLE_FROM_HEADERS" in f for f in h.flags))
        self.assertTrue(any("MULTIPLE_REPLY_TO_HEADERS" in f for f in h.flags))

        msg_bad = _build_email_message(
            [
                {"name": "From", "value": "ok@example.org"},
                {"name": "X-Evil", "value": "line1\r\nInjected: yes"},
            ]
        )
        h_bad = analyze_headers(msg_bad)
        self.assertTrue(any("MALFORMED_HEADERS_SKIPPED" in f for f in h_bad.flags))

    def test_extract_data_uri_images_offline(self) -> None:
        tiny_png = base64.b64encode(b"\x89PNG\r\n\x1a\nfake").decode("ascii")
        html = f'<p>Scan:</p><img src="data:image/png;base64,{tiny_png}" />'
        imgs = extract_data_uri_images(html)
        self.assertEqual(len(imgs), 1)
        self.assertTrue(imgs[0][1].startswith(b"\x89PNG"))

    def test_pdf_stream_linear_scanner_handles_unclosed_streams(self) -> None:
        crafted = b"%PDF-1.7\n" + (b"stream\nAAAA" * 200)
        self.assertEqual(list(_iter_pdf_streams(crafted)), [])

    def test_check_url_reports_skipped_urls_past_cap(self) -> None:
        msg = EmailMessage(policy=policy.default)
        msg["From"] = "x@example.org"
        urls = "\n".join(f"https://example.org/page/{i}" for i in range(7))
        parsed = ParsedMessage(message_id="m1", msg=msg, text_plain=urls)
        fake = IntelResult("x", "VirusTotal", "ok", "malicious=0")
        with mock.patch("tetti.cli.check_url", return_value=fake):
            _, _, _, intel_lines, _ = _analyze_all(parsed, "mx.google.com", do_check_url=True)
        self.assertTrue(any("2 more unique URL(s) NOT checked" in line for line in intel_lines))

    def test_list_all_message_ids_reports_truncation(self) -> None:
        src = GmailSource()
        fake_service = mock.MagicMock()
        fake_service.users.return_value.messages.return_value.list.return_value.execute.return_value = {
            "messages": [{"id": "1"}, {"id": "2"}],
            "nextPageToken": "MORE",
        }
        with mock.patch.object(src, "_get_service", return_value=fake_service):
            ids, truncated = src.list_all_message_ids("from:spam", max_total=2)
        self.assertEqual(ids, ["1", "2"])
        self.assertTrue(truncated)


if __name__ == "__main__":
    unittest.main()
