"""Unit tests for Phase 1 hardening fixes."""

from __future__ import annotations

import io
import unittest
import zipfile
from email import policy
from email.parser import BytesParser

from tetti.attach_check import inspect_attachment
from tetti.headers import analyze_headers
from tetti.sanitize import audit_html_links, check_body_divergence, defang_text


class TestHardening(unittest.TestCase):
    def test_cfbounces_only_trusted_for_configured_domain(self) -> None:
        raw_evil = (
            b"From: Trezor <noreply@trezor.io>\r\n"
            b"Return-Path: <cfbounces+fake@attacker.example>\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"\r\nHi\r\n"
        )
        h_evil = analyze_headers(BytesParser(policy=policy.default).parsebytes(raw_evil))
        self.assertIsNone(h_evil.forwarded_via)
        self.assertTrue(any("RETURN_PATH_DOMAIN_MISMATCH" in f for f in h_evil.flags))

    def test_cloudflare_steps_one_hop_upstream_and_suppresses_cf_auth_fatigue(self) -> None:
        raw = (
            b"From: Trezor <noreply@trezor.io>\r\n"
            b"Return-Path: <cfbounces+ndrdrop@forwarded.example>\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Authentication-Results: ba-bcf.cloudflare-email.net; spf=pass\r\n"
            b"Received: from (unknown) ([2002:a05:7108:80a9:b0:625:9a24:a4a2]) by 2002:a05:7108:80a9:b0:625:9a24:a4a2; Wed, 23 Dec 2026 00:00:26 +0000\r\n"
            b"Received: from ba-bcf.cloudflare-email.net ([104.30.10.125]) by mx.google.com with ESMTPS; Wed, 23 Dec 2026 00:00:25 +0000\r\n"
            b"Received: from a3-23.smtp-out.eu-west-1.amazonses.com ([54.240.3.23]) by cloudflare-email.net with ESMTPS; Wed, 23 Dec 2026 00:00:24 +0000\r\n"
            b"\r\nHi\r\n"
        )
        h = analyze_headers(
            BytesParser(policy=policy.default).parsebytes(raw),
            trusted_forward_domains=("forwarded.example",),
        )
        self.assertEqual(h.origin_ip, "54.240.3.23")
        self.assertEqual(h.relay_ip, "104.30.10.125")
        self.assertEqual(h.flags, [])
        # Internal Google IPv6 hop filtered out
        self.assertEqual(len(h.hops), 2)

    def test_display_name_brand_impersonation(self) -> None:
        raw = (
            b"From: PayPal Security <scam@gmail.com>\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"\r\nVerify\r\n"
        )
        h = analyze_headers(BytesParser(policy=policy.default).parsebytes(raw))
        self.assertTrue(any("DISPLAY_NAME_BRAND_MISMATCH" in f for f in h.flags))

    def test_shortener_dangerous_scheme_and_expanded_tlds(self) -> None:
        html = (
            '<a href="https://bit.ly/3abc">Click</a>'
            '<a href="javascript:alert(1)">Bad</a>'
            '<a href="data:text/html,<p>x</p>">Data</a>'
        )
        links, _, _ = audit_html_links(html)
        self.assertTrue(links[0].suspicious)
        self.assertIn("shortener", links[0].reason)
        self.assertTrue(links[1].suspicious)
        self.assertIn("javascript:", links[1].reason)
        self.assertTrue(links[2].suspicious)
        self.assertIn("data:", links[2].reason)

        self.assertIn("evil[.]sg/login", defang_text("visit evil.sg/login"))
        self.assertIn("phish[.]ai/reset", defang_text("go to phish.ai/reset"))

    def test_body_divergence_warning(self) -> None:
        plain = "Thank you for subscribing to our weekly engineering newsletter about databases and cloud architecture."
        html = "<p>URGENT suspended account verify password immediately wire transfer bitcoin security breach alert</p>"
        flag = check_body_divergence(plain, html)
        self.assertIsNotNone(flag)
        self.assertIn("BODY_DIVERGENCE_WARNING", flag or "")

    def test_zip_and_ooxml_macro_inspection(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("invoice.pdf.exe", b"MZ")
        zip_flags = inspect_attachment("docs.zip", buf.getvalue())
        self.assertTrue(any("ZIP_DOUBLE_EXT_EXEC" in f for f in zip_flags))

        buf2 = io.BytesIO()
        with zipfile.ZipFile(buf2, "w") as zf:
            zf.writestr("word/vbaProject.bin", b"macro")
        docx_flags = inspect_attachment("report.docx", buf2.getvalue())
        self.assertTrue(any("OFFICE_EMBEDDED_MACRO" in f for f in docx_flags))


if __name__ == "__main__":
    unittest.main()
