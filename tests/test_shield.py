"""Unit tests for Privacy Shield, tracking param collapsing, and Cloudflare forwarding."""

from __future__ import annotations

import unittest
from email import policy
from email.parser import BytesParser

from tetti.headers import analyze_headers
from tetti.sanitize import audit_html_links, format_url_for_display


class TestPrivacyShieldAndForwarding(unittest.TestCase):
    def test_tracking_params_collapsed_and_full_urls_preserved(self) -> None:
        url = (
            "https://www.linkedin.com/comm/feed/"
            "?tab=home&lipi=abc&midToken=xyz&midSig=123&trk=foo&trkEmail=bar&eid=999"
        )
        collapsed, hidden = format_url_for_display(url, full_urls=False)
        self.assertEqual(hidden, 6)
        self.assertIn("tab=home", collapsed)
        self.assertNotIn("midToken=", collapsed)
        self.assertIn("[+6 tracking params]", collapsed)

        full, hidden_full = format_url_for_display(url, full_urls=True)
        self.assertEqual(hidden_full, 6)
        self.assertIn("midToken=xyz", full)
        self.assertNotIn("tracking params", full)

    def test_privacy_shield_counts_pixels_css_and_redirectors(self) -> None:
        html = """
        <html>
          <head><style>@import "https://tracker.example/font.css";</style></head>
          <body>
            <img src="https://cdn.example/banner.png" width="600" height="200" />
            <img src="https://track.example/open/pixel.gif" width="1" height="1" />
            <div style="background: url('https://css-track.example/bg.png')"></div>
            <a href="https://example.com/a?utm_source=email&utm_medium=crm">Read</a>
            <a href="https://redir.example/e/v2?url=https%3A%2F%2Fdest.example&trk=1">Go</a>
          </body>
        </html>
        """
        links, _, shield = audit_html_links(html)
        self.assertEqual(len(links), 2)
        self.assertEqual(shield.remote_images, 2)
        self.assertEqual(shield.likely_pixels, 1)
        self.assertEqual(shield.external_css, 2)
        self.assertEqual(shield.total_links, 2)
        self.assertEqual(shield.tracked_links, 2)
        self.assertEqual(shield.tracking_params_hidden, 3)
        self.assertEqual(shield.redirectors, 1)
        self.assertTrue(links[1].is_redirector)

    def test_cloudflare_email_routing_forwarding_suppressed(self) -> None:
        raw = (
            b"From: LinkedIn <notifications-noreply@linkedin.com>\r\n"
            b"Return-Path: <cfbounces+ndrdrop@forwarded.example>\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Received: from cf.example ([104.30.8.43]) by mx.google.com with ESMTPS\r\n"
            b"\r\n"
            b"Hello\r\n"
        )
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        h = analyze_headers(msg, trusted_forward_domains=("forwarded.example",))
        self.assertEqual(h.forwarded_via, "Cloudflare Email Routing (forwarded.example)")
        self.assertFalse(any("RETURN_PATH_DOMAIN_MISMATCH" in f for f in h.flags))


if __name__ == "__main__":
    unittest.main()
