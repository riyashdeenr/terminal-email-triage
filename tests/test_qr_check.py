"""Unit tests for opt-in offline QR / quishing checker (no cv2 required for payload tests)."""

from __future__ import annotations

import unittest

from tetti.qr_check import analyze_qr_payload, is_image_attachment


class TestQrCheck(unittest.TestCase):
    def test_is_image_attachment(self) -> None:
        self.assertTrue(is_image_attachment("code.png", "application/octet-stream"))
        self.assertTrue(is_image_attachment("blob", "image/jpeg"))
        self.assertFalse(is_image_attachment("invoice.pdf", "application/pdf"))

    def test_analyze_qr_shortener_and_tracking_collapse(self) -> None:
        f = analyze_qr_payload("https://bit.ly/3xyz?utm_source=email&utm_medium=qr")
        self.assertTrue(f.is_url)
        self.assertTrue(f.suspicious)
        self.assertIn("bit[.]ly", f.display_payload)
        self.assertIn("[+2 tracking params]", f.display_payload)
        self.assertTrue(any("shortener" in r for r in f.reasons))

    def test_analyze_qr_homograph_and_dangerous_scheme(self) -> None:
        f_homo = analyze_qr_payload("https://pаypal.example/login")
        self.assertTrue(f_homo.suspicious)
        self.assertTrue(any("HOMOGRAPH" in r for r in f_homo.reasons))

        f_js = analyze_qr_payload("javascript:alert(1)")
        self.assertFalse(f_js.is_url)
        self.assertTrue(f_js.suspicious)
        self.assertTrue(any("javascript:" in r for r in f_js.reasons))

    def test_analyze_qr_redirector(self) -> None:
        f = analyze_qr_payload("https://click.example/go?url=https%3A%2F%2Fevil.example%2Flogin")
        self.assertTrue(f.suspicious)
        self.assertTrue(any("redirector" in r for r in f.reasons))


if __name__ == "__main__":
    unittest.main()
