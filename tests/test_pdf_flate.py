"""Unit tests for safe PDF FlateDecode (zlib) stream scanning."""

from __future__ import annotations

import unittest
import zlib

from tetti.attach_check import inspect_attachment


class TestPdfFlateDecode(unittest.TestCase):
    def test_detects_javascript_hidden_in_compressed_stream(self) -> None:
        hidden_payload = b"<< /Type /Action /S /JavaScript /JS (app.alert('pwn')) /OpenAction 3 0 R >>"
        compressed = zlib.compress(hidden_payload)
        pdf = b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream\nendobj\n"
        flags = inspect_attachment("invoice.pdf", pdf)
        self.assertIn("PDF_JAVASCRIPT_COMPRESSED", flags)
        self.assertIn("PDF_OPEN_ACTION_COMPRESSED", flags)

    def test_clean_compressed_stream_raises_no_flags(self) -> None:
        clean_payload = b"BT /F1 12 Tf 100 700 Td (Normal invoice text) Tj ET"
        compressed = zlib.compress(clean_payload)
        pdf = b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream\nendobj\n"
        flags = inspect_attachment("invoice.pdf", pdf)
        self.assertEqual(flags, [])

    def test_oversized_stream_hits_cap_safely(self) -> None:
        big_payload = b"A" * (3 * 1024 * 1024)
        compressed = zlib.compress(big_payload)
        pdf = b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream\nendobj\n"
        flags = inspect_attachment("bomb.pdf", pdf)
        self.assertIn("PDF_STREAM_EXCEEDS_CAP", flags)


if __name__ == "__main__":
    unittest.main()
