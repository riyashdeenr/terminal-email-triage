"""Unit tests for inline CSS hidden-text heuristics."""

from __future__ import annotations

import unittest

from tetti.sanitize import audit_html_links


class TestHiddenCss(unittest.TestCase):
    def test_detects_inline_hidden_text_techniques(self) -> None:
        html = """
        <html><body>
          <div style="display: none;">Preheader secret text</div>
          <span style="opacity: 0">Prompt injection text</span>
          <p style="font-size: 0px;">Invisible keywords</p>
          <p style="color: #ffffff; background-color: #ffffff;">White on white</p>
          <p style="color: #111111;">Normal visible paragraph</p>
        </body></html>
        """
        _, _, shield = audit_html_links(html)
        self.assertEqual(shield.hidden_text_blocks, 4)
        self.assertIn("display:none", shield.hidden_text_reasons)
        self.assertIn("opacity:0", shield.hidden_text_reasons)
        self.assertIn("font-size:0px", shield.hidden_text_reasons)
        self.assertIn("color==background", shield.hidden_text_reasons)

    def test_ignores_empty_hidden_elements(self) -> None:
        html = '<div style="display:none;">   </div><p>Clean email</p>'
        _, _, shield = audit_html_links(html)
        self.assertEqual(shield.hidden_text_blocks, 0)


if __name__ == "__main__":
    unittest.main()
