"""Unit tests for user configuration loader (`~/.config/tetti/config.json`)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tetti.config import get_forward_domains


class TestUserConfig(unittest.TestCase):
    def test_reads_forward_domains_with_utf8_bom(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "config.json"
            cfg.write_text('{"trusted_forward_domains": ["Example.COM", "alt.example"]}', encoding="utf-8-sig")
            self.assertEqual(get_forward_domains(cfg), ("example.com", "alt.example"))

    def test_missing_config_returns_empty_tuple(self) -> None:
        self.assertEqual(get_forward_domains(Path("/nonexistent/tetti/config.json")), ())


if __name__ == "__main__":
    unittest.main()
