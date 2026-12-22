"""Unit tests for 1-line domain-only table helpers and label resolution."""

from __future__ import annotations

import unittest
from unittest import mock

from tetti.sources.gmail_api import GmailSource
from tetti.ui import _sender_domain, _short_date


class TestLabelsAndUI(unittest.TestCase):
    def test_sender_domain_extraction(self) -> None:
        self.assertEqual(_sender_domain("LinkedIn <notifications-noreply@linkedin.com>"), "linkedin.com")
        self.assertEqual(_sender_domain("foodpanda <info@mail.foodpanda.sg>"), "mail.foodpanda.sg")
        self.assertEqual(_sender_domain("plain@example.org"), "example.org")

    def test_short_date_format(self) -> None:
        self.assertEqual(_short_date("Tue, 22 Dec 2026 05:46:43 +0000"), "Dec 22")
        self.assertEqual(_short_date(""), "")

    def test_move_to_label_resolves_case_insensitively(self) -> None:
        src = GmailSource()
        fake_service = mock.MagicMock()
        fake_service.users.return_value.labels.return_value.list.return_value.execute.return_value = {
            "labels": [
                {"id": "Label_42", "name": "LEGACY", "type": "user"},
                {"id": "INBOX", "name": "INBOX", "type": "system"},
            ]
        }
        with mock.patch.object(src, "_get_service", return_value=fake_service):
            count, resolved = src.move_to_label(["msg1", "msg2"], "legacy", remove_inbox=True)
        self.assertEqual(count, 2)
        self.assertEqual(resolved, "LEGACY")
        fake_service.users.return_value.messages.return_value.batchModify.assert_called_once_with(
            userId="me",
            body={
                "ids": ["msg1", "msg2"],
                "addLabelIds": ["Label_42"],
                "removeLabelIds": ["INBOX"],
            },
        )


if __name__ == "__main__":
    unittest.main()
