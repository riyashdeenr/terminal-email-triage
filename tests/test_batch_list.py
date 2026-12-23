"""Unit tests for batched Gmail metadata listing (eliminates N+1 calls)."""

from __future__ import annotations

import unittest
from unittest import mock

from tetti.sources.gmail_api import GmailSource


class _FakeBatch:
    def __init__(self, responses: dict[str, dict]) -> None:
        self._responses = responses
        self._calls: list[tuple[str, object]] = []
        self.executed = False

    def add(self, request, callback=None) -> None:
        self._calls.append((request, callback))

    def execute(self) -> None:
        self.executed = True
        # Deliver responses out-of-order to verify order preservation
        for req_id, cb in reversed(self._calls):
            cb(req_id, self._responses.get(req_id), None)


class TestBatchedList(unittest.TestCase):
    def test_list_envelopes_uses_batch_and_preserves_order(self) -> None:
        src = GmailSource()
        responses = {
            "m1": {
                "id": "m1",
                "labelIds": ["UNREAD", "INBOX"],
                "payload": {
                    "headers": [
                        {"name": "From", "value": "One <a@example.org>"},
                        {"name": "Subject", "value": "First"},
                        {"name": "Date", "value": "Wed, 23 Dec 2026 01:00:00 +0000"},
                    ]
                },
            },
            "m2": {
                "id": "m2",
                "labelIds": ["INBOX"],
                "payload": {
                    "headers": [
                        {"name": "From", "value": "Two <b@example.org>"},
                        {"name": "Subject", "value": "Second"},
                        {"name": "Date", "value": "Wed, 23 Dec 2026 02:00:00 +0000"},
                    ],
                    "parts": [{"filename": "doc.pdf", "body": {"attachmentId": "att1"}}],
                },
            },
        }
        fake_batch = _FakeBatch(responses)
        fake_service = mock.MagicMock()
        fake_service.users.return_value.messages.return_value.list.return_value.execute.return_value = {
            "messages": [{"id": "m1"}, {"id": "m2"}]
        }
        fake_service.users.return_value.messages.return_value.get.side_effect = (
            lambda **kwargs: kwargs["id"]
        )
        fake_service.new_batch_http_request.return_value = fake_batch

        with mock.patch.object(src, "_get_service", return_value=fake_service):
            envelopes = src.list_envelopes(query="in:inbox", max_results=10)

        self.assertTrue(fake_batch.executed)
        self.assertEqual([e.message_id for e in envelopes], ["m1", "m2"])
        self.assertFalse(envelopes[0].has_attachment)
        self.assertTrue(envelopes[1].has_attachment)


if __name__ == "__main__":
    unittest.main()
