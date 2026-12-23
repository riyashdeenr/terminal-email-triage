"""Gmail API source adapter (Phase 1 — read-only OAuth2 first).

Uses `format="metadata"` for listing and `format="full"` for triage so
attachment bytes remain on Google's servers until explicitly requested
via `fetch_attachment()`.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from tetti.sources.eml_file import AttachmentMeta, ParsedMessage

GMAIL_READONLY_SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
GMAIL_MODIFY_SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]
DEFAULT_CONFIG_DIR = Path.home() / ".config" / "tetti"
DEFAULT_CREDENTIALS_PATH = DEFAULT_CONFIG_DIR / "credentials.json"
DEFAULT_TOKEN_PATH = DEFAULT_CONFIG_DIR / "token.json"
DEFAULT_MODIFY_TOKEN_PATH = DEFAULT_CONFIG_DIR / "token_modify.json"


@dataclass(frozen=True)
class EnvelopeSummary:
    message_id: str
    sender: str
    subject: str
    date: str
    label_ids: list[str]
    has_attachment: bool = False


class GmailDependencyError(RuntimeError):
    """Raised when optional Gmail API dependencies are not installed."""


def _b64url_decode(data: str) -> bytes:
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _build_email_message(headers: list[dict[str, str]]) -> EmailMessage:
    msg = EmailMessage(policy=policy.default)
    for item in headers:
        name = item.get("name", "")
        value = item.get("value", "")
        if not name:
            continue
        try:
            msg[name] = value
        except Exception:
            # Record malformed header names (CRLF-sanitized) so triage surfaces a warning
            safe_name = str(name).replace("\r", " ").replace("\n", " ").strip()[:64] or "unknown"
            msg["X-Tetti-Malformed-Header"] = safe_name
    return msg


def _has_attachment_part(payload: dict[str, Any]) -> bool:
    for part in payload.get("parts") or []:
        body = part.get("body") or {}
        if body.get("attachmentId") or part.get("filename"):
            return True
        if _has_attachment_part(part):
            return True
    return False


def parse_gmail_payload(message_json: dict[str, Any]) -> ParsedMessage:
    """Convert a Gmail API `messages.get(format='full')` response to ParsedMessage.

    Attachment bytes are never present in `format='full'`; only metadata and
    `attachmentId` are extracted.
    """
    msg_id = str(message_json.get("id", "unknown"))
    payload = message_json.get("payload") or {}
    headers = payload.get("headers") or []
    msg = _build_email_message(headers)

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentMeta] = []

    def _walk(part: dict[str, Any]) -> None:
        mime = (part.get("mimeType") or "").lower()
        filename = part.get("filename") or ""
        body = part.get("body") or {}
        att_id = body.get("attachmentId")
        size = int(body.get("size") or 0)

        if att_id or filename:
            attachments.append(
                AttachmentMeta(
                    filename=filename or f"unnamed_{len(attachments)}",
                    content_type=mime or "application/octet-stream",
                    size_bytes=size,
                    attachment_id=att_id or str(len(attachments)),
                )
            )
            return

        data = body.get("data")
        if data and mime in {"text/plain", "text/html"}:
            decoded = _b64url_decode(data).decode("utf-8", errors="replace")
            if mime == "text/plain":
                text_parts.append(decoded)
            else:
                html_parts.append(decoded)

        for child in part.get("parts") or []:
            _walk(child)

    _walk(payload)

    return ParsedMessage(
        message_id=msg_id,
        msg=msg,
        text_plain="\n".join(text_parts).strip(),
        text_html="\n".join(html_parts).strip(),
        attachments=attachments,
    )


def _header_map(payload: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in payload.get("headers") or []:
        name = (item.get("name") or "").lower()
        if name and name not in out:
            out[name] = item.get("value") or ""
    return out


class GmailSource:
    """Thin Gmail API wrapper scoped to read-only access in Phase 1."""

    def __init__(
        self,
        credentials_path: Path = DEFAULT_CREDENTIALS_PATH,
        token_path: Path = DEFAULT_TOKEN_PATH,
        scopes: list[str] | None = None,
    ) -> None:
        self.credentials_path = Path(credentials_path)
        self.token_path = Path(token_path)
        self.scopes = scopes or list(GMAIL_READONLY_SCOPES)
        self._service: Any = None

    def _get_service(self) -> Any:
        if self._service is not None:
            return self._service

        try:
            from google.auth.transport.requests import Request
            from google.oauth2.credentials import Credentials
            from google_auth_oauthlib.flow import InstalledAppFlow
            from googleapiclient.discovery import build
        except ImportError as exc:
            raise GmailDependencyError(
                'Gmail API dependencies not installed. Run: pip install -e ".[gmail]"'
            ) from exc

        creds = None
        if self.token_path.is_file():
            creds = Credentials.from_authorized_user_file(str(self.token_path), self.scopes)

        if not creds or not creds.valid:
            if creds and creds.expired and creds.refresh_token:
                creds.refresh(Request())
            else:
                if not self.credentials_path.is_file():
                    raise FileNotFoundError(
                        f"Missing OAuth client credentials: {self.credentials_path}\n"
                        "Place your Google Cloud Desktop App JSON there first."
                    )
                flow = InstalledAppFlow.from_client_secrets_file(
                    str(self.credentials_path), self.scopes
                )
                creds = flow.run_local_server(port=0)

            self.token_path.parent.mkdir(parents=True, exist_ok=True)
            self.token_path.write_text(creds.to_json(), encoding="utf-8")
            if os.name == "posix":
                try:
                    os.chmod(self.token_path, 0o600)
                except OSError:
                    pass

        self._service = build("gmail", "v1", credentials=creds, cache_discovery=False)
        return self._service

    def list_envelopes(self, query: str = "in:inbox", max_results: int = 10) -> list[EnvelopeSummary]:
        """List recent message envelopes using batched metadata calls (no bodies/attachments)."""
        service = self._get_service()
        resp = (
            service.users()
            .messages()
            .list(userId="me", q=query, maxResults=max_results)
            .execute()
        )
        items = resp.get("messages") or []
        if not items:
            return []

        ordered_ids = [item["id"] for item in items]
        details_by_id: dict[str, dict[str, Any]] = {}

        def _make_callback(msg_id: str):
            def _cb(_request_id: str, response: dict[str, Any] | None, exception: Exception | None) -> None:
                if exception is None and isinstance(response, dict):
                    details_by_id[msg_id] = response

            return _cb

        chunk_size = 50
        for start in range(0, len(ordered_ids), chunk_size):
            chunk = ordered_ids[start : start + chunk_size]
            batch = service.new_batch_http_request()
            for msg_id in chunk:
                req = (
                    service.users()
                    .messages()
                    .get(
                        userId="me",
                        id=msg_id,
                        format="metadata",
                        metadataHeaders=["From", "Subject", "Date"],
                    )
                )
                batch.add(req, callback=_make_callback(msg_id))
            batch.execute()

        summaries: list[EnvelopeSummary] = []
        for msg_id in ordered_ids:
            detail = details_by_id.get(msg_id)
            if not detail:
                continue
            payload = detail.get("payload") or {}
            hmap = _header_map(payload)
            summaries.append(
                EnvelopeSummary(
                    message_id=msg_id,
                    sender=hmap.get("from", ""),
                    subject=hmap.get("subject", "(no subject)"),
                    date=hmap.get("date", ""),
                    label_ids=list(detail.get("labelIds") or []),
                    has_attachment=_has_attachment_part(payload),
                )
            )
        return summaries

    def fetch_message(self, msg_id: str) -> ParsedMessage:
        """Fetch headers and text body only (`format='full'`, no attachment bytes)."""
        service = self._get_service()
        data = (
            service.users()
            .messages()
            .get(userId="me", id=msg_id, format="full")
            .execute()
        )
        return parse_gmail_payload(data)

    def fetch_attachment(self, msg_id: str, attachment_id: str) -> bytes:
        """Explicitly fetch a single attachment's raw bytes into memory."""
        service = self._get_service()
        data = (
            service.users()
            .messages()
            .attachments()
            .get(userId="me", messageId=msg_id, id=attachment_id)
            .execute()
        )
        raw = data.get("data") or ""
        return _b64url_decode(raw)

    def list_all_message_ids(self, query: str, max_total: int = 500) -> tuple[list[str], bool]:
        """Paginate across matching message IDs using nextPageToken.

        Returns (ids, truncated) where truncated is True if more matches exist past max_total.
        """
        service = self._get_service()
        ids: list[str] = []
        page_token: str | None = None
        truncated = False
        while len(ids) < max_total:
            page_size = min(100, max_total - len(ids))
            kwargs: dict[str, Any] = {"userId": "me", "q": query, "maxResults": page_size}
            if page_token:
                kwargs["pageToken"] = page_token
            resp = service.users().messages().list(**kwargs).execute()
            for item in resp.get("messages") or []:
                ids.append(item["id"])
            page_token = resp.get("nextPageToken")
            if not page_token:
                break
        else:
            if page_token:
                truncated = True
        return ids, truncated

    def mark_read(self, msg_ids: list[str]) -> int:
        """Remove UNREAD label (local Gmail state only; sender is NOT notified)."""
        if not msg_ids:
            return 0
        service = self._get_service()
        service.users().messages().batchModify(
            userId="me",
            body={"ids": msg_ids, "removeLabelIds": ["UNREAD"]},
        ).execute()
        return len(msg_ids)

    def move_to_trash(self, msg_ids: list[str]) -> int:
        """Move matching messages to Trash via batchModify (never permanent delete)."""
        if not msg_ids:
            return 0
        service = self._get_service()
        chunk_size = 500
        for start in range(0, len(msg_ids), chunk_size):
            chunk = msg_ids[start : start + chunk_size]
            service.users().messages().batchModify(
                userId="me",
                body={"ids": chunk, "addLabelIds": ["TRASH"], "removeLabelIds": ["INBOX"]},
            ).execute()
        return len(msg_ids)

    def list_labels(self) -> list[dict[str, str]]:
        """List Gmail labels/folders (works with gmail.readonly)."""
        service = self._get_service()
        resp = service.users().labels().list(userId="me").execute()
        return [
            {
                "id": str(lbl.get("id", "")),
                "name": str(lbl.get("name", "")),
                "type": str(lbl.get("type", "")),
            }
            for lbl in resp.get("labels") or []
        ]

    def move_to_label(
        self,
        msg_ids: list[str],
        label_name: str,
        *,
        remove_inbox: bool = True,
    ) -> tuple[int, str]:
        """Apply a label by name (case-insensitive) and optionally remove INBOX."""
        if not msg_ids:
            return 0, label_name
        service = self._get_service()
        labels = self.list_labels()
        target = next(
            (lbl for lbl in labels if lbl["name"].lower() == label_name.lower() or lbl["id"].lower() == label_name.lower()),
            None,
        )
        if not target:
            raise ValueError(f"Label not found: '{label_name}'. Run `tetti labels` to see available names.")

        body: dict[str, Any] = {
            "ids": msg_ids,
            "addLabelIds": [target["id"]],
        }
        if remove_inbox and target["id"] != "INBOX":
            body["removeLabelIds"] = ["INBOX"]

        service.users().messages().batchModify(userId="me", body=body).execute()
        return len(msg_ids), target["name"]
