"""Local .eml file source adapter (Phase 0, zero network/auth)."""

from __future__ import annotations

from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path


@dataclass(frozen=True)
class AttachmentMeta:
    filename: str
    content_type: str
    size_bytes: int
    attachment_id: str


@dataclass
class ParsedMessage:
    message_id: str
    msg: EmailMessage
    text_plain: str = ""
    text_html: str = ""
    attachments: list[AttachmentMeta] = field(default_factory=list)


def load_eml(path: str | Path) -> ParsedMessage:
    """Parse a local RFC 822 .eml file without writing attachments to disk."""
    eml_path = Path(path)
    raw = eml_path.read_bytes()
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentMeta] = []
    att_index = 0

    for part in msg.walk():
        if part.is_multipart():
            continue

        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        ctype = (part.get_content_type() or "application/octet-stream").lower()

        if disposition == "attachment" or filename:
            payload = part.get_payload(decode=True) or b""
            attachments.append(
                AttachmentMeta(
                    filename=filename or f"unnamed_{att_index}",
                    content_type=ctype,
                    size_bytes=len(payload),
                    attachment_id=str(att_index),
                )
            )
            att_index += 1
            continue

        if ctype == "text/plain":
            try:
                text_parts.append(part.get_content())
            except Exception:
                payload = part.get_payload(decode=True) or b""
                text_parts.append(payload.decode("utf-8", errors="replace"))
        elif ctype == "text/html":
            try:
                html_parts.append(part.get_content())
            except Exception:
                payload = part.get_payload(decode=True) or b""
                html_parts.append(payload.decode("utf-8", errors="replace"))

    return ParsedMessage(
        message_id=eml_path.name,
        msg=msg,
        text_plain="\n".join(text_parts).strip(),
        text_html="\n".join(html_parts).strip(),
        attachments=attachments,
    )


def read_eml_attachment_bytes(path: str | Path, attachment_index: int) -> bytes:
    """Read a specific attachment's decoded bytes from a local .eml file in memory."""
    eml_path = Path(path)
    msg = BytesParser(policy=policy.default).parsebytes(eml_path.read_bytes())
    idx = 0
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        if disposition == "attachment" or filename:
            if idx == attachment_index:
                return part.get_payload(decode=True) or b""
            idx += 1
    raise IndexError(f"Attachment index {attachment_index} out of range for {eml_path}")
