"""Parse raw email messages into a small, analyzer-friendly structure."""

from __future__ import annotations

from dataclasses import dataclass
from email import policy
from email.message import Message
from email.parser import BytesParser
from pathlib import Path


@dataclass(frozen=True)
class Attachment:
    filename: str
    content_type: str
    size: int


@dataclass
class ParsedEmail:
    subject: str
    headers: dict[str, list[str]]  # lower-case name -> values
    text_body: str
    html_body: str
    attachments: list[Attachment]


def parse_email(raw: bytes) -> ParsedEmail:
    """Parse raw RFC 822 bytes into a :class:`ParsedEmail`."""
    message = BytesParser(policy=policy.default).parsebytes(raw)

    headers: dict[str, list[str]] = {}
    for name, value in message.items():
        headers.setdefault(name.lower(), []).append(str(value))

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []

    for part in message.walk():
        if part.is_multipart():
            continue
        content_type = part.get_content_type()
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        payload = part.get_payload(decode=True) or b""

        if filename or disposition == "attachment":
            attachments.append(
                Attachment(filename or "(sin nombre)", content_type, len(payload))
            )
            continue
        if content_type == "text/plain":
            text_parts.append(_decode(part, payload))
        elif content_type == "text/html":
            html_parts.append(_decode(part, payload))

    return ParsedEmail(
        subject=str(message.get("Subject", "")),
        headers=headers,
        text_body="\n".join(text_parts),
        html_body="\n".join(html_parts),
        attachments=attachments,
    )


def _decode(part: Message, payload: bytes) -> str:
    try:
        content = part.get_content()
    except (LookupError, UnicodeDecodeError):
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="replace")
    return content if isinstance(content, str) else payload.decode("utf-8", errors="replace")


def load_email(path: Path) -> ParsedEmail:
    return parse_email(path.read_bytes())
