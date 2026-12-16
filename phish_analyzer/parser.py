"""Read raw .eml files into a simple, safe Python structure.

Attachments are kept in memory only — they are never saved to disk or run.
"""

from dataclasses import dataclass, field
from email import policy
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path


@dataclass
class Address:
    name: str
    email: str

    @property
    def domain(self) -> str:
        if "@" in self.email:
            return self.email.rsplit("@", 1)[1].lower().strip()
        return ""


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    data: bytes
    is_inline: bool = False


@dataclass
class ParsedEmail:
    source_path: str
    subject: str
    date_raw: str
    date_iso: str
    from_addrs: list[Address] = field(default_factory=list)
    reply_to_addrs: list[Address] = field(default_factory=list)
    return_path: str = ""
    to_addrs: list[Address] = field(default_factory=list)
    cc_addrs: list[Address] = field(default_factory=list)
    message_id: str = ""
    headers: dict[str, list[str]] = field(default_factory=dict)
    received_headers: list[str] = field(default_factory=list)
    plain_body: str = ""
    html_body: str = ""
    attachments: list[Attachment] = field(default_factory=list)


def _clean_text(value: str | None) -> str:
    """Decode encoded email headers like UTF-8/Base64 cleanly."""
    if not value:
        return ""
    try:
        return str(make_header(decode_header(str(value)))).strip()
    except Exception:
        return str(value).strip()


def _parse_addresses(values: list[str]) -> list[Address]:
    """Turn raw header values into a list of (name, email) pairs."""
    result: list[Address] = []
    for name, addr in getaddresses(values):
        cleaned_name = _clean_text(name)
        cleaned_addr = addr.strip().lower().strip("<>")
        if cleaned_name or cleaned_addr:
            result.append(Address(name=cleaned_name, email=cleaned_addr))
    return result


def _safe_decode_bytes(payload: bytes, charset: str | None) -> str:
    """Decode email text parts without crashing on odd character sets."""
    for enc in (charset, "utf-8", "latin-1"):
        if not enc:
            continue
        try:
            return payload.decode(enc, errors="replace")
        except LookupError:
            continue
    return payload.decode("utf-8", errors="replace")


def _extract_part_text(part: EmailMessage) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    return _safe_decode_bytes(payload, part.get_content_charset())


def parse_eml_bytes(raw_bytes: bytes, source_path: str = "<memory>") -> ParsedEmail:
    """Parse raw .eml bytes into a ParsedEmail object."""
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    headers: dict[str, list[str]] = {}
    for key, val in msg.raw_items():
        lower_key = key.lower()
        headers.setdefault(lower_key, []).append(_clean_text(val))

    date_raw = _clean_text(msg.get("Date"))
    date_iso = ""
    if date_raw:
        try:
            date_iso = parsedate_to_datetime(date_raw).isoformat()
        except (TypeError, ValueError, IndexError):
            date_iso = ""

    return_path_values = headers.get("return-path", [])
    return_path_addrs = _parse_addresses(return_path_values)
    return_path = return_path_addrs[0].email if return_path_addrs else (
        return_path_values[0].strip("<> ").lower() if return_path_values else ""
    )

    parsed = ParsedEmail(
        source_path=source_path,
        subject=_clean_text(msg.get("Subject")),
        date_raw=date_raw,
        date_iso=date_iso,
        from_addrs=_parse_addresses(headers.get("from", [])),
        reply_to_addrs=_parse_addresses(headers.get("reply-to", [])),
        return_path=return_path,
        to_addrs=_parse_addresses(headers.get("to", [])),
        cc_addrs=_parse_addresses(headers.get("cc", [])),
        message_id=_clean_text(msg.get("Message-ID")),
        headers=headers,
        received_headers=list(headers.get("received", [])),
    )

    plain_parts: list[str] = []
    html_parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            content_type = part.get_content_type().lower()

            if filename or disposition == "attachment":
                data = part.get_payload(decode=True) or b""
                parsed.attachments.append(
                    Attachment(
                        filename=_clean_text(filename) or "unnamed_attachment",
                        content_type=content_type,
                        size=len(data),
                        data=data,
                        is_inline=(disposition == "inline"),
                    )
                )
            elif content_type == "text/plain":
                plain_parts.append(_extract_part_text(part))
            elif content_type == "text/html":
                html_parts.append(_extract_part_text(part))
    else:
        content_type = msg.get_content_type().lower()
        if content_type == "text/html":
            html_parts.append(_extract_part_text(msg))
        else:
            plain_parts.append(_extract_part_text(msg))

    parsed.plain_body = "\n".join(plain_parts).strip()
    parsed.html_body = "\n".join(html_parts).strip()
    return parsed


def parse_eml_file(path: str | Path) -> ParsedEmail:
    """Read an .eml file from disk and parse it safely."""
    file_path = Path(path)
    return parse_eml_bytes(file_path.read_bytes(), source_path=str(file_path))
