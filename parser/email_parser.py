import email
import email.policy
import re
from email import message_from_string, message_from_bytes
from email.header import decode_header
from bs4 import BeautifulSoup
from typing import Optional


URL_PATTERN = re.compile(
    r'https?://[^\s<>"\')\]]+|www\.[^\s<>"\')\]]+',
    re.IGNORECASE
)


def _decode_mime_header(value: str) -> str:
    if not value:
        return ""
    parts = decode_header(value)
    decoded = []
    for part, charset in parts:
        if isinstance(part, bytes):
            decoded.append(part.decode(charset or "utf-8", errors="replace"))
        else:
            decoded.append(part)
    return " ".join(decoded).strip()


def _extract_address(header_value: str) -> str:
    if not header_value:
        return ""
    match = re.search(r'<([^>]+)>', header_value)
    if match:
        return match.group(1).strip().lower()
    return header_value.strip().lower()


def _extract_domain(address: str) -> str:
    if "@" in address:
        return address.split("@", 1)[1].lower()
    return ""


def _extract_urls_from_text(text: str) -> list[str]:
    return list(dict.fromkeys(URL_PATTERN.findall(text)))


def _extract_urls_from_html(html: str) -> list[str]:
    soup = BeautifulSoup(html, "lxml")
    urls = []
    for tag in soup.find_all(["a", "img", "form"]):
        attr = "href" if tag.name in ("a",) else "src" if tag.name == "img" else "action"
        url = tag.get(attr, "")
        if url and url.startswith(("http://", "https://", "www.")):
            urls.append(url)
    urls += _extract_urls_from_text(html)
    return list(dict.fromkeys(urls))


class EmailParser:
    """Parse .eml files or raw email text into structured data."""

    def parse(self, raw: str | bytes) -> dict:
        if isinstance(raw, bytes):
            msg = message_from_bytes(raw, policy=email.policy.default)
        else:
            msg = message_from_string(raw, policy=email.policy.default)

        from_raw = _decode_mime_header(msg.get("From", ""))
        reply_to_raw = _decode_mime_header(msg.get("Reply-To", ""))
        return_path_raw = _decode_mime_header(msg.get("Return-Path", ""))

        from_address = _extract_address(from_raw)
        reply_to_address = _extract_address(reply_to_raw) if reply_to_raw else ""
        return_path_address = _extract_address(return_path_raw)

        body_text, body_html = self._extract_bodies(msg)

        urls = []
        if body_html:
            urls = _extract_urls_from_html(body_html)
        urls += _extract_urls_from_text(body_text)
        urls = list(dict.fromkeys(urls))

        all_headers = {}
        for key in msg.keys():
            values = msg.get_all(key, [])
            all_headers[key.lower()] = values if len(values) > 1 else (values[0] if values else "")

        received_headers = msg.get_all("Received", [])
        attachments = self._extract_attachments(msg)

        return {
            "from_raw": from_raw,
            "from_address": from_address,
            "from_domain": _extract_domain(from_address),
            "reply_to": reply_to_address,
            "reply_to_domain": _extract_domain(reply_to_address),
            "return_path": return_path_address,
            "return_path_domain": _extract_domain(return_path_address),
            "subject": _decode_mime_header(msg.get("Subject", "")),
            "date": msg.get("Date", ""),
            "message_id": msg.get("Message-ID", ""),
            "body_text": body_text,
            "body_html": body_html,
            "urls": urls,
            "headers": all_headers,
            "received_headers": received_headers,
            "authentication_results": msg.get("Authentication-Results", ""),
            "dkim_signature": msg.get("DKIM-Signature", ""),
            "x_originating_ip": msg.get("X-Originating-IP", ""),
            "attachments": attachments,
        }

    def _extract_bodies(self, msg) -> tuple[str, str]:
        body_text = ""
        body_html = ""

        if msg.is_multipart():
            for part in msg.walk():
                ct = part.get_content_type()
                disp = str(part.get("Content-Disposition", ""))
                if "attachment" in disp:
                    continue
                if ct == "text/plain" and not body_text:
                    body_text = self._decode_part(part)
                elif ct == "text/html" and not body_html:
                    body_html = self._decode_part(part)
        else:
            ct = msg.get_content_type()
            if ct == "text/html":
                body_html = self._decode_part(msg)
                body_text = BeautifulSoup(body_html, "lxml").get_text(separator=" ")
            else:
                body_text = self._decode_part(msg)

        if body_html and not body_text:
            body_text = BeautifulSoup(body_html, "lxml").get_text(separator=" ")

        return body_text, body_html

    def _extract_attachments(self, msg) -> list:
        attachments = []
        for part in msg.walk():
            content_disp = str(part.get("Content-Disposition", ""))
            filename = part.get_filename()
            if filename or "attachment" in content_disp:
                filename = _decode_mime_header(filename or "unnamed_attachment")
                payload = part.get_payload(decode=True)
                ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
                attachments.append({
                    "filename": filename,
                    "content_type": part.get_content_type(),
                    "extension": ext,
                    "size": len(payload) if payload else 0,
                    "payload": payload,
                })
        return attachments

    def _decode_part(self, part) -> str:
        try:
            payload = part.get_payload(decode=True)
            if payload is None:
                return ""
            charset = part.get_content_charset() or "utf-8"
            return payload.decode(charset, errors="replace")
        except Exception:
            return ""
