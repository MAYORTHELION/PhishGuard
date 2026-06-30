import re
import hashlib

DANGEROUS_EXTENSIONS = {
    "exe", "bat", "cmd", "ps1", "vbs", "js", "jar", "msi",
    "com", "scr", "pif", "reg", "hta", "wsf", "wsh", "lnk",
    "application", "gadget", "msp", "cpl", "inf",
}

MACRO_EXTENSIONS = {"docm", "xlsm", "pptm", "dotm", "xltm", "potm", "xlam", "ppam"}

ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar", "cab", "iso", "img", "ace"}

PDF_EXTENSION = {"pdf"}

DOUBLE_EXT = re.compile(
    r'\.(pdf|doc|txt|jpg|png|mp3|mp4)\.(exe|bat|cmd|vbs|js|scr)$',
    re.IGNORECASE,
)

# Magic bytes for common executable types
MAGIC_BYTES = {
    b"MZ": "Windows PE executable",
    b"PK\x03\x04": "ZIP archive",
    b"%PDF": "PDF document",
    b"\x7fELF": "Linux ELF executable",
    b"#!/": "Shell script",
    b"<script": "JavaScript/HTML script",
    b"Rar!": "RAR archive",
    b"7z\xbc\xaf": "7-Zip archive",
}


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest() if payload else ""


def _detect_magic(payload: bytes) -> str | None:
    if not payload:
        return None
    for magic, label in MAGIC_BYTES.items():
        if payload.startswith(magic):
            return label
    return None


class AttachmentScanner:
    """Scan email attachments for malicious file types and content."""

    def analyze(self, attachments: list[dict]) -> dict:
        flags = []
        score = 0
        attachment_results = []

        if not attachments:
            return {"flags": [], "raw_score": 0, "attachment_results": [], "count": 0}

        for att in attachments:
            filename = att.get("filename", "")
            ext = att.get("extension", "").lower()
            payload = att.get("payload")
            size = att.get("size", 0)
            result = {
                "filename": filename,
                "extension": ext,
                "size": size,
                "sha256": _sha256(payload) if payload else "",
                "flags": [],
            }

            # Dangerous extension
            if ext in DANGEROUS_EXTENSIONS:
                result["flags"].append("dangerous_extension")
                flags.append({
                    "type": "dangerous_attachment",
                    "severity": "critical",
                    "detail": f"Attachment '{filename}' has dangerous extension '.{ext}' — may execute malicious code",
                })
                score += 30

            # Office macro files
            elif ext in MACRO_EXTENSIONS:
                result["flags"].append("macro_file")
                flags.append({
                    "type": "macro_attachment",
                    "severity": "high",
                    "detail": f"Attachment '{filename}' is a macro-enabled Office file — macros can execute arbitrary code",
                })
                score += 22

            # Archive (could contain malware)
            elif ext in ARCHIVE_EXTENSIONS:
                result["flags"].append("archive_file")
                flags.append({
                    "type": "archive_attachment",
                    "severity": "medium",
                    "detail": f"Attachment '{filename}' is an archive file — may contain hidden malicious files",
                })
                score += 10

            # PDF (can embed JavaScript)
            elif ext in PDF_EXTENSION:
                result["flags"].append("pdf_file")
                if payload and b"/JavaScript" in payload:
                    result["flags"].append("pdf_with_javascript")
                    flags.append({
                        "type": "pdf_javascript",
                        "severity": "high",
                        "detail": f"PDF attachment '{filename}' contains embedded JavaScript — can execute malicious code",
                    })
                    score += 20
                else:
                    flags.append({
                        "type": "pdf_attachment",
                        "severity": "low",
                        "detail": f"PDF attachment '{filename}' present — verify sender before opening",
                    })
                    score += 4

            # Double extension camouflage
            if DOUBLE_EXT.search(filename):
                result["flags"].append("double_extension")
                flags.append({
                    "type": "double_extension",
                    "severity": "critical",
                    "detail": f"'{filename}' uses double extension to disguise its true type",
                })
                score += 25

            # Magic byte mismatch (extension says PDF but is actually EXE)
            if payload and ext and ext not in DANGEROUS_EXTENSIONS:
                magic_label = _detect_magic(payload)
                if magic_label and "executable" in magic_label.lower():
                    result["flags"].append("magic_mismatch")
                    flags.append({
                        "type": "magic_byte_mismatch",
                        "severity": "critical",
                        "detail": f"'{filename}' claims to be .{ext} but magic bytes identify it as: {magic_label}",
                    })
                    score += 30

            attachment_results.append(result)

        return {
            "flags": flags,
            "raw_score": min(100, score),
            "attachment_results": attachment_results,
            "count": len(attachments),
        }
