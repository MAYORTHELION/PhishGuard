import imaplib
import email
import re
from email.header import decode_header as _decode_header

# Parses: * LIST (\Flags \Flag2) "." FolderName
# or:     * LIST (\Flags) "/" "Folder Name With Spaces"
_LIST_RE = re.compile(
    r'\((?P<flags>[^)]*)\)\s+(?:"[^"]*"|NIL)\s+(?P<name>"[^"]+"|[^\s]+)',
    re.IGNORECASE,
)

# Folders that are spam/junk by flag or common name
_SPAM_FLAGS = {r"\junk", r"\spam"}
_SPAM_NAMES = {"spam", "junk", "bulk", "bulk mail", "junk e-mail"}


def _decode(val) -> str:
    if val is None:
        return ""
    parts = _decode_header(val)
    out = []
    for chunk, enc in parts:
        if isinstance(chunk, bytes):
            out.append(chunk.decode(enc or "utf-8", errors="replace"))
        else:
            out.append(chunk)
    return " ".join(out)


def _parse_folder_line(raw: bytes) -> dict | None:
    """Parse one line from IMAP LIST into {name, flags, is_spam, is_trash, noselect}."""
    line = raw.decode("utf-8", errors="replace")
    # Strip leading "* LIST " if present
    line = re.sub(r"^\*\s+LIST\s+", "", line, flags=re.IGNORECASE).strip()
    m = _LIST_RE.match(line)
    if not m:
        return None
    flags_raw = m.group("flags").lower()
    name = m.group("name").strip('"')
    flags = set(flags_raw.split())
    return {
        "name":      name,
        "flags":     flags_raw,
        "is_spam":   bool(flags & _SPAM_FLAGS) or name.lower() in _SPAM_NAMES,
        "is_trash":  r"\trash" in flags,
        "is_sent":   r"\sent" in flags,
        "noselect":  r"\noselect" in flags,
    }


class IMAPFetcher:
    def __init__(self, server: str, port: int, user: str, password: str):
        self.server   = server
        self.port     = port
        self.user     = user
        self.password = password

    def _connect(self) -> imaplib.IMAP4_SSL:
        conn = imaplib.IMAP4_SSL(self.server, self.port)
        conn.login(self.user, self.password)
        return conn

    def list_folders(self) -> list[dict]:
        """Return list of folder dicts: {name, flags, is_spam, is_trash, is_sent, noselect, count}."""
        try:
            conn = self._connect()
            _, raw_list = conn.list()
            folders = []
            for line in raw_list:
                if not isinstance(line, bytes):
                    continue
                info = _parse_folder_line(line)
                if not info or info["noselect"]:
                    continue
                # Get message count
                try:
                    status, cnt_data = conn.status(f'"{info["name"]}"', "(MESSAGES)")
                    m = re.search(r"MESSAGES (\d+)", cnt_data[0].decode())
                    info["count"] = int(m.group(1)) if m else 0
                except Exception:
                    info["count"] = 0
                folders.append(info)
            conn.logout()
            # Sort: INBOX first, then spam/junk, then rest alphabetically
            def sort_key(f):
                n = f["name"].upper()
                if n == "INBOX":        return (0, n)
                if f["is_spam"]:        return (1, n)
                if f["is_trash"]:       return (3, n)
                if f["is_sent"]:        return (2, n)
                return (4, n)
            folders.sort(key=sort_key)
            return folders
        except Exception as e:
            return [{"name": "INBOX", "flags": "", "is_spam": False,
                     "is_trash": False, "is_sent": False, "noselect": False,
                     "count": 0, "error": str(e)}]

    def fetch_headers(self, folder: str = "INBOX", limit: int = 20) -> list[dict]:
        """Return header summaries for the most recent `limit` messages in a folder."""
        try:
            conn = self._connect()
            typ, _ = conn.select(f'"{folder}"', readonly=True)
            if typ != "OK":
                return [{"error": f"Cannot open folder: {folder}"}]
            _, data = conn.search(None, "ALL")
            uids = data[0].split() if data[0] else []
            uids = uids[-limit:][::-1]

            summaries = []
            for uid in uids:
                _, msg_data = conn.fetch(uid, "(RFC822.HEADER)")
                if not msg_data or not msg_data[0]:
                    continue
                raw_headers = msg_data[0][1]
                msg = email.message_from_bytes(raw_headers)
                summaries.append({
                    "uid":      uid.decode(),
                    "subject":  _decode(msg.get("Subject", "(no subject)")),
                    "from":     _decode(msg.get("From", "")),
                    "reply_to": _decode(msg.get("Reply-To", "")),
                    "date":     msg.get("Date", ""),
                    "folder":   folder,
                })
            conn.logout()
            return summaries
        except Exception as e:
            return [{"error": str(e)}]

    def fetch_raw(self, uid: str, folder: str = "INBOX") -> str | None:
        """Fetch the full RFC822 raw message for a given UID."""
        try:
            conn = self._connect()
            typ, _ = conn.select(f'"{folder}"', readonly=True)
            if typ != "OK":
                return None
            _, msg_data = conn.fetch(uid.encode(), "(RFC822)")
            raw = msg_data[0][1]
            conn.logout()
            if isinstance(raw, bytes):
                return raw.decode("utf-8", errors="replace")
            return raw
        except Exception:
            return None

    def test_connection(self) -> dict:
        try:
            conn = self._connect()
            _, data = conn.select("INBOX", readonly=True)
            count = int(data[0]) if data and data[0] else 0
            conn.logout()
            return {"ok": True, "inbox_count": count}
        except Exception as e:
            return {"ok": False, "error": str(e)}
