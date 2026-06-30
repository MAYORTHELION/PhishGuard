import sqlite3
from datetime import datetime


def get_db(db_path: str):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


class IPBlocker:
    """Manage a persistent blocklist of malicious IP addresses."""

    def __init__(self, db_path: str):
        self.db_path = db_path

    def is_blocked(self, ip: str) -> dict | None:
        conn = get_db(self.db_path)
        row = conn.execute(
            "SELECT * FROM ip_blocklist WHERE ip_address = ?", (ip,)
        ).fetchone()
        conn.close()
        return dict(row) if row else None

    def check_ips(self, ips: list[str]) -> list[dict]:
        """Return list of blocked IPs with their block info."""
        hits = []
        for ip in ips:
            info = self.is_blocked(ip)
            if info:
                self._increment_hits(ip)
                hits.append(info)
        return hits

    def add(self, ip: str, reason: str = "", confidence: int = 0, source: str = "manual"):
        conn = get_db(self.db_path)
        conn.execute(
            """INSERT OR REPLACE INTO ip_blocklist
               (ip_address, reason, confidence, source, added_at, hits)
               VALUES (?, ?, ?, ?, ?, COALESCE(
                   (SELECT hits FROM ip_blocklist WHERE ip_address = ?), 0
               ))""",
            (ip, reason, confidence, source, datetime.utcnow().isoformat(), ip),
        )
        conn.commit()
        conn.close()

    def remove(self, ip: str):
        conn = get_db(self.db_path)
        conn.execute("DELETE FROM ip_blocklist WHERE ip_address = ?", (ip,))
        conn.commit()
        conn.close()

    def list_all(self) -> list[dict]:
        conn = get_db(self.db_path)
        rows = conn.execute(
            "SELECT * FROM ip_blocklist ORDER BY added_at DESC"
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def auto_block_from_results(self, ips_to_block: list[dict]):
        """Auto-add IPs flagged by AbuseIPDB or VirusTotal."""
        for entry in ips_to_block:
            self.add(
                ip=entry["ip"],
                reason=f"Auto-blocked: {entry.get('source', 'unknown')} confidence {entry.get('confidence', 0)}%",
                confidence=entry.get("confidence", 0),
                source=entry.get("source", "auto"),
            )

    def _increment_hits(self, ip: str):
        conn = get_db(self.db_path)
        conn.execute(
            "UPDATE ip_blocklist SET hits = hits + 1 WHERE ip_address = ?", (ip,)
        )
        conn.commit()
        conn.close()
