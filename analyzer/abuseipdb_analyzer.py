import os
import re
import requests
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / ".env", override=False)

# Broad pattern: matches any dotted-quad, with or without surrounding brackets
_IP_RE = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')

PRIVATE_RANGES = [
    re.compile(r'^10\.'),
    re.compile(r'^192\.168\.'),
    re.compile(r'^172\.(1[6-9]|2\d|3[01])\.'),
    re.compile(r'^127\.'),
    re.compile(r'^0\.'),
    re.compile(r'^169\.254\.'),
    re.compile(r'^255\.'),
]

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def _valid_ip(ip: str) -> bool:
    try:
        parts = ip.split(".")
        return len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts)
    except (ValueError, AttributeError):
        return False


def _is_private(ip: str) -> bool:
    return any(r.match(ip) for r in PRIVATE_RANGES)


def _is_public(ip: str) -> bool:
    return _valid_ip(ip) and not _is_private(ip)


def _scan_text(text, seen: set) -> list[str]:
    """Extract all public IPs from an arbitrary string, skip already-seen ones."""
    found = []
    for ip in _IP_RE.findall(str(text)):   # str() handles email policy header objects
        if _is_public(ip) and ip not in seen:
            found.append(ip)
            seen.add(ip)
    return found


class AbuseIPDBAnalyzer:
    def __init__(self, api_key: str = "", timeout: int = 8, auto_block_threshold: int = 80):
        self.api_key = api_key
        self.timeout = timeout
        self.auto_block_threshold = auto_block_threshold

    def _effective_key(self) -> str:
        """Read key live from os.environ at call time; fall back to constructor value."""
        return os.environ.get("ABUSEIPDB_API_KEY") or self.api_key

    def analyze(self, parsed: dict) -> dict:
        seen: set = set()
        header_ips: list[str] = []
        body_ips:   list[str] = []

        # ── 1. X-Originating-IP (direct sender indicator, highest priority) ──
        x_ip_raw = str(parsed.get("x_originating_ip", "") or "").strip().strip("[]").strip()
        if x_ip_raw and _is_public(x_ip_raw):
            header_ips.append(x_ip_raw)
            seen.add(x_ip_raw)

        # ── 2. Received headers ──
        for h in parsed.get("received_headers", []):
            header_ips.extend(_scan_text(h, seen))

        # ── 3. Email body ──
        for text in (parsed.get("body_text", ""), parsed.get("body_html", "")):
            body_ips.extend(_scan_text(text, seen))

        # IPs to actually check: header IPs first (cap 5), then body IPs if room
        check_ips = header_ips[:5]
        if len(check_ips) < 5:
            check_ips.extend(body_ips[: 5 - len(check_ips)])

        flags       = []
        score       = 0
        ip_results  = []
        ips_to_block = []

        for ip in check_ips:
            source = "header" if ip in header_ips else "body"
            result = {"ip": ip, "checked": False, "source": source, "abuse_score": None}

            if self._effective_key():
                api_data = self._check(ip, self._effective_key())
                result.update(api_data)
                result["checked"] = True
                abuse_score = api_data.get("abuse_score", 0)

                if abuse_score >= 90:
                    flags.append({
                        "type": "abuseipdb_critical",
                        "severity": "critical",
                        "detail": (
                            f"IP {ip} ({source}) — AbuseIPDB score {abuse_score}% "
                            f"({api_data.get('total_reports', 0)} reports, "
                            f"ISP: {api_data.get('isp', 'unknown')})"
                        ),
                    })
                    score += 30
                    ips_to_block.append({"ip": ip, "confidence": abuse_score, "source": "abuseipdb"})

                elif abuse_score >= self.auto_block_threshold:
                    flags.append({
                        "type": "abuseipdb_high",
                        "severity": "high",
                        "detail": (
                            f"IP {ip} ({source}) — AbuseIPDB score {abuse_score}% "
                            f"({api_data.get('total_reports', 0)} reports)"
                        ),
                    })
                    score += 20
                    ips_to_block.append({"ip": ip, "confidence": abuse_score, "source": "abuseipdb"})

                elif abuse_score >= 30:
                    flags.append({
                        "type": "abuseipdb_suspicious",
                        "severity": "medium",
                        "detail": (
                            f"IP {ip} ({source}) — AbuseIPDB score {abuse_score}% — reported as suspicious"
                        ),
                    })
                    score += 10

                else:
                    # Checked clean — still note it was checked
                    flags.append({
                        "type": "ip_checked_clean",
                        "severity": "low",
                        "detail": f"IP {ip} ({source}) — AbuseIPDB score {abuse_score}% (clean or low risk)",
                    })

            else:
                result["note"] = "AbuseIPDB API key not configured"
                # Still flag the presence of public IPs in headers — useful context
                if source == "header":
                    flags.append({
                        "type": "ip_found_unchecked",
                        "severity": "low",
                        "detail": (
                            f"Public IP {ip} found in email headers — "
                            "configure ABUSEIPDB_API_KEY to check reputation"
                        ),
                    })

            ip_results.append(result)

        return {
            "flags":       flags,
            "raw_score":   min(100, score),
            "ip_results":  ip_results,
            "ips_to_block": ips_to_block,
            "enabled":     bool(self._effective_key()),
            "sender_ips":  check_ips,
            "header_ips":  header_ips,
            "body_ips":    body_ips,
        }

    def _check(self, ip: str, api_key: str) -> dict:
        try:
            resp = requests.get(
                ABUSEIPDB_URL,
                headers={"Key": api_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": False},
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                return {
                    "abuse_score":    data.get("abuseConfidenceScore", 0),
                    "country":        data.get("countryCode", ""),
                    "isp":            data.get("isp", ""),
                    "domain":         data.get("domain", ""),
                    "total_reports":  data.get("totalReports", 0),
                    "last_reported":  data.get("lastReportedAt", ""),
                }
            return {"error": f"HTTP {resp.status_code}", "abuse_score": 0}
        except Exception as e:
            return {"error": str(e)[:80], "abuse_score": 0}
