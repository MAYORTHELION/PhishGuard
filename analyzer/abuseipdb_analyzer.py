import re
import requests

IP_PATTERN = re.compile(r'\[(\d{1,3}(?:\.\d{1,3}){3})\]')

PRIVATE_RANGES = [
    re.compile(r'^10\.'),
    re.compile(r'^192\.168\.'),
    re.compile(r'^172\.(1[6-9]|2\d|3[01])\.'),
    re.compile(r'^127\.'),
    re.compile(r'^0\.'),
    re.compile(r'^169\.254\.'),
]

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def _is_private(ip: str) -> bool:
    return any(r.match(ip) for r in PRIVATE_RANGES)


def _extract_ips(received_headers: list[str]) -> list[str]:
    seen = []
    for header in received_headers:
        for ip in IP_PATTERN.findall(header):
            if not _is_private(ip) and ip not in seen:
                seen.append(ip)
    return seen


class AbuseIPDBAnalyzer:
    """Check IPs from email routing headers against AbuseIPDB."""

    def __init__(self, api_key: str = "", timeout: int = 8, auto_block_threshold: int = 80):
        self.api_key = api_key
        self.timeout = timeout
        self.auto_block_threshold = auto_block_threshold

    def analyze(self, parsed: dict) -> dict:
        flags = []
        score = 0
        ip_results = []
        ips_to_block = []

        received = parsed.get("received_headers", [])
        x_ip = parsed.get("x_originating_ip", "")
        ips = _extract_ips(received)

        if x_ip:
            x_ip_clean = x_ip.strip("[]").strip()
            if x_ip_clean and not _is_private(x_ip_clean) and x_ip_clean not in ips:
                ips.insert(0, x_ip_clean)

        for ip in ips[:5]:  # cap to 5 IPs
            result = {"ip": ip, "checked": False, "abuse_score": None}

            if self.api_key:
                vt_data = self._check(ip)
                result.update(vt_data)
                result["checked"] = True
                abuse_score = vt_data.get("abuse_score", 0)

                if abuse_score >= 90:
                    flags.append({
                        "type": "abuseipdb_critical",
                        "severity": "critical",
                        "detail": f"IP {ip} has AbuseIPDB confidence score of {abuse_score}% — confirmed malicious sender",
                    })
                    score += 30
                    ips_to_block.append({"ip": ip, "confidence": abuse_score, "source": "abuseipdb"})
                elif abuse_score >= self.auto_block_threshold:
                    flags.append({
                        "type": "abuseipdb_high",
                        "severity": "high",
                        "detail": f"IP {ip} has AbuseIPDB score {abuse_score}% — known malicious server",
                    })
                    score += 20
                    ips_to_block.append({"ip": ip, "confidence": abuse_score, "source": "abuseipdb"})
                elif abuse_score >= 30:
                    flags.append({
                        "type": "abuseipdb_suspicious",
                        "severity": "medium",
                        "detail": f"IP {ip} has AbuseIPDB score {abuse_score}% — reported as suspicious",
                    })
                    score += 10
            else:
                result["note"] = "AbuseIPDB API key not configured"

            ip_results.append(result)

        return {
            "flags": flags,
            "raw_score": min(100, score),
            "ip_results": ip_results,
            "ips_to_block": ips_to_block,
            "enabled": bool(self.api_key),
            "sender_ips": ips,
        }

    def _check(self, ip: str) -> dict:
        try:
            resp = requests.get(
                ABUSEIPDB_URL,
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": False},
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                return {
                    "abuse_score": data.get("abuseConfidenceScore", 0),
                    "country": data.get("countryCode", ""),
                    "isp": data.get("isp", ""),
                    "domain": data.get("domain", ""),
                    "total_reports": data.get("totalReports", 0),
                    "last_reported": data.get("lastReportedAt", ""),
                }
            return {"error": f"HTTP {resp.status_code}", "abuse_score": 0}
        except Exception as e:
            return {"error": str(e)[:80], "abuse_score": 0}
