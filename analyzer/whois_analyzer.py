import re
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import whois as _whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

YOUNG_DOMAIN_DAYS = 90
HIGH_RISK_DOMAIN_DAYS = 30


def _root_domain(url: str) -> str:
    try:
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        host = parsed.netloc.lower().lstrip("www.")
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host
    except Exception:
        return ""


def _age_days(creation_date) -> int | None:
    if creation_date is None:
        return None
    if isinstance(creation_date, list):
        creation_date = creation_date[0]
    if isinstance(creation_date, datetime):
        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - creation_date
        return delta.days
    return None


class WHOISAnalyzer:
    """Check registration age of domains found in email URLs."""

    def __init__(self, timeout: int = 6, max_domains: int = 3):
        self.timeout = timeout
        self.max_domains = max_domains

    def analyze(self, urls: list[str]) -> dict:
        flags = []
        score = 0
        domain_results = []

        if not WHOIS_AVAILABLE:
            return {
                "flags": [],
                "raw_score": 0,
                "domain_results": [],
                "enabled": False,
                "note": "python-whois not installed",
            }

        seen = set()
        checked = 0
        for url in urls:
            root = _root_domain(url)
            if not root or root in seen:
                continue
            seen.add(root)

            if checked >= self.max_domains:
                break
            checked += 1

            result = self._lookup(root)
            domain_results.append(result)

            age = result.get("age_days")
            if age is None:
                flags.append({
                    "type": "whois_unavailable",
                    "severity": "medium",
                    "detail": f"WHOIS data unavailable for '{root}' — registration hidden or invalid",
                })
                score += 8
            elif age <= HIGH_RISK_DOMAIN_DAYS:
                flags.append({
                    "type": "new_domain_high_risk",
                    "severity": "high",
                    "detail": f"Domain '{root}' was registered only {age} day(s) ago — brand new domains are a major phishing indicator",
                })
                score += 20
            elif age <= YOUNG_DOMAIN_DAYS:
                flags.append({
                    "type": "new_domain_suspicious",
                    "severity": "medium",
                    "detail": f"Domain '{root}' was registered {age} days ago — recently registered domains are suspicious",
                })
                score += 10

        return {
            "flags": flags,
            "raw_score": min(100, score),
            "domain_results": domain_results,
            "enabled": True,
        }

    def _lookup(self, domain: str) -> dict:
        try:
            import socket
            old_timeout = socket.getdefaulttimeout()
            socket.setdefaulttimeout(self.timeout)
            try:
                w = _whois.whois(domain)
            finally:
                socket.setdefaulttimeout(old_timeout)

            age = _age_days(w.creation_date)
            return {
                "domain": domain,
                "registrar": str(w.registrar or "unknown"),
                "creation_date": str(w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date),
                "age_days": age,
                "country": str(w.country or "unknown"),
            }
        except Exception as e:
            return {"domain": domain, "error": str(e)[:80], "age_days": None}
