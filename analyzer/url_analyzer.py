import base64
import re
import time
import requests
from urllib.parse import urlparse


URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "short.link", "rb.gy", "cutt.ly", "clck.ru", "is.gd", "bl.ink",
    "shorturl.at", "tiny.cc", "su.pr",
}

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".work",
    ".click", ".link", ".pw", ".cc", ".ru", ".cn", ".info",
}

LOOKALIKE_BRANDS = {
    "paypal": ["paypa1", "pay-pal", "paypal-secure", "paypalverify", "paypal-account", "paypal-alert"],
    "amazon": ["arnazon", "amaz0n", "amazon-secure", "amazonhelp", "amazon-alert", "amazon-verify"],
    "microsoft": ["micros0ft", "microsoft-verify", "microsoft-secure", "microsoft-account-security",
                  "microsoft-support", "microsoft-login", "ms-account"],
    "apple": ["apple-id", "appleid-verify", "apple-support", "apple-account", "apple-secure"],
    "google": ["g00gle", "google-secure", "google-verify", "google-account-alert"],
    "chase": ["chase-secure", "chase-alert", "chase-verify", "chase-bank", "chaseonline"],
    "wellsfargo": ["wellsfargo-verify", "wellsfargo-secure", "wellsfargo-alert"],
    "bankofamerica": ["bankofamerica-secure", "boa-verify", "bofa-alert"],
    "netflix": ["netf1ix", "netflix-verify", "netflix-billing", "netflix-account"],
    "amazon-pay": ["amazon-pay-secure", "amazonpay-verify"],
}

IP_IN_URL = re.compile(
    r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
)


def _encode_url_for_vt(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _get_domain(url: str) -> str:
    try:
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        return parsed.netloc.lower().lstrip("www.")
    except Exception:
        return ""


def _is_url_shortener(url: str) -> bool:
    domain = _get_domain(url)
    return domain in URL_SHORTENERS


def _has_suspicious_tld(url: str) -> bool:
    domain = _get_domain(url)
    return any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)


def _is_ip_url(url: str) -> bool:
    return bool(IP_IN_URL.match(url))


REAL_DOMAINS = {
    "paypal.com", "amazon.com", "microsoft.com", "apple.com",
    "google.com", "chase.com", "wellsfargo.com", "bankofamerica.com",
    "netflix.com", "login.microsoftonline.com", "accounts.google.com",
}


def _check_lookalike(url: str) -> tuple[bool, str]:
    domain = _get_domain(url)
    # Match known typo/impersonation variants
    for brand, variants in LOOKALIKE_BRANDS.items():
        for variant in variants:
            if variant in domain:
                return True, brand
    # Generic: domain contains a brand keyword but isn't the real domain
    brand_keywords = {
        "paypal": "paypal.com",
        "microsoft": "microsoft.com",
        "amazon": "amazon.com",
        "apple": "apple.com",
        "google": "google.com",
        "chase": "chase.com",
        "netflix": "netflix.com",
        "wellsfargo": "wellsfargo.com",
    }
    for brand, real in brand_keywords.items():
        if brand in domain and domain != real and not domain.endswith("." + real):
            return True, brand
    return False, ""


def _check_display_text_mismatch(urls: list[str], body_html: str) -> list[dict]:
    """Find anchor tags where display text is a URL different from href."""
    from bs4 import BeautifulSoup
    mismatches = []
    if not body_html:
        return mismatches
    try:
        soup = BeautifulSoup(body_html, "lxml")
        for a in soup.find_all("a", href=True):
            href = a.get("href", "").strip()
            text = a.get_text().strip()
            if text.startswith("http") and href.startswith("http"):
                href_domain = _get_domain(href)
                text_domain = _get_domain(text)
                if href_domain and text_domain and href_domain != text_domain:
                    mismatches.append({
                        "display": text[:80],
                        "actual": href[:80],
                    })
    except Exception:
        pass
    return mismatches


class URLAnalyzer:
    """Analyze URLs extracted from email for malicious indicators."""

    def __init__(self, vt_api_key: str = "", vt_timeout: int = 10, max_urls: int = 5):
        self.vt_api_key = vt_api_key
        self.vt_timeout = vt_timeout
        self.max_urls = max_urls

    def analyze(self, urls: list[str], body_html: str = "") -> dict:
        flags = []
        score = 0
        url_results = []
        vt_checked = 0

        mismatches = _check_display_text_mismatch(urls, body_html)
        for m in mismatches:
            flags.append({
                "type": "url_display_mismatch",
                "severity": "high",
                "detail": f"Link text shows '{m['display']}' but href points to '{m['actual']}'",
            })
            score += 12

        for url in urls[:30]:  # cap total URLs analyzed
            result = {"url": url, "flags": [], "vt_result": None}

            if _is_ip_url(url):
                result["flags"].append("ip_address_url")
                flags.append({
                    "type": "ip_url",
                    "severity": "high",
                    "detail": f"URL uses raw IP address instead of domain: {url[:80]}",
                })
                score += 12

            if _is_url_shortener(url):
                result["flags"].append("url_shortener")
                flags.append({
                    "type": "url_shortener",
                    "severity": "medium",
                    "detail": f"URL shortener detected — hides real destination: {url[:80]}",
                })
                score += 8

            if _has_suspicious_tld(url):
                result["flags"].append("suspicious_tld")
                flags.append({
                    "type": "suspicious_tld",
                    "severity": "medium",
                    "detail": f"URL uses a high-risk top-level domain: {url[:80]}",
                })
                score += 8

            is_lookalike, brand = _check_lookalike(url)
            if is_lookalike:
                result["flags"].append("lookalike_domain")
                flags.append({
                    "type": "lookalike_domain",
                    "severity": "high",
                    "detail": f"URL appears to impersonate {brand.title()}: {url[:80]}",
                })
                score += 15

            if self.vt_api_key and vt_checked < self.max_urls:
                vt = self._check_virustotal(url)
                result["vt_result"] = vt
                vt_checked += 1
                if vt.get("malicious", 0) > 0:
                    flags.append({
                        "type": "virustotal_malicious",
                        "severity": "critical",
                        "detail": (
                            f"VirusTotal: {vt['malicious']} engines flagged URL as malicious: {url[:80]}"
                        ),
                    })
                    score += 25
                elif vt.get("suspicious", 0) > 0:
                    flags.append({
                        "type": "virustotal_suspicious",
                        "severity": "high",
                        "detail": (
                            f"VirusTotal: {vt['suspicious']} engines flagged URL as suspicious: {url[:80]}"
                        ),
                    })
                    score += 12

            url_results.append(result)

        return {
            "flags": flags,
            "raw_score": min(100, score),
            "url_count": len(urls),
            "url_results": url_results,
            "vt_checked": vt_checked,
            "vt_enabled": bool(self.vt_api_key),
        }

    def _check_virustotal(self, url: str) -> dict:
        url_id = _encode_url_for_vt(url)
        headers = {"x-apikey": self.vt_api_key, "Accept": "application/json"}
        try:
            resp = requests.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers=headers,
                timeout=self.vt_timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                stats = data["data"]["attributes"].get("last_analysis_stats", {})
                return {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "status": "found",
                }
            elif resp.status_code == 404:
                # Submit for scanning
                submit = requests.post(
                    "https://www.virustotal.com/api/v3/urls",
                    headers=headers,
                    data={"url": url},
                    timeout=self.vt_timeout,
                )
                return {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "status": "submitted"}
            else:
                return {"error": f"HTTP {resp.status_code}", "status": "error"}
        except requests.Timeout:
            return {"error": "Request timed out", "status": "timeout"}
        except Exception as e:
            return {"error": str(e), "status": "error"}
