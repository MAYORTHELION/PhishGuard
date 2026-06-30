import unicodedata
import re
from urllib.parse import urlparse

# Unicode confusables: maps lookalike chars to their Latin ASCII equivalents
CONFUSABLES = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p",
    "с": "c", "х": "x", "і": "i", "ї": "i",
    "у": "y", "в": "b",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "υ": "y",
    # Full-width ASCII
    **{chr(0xFF01 + i): chr(0x21 + i) for i in range(94)},
}

BRAND_DOMAINS = {
    "paypal.com", "microsoft.com", "amazon.com", "apple.com",
    "google.com", "facebook.com", "twitter.com", "instagram.com",
    "linkedin.com", "netflix.com", "chase.com", "wellsfargo.com",
    "bankofamerica.com", "citibank.com", "ebay.com", "dropbox.com",
    "adobe.com", "salesforce.com", "office.com", "live.com",
}


def _get_domain(url: str) -> str:
    try:
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        return parsed.netloc.lower().lstrip("www.")
    except Exception:
        return ""


def _normalize_confusables(s: str) -> str:
    return "".join(CONFUSABLES.get(ch, ch) for ch in s)


def _is_punycode(domain: str) -> bool:
    return "xn--" in domain.lower()


def _has_mixed_scripts(domain: str) -> bool:
    scripts = set()
    for ch in domain.replace(".", "").replace("-", ""):
        try:
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                scripts.add("latin")
            elif "CYRILLIC" in name:
                scripts.add("cyrillic")
            elif "GREEK" in name:
                scripts.add("greek")
            elif "ARABIC" in name:
                scripts.add("arabic")
        except Exception:
            pass
    return len(scripts) > 1


def _homograph_brand_match(domain: str) -> str | None:
    """Return matched brand if domain is a homograph of a known brand."""
    normalized = _normalize_confusables(domain)
    root = ".".join(normalized.split(".")[-2:]) if "." in normalized else normalized
    if root != domain and root in BRAND_DOMAINS:
        return root
    for brand in BRAND_DOMAINS:
        brand_root = brand.split(".")[0]
        domain_root = domain.split(".")[0]
        if domain_root != brand_root:
            normalized_root = _normalize_confusables(domain_root)
            if normalized_root == brand_root:
                return brand
    return None


class HomographDetector:
    """Detect IDN homograph attacks and Unicode domain spoofing."""

    def analyze(self, urls: list[str]) -> dict:
        flags = []
        score = 0
        seen = set()

        for url in urls:
            domain = _get_domain(url)
            if not domain or domain in seen:
                continue
            seen.add(domain)

            # Punycode (IDN) domain
            if _is_punycode(domain):
                flags.append({
                    "type": "punycode_domain",
                    "severity": "high",
                    "detail": f"Internationalized domain name (punycode) detected: '{domain}' — common in homograph attacks",
                })
                score += 18

            # Mixed Unicode scripts in domain
            if _has_mixed_scripts(domain):
                flags.append({
                    "type": "mixed_script_domain",
                    "severity": "high",
                    "detail": f"Domain '{domain}' mixes Latin and non-Latin Unicode characters — classic homograph attack vector",
                })
                score += 22

            # Confusable brand impersonation
            matched = _homograph_brand_match(domain)
            if matched and domain not in BRAND_DOMAINS:
                flags.append({
                    "type": "homograph_brand_impersonation",
                    "severity": "critical",
                    "detail": f"Domain '{domain}' uses visually identical characters to impersonate '{matched}'",
                })
                score += 30

            # Check for right-to-left override character
            if "‮" in url or "​" in url:
                flags.append({
                    "type": "rtlo_attack",
                    "severity": "critical",
                    "detail": f"Right-to-left override or zero-width character detected in URL — used to hide true file extension",
                })
                score += 30

        return {
            "flags": flags,
            "raw_score": min(100, score),
        }
