from urllib.parse import urlparse


BRAND_LIST = [
    ("paypal", "paypal.com"),
    ("microsoft", "microsoft.com"),
    ("amazon", "amazon.com"),
    ("apple", "apple.com"),
    ("google", "google.com"),
    ("facebook", "facebook.com"),
    ("netflix", "netflix.com"),
    ("chase", "chase.com"),
    ("wellsfargo", "wellsfargo.com"),
    ("bankofamerica", "bankofamerica.com"),
    ("twitter", "twitter.com"),
    ("instagram", "instagram.com"),
    ("linkedin", "linkedin.com"),
    ("dropbox", "dropbox.com"),
    ("adobe", "adobe.com"),
    ("office365", "office.com"),
    ("outlook", "outlook.com"),
    ("citibank", "citibank.com"),
    ("ebay", "ebay.com"),
    ("walmart", "walmart.com"),
    ("icloud", "icloud.com"),
]

TYPO_PATTERNS = [
    ("double_char", lambda s: any(s[i] == s[i+1] for i in range(len(s)-1))),
    ("missing_dot", None),
    ("extra_char", None),
]

MAX_DISTANCE = 2


def _levenshtein(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return _levenshtein(s2, s1)
    if not s2:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]


def _get_domain(url: str) -> str:
    try:
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        host = parsed.netloc.lower().lstrip("www.")
        return host
    except Exception:
        return ""


def _root_label(domain: str) -> str:
    parts = domain.split(".")
    return parts[-2] if len(parts) >= 2 else parts[0]


def _check_combo_squatting(domain: str, brand: str) -> bool:
    """Detect brand-keyword combos like 'paypal-secure.com', 'chase-alert.com'."""
    root = domain.split(".")[0]
    return brand in root and root != brand


class TyposquatDetector:
    """Detect typosquatting by measuring edit distance from known brands."""

    def analyze(self, urls: list[str]) -> dict:
        flags = []
        score = 0
        seen = set()

        for url in urls:
            domain = _get_domain(url)
            if not domain or domain in seen:
                continue
            seen.add(domain)
            root = _root_label(domain)

            for brand, real_domain in BRAND_LIST:
                # Skip if it's the exact real domain
                if domain == real_domain or domain.endswith("." + real_domain):
                    break

                # Levenshtein distance on root label
                dist = _levenshtein(root, brand)
                if 0 < dist <= MAX_DISTANCE:
                    flags.append({
                        "type": "typosquat_detected",
                        "severity": "high",
                        "detail": (
                            f"Domain '{domain}' is {dist} character(s) away from '{real_domain}' "
                            f"— likely typosquat of {brand.title()}"
                        ),
                    })
                    score += 18 if dist == 1 else 10
                    break

                # Combo squatting: brand embedded with keywords
                if _check_combo_squatting(domain, brand):
                    flags.append({
                        "type": "combo_squatting",
                        "severity": "high",
                        "detail": (
                            f"Domain '{domain}' embeds '{brand}' brand with extra keywords "
                            f"— impersonates {real_domain}"
                        ),
                    })
                    score += 15
                    break

        return {
            "flags": flags,
            "raw_score": min(100, score),
        }
