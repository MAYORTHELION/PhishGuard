import re
from bs4 import BeautifulSoup


PHISHING_KEYWORDS = [
    ("verify your account", 8),
    ("verify your identity", 8),
    ("confirm your account", 8),
    ("confirm your identity", 8),
    ("validate your account", 8),
    ("click immediately", 10),
    ("click here to verify", 8),
    ("click here now", 7),
    ("your account will be suspended", 10),
    ("your account has been suspended", 10),
    ("your account has been limited", 10),
    ("your account has been compromised", 8),
    ("your account will be terminated", 9),
    ("account suspended", 7),
    ("account locked", 7),
    ("suspicious activity", 6),
    ("unusual activity", 6),
    ("unauthorized access", 7),
    ("security alert", 5),
    ("urgent action required", 9),
    ("action required", 5),
    ("immediate action", 8),
    ("update your information", 6),
    ("update your payment", 7),
    ("update your billing", 7),
    ("credit card information", 5),
    ("payment information required", 7),
    ("enter your password", 8),
    ("enter your credentials", 8),
    ("password expired", 7),
    ("password will expire", 7),
    ("login attempt", 5),
    ("failed login", 5),
    ("sign in to continue", 5),
    ("log in now", 4),
    ("act now", 6),
    ("act immediately", 8),
    ("limited time", 5),
    ("within 24 hours", 7),
    ("within 48 hours", 6),
    ("will be deleted", 7),
    ("your access will be revoked", 8),
    ("restore access", 6),
    ("regain access", 6),
    ("dear customer", 4),
    ("dear valued customer", 5),
    ("dear account holder", 5),
    ("risk of losing", 7),
    ("we have detected", 5),
    ("we noticed", 4),
    ("click the link below", 4),
    ("follow the link", 4),
    ("congratulations you have won", 8),
    ("you have been selected", 6),
    ("claim your prize", 7),
    ("free gift", 5),
]

URGENCY_PHRASES = [
    r'\b(urgent|immediately|asap|right\s+now|right\s+away)\b',
    r'\bexpires?\s+(in|within)\s+\d+\s+(hour|day|minute)',
    r'\b(last\s+chance|final\s+notice|final\s+warning)\b',
    r'\b(do\s+not\s+ignore|don\'t\s+ignore|failure\s+to\s+act)\b',
    r'\byour\s+account\s+will\s+be\s+(closed|terminated|deleted|suspended)',
]

HTML_FORM_PATTERNS = [
    (re.compile(r'<form[^>]*>', re.IGNORECASE), "html_form", "medium", 8),
    (re.compile(r'<input[^>]*type=["\']?password["\']?', re.IGNORECASE), "password_field", "high", 12),
    (re.compile(r'<input[^>]*name=["\']?(?:user|email|login|username)["\']?', re.IGNORECASE), "credential_field", "high", 10),
]


class ContentAnalyzer:
    """Scan email body for phishing content patterns and urgency language."""

    def analyze(self, body_text: str, body_html: str = "") -> dict:
        flags = []
        score = 0
        keyword_hits = []
        urgency_hits = []

        text_lower = body_text.lower()

        # Keyword scan
        keyword_score = 0
        for phrase, weight in PHISHING_KEYWORDS:
            if phrase in text_lower:
                keyword_hits.append(phrase)
                keyword_score += weight

        if keyword_hits:
            capped = min(50, keyword_score)
            score += capped
            flags.append({
                "type": "phishing_keywords",
                "severity": "high" if keyword_score >= 20 else "medium",
                "detail": f"Found {len(keyword_hits)} phishing keyword(s): {', '.join(keyword_hits[:5])}{'...' if len(keyword_hits) > 5 else ''}",
            })

        # Urgency language
        urgency_score = 0
        for pattern in URGENCY_PHRASES:
            matches = re.findall(pattern, text_lower, re.IGNORECASE)
            if matches:
                hit = matches[0] if isinstance(matches[0], str) else " ".join(matches[0])
                urgency_hits.append(hit.strip())
                urgency_score += 8

        if urgency_hits:
            capped = min(30, urgency_score)
            score += capped
            flags.append({
                "type": "urgency_language",
                "severity": "high",
                "detail": f"High-pressure urgency language detected: {', '.join(set(urgency_hits[:3]))}",
            })

        # HTML-specific checks
        html_flags = self._analyze_html(body_html)
        flags.extend(html_flags["flags"])
        score += html_flags["score"]

        # Generic sender salutation (no name = bulk/spam)
        if re.search(r'\bdear\s+(customer|user|member|account\s+holder|valued)', text_lower):
            flags.append({
                "type": "generic_salutation",
                "severity": "medium",
                "detail": "Generic salutation used — legitimate companies address you by name",
            })
            score += 6

        # Excessive punctuation (!!!, ???)
        if re.search(r'[!?]{3,}', body_text):
            flags.append({
                "type": "excessive_punctuation",
                "severity": "low",
                "detail": "Excessive exclamation/question marks — common in phishing and spam",
            })
            score += 4

        return {
            "flags": flags,
            "raw_score": min(100, score),
            "keyword_hits": keyword_hits,
            "urgency_hits": list(set(urgency_hits)),
            "keyword_count": len(keyword_hits),
        }

    def _analyze_html(self, body_html: str) -> dict:
        flags = []
        score = 0
        if not body_html:
            return {"flags": flags, "score": score}

        for pattern, flag_type, severity, weight in HTML_FORM_PATTERNS:
            if pattern.search(body_html):
                label = {
                    "html_form": "HTML form found in email body — emails should not contain login forms",
                    "password_field": "Password input field embedded in email — classic credential harvesting",
                    "credential_field": "Username/email credential field embedded in email body",
                }[flag_type]
                flags.append({
                    "type": flag_type,
                    "severity": severity,
                    "detail": label,
                })
                score += weight

        # Check for hidden/invisible text (white text on white)
        if re.search(r'color\s*:\s*(?:white|#fff|#ffffff)', body_html, re.IGNORECASE):
            if re.search(r'font-size\s*:\s*[01]px', body_html, re.IGNORECASE):
                flags.append({
                    "type": "hidden_text",
                    "severity": "high",
                    "detail": "Hidden/invisible text detected — used to bypass spam filters",
                })
                score += 15

        # Mismatched or obfuscated href
        try:
            soup = BeautifulSoup(body_html, "lxml")
            for a in soup.find_all("a", href=True):
                href = a.get("href", "")
                style = a.get("style", "")
                if "display:none" in style.replace(" ", "") or "visibility:hidden" in style.replace(" ", ""):
                    flags.append({
                        "type": "hidden_link",
                        "severity": "high",
                        "detail": f"Hidden anchor link found: {href[:60]}",
                    })
                    score += 12
                    break
        except Exception:
            pass

        return {"flags": flags, "score": score}
