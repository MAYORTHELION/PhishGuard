import re
from typing import Any


FREEMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "icloud.com", "protonmail.com", "mail.com", "gmx.com", "yandex.com",
    "live.com", "msn.com",
}

SUSPICIOUS_SENDER_KEYWORDS = [
    "secure", "alert", "noreply", "no-reply", "support", "verify", "update",
    "account", "service", "admin", "help", "billing",
]


def _parse_auth_results(auth_header: str) -> dict:
    result = {"spf": None, "dkim": None, "dmarc": None}
    if not auth_header:
        return result
    auth_lower = auth_header.lower()

    for proto in ("spf", "dkim", "dmarc"):
        pattern = rf'{proto}=(\w+)'
        match = re.search(pattern, auth_lower)
        if match:
            result[proto] = match.group(1)
    return result


def _extract_domain(address: str) -> str:
    if "@" in address:
        return address.split("@", 1)[1].lower()
    return address.lower()


class HeaderAnalyzer:
    """Analyze email headers for spoofing and authentication signals."""

    def analyze(self, parsed: dict) -> dict:
        flags = []
        score = 0

        from_address = parsed.get("from_address", "")
        from_domain = parsed.get("from_domain", "")
        reply_to = parsed.get("reply_to", "")
        reply_to_domain = parsed.get("reply_to_domain", "")
        return_path = parsed.get("return_path", "")
        return_path_domain = parsed.get("return_path_domain", "")
        auth_header = parsed.get("authentication_results", "")
        received = parsed.get("received_headers", [])
        dkim_sig = parsed.get("dkim_signature", "")

        # SPF / DKIM / DMARC via Authentication-Results
        auth = _parse_auth_results(auth_header)
        spf_status = auth["spf"]
        dkim_status = auth["dkim"]
        dmarc_status = auth["dmarc"]

        if spf_status in ("fail", "softfail", "none"):
            flags.append({
                "type": "spf_fail",
                "severity": "high",
                "detail": f"SPF check {spf_status.upper()} — sender not authorized by domain",
            })
            score += 20
        elif spf_status == "neutral":
            flags.append({
                "type": "spf_neutral",
                "severity": "medium",
                "detail": "SPF result is NEUTRAL — domain has not published a clear policy",
            })
            score += 8

        if dkim_status in ("fail", "none"):
            flags.append({
                "type": "dkim_fail",
                "severity": "high" if dkim_status == "fail" else "medium",
                "detail": f"DKIM signature {dkim_status.upper()} — message integrity cannot be verified",
            })
            score += 15 if dkim_status == "fail" else 8
        elif not dkim_sig and not dkim_status:
            flags.append({
                "type": "dkim_missing",
                "severity": "medium",
                "detail": "No DKIM signature present in email",
            })
            score += 8

        if dmarc_status in ("fail", "none"):
            flags.append({
                "type": "dmarc_fail",
                "severity": "high" if dmarc_status == "fail" else "low",
                "detail": f"DMARC check {(dmarc_status or 'missing').upper()}",
            })
            score += 10 if dmarc_status == "fail" else 3

        # From / Return-Path mismatch
        if return_path and from_domain and return_path_domain:
            if return_path_domain != from_domain:
                flags.append({
                    "type": "return_path_mismatch",
                    "severity": "high",
                    "detail": (
                        f"From domain '{from_domain}' differs from "
                        f"Return-Path domain '{return_path_domain}' — classic spoofing indicator"
                    ),
                })
                score += 20

        # Reply-To mismatch
        if reply_to and reply_to_domain and from_domain:
            if reply_to_domain != from_domain:
                flags.append({
                    "type": "reply_to_mismatch",
                    "severity": "high",
                    "detail": (
                        f"Reply-To '{reply_to}' is on a different domain than "
                        f"From '{from_address}' — replies will go to attacker"
                    ),
                })
                score += 18

        # Freemail sender claiming to be a legitimate service
        if from_domain in FREEMAIL_DOMAINS:
            local = from_address.split("@")[0] if "@" in from_address else ""
            if any(kw in local for kw in SUSPICIOUS_SENDER_KEYWORDS):
                flags.append({
                    "type": "freemail_impersonation",
                    "severity": "high",
                    "detail": (
                        f"Sender '{from_address}' uses a free email provider "
                        "but mimics a service/support account"
                    ),
                })
                score += 15

        # Suspicious received chain
        routing_flags = self._analyze_received(received)
        flags.extend(routing_flags["flags"])
        score += routing_flags["score"]

        return {
            "flags": flags,
            "raw_score": min(100, score),
            "spf_status": spf_status or "unknown",
            "dkim_status": dkim_status or "unknown",
            "dmarc_status": dmarc_status or "unknown",
            "from_address": from_address,
            "reply_to": reply_to,
            "return_path": return_path,
        }

    def _analyze_received(self, received_headers: list) -> dict:
        flags = []
        score = 0

        ip_pattern = re.compile(r'\[(\d{1,3}(?:\.\d{1,3}){3})\]')
        private_ranges = [
            re.compile(r'^10\.'), re.compile(r'^192\.168\.'),
            re.compile(r'^172\.(1[6-9]|2\d|3[01])\.'),
            re.compile(r'^127\.'),
        ]

        if len(received_headers) > 6:
            flags.append({
                "type": "excessive_hops",
                "severity": "medium",
                "detail": f"Email passed through {len(received_headers)} mail servers — unusually long routing chain",
            })
            score += 8

        for header in received_headers:
            ips = ip_pattern.findall(header)
            for ip in ips:
                if not any(r.match(ip) for r in private_ranges):
                    if "unknown" in header.lower():
                        flags.append({
                            "type": "unknown_sender_server",
                            "severity": "medium",
                            "detail": f"Received from 'unknown' host at IP {ip}",
                        })
                        score += 5
                        break

        return {"flags": flags, "score": score}
