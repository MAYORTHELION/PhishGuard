from dataclasses import dataclass, field

# Core 3-way weighted base (sums to 1.0 — preserves original scoring)
HEADER_WEIGHT  = 0.35
URL_WEIGHT     = 0.35
CONTENT_WEIGHT = 0.30

# New analyzers add capped BONUS points on top (never reduce score)
DOMAIN_BONUS_MAX  = 25   # WHOIS + homograph + typosquat
IP_BONUS_MAX      = 25   # AbuseIPDB
ATTACH_BONUS_MAX  = 20   # attachment scan

VERDICT_THRESHOLDS = [
    (70, "Phishing", "critical"),
    (35, "Suspicious", "warning"),
    (0,  "Safe",      "safe"),
]


@dataclass
class RiskReport:
    score: int
    verdict: str
    verdict_level: str
    header_score: int
    url_score: int
    content_score: int
    domain_intel_score: int = 0
    ip_score: int = 0
    attachment_score: int = 0
    ai_score: int = 0
    header_flags: list = field(default_factory=list)
    url_flags: list = field(default_factory=list)
    content_flags: list = field(default_factory=list)
    domain_flags: list = field(default_factory=list)
    ip_flags: list = field(default_factory=list)
    attachment_flags: list = field(default_factory=list)
    all_flags: list = field(default_factory=list)
    summary: str = ""
    email_meta: dict = field(default_factory=dict)
    url_results: list = field(default_factory=list)
    attachment_results: list = field(default_factory=list)
    keyword_hits: list = field(default_factory=list)
    urgency_hits: list = field(default_factory=list)
    spf_status: str = "unknown"
    dkim_status: str = "unknown"
    dmarc_status: str = "unknown"
    vt_enabled: bool = False
    vt_checked: int = 0
    whois_domains: list = field(default_factory=list)
    sender_ips: list = field(default_factory=list)
    ip_results: list = field(default_factory=list)
    blocked_ips: list = field(default_factory=list)
    sentinel_ai: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "verdict": self.verdict,
            "verdict_level": self.verdict_level,
            "header_score": self.header_score,
            "url_score": self.url_score,
            "content_score": self.content_score,
            "domain_intel_score": self.domain_intel_score,
            "ip_score": self.ip_score,
            "attachment_score": self.attachment_score,
            "ai_score": self.ai_score,
            "header_flags": self.header_flags,
            "url_flags": self.url_flags,
            "content_flags": self.content_flags,
            "domain_flags": self.domain_flags,
            "ip_flags": self.ip_flags,
            "attachment_flags": self.attachment_flags,
            "all_flags": self.all_flags,
            "summary": self.summary,
            "email_meta": self.email_meta,
            "url_results": self.url_results,
            "attachment_results": self.attachment_results,
            "keyword_hits": self.keyword_hits,
            "urgency_hits": self.urgency_hits,
            "spf_status": self.spf_status,
            "dkim_status": self.dkim_status,
            "dmarc_status": self.dmarc_status,
            "vt_enabled": self.vt_enabled,
            "vt_checked": self.vt_checked,
            "whois_domains": self.whois_domains,
            "sender_ips": self.sender_ips,
            "ip_results": self.ip_results,
            "blocked_ips": self.blocked_ips,
            "sentinel_ai": self.sentinel_ai,
        }


class RiskScorer:
    def score(
        self,
        parsed: dict,
        header_result: dict,
        url_result: dict,
        content_result: dict,
        whois_result: dict | None = None,
        homograph_result: dict | None = None,
        typosquat_result: dict | None = None,
        abuseipdb_result: dict | None = None,
        attachment_result: dict | None = None,
        sentinel_result: dict | None = None,
        blocked_ips: list | None = None,
    ) -> RiskReport:
        whois_result = whois_result or {}
        homograph_result = homograph_result or {}
        typosquat_result = typosquat_result or {}
        abuseipdb_result = abuseipdb_result or {}
        attachment_result = attachment_result or {}
        sentinel_result = sentinel_result or {}
        blocked_ips = blocked_ips or []

        h_raw = header_result.get("raw_score", 0)
        u_raw = url_result.get("raw_score", 0)
        c_raw = content_result.get("raw_score", 0)

        domain_scores = [
            whois_result.get("raw_score", 0),
            homograph_result.get("raw_score", 0),
            typosquat_result.get("raw_score", 0),
        ]
        d_raw = min(100, max(domain_scores) + sum(domain_scores) // 4)

        ip_raw = abuseipdb_result.get("raw_score", 0)
        if blocked_ips:
            ip_raw = min(100, ip_raw + 25 * len(blocked_ips))

        att_raw = attachment_result.get("raw_score", 0)
        ai_raw = sentinel_result.get("ai_risk_score", 0) if sentinel_result.get("enabled") else 0

        # Base score from original 3-way weighted average
        base = h_raw * HEADER_WEIGHT + u_raw * URL_WEIGHT + c_raw * CONTENT_WEIGHT

        # Bonus points from new analyzers (capped, always additive)
        domain_bonus = min(DOMAIN_BONUS_MAX, d_raw * 0.25)
        ip_bonus     = min(IP_BONUS_MAX, ip_raw * 0.25)
        att_bonus    = min(ATTACH_BONUS_MAX, att_raw * 0.20)

        combined = base + domain_bonus + ip_bonus + att_bonus

        # Blend in AI score as a small modifier
        if ai_raw > 0:
            combined = combined * 0.90 + ai_raw * 0.10

        score = min(100, int(combined))

        # Collect all flags
        domain_flags = (
            whois_result.get("flags", [])
            + homograph_result.get("flags", [])
            + typosquat_result.get("flags", [])
        )
        ip_flags = abuseipdb_result.get("flags", [])
        att_flags = attachment_result.get("flags", [])

        if blocked_ips:
            for bip in blocked_ips:
                ip_flags.append({
                    "type": "blocklisted_ip",
                    "severity": "critical",
                    "detail": f"Sender IP {bip['ip_address']} is on your PhishGuard blocklist (hits: {bip.get('hits', 0)})",
                })

        all_flags = (
            header_result.get("flags", [])
            + url_result.get("flags", [])
            + content_result.get("flags", [])
            + domain_flags
            + ip_flags
            + att_flags
        )

        verdict, verdict_level = self._verdict(score)

        # Auto-elevate on critical flags
        has_critical = any(f.get("severity") == "critical" for f in all_flags)
        if has_critical and score < 70:
            score = 70
            verdict, verdict_level = "Phishing", "critical"

        return RiskReport(
            score=score,
            verdict=verdict,
            verdict_level=verdict_level,
            header_score=h_raw,
            url_score=u_raw,
            content_score=c_raw,
            domain_intel_score=d_raw,
            ip_score=min(100, ip_raw),
            attachment_score=att_raw,
            ai_score=ai_raw,
            header_flags=header_result.get("flags", []),
            url_flags=url_result.get("flags", []),
            content_flags=content_result.get("flags", []),
            domain_flags=domain_flags,
            ip_flags=ip_flags,
            attachment_flags=att_flags,
            all_flags=all_flags,
            summary=self._build_summary(score, verdict, all_flags),
            email_meta={
                "subject": parsed.get("subject", ""),
                "from_address": parsed.get("from_address", ""),
                "from_domain": parsed.get("from_domain", ""),
                "reply_to": parsed.get("reply_to", ""),
                "return_path": parsed.get("return_path", ""),
                "date": parsed.get("date", ""),
                "message_id": parsed.get("message_id", ""),
                "url_count": len(parsed.get("urls", [])),
                "attachment_count": len(parsed.get("attachments", [])),
            },
            url_results=url_result.get("url_results", []),
            attachment_results=attachment_result.get("attachment_results", []),
            keyword_hits=content_result.get("keyword_hits", []),
            urgency_hits=content_result.get("urgency_hits", []),
            spf_status=header_result.get("spf_status", "unknown"),
            dkim_status=header_result.get("dkim_status", "unknown"),
            dmarc_status=header_result.get("dmarc_status", "unknown"),
            vt_enabled=url_result.get("vt_enabled", False),
            vt_checked=url_result.get("vt_checked", 0),
            whois_domains=whois_result.get("domain_results", []),
            sender_ips=abuseipdb_result.get("sender_ips", []),
            ip_results=abuseipdb_result.get("ip_results", []),
            blocked_ips=[dict(b) for b in blocked_ips],
            sentinel_ai=sentinel_result,
        )

    def _verdict(self, score: int) -> tuple[str, str]:
        for threshold, verdict, level in VERDICT_THRESHOLDS:
            if score >= threshold:
                return verdict, level
        return "Safe", "safe"

    def _build_summary(self, score: int, verdict: str, flags: list) -> str:
        critical = [f for f in flags if f.get("severity") == "critical"]
        high = [f for f in flags if f.get("severity") == "high"]
        total = len(flags)
        if verdict == "Phishing":
            detail = ""
            if critical:
                detail = f" Critical finding: {critical[0]['detail'][:80]}"
            elif high:
                detail = f" Key issue: {high[0]['detail'][:80]}"
            return f"HIGH RISK — Strong phishing indicators detected (score {score}/100).{detail}"
        elif verdict == "Suspicious":
            return (
                f"SUSPICIOUS — {total} suspicious indicator(s) detected (score {score}/100). "
                "Do not click links or provide credentials."
            )
        return f"Email appears safe with a risk score of {score}/100. {total} minor indicator(s) noted."
