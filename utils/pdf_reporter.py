import os
from datetime import datetime

try:
    from fpdf import FPDF
    FPDF_AVAILABLE = True
except ImportError:
    FPDF_AVAILABLE = False

# Color palette
DARK_BLUE  = (0, 28, 70)
MID_BLUE   = (0, 78, 152)
WHITE      = (255, 255, 255)
LIGHT_GRAY = (245, 247, 250)
DARK_GRAY  = (51, 65, 85)
MID_GRAY   = (148, 163, 184)
RED        = (239, 68, 68)
AMBER      = (245, 158, 11)
GREEN      = (34, 197, 94)

SEVERITY_COLORS = {
    "critical": (220, 38, 38),
    "high":     (239, 68, 68),
    "medium":   (245, 158, 11),
    "low":      (148, 163, 184),
}

_UNICODE_MAP = {
    "—": "--", "–": "-",
    "‘": "'",  "’": "'",
    "“": '"',  "”": '"',
    "•": "*",  "…": "...",
    "®": "(R)", "©": "(C)", "™": "(TM)",
    "▲": "^",  "►": ">",  "▶": ">",
    "»": ">>", "«": "<<",
    "←": "<-", "→": "->",
}


def _s(text, maxlen: int = 0) -> str:
    if not text:
        return ""
    for uc, asc in _UNICODE_MAP.items():
        text = text.replace(uc, asc)
    text = text.encode("latin-1", errors="replace").decode("latin-1")
    if maxlen and len(text) > maxlen:
        text = text[:maxlen] + "..."
    return text


def _verdict_color(v):
    return {"Phishing": RED, "Suspicious": AMBER, "Safe": GREEN}.get(v, MID_GRAY)


def _score_color(s):
    return RED if s >= 70 else (AMBER if s >= 35 else GREEN)


if FPDF_AVAILABLE:
    class _PDF(FPDF):
        L = 10    # left margin
        R = 10    # right margin
        W = 190   # usable width (A4=210, margins=10+10)
        KEY_W = 48

        def header(self):
            self.set_fill_color(*DARK_BLUE)
            self.rect(0, 0, 210, 22, "F")
            self.set_font("Helvetica", "B", 13)
            self.set_text_color(*WHITE)
            self.set_xy(self.L, 6)
            self.cell(self.W, 8, "  LION PHISHGUARD -- Forensic Email Analysis Report")
            self.set_font("Helvetica", "", 7)
            self.set_text_color(180, 200, 230)
            self.set_xy(self.L, 15)
            self.cell(self.W, 5, f"  {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}")
            self.ln(8)

        def footer(self):
            self.set_y(-13)
            self.set_draw_color(79, 142, 247)
            self.set_line_width(0.3)
            self.line(self.L, self.get_y(), 200, self.get_y())
            self.set_font("Helvetica", "", 7)
            self.set_text_color(*MID_GRAY)
            self.set_x(self.L)
            self.cell(self.W, 7, f"Lion PhishGuard  |  CONFIDENTIAL  |  Page {self.page_no()}", align="C")

        def sec(self, title: str, color=MID_BLUE):
            self.set_fill_color(*color)
            self.set_text_color(*WHITE)
            self.set_font("Helvetica", "B", 9)
            self.set_x(self.L)
            self.cell(self.W, 7, f"  {_s(title)}", fill=True)
            self.ln(9)

        def kv(self, key: str, value: str, shade: bool = False):
            self.set_x(self.L)
            bg = LIGHT_GRAY if shade else WHITE
            self.set_fill_color(*bg)
            self.set_text_color(*DARK_GRAY)
            self.set_font("Helvetica", "B", 8)
            self.cell(self.KEY_W, 6, _s(key), fill=True, border="B")
            self.set_font("Helvetica", "", 8)
            val = _s(str(value), 100) or "-"
            # Use cell (single line) for short values, multi_cell for long
            val_w = self.W - self.KEY_W
            if self.get_string_width(val) < val_w - 2:
                self.cell(val_w, 6, val, fill=True, border="B")
                self.ln()
            else:
                # Save x position before multi_cell
                x0 = self.get_x()
                y0 = self.get_y()
                self.set_x(x0)
                self.multi_cell(val_w, 6, val, fill=True, border="B")

        def flag(self, flag_dict: dict, shade: bool = False):
            severity = flag_dict.get("severity", "low")
            color = SEVERITY_COLORS.get(severity, MID_GRAY)
            bg = LIGHT_GRAY if shade else WHITE
            self.set_fill_color(*bg)
            self.set_x(self.L)
            self.set_font("Helvetica", "B", 7)
            self.set_text_color(*color)
            self.cell(22, 5, severity.upper(), fill=True, border="B")
            self.set_font("Helvetica", "", 7)
            self.set_text_color(*DARK_GRAY)
            detail = _s(flag_dict.get("detail", ""), 110)
            detail_w = self.W - 22
            if self.get_string_width(detail) < detail_w - 2:
                self.cell(detail_w, 5, detail, fill=True, border="B")
                self.ln()
            else:
                self.multi_cell(detail_w, 5, detail, fill=True, border="B")


def generate_pdf(report: dict, output_path: str) -> bool:
    if not FPDF_AVAILABLE:
        return False

    try:
        pdf = _PDF(orientation="P", unit="mm", format="A4")
        pdf.set_auto_page_break(auto=True, margin=16)
        pdf.set_margins(10, 28, 10)
        pdf.add_page()

        meta = report.get("email_meta", {})
        score = report.get("score", 0)
        verdict = report.get("verdict", "Unknown")
        all_flags = report.get("all_flags", [])

        # Verdict banner
        pdf.set_fill_color(*_verdict_color(verdict))
        pdf.set_text_color(*WHITE)
        pdf.set_font("Helvetica", "B", 18)
        pdf.set_x(10)
        pdf.cell(190, 14, f"  {verdict.upper()}  --  Risk Score: {score}/100", fill=True)
        pdf.ln(16)

        # Summary
        pdf.set_fill_color(*LIGHT_GRAY)
        pdf.set_text_color(*DARK_GRAY)
        pdf.set_font("Helvetica", "I", 8)
        pdf.set_x(10)
        pdf.multi_cell(190, 5, _s(report.get("summary", "")), fill=True)
        pdf.ln(4)

        # Score breakdown
        pdf.sec("Score Breakdown")
        labels = [
            ("Header Analysis",     report.get("header_score", 0)),
            ("URL Intelligence",    report.get("url_score", 0)),
            ("Content Analysis",    report.get("content_score", 0)),
            ("Domain Intelligence", report.get("domain_intel_score", 0)),
            ("IP Reputation",       report.get("ip_score", 0)),
            ("Attachments",         report.get("attachment_score", 0)),
            ("SentinelAI",          report.get("ai_score", 0)),
        ]
        for i, (label, val) in enumerate(labels):
            bg = LIGHT_GRAY if i % 2 == 0 else WHITE
            pdf.set_fill_color(*bg)
            pdf.set_x(10)
            pdf.set_font("Helvetica", "", 8)
            pdf.set_text_color(*DARK_GRAY)
            pdf.cell(140, 5, f"  {label}", fill=True, border="B")
            pdf.set_font("Helvetica", "B", 8)
            pdf.set_text_color(*_score_color(val))
            pdf.cell(50, 5, f"{val}/100", fill=True, border="B", align="R")
            pdf.ln()
        pdf.ln(4)

        # Email metadata
        pdf.sec("Email Metadata")
        rows = [
            ("Subject",     _s(meta.get("subject", ""), 90)),
            ("From",        _s(meta.get("from_address", ""), 60)),
            ("Reply-To",    _s(meta.get("reply_to", "") or "(same as From)", 60)),
            ("Return-Path", _s(meta.get("return_path", "") or "(not set)", 60)),
            ("Date",        _s(meta.get("date", ""), 60)),
            ("SPF",         _s(report.get("spf_status", "unknown").upper())),
            ("DKIM",        _s(report.get("dkim_status", "unknown").upper())),
            ("DMARC",       _s(report.get("dmarc_status", "unknown").upper())),
            ("URLs Found",  str(meta.get("url_count", 0))),
            ("Attachments", str(meta.get("attachment_count", 0))),
        ]
        for i, (k, v) in enumerate(rows):
            pdf.kv(k, v, shade=i % 2 == 0)
        pdf.ln(4)

        # Flags
        pdf.sec(f"Flagged Indicators ({len(all_flags)} total)", color=(170, 30, 30))
        if all_flags:
            pdf.set_fill_color(*MID_BLUE)
            pdf.set_text_color(*WHITE)
            pdf.set_font("Helvetica", "B", 7)
            pdf.set_x(10)
            pdf.cell(22, 5, "SEVERITY", fill=True, border=1)
            pdf.cell(168, 5, "DETAIL", fill=True, border=1)
            pdf.ln()
            for i, f in enumerate(all_flags):
                pdf.flag(f, shade=i % 2 == 0)
        else:
            pdf.set_font("Helvetica", "I", 8)
            pdf.set_text_color(*MID_GRAY)
            pdf.set_x(10)
            pdf.cell(190, 7, "  No suspicious indicators detected.")
            pdf.ln()
        pdf.ln(4)

        # URL results
        url_results = report.get("url_results", [])
        if url_results:
            pdf.add_page()
            pdf.sec("URL Analysis")
            for i, u in enumerate(url_results[:20]):
                bg = LIGHT_GRAY if i % 2 == 0 else WHITE
                pdf.set_fill_color(*bg)
                pdf.set_x(10)
                pdf.set_font("Helvetica", "", 7)
                pdf.set_text_color(*DARK_GRAY)
                url_text = _s(u.get("url", ""), 100)
                pdf.multi_cell(190, 5, f"  {url_text}", fill=True, border="T")
                if u.get("flags"):
                    pdf.set_fill_color(*bg)
                    pdf.set_font("Helvetica", "I", 6)
                    pdf.set_text_color(*AMBER)
                    pdf.set_x(10)
                    pdf.cell(190, 4, f"  > {', '.join(u['flags'])}", fill=True)
                    pdf.ln()
                vt = u.get("vt_result") or {}
                if vt.get("malicious", 0) > 0:
                    pdf.set_fill_color(*bg)
                    pdf.set_font("Helvetica", "B", 6)
                    pdf.set_text_color(*RED)
                    pdf.set_x(10)
                    pdf.cell(190, 4, f"  VT: {vt['malicious']} malicious detections", fill=True)
                    pdf.ln()
            pdf.ln(3)

        # Keywords
        keywords = report.get("keyword_hits", [])
        if keywords:
            pdf.sec("Phishing Keywords Detected")
            pdf.set_font("Helvetica", "", 8)
            pdf.set_text_color(*DARK_GRAY)
            pdf.set_fill_color(*LIGHT_GRAY)
            pdf.set_x(10)
            pdf.multi_cell(190, 5, "  " + _s(" | ".join(keywords)), fill=True)
            pdf.ln(3)

        # SentinelAI
        ai = report.get("sentinel_ai", {})
        if ai and ai.get("enabled") and not ai.get("error"):
            pdf.sec("SentinelAI Threat Assessment", color=(80, 40, 130))
            ai_rows = [
                ("Threat Summary",      ai.get("threat_summary", "")),
                ("Attack Techniques",   ", ".join(ai.get("attack_techniques", []))),
                ("Target Profile",      ai.get("target_profile", "")),
                ("AI Risk Score",       f"{ai.get('ai_risk_score', 0)}/100"),
                ("AI Confidence",       f"{ai.get('confidence', 0)}%"),
                ("Recommendation",      ai.get("recommendation", "")),
            ]
            for i, (k, v) in enumerate(ai_rows):
                pdf.kv(k, _s(str(v), 110), shade=i % 2 == 0)
            red_flags = ai.get("red_flags", [])
            if red_flags:
                pdf.ln(2)
                pdf.set_font("Helvetica", "B", 8)
                pdf.set_text_color(*RED)
                pdf.set_x(10)
                pdf.cell(190, 5, "AI Red Flags:")
                pdf.ln()
                for rf in red_flags:
                    pdf.set_fill_color(*LIGHT_GRAY)
                    pdf.set_font("Helvetica", "", 7)
                    pdf.set_text_color(*DARK_GRAY)
                    pdf.set_x(10)
                    pdf.cell(190, 4, f"  * {_s(rf, 100)}", fill=True)
                    pdf.ln()
            pdf.ln(3)

        # Attachments
        att_results = report.get("attachment_results", [])
        if att_results:
            pdf.sec("Attachment Scan")
            for i, att in enumerate(att_results):
                pdf.kv(att.get("filename", ""), f"{att.get('size', 0)} bytes", shade=i % 2 == 0)
                if att.get("flags"):
                    pdf.set_font("Helvetica", "I", 7)
                    pdf.set_text_color(*RED)
                    pdf.set_x(10)
                    pdf.cell(190, 4, f"  Flags: {', '.join(att['flags'])}")
                    pdf.ln()
                if att.get("sha256"):
                    pdf.set_font("Helvetica", "", 6)
                    pdf.set_text_color(*MID_GRAY)
                    pdf.set_x(10)
                    pdf.cell(190, 4, f"  SHA256: {att['sha256']}")
                    pdf.ln()
            pdf.ln(3)

        # Disclaimer
        pdf.set_font("Helvetica", "I", 7)
        pdf.set_text_color(*MID_GRAY)
        pdf.set_fill_color(*LIGHT_GRAY)
        pdf.set_x(10)
        pdf.multi_cell(190, 4,
            "DISCLAIMER: This report is generated by Lion PhishGuard for informational purposes only. "
            "Results should be reviewed by a qualified security professional. "
            "Do not open suspicious emails, links, or attachments.",
            fill=True
        )

        pdf.output(output_path)
        return True

    except Exception as e:
        print(f"PDF generation error: {e}")
        return False
