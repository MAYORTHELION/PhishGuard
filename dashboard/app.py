import os
import sys
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, render_template, request, redirect, url_for, jsonify, flash, abort, send_file
from werkzeug.utils import secure_filename

from config import Config
from parser.email_parser import EmailParser
from analyzer.header_analyzer import HeaderAnalyzer
from analyzer.url_analyzer import URLAnalyzer
from analyzer.content_analyzer import ContentAnalyzer
from analyzer.whois_analyzer import WHOISAnalyzer
from analyzer.homograph_detector import HomographDetector
from analyzer.typosquat_detector import TyposquatDetector
from analyzer.abuseipdb_analyzer import AbuseIPDBAnalyzer
from analyzer.attachment_scanner import AttachmentScanner
from analyzer.sentinel_ai import SentinelAI
from scorer.risk_scorer import RiskScorer
from dashboard.models import init_db, save_analysis, get_analysis, list_analyses, delete_analysis
from utils.ip_blocker import IPBlocker
from utils.pdf_reporter import generate_pdf
from utils.imap_fetcher import IMAPFetcher

app = Flask(__name__)
app.config.from_object(Config)

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
os.makedirs(app.config["REPORTS_FOLDER"], exist_ok=True)
init_db(app.config["DATABASE_PATH"])

ALLOWED_EXTENSIONS = {"eml", "txt", "msg"}

_parser = EmailParser()
_header_analyzer = HeaderAnalyzer()
_content_analyzer = ContentAnalyzer()
_homograph = HomographDetector()
_typosquat = TyposquatDetector()
_att_scanner = AttachmentScanner()
_scorer = RiskScorer()


def _cfg(key):
    return app.config[key]


def _api_key(env_var: str) -> str:
    """Read API key from live os.environ first, then fall back to frozen app.config."""
    return os.environ.get(env_var) or app.config.get(env_var, "")


def _get_url_analyzer():
    return URLAnalyzer(vt_api_key=_api_key("VIRUSTOTAL_API_KEY"), vt_timeout=_cfg("VT_TIMEOUT"), max_urls=_cfg("VT_MAX_URLS"))


def _get_whois():
    return WHOISAnalyzer(timeout=_cfg("WHOIS_TIMEOUT"), max_domains=_cfg("WHOIS_MAX_DOMAINS"))


def _get_abuseipdb():
    return AbuseIPDBAnalyzer(api_key=_api_key("ABUSEIPDB_API_KEY"), timeout=_cfg("ABUSEIPDB_TIMEOUT"), auto_block_threshold=_cfg("ABUSEIPDB_AUTO_BLOCK_THRESHOLD"))


def _get_sentinel():
    return SentinelAI(api_key=_api_key("ANTHROPIC_API_KEY"), model=_cfg("SENTINEL_MODEL"), max_tokens=_cfg("SENTINEL_MAX_TOKENS"))


def _get_blocker():
    return IPBlocker(_cfg("DATABASE_PATH"))


def _get_imap():
    return IMAPFetcher(
        server=_api_key("IMAP_SERVER") or _cfg("IMAP_SERVER"),
        port=_cfg("IMAP_PORT"),
        user=_api_key("IMAP_USER") or _cfg("IMAP_USER"),
        password=_api_key("IMAP_PASSWORD") or _cfg("IMAP_PASSWORD"),
    )


def _imap_configured() -> bool:
    return bool(_api_key("IMAP_SERVER") or _cfg("IMAP_SERVER"))


def _allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def run_analysis(raw_email) -> dict:
    parsed = _parser.parse(raw_email)
    urls = parsed.get("urls", [])

    # Core analysis (always run)
    header_result  = _header_analyzer.analyze(parsed)
    url_result     = _get_url_analyzer().analyze(urls, parsed.get("body_html", ""))
    content_result = _content_analyzer.analyze(parsed.get("body_text", ""), parsed.get("body_html", ""))

    # Domain intelligence
    whois_result     = _get_whois().analyze(urls)
    homograph_result = _homograph.analyze(urls)
    typosquat_result = _typosquat.analyze(urls)

    # IP reputation
    abuseipdb_result = _get_abuseipdb().analyze(parsed)

    # Attachment scan
    attachment_result = _att_scanner.analyze(parsed.get("attachments", []))

    # Blocklist check
    blocker = _get_blocker()
    sender_ips = abuseipdb_result.get("sender_ips", [])
    blocked_ips = blocker.check_ips(sender_ips)

    # Auto-block IPs flagged by AbuseIPDB
    ips_to_block = abuseipdb_result.get("ips_to_block", [])
    if ips_to_block:
        blocker.auto_block_from_results(ips_to_block)

    # Collect all existing flags before SentinelAI so it can see them
    combined_flags = (
        header_result.get("flags", [])
        + url_result.get("flags", [])
        + content_result.get("flags", [])
        + whois_result.get("flags", [])
        + homograph_result.get("flags", [])
        + typosquat_result.get("flags", [])
        + abuseipdb_result.get("flags", [])
        + attachment_result.get("flags", [])
    )

    # SentinelAI (last, so it has full context)
    sentinel_result = _get_sentinel().analyze(parsed, combined_flags)

    report = _scorer.score(
        parsed,
        header_result,
        url_result,
        content_result,
        whois_result=whois_result,
        homograph_result=homograph_result,
        typosquat_result=typosquat_result,
        abuseipdb_result=abuseipdb_result,
        attachment_result=attachment_result,
        sentinel_result=sentinel_result,
        blocked_ips=blocked_ips,
    )
    return report.to_dict()


# ── Routes ────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


def _run_analysis_and_redirect(raw_email):
    """Shared logic: analyse raw_email bytes/str, save, redirect to report."""
    try:
        report = run_analysis(raw_email)
    except Exception as e:
        flash(f"Analysis failed: {e}", "error")
        return redirect(url_for("index"))
    meta = report.get("email_meta", {})
    analysis_id = save_analysis(
        _cfg("DATABASE_PATH"),
        subject=meta.get("subject", "(no subject)"),
        sender=meta.get("from_address", "unknown"),
        score=report["score"],
        verdict=report["verdict"],
        report=report,
    )
    return redirect(url_for("report", analysis_id=analysis_id))


@app.route("/analyze", methods=["POST"])
def analyze():
    raw_email = None
    if "email_file" in request.files and request.files["email_file"].filename:
        f = request.files["email_file"]
        if not _allowed_file(f.filename):
            flash("Only .eml, .txt, or .msg files are allowed.", "error")
            return redirect(url_for("index"))
        raw_email = f.read()
    elif request.form.get("email_text", "").strip():
        raw_email = request.form["email_text"].strip()

    if not raw_email:
        flash("Please paste an email or upload an .eml file.", "error")
        return redirect(url_for("index"))

    return _run_analysis_and_redirect(raw_email)


@app.route("/report/<int:analysis_id>")
def report(analysis_id):
    data = get_analysis(_cfg("DATABASE_PATH"), analysis_id)
    if not data:
        abort(404)
    return render_template("report.html", data=data, report=data["report"])


@app.route("/report/<int:analysis_id>/pdf")
def download_pdf(analysis_id):
    data = get_analysis(_cfg("DATABASE_PATH"), analysis_id)
    if not data:
        abort(404)
    pdf_path = os.path.join(_cfg("REPORTS_FOLDER"), f"phishguard_report_{analysis_id}.pdf")
    success = generate_pdf(data["report"], pdf_path)
    if not success:
        flash("PDF generation failed — install fpdf2 (pip install fpdf2).", "error")
        return redirect(url_for("report", analysis_id=analysis_id))
    return send_file(pdf_path, as_attachment=True, download_name=f"phishguard_report_{analysis_id}.pdf", mimetype="application/pdf")


@app.route("/history")
def history():
    analyses = list_analyses(_cfg("DATABASE_PATH"))
    return render_template("history.html", analyses=analyses)


@app.route("/history/<int:analysis_id>/delete", methods=["POST"])
def delete(analysis_id):
    delete_analysis(_cfg("DATABASE_PATH"), analysis_id)
    flash("Analysis deleted.", "success")
    return redirect(url_for("history"))


@app.route("/blocklist")
def blocklist():
    blocker = _get_blocker()
    entries = blocker.list_all()
    return render_template("blocklist.html", entries=entries)


@app.route("/blocklist/add", methods=["POST"])
def blocklist_add():
    ip = request.form.get("ip_address", "").strip()
    reason = request.form.get("reason", "Manual block").strip()
    if not ip:
        flash("IP address is required.", "error")
        return redirect(url_for("blocklist"))
    _get_blocker().add(ip, reason=reason, source="manual")
    flash(f"IP {ip} added to blocklist.", "success")
    return redirect(url_for("blocklist"))


@app.route("/blocklist/<ip>/remove", methods=["POST"])
def blocklist_remove(ip):
    _get_blocker().remove(ip)
    flash(f"IP {ip} removed from blocklist.", "success")
    return redirect(url_for("blocklist"))


@app.route("/inbox")
def inbox():
    if not _imap_configured():
        flash("IMAP not configured. Set IMAP_SERVER, IMAP_USER, IMAP_PASSWORD environment variables.", "warning")
        return redirect(url_for("index"))
    folder = request.args.get("folder", "INBOX")
    imap = _get_imap()
    limit = _cfg("IMAP_FETCH_LIMIT")
    emails = imap.fetch_headers(folder=folder, limit=limit)
    folders = imap.list_folders()
    error = emails[0].get("error") if emails and "error" in emails[0] else None
    return render_template("inbox.html",
        emails=emails if not error else [],
        folders=folders,
        current_folder=folder,
        imap_user=_api_key("IMAP_USER") or _cfg("IMAP_USER"),
        error=error,
    )


@app.route("/inbox/scan/<uid>")
def inbox_scan(uid):
    if not _imap_configured():
        abort(400)
    folder = request.args.get("folder", "INBOX")
    imap = _get_imap()
    raw = imap.fetch_raw(uid, folder=folder)
    if not raw:
        flash("Could not fetch email from server.", "danger")
        return redirect(url_for("inbox", folder=folder))
    return _run_analysis_and_redirect(raw)


@app.route("/inbox/test")
def inbox_test():
    if not _imap_configured():
        return jsonify({"ok": False, "error": "IMAP not configured"})
    result = _get_imap().test_connection()
    return jsonify(result)


@app.route("/sample/<int:sample_id>")
def load_sample(sample_id):
    sample_map = {1: "phishing_1_paypal.eml", 2: "phishing_2_microsoft.eml", 3: "phishing_3_bank.eml"}
    filename = sample_map.get(sample_id)
    if not filename:
        return jsonify({"error": "Sample not found"}), 404
    sample_path = os.path.join(_cfg("SAMPLES_FOLDER"), filename)
    if not os.path.exists(sample_path):
        return jsonify({"error": "Sample file missing"}), 404
    with open(sample_path, "r", encoding="utf-8") as fh:
        content = fh.read()
    return jsonify({"content": content, "filename": filename})


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json(silent=True) or {}
    raw = data.get("email", "")
    if not raw:
        return jsonify({"error": "No email provided"}), 400
    try:
        return jsonify(run_analysis(raw))
    except Exception as e:
        return jsonify({"error": str(e)}), 500
