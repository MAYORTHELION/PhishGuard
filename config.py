import os
from dotenv import load_dotenv

load_dotenv(override=False)  # env vars already in os.environ (e.g. $env:ANTHROPIC_API_KEY) take priority

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "lion-phishguard-dev-secret-2024")
    # Threat intelligence APIs
    VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
    ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
    # Paths
    DATABASE_PATH = os.path.join(BASE_DIR, "phishguard.db")
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    SAMPLES_FOLDER = os.path.join(BASE_DIR, "samples")
    REPORTS_FOLDER = os.path.join(BASE_DIR, "reports")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024
    DEBUG = os.environ.get("DEBUG", "True").lower() == "true"
    # Timeouts & limits
    VT_TIMEOUT = 10
    VT_MAX_URLS = 5
    WHOIS_TIMEOUT = 6
    WHOIS_MAX_DOMAINS = 3
    ABUSEIPDB_TIMEOUT = 8
    ABUSEIPDB_AUTO_BLOCK_THRESHOLD = 80  # confidence % to auto-add to blocklist
    # SentinelAI
    SENTINEL_MODEL = os.environ.get("SENTINEL_MODEL", "claude-haiku-4-5-20251001")
    SENTINEL_MAX_TOKENS = 1024
    # IMAP live inbox
    IMAP_SERVER   = os.environ.get("IMAP_SERVER", "")
    IMAP_PORT     = int(os.environ.get("IMAP_PORT", "993"))
    IMAP_USER     = os.environ.get("IMAP_USER", "")
    IMAP_PASSWORD = os.environ.get("IMAP_PASSWORD", "")
    IMAP_FETCH_LIMIT = int(os.environ.get("IMAP_FETCH_LIMIT", "20"))
