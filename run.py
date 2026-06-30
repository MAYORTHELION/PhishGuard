import os
import sys
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env", override=True)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dashboard.app import app
from config import Config

if __name__ == "__main__":
    os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
    print("=" * 55)
    print("  Lion PhishGuard — Phishing Email Detector")
    print("=" * 55)
    print(f"  Dashboard: http://127.0.0.1:5000")
    print(f"  Database : {Config.DATABASE_PATH}")
    vt_status = "Configured" if Config.VIRUSTOTAL_API_KEY else "Not configured (set VIRUSTOTAL_API_KEY)"
    print(f"  VT API   : {vt_status}")
    print("=" * 55)
    app.run(debug=Config.DEBUG, host="127.0.0.1", port=5000)
