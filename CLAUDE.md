# Lion PhishGuard — Developer Reference

Phishing email detection system with a Flask web UI. Accepts `.eml`, `.txt`, or `.msg` files (or pasted raw email text) and scores them 0–100 across seven layered analyzers.

## Running the project

```powershell
python run.py          # starts Flask at http://127.0.0.1:5000
```

The server prints API key status at startup. Database auto-creates at `phishguard.db` if absent.

## Environment / API keys

Copy `.env.example` to `.env` and fill in keys. All three are optional; the corresponding layer degrades gracefully when absent.

| Variable | Service | Get one at |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | VirusTotal URL scanning | virustotal.com (free) |
| `ABUSEIPDB_API_KEY` | IP reputation | abuseipdb.com (free) |
| `ANTHROPIC_API_KEY` | SentinelAI (Claude Haiku) | console.anthropic.com |

### `override=False` on `load_dotenv` (`config.py:4`)

```python
load_dotenv(override=False)
```

OS-level environment variables take priority over `.env` values. To use a different key without editing `.env`, set it in the shell before starting:

```powershell
$env:ANTHROPIC_API_KEY = "sk-ant-..."
python run.py
```

### `_api_key()` helper (`dashboard/app.py:48`)

```python
def _api_key(env_var: str) -> str:
    return os.environ.get(env_var) or app.config.get(env_var, "")
```

Called on every request, not at startup. This means if you set an environment variable while Flask is running, the next analysis picks it up immediately without a restart. `app.config` values are frozen at startup (from `Config`); `os.environ` is live. The helper checks live `os.environ` first.

All API-dependent analyzers are instantiated per-request via factory functions (`_get_url_analyzer()`, `_get_whois()`, `_get_abuseipdb()`, `_get_sentinel()`) so they always get the freshest key.

---

## Architecture

```
run.py
└── dashboard/app.py          # Flask routes + run_analysis() orchestrator
    ├── parser/email_parser.py
    ├── analyzer/
    │   ├── header_analyzer.py
    │   ├── url_analyzer.py
    │   ├── content_analyzer.py
    │   ├── whois_analyzer.py
    │   ├── homograph_detector.py
    │   ├── typosquat_detector.py
    │   ├── abuseipdb_analyzer.py
    │   ├── attachment_scanner.py
    │   └── sentinel_ai.py
    ├── scorer/risk_scorer.py  # RiskScorer + RiskReport dataclass
    ├── utils/
    │   ├── ip_blocker.py      # SQLite-backed IP blocklist
    │   ├── imap_fetcher.py    # IMAP client (list folders, fetch headers, fetch raw RFC822)
    │   └── pdf_reporter.py    # fpdf2 report export
    └── dashboard/
        ├── models.py          # SQLite ORM (init_db, save/get/list/delete)
        └── templates/         # Jinja2 HTML (base, index, report, history, blocklist)
```

`run_analysis()` in `dashboard/app.py` is the single entry point for analysis. It orchestrates all layers in order, collects flags, runs SentinelAI last (so it has full context), then hands everything to `RiskScorer`.

---

## Seven detection layers

### Layer 1 — Header Authentication (`analyzer/header_analyzer.py`)

Parses the `Authentication-Results` header for SPF / DKIM / DMARC outcomes and inspects envelope fields.

| Signal | Severity | Score added |
|---|---|---|
| SPF fail / softfail / none | high | +20 |
| SPF neutral | medium | +8 |
| DKIM fail | high | +15 |
| DKIM none / missing | medium | +8 |
| DMARC fail | high | +10 |
| DMARC none / missing | low | +3 |
| Return-Path domain ≠ From domain | high | +20 |
| Reply-To domain ≠ From domain | high | +18 |
| Freemail sender using service keywords | high | +15 |
| >6 Received hops | medium | +8 |
| Received from "unknown" host | medium | +5 |

### Layer 2 — VirusTotal URL Analysis (`analyzer/url_analyzer.py`)

Checks up to `VT_MAX_URLS` (default 5) URLs per email against the VirusTotal v3 API. URLs are base64url-encoded for the `/urls/{id}` endpoint. On 404 (URL not yet seen), submits it for scanning and returns a `submitted` status.

Also runs these local checks on all URLs (up to 30):

| Signal | Severity | Score added |
|---|---|---|
| VT: any engine flagged malicious | critical | +25 |
| VT: any engine flagged suspicious | high | +12 |
| Raw IP address in URL | high | +12 |
| Known URL shortener domain | medium | +8 |
| Suspicious TLD (`.tk`, `.xyz`, `.ru`, etc.) | medium | +8 |
| Lookalike/impersonation domain | high | +15 |
| Anchor display text URL ≠ href URL | high | +12 |

Known lookalike patterns are listed in `LOOKALIKE_BRANDS`; generic brand keyword detection also catches unlisted variants.

### Layer 3 — Content Analysis (`analyzer/content_analyzer.py`)

Scans plain-text body and HTML body independently.

- **Keyword scan**: 60+ weighted phrases (e.g. "your account has been suspended" = 10 pts). Keyword score is capped at 50 before being added.
- **Urgency language**: 5 regex patterns for temporal pressure ("expires in X hours", "final warning", etc.). Capped at 30.
- **HTML checks**: embedded `<form>`, `<input type="password">`, credential field names, white-on-white hidden text, hidden anchor links.
- **Generic salutation**: "Dear customer / valued member / account holder" → medium flag.
- **Excessive punctuation**: `!!!` or `???` → low flag.

### Layer 4 — WHOIS Domain Age (`analyzer/whois_analyzer.py`)

Resolves the root domain of each URL and looks up its registration date. Checks up to `WHOIS_MAX_DOMAINS` (default 3) unique root domains. Uses a socket timeout of `WHOIS_TIMEOUT` (default 6 s).

| Age | Severity | Score added |
|---|---|---|
| ≤ 30 days | high | +20 |
| 31–90 days | medium | +10 |
| WHOIS unavailable / hidden | medium | +8 |

Requires `python-whois` package (already in `requirements.txt`). If the package is missing, this layer returns `enabled: False` and contributes 0.

### Layer 5 — Typosquatting (`analyzer/typosquat_detector.py`)

Two complementary checks against a list of 21 well-known brands (PayPal, Microsoft, Amazon, Apple, Google, Chase, etc.):

1. **Levenshtein distance**: if the root label of a domain is within 2 edits of a brand name (but is not the real domain), it is flagged. Distance 1 → +18; distance 2 → +10.
2. **Combo squatting**: if the brand keyword appears inside the root label with extra characters (e.g. `paypal-secure`, `chase-alert`) → +15.

The homograph detector (`analyzer/homograph_detector.py`) runs in parallel and catches Unicode character substitutions (e.g. Cyrillic `а` for Latin `a`).

### Layer 6 — AbuseIPDB IP Reputation (`analyzer/abuseipdb_analyzer.py`)

Extracts public IPs from three sources in priority order, deduplicating across all three:

1. **`X-Originating-IP` header** — direct sender indicator; stripped of surrounding brackets before parsing
2. **`Received:` headers** — scanned with `\b(\d{1,3}(?:\.\d{1,3}){3})\b` (catches both `[IP]` and bare IP formats; explicit `str()` conversion handles `email.policy.default` header objects)
3. **Email body text** — IPs mentioned in the body (e.g. a "suspicious login from" line) are extracted and checked with lower priority

Up to 5 IPs are checked against the AbuseIPDB v2 `/check` endpoint (90-day lookback). Private/loopback ranges are always excluded.

| Confidence score | Severity | Score added | Auto-block? |
|---|---|---|---|
| ≥ 90% | critical | +30 | Yes |
| ≥ 80% (configurable threshold) | high | +20 | Yes |
| ≥ 30% | medium | +10 | No |
| < 30% | low | 0 | No |

Auto-blocked IPs are written to the SQLite blocklist. On subsequent analyses, any sender IP already on the blocklist adds +25 per entry and forces a `critical` flag (triggering the auto-elevate rule described below).

The analyzer calls `_effective_key()` at request time rather than reading `self.api_key` (set at construction). This mirrors the `_api_key()` pattern in `app.py` and ensures the key is always read live from `os.environ`, picking up `.env` values loaded by `run.py` even if the analyzer was instantiated before the key was available.

### Layer 7 — SentinelAI AI Assessment (`analyzer/sentinel_ai.py`)

Runs **last**, after all other layers, so it receives the full set of collected flags as context. Calls Claude Haiku (`SENTINEL_MODEL`, default `claude-haiku-4-5-20251001`) via the Anthropic SDK.

The system prompt instructs the model to return strict JSON with these keys:
- `threat_summary` — 1-2 sentence overview
- `attack_techniques` — array of technique names (max 5)
- `target_profile` — who is being targeted and why
- `ai_risk_score` — integer 0–100
- `confidence` — integer 0–100
- `recommendation` — what the recipient should do
- `red_flags` — top 3–5 specific observations

The email body sent to the model is truncated to 800 characters. If the API key is absent or the package is not installed, this layer returns `enabled: False` and contributes 0 to the score.

---

## Scoring model (`scorer/risk_scorer.py`)

### Base score (weighted average of the three core layers)

```
base = header_raw * 0.35 + url_raw * 0.35 + content_raw * 0.30
```

### Bonus points (additive, each capped)

```
domain_raw  = max(whois_raw, homograph_raw, typosquat_raw) + avg(all_three) / 4
domain_bonus = min(25, domain_raw * 0.25)

ip_raw       += 25 * len(blocklisted_ips)
ip_bonus     = min(25, ip_raw * 0.25)

att_bonus    = min(20, attachment_raw * 0.20)

combined = base + domain_bonus + ip_bonus + att_bonus
```

### AI blend (optional)

```
if ai_raw > 0:
    combined = combined * 0.90 + ai_raw * 0.10
```

### Auto-elevate rule

If any flag carries `severity: "critical"` and the computed score is below 70, the score is hard-clamped to 70 and the verdict is forced to `Phishing`. This prevents a low base score from burying a confirmed malicious indicator.

### Final score and verdicts

```
score = min(100, int(combined))
```

| Score | Verdict | Level |
|---|---|---|
| 70–100 | Phishing | critical |
| 35–69 | Suspicious | warning |
| 0–34 | Safe | safe |

---

## Web routes

| Route | Method | Description |
|---|---|---|
| `/` | GET | Upload / paste form |
| `/analyze` | POST | Accepts file upload or `email_text` form field |
| `/report/<id>` | GET | Full analysis report |
| `/report/<id>/pdf` | GET | Download PDF (requires `fpdf2`) |
| `/history` | GET | Past analyses |
| `/history/<id>/delete` | POST | Delete a record |
| `/blocklist` | GET | View IP blocklist |
| `/blocklist/add` | POST | Add IP manually |
| `/blocklist/<ip>/remove` | POST | Remove IP |
| `/inbox` | GET | Live IMAP inbox — lists emails with folder tabs and Scan buttons |
| `/inbox/scan/<uid>` | GET | Fetch one email by UID over TLS and run full analysis |
| `/inbox/test` | GET | JSON health-check for the IMAP connection |
| `/sample/<1\|2\|3>` | GET | Load a sample `.eml` (JSON) |
| `/api/analyze` | POST | REST endpoint — JSON body `{"email": "..."}` |

---

## IMAP live inbox (`utils/imap_fetcher.py`)

Connects to any IMAP server over TLS (port 993). Configure via `.env` or environment variables — see the config table below.

**Folder listing** (`IMAPFetcher.list_folders()`): issues an IMAP `LIST` command and parses each response line with a regex that handles both quoted (`"Sent Items"`) and unquoted (`Spam`) folder names. Returns folder metadata including message count (`STATUS … MESSAGES`), and flags: `is_spam` (detected via `\Junk`/`\Spam` IMAP flags or common names like `Spam`, `Junk`, `Bulk`), `is_trash`, `is_sent`. Folders are sorted: INBOX → Spam/Junk → Sent → Trash → rest.

**Inbox page** (`/inbox`): renders Bootstrap nav-tabs, one per folder, each showing the live message count. Spam/Junk tabs get a warning triangle icon and an amber badge. Reply-To mismatches are highlighted in amber.

**Scanning** (`/inbox/scan/<uid>?folder=…`): fetches the full `RFC822` raw message for the given UID from the specified folder over TLS, then passes it directly into `run_analysis()` — the same pipeline used by the paste/upload form. Redirects to the resulting report page.

---

## Config knobs (`config.py`)

| Key | Default | Description |
|---|---|---|
| `IMAP_SERVER` | — | IMAP hostname (e.g. `mail.a.hostedemail.com`) |
| `IMAP_PORT` | 993 | IMAP SSL port |
| `IMAP_USER` | — | IMAP login username |
| `IMAP_PASSWORD` | — | IMAP login password |
| `IMAP_FETCH_LIMIT` | 20 | Max emails shown per folder in `/inbox` |
| `VT_TIMEOUT` | 10 s | VirusTotal request timeout |
| `VT_MAX_URLS` | 5 | Max URLs submitted to VT per email |
| `WHOIS_TIMEOUT` | 6 s | WHOIS socket timeout |
| `WHOIS_MAX_DOMAINS` | 3 | Max domains looked up per email |
| `ABUSEIPDB_TIMEOUT` | 8 s | AbuseIPDB request timeout |
| `ABUSEIPDB_AUTO_BLOCK_THRESHOLD` | 80 | Confidence % at which IPs are auto-blocked |
| `SENTINEL_MODEL` | `claude-haiku-4-5-20251001` | Claude model for SentinelAI |
| `SENTINEL_MAX_TOKENS` | 1024 | Max tokens in AI response |
| `MAX_CONTENT_LENGTH` | 16 MB | Flask upload size limit |

---

## Sample emails

Three pre-built phishing samples live in `/samples/`. All score `Phishing` (≥70):

- `phishing_1_paypal.eml` — PayPal account suspension
- `phishing_2_microsoft.eml` — Microsoft login alert
- `phishing_3_bank.eml` — Bank credential phish

Load them in the UI via the sample buttons or via `/sample/1`, `/sample/2`, `/sample/3`.

---

## Key dependencies

```
Flask==3.0.0
requests==2.31.0
beautifulsoup4==4.12.2
lxml
python-dotenv==1.0.0
Werkzeug==3.0.1
python-whois
fpdf2
anthropic
```

Install: `pip install -r requirements.txt`
