import json

try:
    import anthropic as _anthropic
    ANTHROPIC_AVAILABLE = True
except ImportError:
    ANTHROPIC_AVAILABLE = False

SYSTEM_PROMPT = """You are SentinelAI, an expert cybersecurity analyst specializing in phishing email forensics.
Analyze the provided email data and return ONLY a valid JSON object with no markdown, no code blocks, no extra text.
Your JSON must have exactly these keys:
- threat_summary (string, 1-2 sentences)
- attack_techniques (array of strings, max 5)
- target_profile (string, who is being targeted and why)
- ai_risk_score (integer 0-100)
- confidence (integer 0-100, your confidence in the assessment)
- recommendation (string, what the recipient should do)
- red_flags (array of strings, top 3-5 specific observations)"""


def _build_prompt(parsed: dict, existing_flags: list) -> str:
    subject = parsed.get("subject", "")
    sender = parsed.get("from_address", "")
    reply_to = parsed.get("reply_to", "")
    urls = parsed.get("urls", [])[:5]
    body = (parsed.get("body_text", "") or "")[:800]
    flag_summary = "; ".join(f["detail"][:60] for f in existing_flags[:6]) or "None"

    return f"""Analyze this email for phishing indicators:

SUBJECT: {subject}
FROM: {sender}
REPLY-TO: {reply_to or "(same as from)"}
URLS FOUND: {", ".join(urls) if urls else "none"}
EXISTING FLAGS: {flag_summary}
BODY EXCERPT:
{body}

Return the JSON assessment."""


class SentinelAI:
    """Claude AI-powered phishing threat assessment."""

    def __init__(self, api_key: str = "", model: str = "claude-haiku-4-5-20251001", max_tokens: int = 1024):
        self.api_key = api_key
        self.model = model
        self.max_tokens = max_tokens

    def analyze(self, parsed: dict, existing_flags: list) -> dict:
        if not ANTHROPIC_AVAILABLE:
            return self._disabled("anthropic package not installed")
        if not self.api_key:
            return self._disabled("ANTHROPIC_API_KEY not configured")

        try:
            client = _anthropic.Anthropic(api_key=self.api_key)
            response = client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": _build_prompt(parsed, existing_flags)}],
            )
            raw_text = response.content[0].text.strip()
            # Strip any accidental markdown fences
            if raw_text.startswith("```"):
                raw_text = raw_text.split("```")[1]
                if raw_text.startswith("json"):
                    raw_text = raw_text[4:]
            data = json.loads(raw_text)
            return {
                "enabled": True,
                "error": None,
                "threat_summary": data.get("threat_summary", ""),
                "attack_techniques": data.get("attack_techniques", []),
                "target_profile": data.get("target_profile", ""),
                "ai_risk_score": int(data.get("ai_risk_score", 0)),
                "confidence": int(data.get("confidence", 0)),
                "recommendation": data.get("recommendation", ""),
                "red_flags": data.get("red_flags", []),
                "model": self.model,
            }
        except json.JSONDecodeError as e:
            return self._error(f"AI response was not valid JSON: {e}")
        except Exception as e:
            return self._error(str(e)[:120])

    def _disabled(self, reason: str) -> dict:
        return {"enabled": False, "error": reason}

    def _error(self, msg: str) -> dict:
        return {"enabled": True, "error": msg, "ai_risk_score": 0, "confidence": 0}
