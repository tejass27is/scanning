import os
import requests

RECAPTCHA_SECRET = os.getenv('RECAPTCHA_SECRET_KEY')
RECAPTCHA_VERIFY_URL = os.getenv('RECAPTCHA_VERIFY_URL', 'https://www.google.com/recaptcha/api/siteverify')


def verify_recaptcha(token: str | None, expected_action: str | None = None, min_score: float = 0.5) -> tuple[bool, dict]:
    """Verify a reCAPTCHA v3 token with Google and enforce action + score.

    Returns (ok: bool, details: dict).
    """
    if not token:
        return False, {"error": "missing_token"}

    if not RECAPTCHA_SECRET:
        return False, {"error": "server_misconfigured"}

    try:
        resp = requests.post(RECAPTCHA_VERIFY_URL, data={"secret": RECAPTCHA_SECRET, "response": token}, timeout=5)
        result = resp.json()
    except Exception as e:
        return False, {"error": "request_failed", "exception": str(e)}

    if not result.get("success"):
        return False, result

    if expected_action and result.get("action") != expected_action:
        return False, {**result, "error": "action_mismatch"}

    score = float(result.get("score") or 0.0)
    if score < float(min_score):
        return False, {**result, "error": "low_score", "score": score}

    return True, result
