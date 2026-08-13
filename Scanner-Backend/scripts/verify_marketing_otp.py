import os
import sys
import argparse
import redis
from dotenv import load_dotenv

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
load_dotenv()


def verify_otp(email: str, code: str) -> bool:
    redis_host = os.getenv("REDIS_HOST") or os.getenv("REDIS_ADDR") or "localhost"
    redis_port = int(os.getenv("REDIS_PORT", "6379"))
    redis_password = os.getenv("REDIS_PASSWORD") or None

    r = redis.Redis(host=redis_host, port=redis_port, password=redis_password, decode_responses=True)
    key = f"marketing_otp:{email}"
    stored = r.get(key)
    if not stored:
        return False
    if stored != code:
        return False

    # consume OTP
    r.delete(key)
    return True


def main():
    parser = argparse.ArgumentParser(description="Verify marketing OTP for MARKETING_EMAIL")
    parser.add_argument("code", help="OTP code to verify")
    args = parser.parse_args()

    email = os.getenv("MARKETING_EMAIL")
    if not email:
        print("MARKETING_EMAIL not set in .env")
        sys.exit(2)

    email = email.lower().strip()
    ok = verify_otp(email, args.code)
    if ok:
        print("OTP valid")
        sys.exit(0)
    else:
        print("OTP invalid or expired")
        sys.exit(1)


if __name__ == "__main__":
    main()
