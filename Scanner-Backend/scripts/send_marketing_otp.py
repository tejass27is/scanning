import os
import sys
import random
import redis
from dotenv import load_dotenv

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
load_dotenv()

from app.utils.email import send_marketing_otp_email


def generate_otp(digits: int = 6) -> str:
    return ''.join(str(random.randint(0, 9)) for _ in range(digits))


def main():
    email = os.getenv("MARKETING_EMAIL")
    if not email:
        print("MARKETING_EMAIL not set in .env")
        return

    email = email.lower().strip()
    otp = generate_otp(6)
    expires_seconds = int(os.getenv("MARKETING_OTP_EXPIRES_SECONDS") or 600)

    # Store in Redis
    redis_host = os.getenv("REDIS_HOST") or os.getenv("REDIS_ADDR") or "localhost"
    redis_port = int(os.getenv("REDIS_PORT", "6379"))
    redis_password = os.getenv("REDIS_PASSWORD") or None

    r = redis.Redis(host=redis_host, port=redis_port, password=redis_password, decode_responses=True)
    key = f"marketing_otp:{email}"
    r.set(key, otp, ex=expires_seconds)

    # Send email
    send_marketing_otp_email(email, otp, expires_minutes=expires_seconds // 60)

    print(f"Sent OTP to {email} (expires in {expires_seconds} seconds)")


if __name__ == "__main__":
    main()
