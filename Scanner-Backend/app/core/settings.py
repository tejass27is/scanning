import os

CORS_ORIGINS = os.getenv("CORS_ORIGINS")
if not CORS_ORIGINS:
    raise ValueError("CORS_ORIGINS environment variable is not set")

ABUSEIPDB_URL = os.getenv("ABUSEIPDB_URL")
if not ABUSEIPDB_URL:
    raise ValueError("ABUSEIPDB_URL environment variable is not set")
