"""Test configuration.

Every URL the backend reads from the environment (app/core/settings.py) must be
present here so the app modules import cleanly during tests. Values are test
values — they never make real network calls in unit tests.
"""

import os

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("JWT_SECRET", "test-secret-0123456789-0123456789-0123456789")

# ── URL env vars (required by app.core.settings) ─────────────────────────────
os.environ.setdefault("ABUSEIPDB_URL", "https://api.abuseipdb.com/api/v2/check")
os.environ.setdefault("CORS_ORIGINS", "http://localhost:4173")
