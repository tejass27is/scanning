import os
from fastapi import HTTPException
import redis


def _get_redis():
    # Prefer explicit environment variables; allow REDIS_ADDR as legacy alias.
    host = os.getenv("REDIS_HOST") or os.getenv("REDIS_ADDR") or "localhost"
    port = int(os.getenv("REDIS_PORT", "6379"))
    password = os.getenv("REDIS_PASSWORD") or None
    return redis.Redis(host=host, port=port, password=password, decode_responses=True)


def check_rate_limit(key: str, limit: int, window_seconds: int):
    """Increment a counter at `key` and raise HTTP 429 if limit exceeded.

    Returns the current counter value when not exceeded.
    """
    r = _get_redis()
    try:
        current = r.incr(key)
        if current == 1:
            r.expire(key, window_seconds)
        if current > limit:
            raise HTTPException(status_code=429, detail="Too many requests")
        return current
    except HTTPException:
        raise
    except Exception as e:
        # On Redis failure, be permissive (fail-open) but log by raising a 503
        raise HTTPException(status_code=503, detail=f"Rate limiter failed: {e}")


def set_temporary_block(key: str, ttl_seconds: int):
    r = _get_redis()
    try:
        r.set(key, "1", ex=ttl_seconds)
    except Exception:
        # best-effort
        pass


def is_blocked(key: str) -> bool:
    r = _get_redis()
    try:
        return r.get(key) is not None
    except Exception:
        return False
