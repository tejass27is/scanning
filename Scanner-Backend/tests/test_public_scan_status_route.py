import os

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

from app.main import app


def test_scan_status_route_is_registered_exactly_once():
    """Regression: _queue_position_for used to be registered as a second
    /public/scan-status route BEFORE public_scan_status. Starlette matches the
    first route, so every status poll returned a bare int or null and the
    frontend never saw the queued/running state. There must be exactly one
    route, and it must be public_scan_status."""
    matches = [
        r
        for r in app.routes
        if getattr(r, "path", "") == "/public/scan-status"
    ]
    assert len(matches) == 1, f"expected 1 route, got {len(matches)}: {matches}"
    endpoint = getattr(matches[0], "endpoint", None)
    assert endpoint is not None
    assert endpoint.__name__ == "public_scan_status", f"route endpoint is {endpoint.__name__}"
