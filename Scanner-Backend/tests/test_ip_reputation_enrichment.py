import os

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

from app.api.analyzer.controller import enrich_ips_with_reputation, get_ips_from_scan


def test_enrich_returns_raw_ips_when_no_api_key(monkeypatch):
    """Without an AbuseIPDB key, enrichment must be a no-op (plain strings), so
    scans keep working in environments without credentials."""
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    result = enrich_ips_with_reputation(["1.2.3.4", "5.6.7.8"])
    assert result == ["1.2.3.4", "5.6.7.8"]


def test_enrich_falls_back_on_api_failure(monkeypatch):
    """If AbuseIPDB is unreachable, IPs must be preserved as raw strings rather
    than dropped or crashing the scan store path."""
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")

    class _FailingClient:
        def __init__(self, *a, **k):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def get(self, *a, **k):
            raise OSError("network down")

    monkeypatch.setattr("app.api.analyzer.controller.httpx.Client", _FailingClient)
    result = enrich_ips_with_reputation(["1.2.3.4"])
    assert result == ["1.2.3.4"]


def test_enrich_stores_abuseipdb_fields(monkeypatch):
    """On success the stored entry is a dict carrying the fields the PDF table
    renders: isp, abuseConfidenceScore, totalReports."""
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")

    class _OkClient:
        def __init__(self, *a, **k):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def get(self, *a, **k):
            class _Resp:
                status_code = 200
                def json(self):
                    return {"data": {
                        "abuseConfidenceScore": 42,
                        "totalReports": 7,
                        "isp": "OVH SAS",
                        "countryCode": "FR",
                        "isPublic": True,
                    }}
            return _Resp()

    monkeypatch.setattr("app.api.analyzer.controller.httpx.Client", _OkClient)
    result = enrich_ips_with_reputation(["1.2.3.4"])
    assert result[0]["ip"] == "1.2.3.4"
    assert result[0]["isp"] == "OVH SAS"
    assert result[0]["abuseConfidenceScore"] == 42
    assert result[0]["totalReports"] == 7


def test_get_ips_from_scan_deduplicates():
    subdomains = [
        {"http_collection": {"ip": "1.1.1.1"}},
        {"http_collection": {"ip": "1.1.1.1"}},
        {"http_collection": {"ip": "2.2.2.2"}},
        {"http_collection": {}},
    ]
    ips = get_ips_from_scan(subdomains)
    assert set(ips) == {"1.1.1.1", "2.2.2.2"}
    assert len(ips) == 2
