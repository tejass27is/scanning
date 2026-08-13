import os

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

from app.api.public.routes import (
    _build_report_data,
    _normalize_mail_security,
)
from app.api.analyzer.controller import categorize_issues, RULE_SEVERITIES
from app.utils.generate_scan_report_pdf import (
    _filter_report_findings,
    generate_domain_scan_report_pdf_bytes,
)


class _Row:
    """Minimal stand-in for a ScanSummary ORM row."""

    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)


# ---------------------------------------------------------------------------
# Mail Security
# ---------------------------------------------------------------------------

def test_normalize_mail_security_missing_all_records_yields_three_findings():
    mail_security = {
        "spf": {"exists": False, "policy": ""},
        "dkim": {"exists": False},
        "dmarc": {"exists": False, "policy": ""},
        "status": "weak",
        "risk": "high",
    }
    findings = _normalize_mail_security(mail_security, "example.com")

    by_rule = {f["rule"]: f for f in findings}
    assert set(by_rule) == {"Missing SPF record", "Missing DMARC", "Missing DKIM"}
    assert by_rule["Missing SPF record"]["severity"] == "High"
    assert by_rule["Missing DMARC"]["severity"] == "High"
    assert by_rule["Missing DKIM"]["severity"] == "Medium"
    for finding in findings:
        assert finding["hosts"][0]["subdomain"] == "example.com"


def test_normalize_mail_security_weak_policies():
    mail_security = {
        "spf": {"exists": True, "policy": "soft"},
        "dkim": {"exists": True},
        "dmarc": {"exists": True, "policy": "quarantine"},
        "status": "moderate",
        "risk": "medium",
    }
    findings = _normalize_mail_security(mail_security, "example.com")
    by_rule = {f["rule"]: f for f in findings}
    assert by_rule["Weak SPF policy"]["severity"] == "Low"
    assert by_rule["Weak DMARC policy"]["severity"] == "Medium"
    assert "Missing SPF record" not in by_rule
    assert "Missing DMARC" not in by_rule


def test_normalize_mail_security_ignores_non_dicts():
    assert _normalize_mail_security(None, "example.com") == []
    assert _normalize_mail_security({}, "example.com") == []
    assert _normalize_mail_security("nope", "example.com") == []


def test_build_report_data_mail_security_is_populated():
    row = _Row(
        domain="example.com",
        domain_score=72,
        severity="Medium",
        domain_criticality="medium",
        app_security=None,
        network_security=None,
        tls_security=None,
        dns_security=None,
        mail_security={
            "spf": {"exists": False, "policy": ""},
            "dkim": {"exists": False},
            "dmarc": {"exists": False, "policy": ""},
        },
        ips=[],
    )
    categories, _, _, _ = _build_report_data(row)
    mail_cat = next(c for c in categories if c["name"] == "Mail Security")
    assert len(mail_cat["findings"]) == 3


# ---------------------------------------------------------------------------
# IP Reputation
# ---------------------------------------------------------------------------

def test_build_report_data_converts_plain_string_ips_to_dicts():
    row = _Row(
        domain="example.com",
        domain_score=72,
        severity="Medium",
        domain_criticality="medium",
        app_security=None,
        network_security=None,
        tls_security=None,
        dns_security=None,
        mail_security=None,
        ips=["1.2.3.4", "5.6.7.8"],
    )
    categories, ip_reps, _, _ = _build_report_data(row)
    assert ip_reps == [{"ip": "1.2.3.4"}, {"ip": "5.6.7.8"}]
    ip_cat = next(c for c in categories if c["name"] == "IP Reputation")
    assert ip_cat["isIpRep"] is True
    assert len(ip_cat["findings"]) == 2


# ---------------------------------------------------------------------------
# Severity labeling (categorize_issues)
# ---------------------------------------------------------------------------

def test_categorize_issues_uses_per_rule_severity():
    results = {
        "domain_score": 75,
        "subdomains": [
            {
                "subdomain": "www.example.com",
                "score": 75,  # would previously map to CVSS "Low"
                "issues": ["Missing HSTS header", "HTTP without HTTPS"],
            },
            {
                "subdomain": "example.com",
                "score": 75,
                "issues": ["Expired TLS", "Risky port exposed 8080"],
            },
        ],
    }
    raw_data = [
        {
            "subdomain": "www.example.com",
            "dns_collection": {"a": ["1.2.3.4"]},
            "port_collection": [],
        },
        {
            "subdomain": "example.com",
            "dns_collection": {"a": ["5.6.7.8"]},
            "port_collection": [{"port": 8080}],
        },
    ]

    categorized = categorize_issues(results, raw_data)

    app = categorized["Application Security"]
    assert app["Missing HSTS header"][0]["severity"] == RULE_SEVERITIES["Missing HSTS header"] == "Medium"
    assert app["HTTP without HTTPS"][0]["severity"] == RULE_SEVERITIES["HTTP without HTTPS"] == "High"

    tls = categorized["TLS Security"]
    assert tls["Expired TLS"][0]["severity"] == RULE_SEVERITIES["Expired TLS"] == "Critical"

    network = categorized["Network Security"]
    assert network["Risky port exposed"][0]["severity"] == RULE_SEVERITIES["Risky port exposed"] == "High"
    assert network["Risky port exposed"][0]["port"] == 8080


# ---------------------------------------------------------------------------
# PDF severity filter keeps the meaningful findings
# ---------------------------------------------------------------------------

def test_report_severity_filter_keeps_medium_and_above_findings():
    categories = [
        {
            "name": "Application Security",
            "findings": [
                {"rule": "Missing HSTS header", "severity": "medium", "hosts": [{"subdomain": "www"}]},
                {"rule": "Missing TXT record", "severity": "info", "hosts": [{"subdomain": "example.com"}]},
            ],
        },
        {
            "name": "Mail Security",
            "findings": [
                {"rule": "Missing SPF record", "severity": "High", "hosts": [{"subdomain": "example.com"}]},
            ],
        },
    ]
    filtered = _filter_report_findings(categories)
    app_findings = [f["rule"] for f in filtered[0]["findings"]]
    assert app_findings == ["Missing HSTS header"]  # info dropped
    assert [f["rule"] for f in filtered[1]["findings"]] == ["Missing SPF record"]


def test_generate_report_pdf_bytes_with_populated_data():
    row = _Row(
        domain="example.com",
        domain_score=72,
        severity="Medium",
        domain_criticality="medium",
        app_security={
            "Missing HSTS header": [
                {"subdomain": "www.example.com", "ip": "1.2.3.4", "severity": "Medium"},
            ],
        },
        network_security=None,
        tls_security=None,
        dns_security=None,
        mail_security={
            "spf": {"exists": False, "policy": ""},
            "dkim": {"exists": False},
            "dmarc": {"exists": False, "policy": ""},
        },
        ips=["1.2.3.4"],
    )
    categories, ip_reps, score, grade = _build_report_data(row)
    pdf_bytes = generate_domain_scan_report_pdf_bytes(
        domain="example.com",
        score=score,
        grade_label=grade,
        categories=categories,
        ip_reps=ip_reps,
    )
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 5000


def test_build_report_data_moves_mail_rules_out_of_dns_section():
    row = _Row(
        domain="example.com",
        domain_score=72,
        severity="Medium",
        domain_criticality="medium",
        app_security=None,
        network_security=None,
        tls_security=None,
        dns_security={
            "Missing NS record": [{"subdomain": "example.com", "severity": "High"}],
            "Missing SPF record": [{"subdomain": "example.com", "severity": "High"}],
            "Missing DMARC": [{"subdomain": "example.com", "severity": "High"}],
        },
        mail_security=None,
        ips=[],
    )
    categories, _, _, _ = _build_report_data(row)
    dns_cat = next(c for c in categories if c["name"] == "DNS Security")
    dns_rules = [f["rule"] for f in dns_cat["findings"]]
    assert dns_rules == ["Missing NS record"]  # mail rules moved out, not duplicated


def test_normalize_findings_uses_worst_host_severity():
    from app.api.public.routes import _normalize_findings

    # Mirrors real stored rows (pre-fix scans): the same rule has hosts of
    # mixed severities, and the last host happens to be Low.
    findings = _normalize_findings({
        "Missing CSP header": [
            {"subdomain": "isecurify.co", "severity": "Low"},
            {"subdomain": "webmail.isecurify.co", "severity": "High"},
            {"subdomain": "lmsreport.isecurify.co", "severity": "Low"},
        ],
    })
    assert findings[0]["severity"] == "high"  # worst host wins, not last
    assert len(findings[0]["hosts"]) == 3
