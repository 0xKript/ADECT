"""
Unit tests for evidence.py + report.py.

Design §7: every confirmed finding must ship with a curl repro + leaked data,
deduped by endpoint pattern, with optional redaction for safe report inclusion.
"""

from __future__ import annotations

import json
import pytest
from pathlib import Path

from adect.models import (
    AttemptResult, CrossFireAttempt, Endpoint, HTTPMethod, IdentifierType,
    OwnershipLabel, Request, Resource, Response, Severity, Verdict, Finding,
)
from adect.evidence import (
    build_repro, dedup_findings, redact_text, redact_response,
    DedupedFinding,
)
from adect.report import Report


# ──────────────────────────────────────────────────────────────────────────────
# Fixtures
# ──────────────────────────────────────────────────────────────────────────────


def _endpoint(pattern="/api/orders/{id}"):
    return Endpoint(method=HTTPMethod.GET, pattern=pattern)


def _resource(identifier="2001"):
    return Resource(
        endpoint=_endpoint(), identifier=identifier,
        id_type=IdentifierType.SEQUENTIAL_INT,
        owner="user_B", label=OwnershipLabel.OWNED,
    )


def _confirmed_finding(
    *, attacker="user_A", victim="user_B", identifier="2001",
    pattern="/api/orders/{id}", severity=Severity.CRITICAL,
    leaked=("email", "address"), response_body=None,
):
    ep = Endpoint(method=HTTPMethod.GET, pattern=pattern)
    res = Resource(
        endpoint=ep, identifier=identifier,
        id_type=IdentifierType.SEQUENTIAL_INT,
        owner=victim, label=OwnershipLabel.OWNED,
    )
    req = Request(method=HTTPMethod.GET,
                  url=f"https://x.test{pattern.replace('{id}', identifier)}",
                  cookies={"session": "ATTACKER_SESSION"},
                  headers={"Authorization": "Bearer ATTACKER"},
                  issued_by=attacker)
    resp_body = response_body or json.dumps({
        "id": int(identifier) if identifier.isdigit() else identifier,
        "owner": victim,
        "email": f"{victim}@example.com",
        "address": "34 Bob Ave",
    })
    resp = Response(status=200, body=resp_body.encode(),
                    headers={"Content-Type": "application/json"})
    attempt = CrossFireAttempt(
        attacker=attacker, victim=victim, resource=res, request=req,
        resp_b_legit=resp,
    )
    result = AttemptResult(attempt=attempt, response=resp)
    return Finding(
        resource=res, attacker=attacker, victim=victim,
        verdict=Verdict.CONFIRMED, severity=severity,
        leaked_fields=list(leaked),
        rationale=f"{attacker} read {victim}'s data",
        attempt=result,
        endpoint_key=f"GET {pattern}",
    )


# ──────────────────────────────────────────────────────────────────────────────
# build_repro
# ──────────────────────────────────────────────────────────────────────────────


class TestBuildRepro:
    def test_builds_curl_and_responses(self):
        f = _confirmed_finding()
        repro = build_repro(f)
        assert repro is not None
        assert "curl" in repro.curl_command
        assert "ATTACKER" in repro.curl_command
        assert repro.raw_response.status == 200

    def test_redacted_curl(self):
        f = _confirmed_finding()
        repro = build_repro(f, redact=True)
        assert repro is not None
        assert "ATTACKER" not in repro.curl_command
        assert "REDACTED" in repro.curl_command


# ──────────────────────────────────────────────────────────────────────────────
# Redaction
# ──────────────────────────────────────────────────────────────────────────────


class TestRedaction:
    def test_redact_email(self):
        assert redact_text("contact alice@example.com") == "contact <email>"

    def test_redact_ssn(self):
        assert redact_text("ssn 111-22-3333") == "ssn <ssn>"

    def test_redact_bearer(self):
        assert "secret123" not in redact_text("Authorization: Bearer secret123")

    def test_redact_session_cookie(self):
        text = "Cookie: session=abc123secret"
        redacted = redact_text(text)
        assert "abc123secret" not in redacted

    def test_redact_response(self):
        resp = Response(status=200,
                        body=b'{"email":"alice@example.com","ssn":"111-22-3333"}',
                        headers={"Authorization": "Bearer xyz"})
        r = redact_response(resp)
        assert b"alice@example.com" not in r.body
        assert b"<email>" in r.body
        assert b"<ssn>" in r.body
        assert "xyz" not in r.headers.get("Authorization", "")


# ──────────────────────────────────────────────────────────────────────────────
# Dedup
# ──────────────────────────────────────────────────────────────────────────────


class TestDedup:
    def test_groups_by_endpoint_pattern(self):
        """Multiple findings on same endpoint → ONE deduped finding."""
        f1 = _confirmed_finding(attacker="user_A", identifier="2001")
        f2 = _confirmed_finding(attacker="user_A", identifier="2002")
        f3 = _confirmed_finding(attacker="admin", identifier="2001")
        deduped = dedup_findings([f1, f2, f3])
        assert len(deduped) == 1
        assert deduped[0].endpoint_key == "GET /api/orders/{id}"
        assert "user_A" in deduped[0].attackers
        assert "admin" in deduped[0].attackers

    def test_separate_endpoints_separate_findings(self):
        f1 = _confirmed_finding(pattern="/api/orders/{id}", identifier="2001")
        f2 = _confirmed_finding(pattern="/api/documents/{id}", identifier="uuid-123")
        deduped = dedup_findings([f1, f2])
        assert len(deduped) == 2

    def test_highest_severity_wins(self):
        f1 = _confirmed_finding(severity=Severity.LOW)
        f2 = _confirmed_finding(severity=Severity.CRITICAL)
        deduped = dedup_findings([f1, f2])
        assert deduped[0].severity == Severity.CRITICAL

    def test_max_examples_limit(self):
        findings = [_confirmed_finding(attacker=f"user_{i}", identifier=str(2000+i))
                    for i in range(10)]
        deduped = dedup_findings(findings, max_examples=3)
        assert len(deduped[0].examples) <= 3

    def test_union_of_leaked_fields(self):
        f1 = _confirmed_finding(leaked=["email", "name"])
        f2 = _confirmed_finding(leaked=["email", "address"])
        deduped = dedup_findings([f1, f2])
        all_leaked = set(deduped[0].leaked_fields)
        assert "email" in all_leaked
        assert "name" in all_leaked
        assert "address" in all_leaked

    def test_non_confirmed_not_deduped(self):
        """SUSPECTED / REVIEW findings are NOT deduped (returned as-is via Report)."""
        f1 = _confirmed_finding()
        f2 = _confirmed_finding()
        f2_verdict = Finding(
            resource=f2.resource, attacker=f2.attacker, victim=f2.victim,
            verdict=Verdict.SUSPECTED, severity=Severity.LOW,
            leaked_fields=[], rationale="sus", attempt=f2.attempt,
            endpoint_key=f2.endpoint_key,
        )
        deduped = dedup_findings([f1, f2_verdict])
        assert len(deduped) == 1  # only the CONFIRMED one is deduped


# ──────────────────────────────────────────────────────────────────────────────
# Report generation
# ──────────────────────────────────────────────────────────────────────────────


class TestReport:
    def test_json_report(self):
        f1 = _confirmed_finding()
        f2 = _confirmed_finding(attacker="admin", identifier="2002")
        report = Report(findings=[f1, f2], target="https://x.test",
                        scope=["x.test:/api"])
        j = json.loads(report.to_json())
        assert j["tool"] == "ADECT"
        assert j["summary"]["confirmed"] == 2
        assert j["summary"]["confirmed_deduped"] == 1
        assert len(j["confirmed_findings"]) == 1
        cf = j["confirmed_findings"][0]
        assert cf["endpoint"] == "GET /api/orders/{id}"
        assert cf["severity"] == "Critical"
        assert "curl" in cf and cf["curl"]

    def test_markdown_report(self):
        f1 = _confirmed_finding()
        report = Report(findings=[f1], target="https://x.test")
        md = report.to_markdown()
        assert "ADECT" in md
        assert "Confirmed Findings" in md
        assert "curl" in md
        assert "Critical" in md

    def test_html_report(self):
        f1 = _confirmed_finding()
        report = Report(findings=[f1], target="https://x.test")
        html = report.to_html()
        assert "<html" in html
        assert "<table>" in html
        assert "curl" in html

    def test_redacted_report(self):
        f1 = _confirmed_finding()
        report = Report(findings=[f1], redact=True)
        j = json.loads(report.to_json())
        # The curl command should be redacted
        for cf in j["confirmed_findings"]:
            if cf["curl"]:
                assert "ATTACKER" not in cf["curl"]

    def test_write_files(self, tmp_path: Path):
        f1 = _confirmed_finding()
        report = Report(findings=[f1], target="https://x.test")
        report.write_json(tmp_path / "r.json")
        report.write_markdown(tmp_path / "r.md")
        report.write_html(tmp_path / "r.html")
        assert (tmp_path / "r.json").exists()
        assert (tmp_path / "r.md").exists()
        assert (tmp_path / "r.html").exists()
