"""
Unit tests for oracle.py — the verdict engine (THE HEART).

Design §5: the oracle walks a strict decision tree. Each branch is tested
in isolation with hand-crafted response quintuples.

Branches (Design §5):
  1. resp_A ≈ baseline_denied    → SECURE
  2. resp_A ≈ baseline_notfound  → SECURE
  3a. success + B's distinctive   → CONFIRMED
  3b. success + matches A's own   → SECURE (reflection)
  3c. success + neither           → SUSPECTED
  4. unclassified                 → REVIEW
"""

from __future__ import annotations

import json
import pytest

from adect.models import (
    AttemptResult, AuthBundle, CrossFireAttempt, Endpoint, HTTPMethod,
    IdentifierType, OwnershipLabel, PrivilegeLevel, Request, Resource,
    Response, Severity, Verdict,
)
from adect.oracle import (
    Oracle, OracleInput, extract_distinctive_values, find_leaked_fields,
    severity_for_leaked_fields, judge_all,
)
from adect.graph import OwnershipGraph, ResourceKey


# ──────────────────────────────────────────────────────────────────────────────
# Fixtures
# ──────────────────────────────────────────────────────────────────────────────


def _endpoint(pattern="/api/orders/{id}"):
    return Endpoint(method=HTTPMethod.GET, pattern=pattern)


def _resource(identifier="2001", owner="user_B"):
    return Resource(
        endpoint=_endpoint(),
        identifier=identifier,
        id_type=IdentifierType.SEQUENTIAL_INT,
        owner=owner,
        label=OwnershipLabel.OWNED,
        accessed_by=(owner,),
    )


def _attempt(resource=None, attacker="user_A", victim="user_B"):
    resource = resource or _resource()
    req = Request(method=HTTPMethod.GET, url=f"https://x.test/api/orders/{resource.identifier}",
                  issued_by=attacker)
    return CrossFireAttempt(
        attacker=attacker, victim=victim, resource=resource, request=req,
    )


def _resp(status=200, body=None, headers=None):
    body_bytes = body.encode() if isinstance(body, str) else (body or b"")
    h = {"Content-Type": "application/json"}
    if headers:
        h.update(headers)
    return Response(status=status, body=body_bytes, headers=h)


def _result(attempt, response):
    return AttemptResult(attempt=attempt, response=response)


# ──────────────────────────────────────────────────────────────────────────────
# Distinctive-data extraction
# ──────────────────────────────────────────────────────────────────────────────


class TestExtractDistinctive:
    def test_extracts_pii(self):
        b_resp = _resp(body=json.dumps({
            "id": 2001, "email": "bob@example.com", "name": "Bob",
            "address": "34 Bob Ave", "status": "active",
        }))
        d = extract_distinctive_values(b_resp)
        assert "bob@example.com" in d.values()
        assert "Bob" in d.values()
        assert "34 Bob Ave" in d.values()
        # 'active' is a common enum value — should NOT be in distinctive set
        assert "active" not in d.values()

    def test_subtracts_a_self_values(self):
        """If a value also appears in A's own data, it's not distinctive."""
        b_resp = _resp(body=json.dumps({
            "id": 2001, "email": "bob@example.com",
            "name": "shared_name",  # also in A
        }))
        a_self = _resp(body=json.dumps({
            "id": 1001, "email": "alice@example.com",
            "name": "shared_name",
        }))
        d = extract_distinctive_values(b_resp, a_self)
        assert "bob@example.com" in d.values()
        # 'shared_name' is in both → not distinctive
        assert "shared_name" not in d.values()

    def test_strips_common_values(self):
        b_resp = _resp(body=json.dumps({
            "id": 2001, "status": "active", "role": "user",
        }))
        d = extract_distinctive_values(b_resp)
        # 'active' and 'user' are common values → not distinctive
        assert "active" not in d.values()
        assert "user" not in d.values()


class TestFindLeakedFields:
    def test_finds_leaked_email(self):
        b_distinctive = {"email": "bob@example.com", "name": "Bob"}
        a_resp = _resp(body=json.dumps({
            "id": 2001, "email": "bob@example.com",  # leaked!
            "name": "not_bob",
        }))
        leaked = find_leaked_fields(a_resp, b_distinctive)
        assert "email" in leaked

    def test_no_leak(self):
        b_distinctive = {"email": "bob@example.com"}
        a_resp = _resp(body=json.dumps({"email": "alice@example.com"}))
        leaked = find_leaked_fields(a_resp, b_distinctive)
        assert leaked == []


# ──────────────────────────────────────────────────────────────────────────────
# Severity
# ──────────────────────────────────────────────────────────────────────────────


class TestSeverity:
    def test_pii_is_critical(self):
        assert severity_for_leaked_fields(["ssn", "credit_card"]) == Severity.CRITICAL
        assert severity_for_leaked_fields(["address"]) == Severity.CRITICAL

    def test_financial_is_critical(self):
        assert severity_for_leaked_fields(["total"]) == Severity.CRITICAL

    def test_other_private_is_high(self):
        assert severity_for_leaked_fields(["email"]) == Severity.HIGH
        assert severity_for_leaked_fields(["name", "subject"]) == Severity.HIGH

    def test_empty_is_low(self):
        assert severity_for_leaked_fields([]) == Severity.LOW


# ──────────────────────────────────────────────────────────────────────────────
# Oracle decision tree — each branch
# ──────────────────────────────────────────────────────────────────────────────


class TestOracleDenied:
    def test_403_is_secure(self):
        """Step 1: resp_A denied → SECURE."""
        a = _attempt()
        resp = _resp(status=403, body='{"error":"forbidden"}')
        result = _result(a, resp)
        oracle = Oracle()
        f = oracle.judge(OracleInput(attempt=a, result=result))
        assert f.verdict == Verdict.SECURE

    def test_401_is_secure(self):
        a = _attempt()
        resp = _resp(status=401, body='{"error":"unauthorized"}')
        result = _result(a, resp)
        oracle = Oracle()
        f = oracle.judge(OracleInput(attempt=a, result=result))
        assert f.verdict == Verdict.SECURE

    def test_redirect_to_login_is_secure(self):
        a = _attempt()
        resp = _resp(status=302, body="", headers={"Location": "/login"})
        result = _result(a, resp)
        oracle = Oracle()
        f = oracle.judge(OracleInput(attempt=a, result=result))
        assert f.verdict == Verdict.SECURE


class TestOracleNotFound:
    def test_404_is_secure(self):
        """Step 2: resp_A 404 → SECURE (resource not exposed)."""
        a = _attempt()
        resp = _resp(status=404, body='{"error":"not found"}')
        result = _result(a, resp)
        oracle = Oracle()
        f = oracle.judge(OracleInput(attempt=a, result=result))
        assert f.verdict == Verdict.SECURE


class TestOracleConfirmed:
    def test_3a_leaked_data_confirms(self):
        """Step 3a: resp_A success + contains B's distinctive data → CONFIRMED."""
        a = _attempt()
        b_legit = _resp(body=json.dumps({
            "id": 2001, "owner": "user_B", "email": "bob@example.com",
            "name": "Bob Brown", "address": "34 Bob Ave",
        }))
        resp_a = _resp(body=json.dumps({
            "id": 2001, "owner": "user_B", "email": "bob@example.com",
            "name": "Bob Brown", "address": "34 Bob Ave",
        }))
        result = _result(a, resp_a)
        oracle = Oracle()
        f = oracle.judge(OracleInput(
            attempt=a, result=result, resp_b_legit=b_legit,
        ))
        assert f.verdict == Verdict.CONFIRMED
        assert f.severity == Severity.CRITICAL  # has address (PII)
        assert len(f.leaked_fields) > 0

    def test_3a_partial_leak_still_confirms(self):
        """Even one leaked distinctive field is enough to confirm."""
        a = _attempt()
        b_legit = _resp(body=json.dumps({
            "id": 2001, "email": "bob@example.com", "name": "Bob", "address": "34 Bob Ave",
        }))
        # A's response leaks ONLY the email
        resp_a = _resp(body=json.dumps({
            "id": 2001, "email": "bob@example.com", "name": "Not Bob",
        }))
        result = _result(a, resp_a)
        oracle = Oracle()
        f = oracle.judge(OracleInput(attempt=a, result=result, resp_b_legit=b_legit))
        assert f.verdict == Verdict.CONFIRMED
        assert "email" in f.leaked_fields


class TestOracleReflection:
    def test_3b_reflection_is_secure(self):
        """Step 3b: resp_A matches A's own data → SECURE (reflection)."""
        a = _attempt()
        b_legit = _resp(body=json.dumps({
            "id": 2001, "email": "bob@example.com", "name": "Bob",
        }))
        # A's own data (resp_a_self): alice's profile
        a_self = _resp(body=json.dumps({
            "id": 1001, "email": "alice@example.com", "name": "Alice",
        }))
        # A's response to /api/profile?id=B: returns A's own profile (reflection!)
        resp_a = _resp(body=json.dumps({
            "id": 1001, "email": "alice@example.com", "name": "Alice",
        }))
        result = _result(a, resp_a)
        oracle = Oracle()
        f = oracle.judge(OracleInput(
            attempt=a, result=result, resp_b_legit=b_legit, resp_a_self=a_self,
        ))
        assert f.verdict == Verdict.SECURE
        assert "reflection" in f.rationale.lower()


class TestOracleSuspected:
    def test_3c_success_no_match_is_suspected(self):
        """Step 3c: success but no distinctive match → SUSPECTED."""
        a = _attempt()
        b_legit = _resp(body=json.dumps({
            "id": 2001, "email": "bob@example.com", "name": "Bob",
        }))
        # A's response: success but generic / empty
        resp_a = _resp(body=json.dumps({"ok": True}))
        result = _result(a, resp_a)
        oracle = Oracle()
        f = oracle.judge(OracleInput(attempt=a, result=result, resp_b_legit=b_legit))
        assert f.verdict == Verdict.SUSPECTED


class TestOracleReview:
    def test_5xx_is_review(self):
        """Step 4: 5xx → REVIEW."""
        a = _attempt()
        resp = _resp(status=500, body='{"error":"server error"}')
        result = _result(a, resp)
        oracle = Oracle()
        f = oracle.judge(OracleInput(attempt=a, result=result))
        assert f.verdict == Verdict.REVIEW


class TestOracleDifferential403_404:
    """Design §5 step 2, §6: differential 403/404 leaks existence info.

    If the app returns 403 for existing-but-not-yours and 404 for nonexistent,
    and A receives 404 for a resource we KNOW exists (B's traffic), that's a
    LOW-severity enumeration finding.
    """

    def test_404_with_403_baseline_is_info(self):
        """A gets 404 for B's existing resource, with 403 baseline → INFO."""
        a = _attempt()
        # baseline_denied: a 403 response (from another endpoint where A is properly blocked)
        baseline_denied = _resp(status=403, body='{"error":"forbidden"}')
        # A's response: 404 (app says "doesn't exist" but it does)
        resp_a = _resp(status=404, body='{"error":"not found"}')
        result = _result(a, resp_a)
        oracle = Oracle()
        f = oracle.judge(OracleInput(
            attempt=a, result=result, baseline_denied=baseline_denied,
        ))
        assert f.verdict == Verdict.INFO
        assert f.severity == Severity.LOW
        assert "existence" in f.rationale.lower() or "enumerat" in f.rationale.lower()

    def test_404_without_403_baseline_is_secure(self):
        """Without a 403 baseline, 404 is just 'not exposed' → SECURE."""
        a = _attempt()
        resp_a = _resp(status=404, body='{"error":"not found"}')
        result = _result(a, resp_a)
        oracle = Oracle()
        f = oracle.judge(OracleInput(attempt=a, result=result))
        assert f.verdict == Verdict.SECURE


# ──────────────────────────────────────────────────────────────────────────────
# List-endpoint IDOR (graph-powered)
# ──────────────────────────────────────────────────────────────────────────────


class TestOracleListEndpoint:
    def test_list_endpoint_with_b_owned_ids_confirms(self):
        """If A's list response contains B-owned IDs, that's CONFIRMED IDOR."""
        # Build a graph where 2001 is owned by B
        g = OwnershipGraph()
        from adect.models import Resource
        res_b = Resource(
            endpoint=_endpoint(), identifier="2001",
            id_type=IdentifierType.SEQUENTIAL_INT,
            owner="user_B", label=OwnershipLabel.OWNED,
        )
        g.add(ResourceKey(method=HTTPMethod.GET, pattern="/api/orders/{id}", identifier="2001"), res_b)
        # Attempt: A asks for /api/messages (list)
        ep_list = Endpoint(method=HTTPMethod.GET, pattern="/api/messages")
        resource_list = Resource(
            endpoint=ep_list, identifier="messages", id_type=IdentifierType.UNKNOWN,
            owner="user_B", label=OwnershipLabel.OWNED,
        )
        a = CrossFireAttempt(
            attacker="user_A", victim="user_B",
            resource=resource_list,
            request=Request(method=HTTPMethod.GET, url="https://x.test/api/messages",
                            issued_by="user_A"),
        )
        # A's response contains B's ID 2001
        resp_a = _resp(body=json.dumps({
            "messages": [
                {"id": 1001, "owner": "user_A"},
                {"id": 2001, "owner": "user_B"},  # B's ID leaked!
            ]
        }))
        result = _result(a, resp_a)
        oracle = Oracle(graph=g)
        f = oracle.judge(OracleInput(attempt=a, result=result))
        assert f.verdict == Verdict.CONFIRMED
        assert f.severity == Severity.HIGH


# ──────────────────────────────────────────────────────────────────────────────
# Batch
# ──────────────────────────────────────────────────────────────────────────────


class TestJudgeAll:
    def test_judge_multiple(self):
        a1 = _attempt()
        a2 = _attempt()
        r1 = _result(a1, _resp(status=403))
        r2 = _result(a2, _resp(status=200, body=json.dumps({"id": 2001, "email": "bob@example.com"})))
        oracle = Oracle()
        findings = judge_all(oracle, [r1, r2])
        assert len(findings) == 2
        assert findings[0].verdict == Verdict.SECURE
        assert findings[1].verdict == Verdict.SUSPECTED  # no b_legit → suspected
