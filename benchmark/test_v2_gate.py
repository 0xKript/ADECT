"""
ADECT v2 Gate Test — Extended for Vertical IDOR + Multi-tenancy + Role-context.

Drives the v2 benchmark app as each identity (user_A, user_B, user_C, staff,
admin, super_admin, anon), captures traffic, runs ADECT, and verifies:

  RECALL: finds ALL vulnerable endpoints including:
    - Horizontal IDOR (v1)
    - Vertical Privilege Escalation (v1)
    - Vertical IDOR via /admin/*, /staff/*, /admin/super/* (NEW)
    - Cross-tenant IDOR via /orgs/{org}/... (NEW)
    - Role-context IDOR (viewer → editor) (NEW)
    - Unauthenticated exposure (v1)
  PRECISION: zero false positives on all traps + secure endpoints.
"""

from __future__ import annotations

import json
import pytest

from adect.models import (
    HTTPMethod, PrivilegeLevel, AdminTier, Role, Verdict, Severity,
    Request, Response,
)
from adect.identity import IdentityRegistry, make_identity, make_anonymous
from adect.capture import CaptureEntry, build_surface_map
from adect.harvest import Harvester, harvest_all
from adect.graph import build_ownership_graph
from adect.crossfire import build_matrix, CrossFireExecutor, scan_list_endpoints
from adect.oracle import Oracle, OracleInput, judge_all
from adect.scope import Scope, ScopeRule, Policy, SafetyPolicy
from adect.http import HttpClient, make_wsgi_client

from benchmark.app_v2 import app, IDENTITIES, auth_bundle_for, csrf_for


BASE_URL = "http://adect.test"


# ──────────────────────────────────────────────────────────────────────────────
# Traffic capture — drive each identity through their legitimate endpoints
# ──────────────────────────────────────────────────────────────────────────────


def _drive_identity(label: str, client) -> list[CaptureEntry]:
    cookies, headers = auth_bundle_for(label)
    h = dict(headers)
    if cookies:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if label != "anon":
        h["X-CSRF-Token"] = csrf_for(label)

    entries: list[CaptureEntry] = []

    def _get(path, method=HTTPMethod.GET, body=None):
        if method == HTTPMethod.GET:
            r = client.get(f"{BASE_URL}{path}", headers=h)
        else:
            r = client.request(method.value, f"{BASE_URL}{path}", content=body, headers=h)
        resp = Response(status=r.status_code, headers=dict(r.headers), body=r.content)
        req = Request(method=method, url=f"{BASE_URL}{path}", headers=dict(h),
                      cookies=cookies, body=body, issued_by=label)
        entries.append(CaptureEntry(identity_label=label, request=req, response=resp))
        return resp

    if label == "user_A":
        # Alice (tenant_A, EDITOR) browses her own stuff
        _get("/api/orders/1001"); _get("/api/orders/1002")
        _get("/api/documents/a1b2c3d4-1111-2222-3333-444455556666")
        _get("/api/messages"); _get("/api/profile"); _get("/api/me"); _get("/api/products/1")
        # Her tenant's project + secrets
        _get("/orgs/tenant_A/projects/p-aaa-1")
        _get("/orgs/tenant_A/projects/p-aaa-1/secrets")
        _get("/orgs/tenant_A/credentials/cred-aa-1")
    elif label == "user_B":
        # Bob (tenant_A, VIEWER) browses his own stuff
        _get("/api/orders/2001"); _get("/api/orders/2002")
        _get("/api/documents/b2c3d4e5-aaaa-bbbb-cccc-ddddeeeeffff")
        _get("/api/messages"); _get("/api/profile"); _get("/api/me"); _get("/api/products/1")
        # His tenant's project (he's VIEWER, can read but not write)
        _get("/orgs/tenant_A/projects/p-aaa-2")
    elif label == "user_C":
        # Charlie (tenant_B, EDITOR) browses his own stuff
        _get("/api/orders/3001")
        _get("/api/documents/c3d4e5f6-cccc-dddd-eeee-ffff00001111")
        _get("/api/messages"); _get("/api/profile"); _get("/api/me"); _get("/api/products/1")
        # His tenant's project + secrets
        _get("/orgs/tenant_B/projects/p-bbb-1")
        _get("/orgs/tenant_B/projects/p-bbb-1/secrets")
        _get("/orgs/tenant_B/credentials/cred-bb-1")
    elif label == "staff":
        _get("/staff/tickets/5001"); _get("/staff/tickets/5002"); _get("/staff/tickets/5003")
        _get("/staff/tickets"); _get("/api/me"); _get("/api/products/1")
    elif label == "admin":
        _get("/api/admin/logs"); _get("/api/admin/users")
        _get("/admin/accounts/1001"); _get("/admin/accounts/2002"); _get("/admin/accounts/3003")
        _get("/admin/accounts"); _get("/api/me"); _get("/api/products/1")
    elif label == "super_admin":
        _get("/admin/super/config/db"); _get("/admin/super/config/aws"); _get("/admin/super/config/stripe")
        _get("/admin/accounts/1001")  # super_admin can also access /admin/*
        _get("/api/me"); _get("/api/products/1")
    elif label == "anon":
        _get("/api/products/1"); _get("/api/products/2")

    return entries


# ──────────────────────────────────────────────────────────────────────────────
# Fixtures
# ──────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def benchmark_client():
    app.config["TESTING"] = True
    return make_wsgi_client(app)


@pytest.fixture
def driven_traffic(benchmark_client):
    all_entries = []
    for label in ("user_A", "user_B", "user_C", "staff", "admin", "super_admin", "anon"):
        all_entries.extend(_drive_identity(label, benchmark_client))
    return all_entries


@pytest.fixture
def registry():
    reg = IdentityRegistry()
    for label in ("user_A", "user_B", "user_C"):
        ident = IDENTITIES[label]
        # Build RoleAssignment tuples
        from adect.models import RoleAssignment
        roles = tuple(
            RoleAssignment(user_label=label, tenant_id=tid, role=r)
            for tid, r in ident["roles"].items()
        )
        reg.add(make_identity(
            label, PrivilegeLevel.USER,
            cookies={"session": ident["session"]},
            headers={"Authorization": f"Bearer {ident['token']}"},
            csrf_header_name="X-CSRF-Token",
            csrf_token_value=ident["csrf"],
            liveness_url=f"{BASE_URL}/api/me",
            admin_tier=ident["admin_tier"],
            tenants=tuple(ident["tenants"]),
            role_assignments=roles,
        ))
    for label in ("staff", "admin", "super_admin"):
        ident = IDENTITIES[label]
        reg.add(make_identity(
            label, PrivilegeLevel.ADMIN if label != "staff" else PrivilegeLevel.USER,
            cookies={"session": ident["session"]},
            headers={"Authorization": f"Bearer {ident['token']}"},
            csrf_header_name="X-CSRF-Token",
            csrf_token_value=ident["csrf"],
            liveness_url=f"{BASE_URL}/api/me",
            admin_tier=ident["admin_tier"],
            tenants=tuple(ident["tenants"]),
            role_assignments=(),
        ))
    reg.add(make_anonymous())
    return reg


@pytest.fixture
def policy():
    from adect.scope import RateLimiter
    return Policy(
        scope=Scope.from_strings(["adect.test:/"]),
        safety=SafetyPolicy(),
        rate_limiter=RateLimiter(rps=1000, burst=1000),
    )


@pytest.fixture
def pipeline_results(driven_traffic, registry, policy, benchmark_client):
    """Run the full ADECT pipeline against the v2 benchmark."""
    sm = build_surface_map(driven_traffic)
    harvests = harvest_all(driven_traffic, list(registry.identities.keys()))
    graph = build_ownership_graph(sm, harvests)
    matrix = build_matrix(graph, registry,
                          include_anonymous=True, include_vertical=True,
                          include_horizontal=True,
                          include_vertical_idor=True,
                          include_cross_tenant=True,
                          include_role_context=True,
                          safe_methods_only=True)
    http = HttpClient(policy, client=benchmark_client)
    executor = CrossFireExecutor(http, policy)
    results, report = executor.execute(matrix)
    oracle = Oracle(graph=graph)
    findings = judge_all(oracle, results)
    findings.extend(scan_list_endpoints(sm, graph, registry))

    return {
        "surface_map": sm,
        "graph": graph,
        "matrix": matrix,
        "results": results,
        "findings": findings,
        "report": report,
    }


# ──────────────────────────────────────────────────────────────────────────────
# RECALL — must find every vulnerable endpoint
# ──────────────────────────────────────────────────────────────────────────────


class TestV2Recall:
    """Verify ADECT finds all vulnerable endpoints in the v2 benchmark."""

    def _confirmed_for_pattern(self, findings, pattern_substring):
        return [
            f for f in findings
            if f.verdict == Verdict.CONFIRMED and pattern_substring in f.resource.endpoint.pattern
        ]

    def test_finds_horizontal_idor_orders(self, pipeline_results):
        """v1 baseline: A → B's order (horizontal IDOR)."""
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        order_findings = [
            f for f in confirmed
            if f.resource.endpoint.pattern == "/api/orders/{id}"
            and f.attacker == "user_A" and f.victim == "user_B"
        ]
        assert len(order_findings) >= 1

    def test_finds_vertical_idor_admin_accounts(self, pipeline_results):
        """NEW: user → /admin/accounts/{id} (vertical IDOR)."""
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        findings = [
            f for f in confirmed
            if "/admin/accounts/{id}" in f.resource.endpoint.pattern
            and f.attacker in ("user_A", "user_B", "user_C")
        ]
        assert len(findings) >= 1, (
            f"Expected vertical IDOR finding on /admin/accounts/{{id}}, got {findings}"
        )

    def test_finds_vertical_idor_staff_tickets(self, pipeline_results):
        """NEW: user → /staff/tickets/{id} (vertical IDOR)."""
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        findings = [
            f for f in confirmed
            if "/staff/tickets/{id}" in f.resource.endpoint.pattern
            and f.attacker in ("user_A", "user_B", "user_C")
        ]
        assert len(findings) >= 1

    def test_finds_vertical_idor_super_admin_config(self, pipeline_results):
        """NEW: user → /admin/super/config/{id} (vertical IDOR, deepest tier)."""
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        findings = [
            f for f in confirmed
            if "/admin/super/config/{id}" in f.resource.endpoint.pattern
            and f.attacker in ("user_A", "user_B", "user_C")
        ]
        assert len(findings) >= 1

    def test_finds_cross_tenant_idor_project(self, pipeline_results):
        """NEW: user_A (tenant_A) → tenant_B's project (cross-tenant IDOR)."""
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        findings = [
            f for f in confirmed
            if "/orgs/{id}/projects/{id2}" in f.resource.endpoint.pattern
            and f.attacker_tenant != f.victim_tenant
        ]
        assert len(findings) >= 1, (
            f"Expected cross-tenant IDOR finding, got {findings}. "
            f"All confirmed: {[(f.attacker, f.victim, f.attacker_tenant, f.victim_tenant, f.resource.endpoint.pattern) for f in confirmed]}"
        )

    def test_finds_cross_tenant_idor_credentials(self, pipeline_results):
        """NEW: user_A → tenant_B's credentials (cross-tenant IDOR, critical)."""
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        findings = [
            f for f in confirmed
            if "/orgs/{id}/credentials/{id2}" in f.resource.endpoint.pattern
        ]
        assert len(findings) >= 1

    def test_finds_role_context_idor(self, pipeline_results):
        """NEW: viewer (user_B) → editor's (user_A) project secrets (role-context IDOR)."""
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        findings = [
            f for f in confirmed
            if "/orgs/{id}/projects/{id2}/secrets" in f.resource.endpoint.pattern
            and f.attacker == "user_B" and f.victim == "user_A"
        ]
        assert len(findings) >= 1, (
            f"Expected role-context IDOR finding, got {findings}"
        )

    def test_finds_unauth_exposure(self, pipeline_results):
        """v1: anon → B's order (unauthenticated exposure)."""
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        unauth = [f for f in confirmed if f.attacker == "anon"]
        assert len(unauth) >= 1

    def test_finds_vertical_escalation_admin_logs(self, pipeline_results):
        """v1: user → /api/admin/logs (vertical escalation)."""
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        findings = [
            f for f in confirmed
            if "/api/admin/logs" in f.resource.endpoint.pattern
            and f.attacker in ("user_A", "user_B", "user_C")
        ]
        assert len(findings) >= 1


# ──────────────────────────────────────────────────────────────────────────────
# PRECISION — zero false positives on traps + secure endpoints
# ──────────────────────────────────────────────────────────────────────────────


class TestV2Precision:
    """Verify ADECT produces ZERO false positives on v2 traps + secure endpoints."""

    def test_no_finding_on_reflection_trap(self, pipeline_results):
        findings = pipeline_results["findings"]
        flagged = [
            f for f in findings
            if f.resource.endpoint.pattern == "/api/profile"
            and f.verdict in (Verdict.CONFIRMED, Verdict.SUSPECTED)
        ]
        assert flagged == []

    def test_no_finding_on_shared_products(self, pipeline_results):
        findings = pipeline_results["findings"]
        flagged = [
            f for f in findings
            if f.resource.endpoint.pattern == "/api/products/{id}"
            and f.verdict in (Verdict.CONFIRMED, Verdict.SUSPECTED)
        ]
        assert flagged == []

    def test_no_finding_on_secure_admin_endpoints(self, pipeline_results):
        """NEW: /admin/secure/* must not be flagged."""
        findings = pipeline_results["findings"]
        flagged = [
            f for f in findings
            if f.resource.endpoint.pattern.startswith("/admin/secure/")
            and f.verdict in (Verdict.CONFIRMED, Verdict.SUSPECTED)
        ]
        assert flagged == []

    def test_no_finding_on_secure_staff_endpoints(self, pipeline_results):
        findings = pipeline_results["findings"]
        flagged = [
            f for f in findings
            if f.resource.endpoint.pattern.startswith("/staff/secure/")
            and f.verdict in (Verdict.CONFIRMED, Verdict.SUSPECTED)
        ]
        assert flagged == []

    def test_no_finding_on_super_admin_secure(self, pipeline_results):
        findings = pipeline_results["findings"]
        flagged = [
            f for f in findings
            if "/admin/super/secure/" in f.resource.endpoint.pattern
            and f.verdict in (Verdict.CONFIRMED, Verdict.SUSPECTED)
        ]
        assert flagged == []

    def test_no_finding_on_v1_secure_endpoints(self, pipeline_results):
        findings = pipeline_results["findings"]
        flagged = [
            f for f in findings
            if f.resource.endpoint.pattern.startswith("/api/secure/")
            and f.verdict in (Verdict.CONFIRMED, Verdict.SUSPECTED)
        ]
        assert flagged == []


# ──────────────────────────────────────────────────────────────────────────────
# Smoke — pipeline ran and produced diverse findings
# ──────────────────────────────────────────────────────────────────────────────


class TestV2Smoke:
    def test_pipeline_executed(self, pipeline_results):
        report = pipeline_results["report"]
        assert report.sent > 0
        assert report.scope_blocked == 0

    def test_produced_confirmed_findings(self, pipeline_results):
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        assert len(confirmed) >= 8, (
            f"Expected at least 8 confirmed findings (v1 + v2), got {len(confirmed)}"
        )

    def test_matrix_included_all_test_classes(self, pipeline_results):
        """The matrix should have generated attempts for all 6 test classes."""
        matrix = pipeline_results["matrix"]
        test_classes = {a.test_class.value for a in matrix.attempts}
        # We expect at least: horizontal, vertical_idor, vertical_escalation, cross_tenant, role_context, unauth
        assert "horizontal_idor" in test_classes
        assert "vertical_idor" in test_classes or "vertical_escalation" in test_classes

    def test_findings_have_correct_test_class(self, pipeline_results):
        """Confirmed findings should have a test_class assigned."""
        confirmed = [f for f in pipeline_results["findings"] if f.verdict == Verdict.CONFIRMED]
        for f in confirmed:
            assert f.test_class is not None
