"""
Self-test for the v2 benchmark app — verifies each new endpoint behaves as
GROUND_TRUTH claims. Tests vertical IDOR, cross-tenant, and role-context paths.
"""

from __future__ import annotations

import json
import pytest

from benchmark.app_v2 import app, IDENTITIES, auth_bundle_for, csrf_for, GROUND_TRUTH


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def _h(label):
    cookies, headers = auth_bundle_for(label)
    h = dict(headers)
    if cookies:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if label != "anon":
        h["X-CSRF-Token"] = csrf_for(label)
    return h


# ──────────────────────────────────────────────────────────────────────────────
# Vertical IDOR — /admin/*, /staff/*, /admin/super/*
# ──────────────────────────────────────────────────────────────────────────────


class TestVerticalIDOR:
    def test_user_reads_admin_account_idor(self, client):
        """user_A reads /admin/accounts/2002 (Bob's account) → 200 + SSN."""
        r = client.get("/admin/accounts/2002", headers=_h("user_A"))
        assert r.status_code == 200
        body = r.get_json()
        assert body["owner"] == "user_B"
        assert "ssn" in body
        assert "credit_card" in body

    def test_user_reads_staff_ticket_idor(self, client):
        """user_A reads /staff/tickets/5002 (Bob's ticket) → 200 + PII."""
        r = client.get("/staff/tickets/5002", headers=_h("user_A"))
        assert r.status_code == 200
        body = r.get_json()
        assert body["owner"] == "user_B"
        assert "bob@example.com" in body["notes"]

    def test_user_reads_super_admin_config(self, client):
        """user_A reads /admin/super/config/db → 200 + DATABASE_URL secret."""
        r = client.get("/admin/super/config/db", headers=_h("user_A"))
        assert r.status_code == 200
        body = r.get_json()
        assert "s3cr3t" in body["value"]

    def test_admin_reads_super_admin_config(self, client):
        """admin (not super_admin) reads /admin/super/config/aws → 200 (vulnerable)."""
        r = client.get("/admin/super/config/aws", headers=_h("admin"))
        # VULNERABLE: admin can read super_admin config
        assert r.status_code == 200
        assert "AWS_SECRET" in r.get_json()["key"] or "wJalr" in r.get_json()["value"]

    def test_user_lists_staff_tickets(self, client):
        """user_A lists /staff/tickets → 200 + all tickets."""
        r = client.get("/staff/tickets", headers=_h("user_A"))
        assert r.status_code == 200
        tickets = r.get_json()["tickets"]
        owners = {t["owner"] for t in tickets}
        assert "user_B" in owners  # user_A sees Bob's tickets

    def test_user_lists_admin_accounts(self, client):
        """user_A lists /admin/accounts → 200 + all accounts."""
        r = client.get("/admin/accounts", headers=_h("user_A"))
        assert r.status_code == 200
        accts = r.get_json()["accounts"]
        assert len(accts) >= 3


class TestVerticalIDORSecure:
    def test_user_blocked_from_secure_admin_account(self, client):
        """user_A gets 403 on /admin/secure/accounts/2002."""
        r = client.get("/admin/secure/accounts/2002", headers=_h("user_A"))
        assert r.status_code == 403

    def test_user_blocked_from_secure_staff_ticket(self, client):
        """user_A gets 403 on /staff/secure/tickets/5002."""
        r = client.get("/staff/secure/tickets/5002", headers=_h("user_A"))
        assert r.status_code == 403

    def test_admin_blocked_from_super_admin_secure(self, client):
        """admin (not super_admin) gets 403 on /admin/super/secure/config/db."""
        r = client.get("/admin/super/secure/config/db", headers=_h("admin"))
        assert r.status_code == 403

    def test_super_admin_can_read_super_secure(self, client):
        """super_admin can read /admin/super/secure/config/db."""
        r = client.get("/admin/super/secure/config/db", headers=_h("super_admin"))
        assert r.status_code == 200


# ──────────────────────────────────────────────────────────────────────────────
# Cross-tenant IDOR
# ──────────────────────────────────────────────────────────────────────────────


class TestCrossTenantIDOR:
    def test_user_A_reads_tenant_B_project(self, client):
        """user_A (tenant_A) reads tenant_B's project p-bbb-1 → 200 + Charlie's secret."""
        r = client.get("/orgs/tenant_B/projects/p-bbb-1", headers=_h("user_A"))
        assert r.status_code == 200
        body = r.get_json()
        assert body["owner"] == "user_C"
        assert body["tenant"] == "tenant_B"
        assert "tenant_b_charlie_secret" in body["secret_key"]

    def test_user_C_reads_tenant_A_project(self, client):
        """user_C (tenant_B) reads tenant_A's project p-aaa-1 → 200 + Alice's secret."""
        r = client.get("/orgs/tenant_A/projects/p-aaa-1", headers=_h("user_C"))
        assert r.status_code == 200
        body = r.get_json()
        assert body["owner"] == "user_A"
        assert body["tenant"] == "tenant_A"

    def test_user_A_reads_tenant_B_credential(self, client):
        """user_A (tenant_A) reads tenant_B's API credential → 200 + key."""
        r = client.get("/orgs/tenant_B/credentials/cred-bb-1", headers=_h("user_A"))
        assert r.status_code == 200
        body = r.get_json()
        assert "AKIA-BBBB" in body["key"]

    def test_user_A_lists_tenant_B_projects(self, client):
        """user_A lists tenant_B's projects → 200 + Charlie's project."""
        r = client.get("/orgs/tenant_B/projects", headers=_h("user_A"))
        assert r.status_code == 200
        projects = r.get_json()["projects"]
        owners = {p["owner"] for p in projects}
        assert "user_C" in owners


# ──────────────────────────────────────────────────────────────────────────────
# Role-context IDOR
# ──────────────────────────────────────────────────────────────────────────────


class TestRoleContextIDOR:
    def test_viewer_reads_editor_project_secrets(self, client):
        """user_B (VIEWER in tenant_A) reads user_A's (EDITOR) project secrets → 200."""
        r = client.get("/orgs/tenant_A/projects/p-aaa-1/secrets", headers=_h("user_B"))
        assert r.status_code == 200
        body = r.get_json()
        assert body["owner"] == "user_A"
        assert "tenant_a_alice_secret" in body["secret_key"]

    def test_editor_can_read_own_project_secrets(self, client):
        """user_A (EDITOR in tenant_A) reads own project's secrets → 200."""
        r = client.get("/orgs/tenant_A/projects/p-aaa-1/secrets", headers=_h("user_A"))
        assert r.status_code == 200
        assert r.get_json()["owner"] == "user_A"


# ──────────────────────────────────────────────────────────────────────────────
# Original v1 endpoints still work
# ──────────────────────────────────────────────────────────────────────────────


class TestV1Baseline:
    def test_idor_orders_still_works(self, client):
        """A reads B's order → 200."""
        r = client.get("/api/orders/2001", headers=_h("user_A"))
        assert r.status_code == 200
        assert r.get_json()["owner"] == "user_B"

    def test_unauth_orders_still_works(self, client):
        r = client.get("/api/orders/2001")
        assert r.status_code == 200

    def test_reflection_profile(self, client):
        """GET /api/profile?id=B returns A's own."""
        r = client.get("/api/profile?id=2002", headers=_h("user_A"))
        assert r.status_code == 200
        assert r.get_json()["email"] == "alice@example.com"


# ──────────────────────────────────────────────────────────────────────────────
# Liveness
# ──────────────────────────────────────────────────────────────────────────────


class TestLiveness:
    def test_user_A_alive(self, client):
        r = client.get("/api/me", headers=_h("user_A"))
        assert r.status_code == 200
        assert r.get_json()["label"] == "user_A"

    def test_super_admin_alive(self, client):
        r = client.get("/api/me", headers=_h("super_admin"))
        assert r.status_code == 200
        assert r.get_json()["label"] == "super_admin"

    def test_anon_blocked(self, client):
        r = client.get("/api/me")
        assert r.status_code == 401
