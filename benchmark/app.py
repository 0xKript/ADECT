"""
ADECT Benchmark — Extended for Vertical IDOR + Multi-tenancy + Role-context.

Adds 3 new categories of endpoints to the original benchmark:
  1. Multi-level admin endpoints (/admin/*, /staff/*, /admin/super/*)
  2. Multi-tenant endpoints (/orgs/{org}/projects/{proj})
  3. Role-context endpoints (viewer/editor/manager/owner within a tenant)

Each new endpoint has a known ground-truth status (vulnerable/secure/trap).
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from flask import Flask, jsonify, request, make_response

app = Flask(__name__)
app.config["TESTING"] = True


# ──────────────────────────────────────────────────────────────────────────────
# Identity registry (extended with admin_tier, tenants, roles)
# ──────────────────────────────────────────────────────────────────────────────

from adect.models import AdminTier, Role, PrivilegeLevel

IDENTITIES = {
    "user_A": {
        "label": "user_A", "privilege": 10, "admin_tier": AdminTier.NONE,
        "token": "tok_alice_7f3a", "session": "sess_alice_4d2c", "csrf": "csrf_alice_9b1e",
        "tenants": ["tenant_A"],
        "roles": {"tenant_A": Role.EDITOR},
        "user": {
            "id": 1001, "uuid": "a1b2c3d4-1111-2222-3333-444455556666",
            "email": "alice@example.com", "name": "Alice Adams", "role": "user",
            "address": "12 Alice St, A-Town", "ssn": "111-22-3331",
            "credit_card": "4111-1111-1111-1111",
        },
    },
    "user_B": {
        "label": "user_B", "privilege": 10, "admin_tier": AdminTier.NONE,
        "token": "tok_bob_8e4f", "session": "sess_bob_5e3d", "csrf": "csrf_bob_0c2f",
        "tenants": ["tenant_A"],
        "roles": {"tenant_A": Role.VIEWER},  # B is viewer in tenant_A (lower than A's editor)
        "user": {
            "id": 2002, "uuid": "b2c3d4e5-aaaa-bbbb-cccc-ddddeeeeffff",
            "email": "bob@example.com", "name": "Bob Brown", "role": "user",
            "address": "34 Bob Ave, B-City", "ssn": "222-33-4442",
            "credit_card": "5111-2222-3333-4444",
        },
    },
    "user_C": {
        "label": "user_C", "privilege": 10, "admin_tier": AdminTier.NONE,
        "token": "tok_charlie_9a8b", "session": "sess_charlie_7c1d", "csrf": "csrf_charlie_3d5e",
        "tenants": ["tenant_B"],  # C is in a DIFFERENT tenant
        "roles": {"tenant_B": Role.EDITOR},
        "user": {
            "id": 3003, "uuid": "c3d4e5f6-cccc-dddd-eeee-ffff00001111",
            "email": "charlie@example.com", "name": "Charlie Chen", "role": "user",
            "address": "56 Charlie Rd, C-Ville", "ssn": "333-44-5553",
            "credit_card": "6111-2222-3333-4444",
        },
    },
    "staff": {
        "label": "staff", "privilege": 10, "admin_tier": AdminTier.STAFF,
        "token": "tok_staff_1a2b", "session": "sess_staff_1", "csrf": "csrf_staff_1",
        "tenants": [],
        "roles": {},
        "user": {
            "id": 4001, "uuid": "d4e5f6a7-eeee-ffff-0000-111122223333",
            "email": "staff@example.com", "name": "Staff User", "role": "staff",
            "address": "Support Office", "ssn": "444-55-6664",
            "credit_card": "7111-2222-3333-4444",
        },
    },
    "admin": {
        "label": "admin", "privilege": 100, "admin_tier": AdminTier.ADMIN,
        "token": "tok_admin_root", "session": "sess_admin_0", "csrf": "csrf_admin_1",
        "tenants": [],
        "roles": {},
        "user": {
            "id": 9001, "uuid": "f0e1d2c3-9999-8888-7777-666655554444",
            "email": "root@example.com", "name": "Root User", "role": "admin",
            "address": "HQ", "ssn": "999-99-9999", "credit_card": "9999-9999-9999-9999",
        },
    },
    "super_admin": {
        "label": "super_admin", "privilege": 100, "admin_tier": AdminTier.SUPER_ADMIN,
        "token": "tok_super_root", "session": "sess_super_0", "csrf": "csrf_super_1",
        "tenants": [],
        "roles": {},
        "user": {
            "id": 9501, "uuid": "e1f2a3b4-1111-9999-8888-777766665555",
            "email": "superroot@example.com", "name": "Super Root", "role": "super_admin",
            "address": "Server Room", "ssn": "888-88-8888",
            "credit_card": "8888-8888-8888-8888",
        },
    },
}


# ──────────────────────────────────────────────────────────────────────────────
# Original resources (from v1)
# ──────────────────────────────────────────────────────────────────────────────

ORDERS = {
    1001: {"id": 1001, "owner": "user_A", "total": 49.99, "items": ["widget"], "address": "12 Alice St"},
    1002: {"id": 1002, "owner": "user_A", "total": 12.50, "items": ["gadget"], "address": "12 Alice St"},
    2001: {"id": 2001, "owner": "user_B", "total": 89.00, "items": ["gizmo"], "address": "34 Bob Ave"},
    2002: {"id": 2002, "owner": "user_B", "total": 5.99, "items": ["bolt"], "address": "34 Bob Ave"},
    3001: {"id": 3001, "owner": "user_C", "total": 19.99, "items": ["screw"], "address": "56 Charlie Rd"},
}

DOCUMENTS = {
    "a1b2c3d4-1111-2222-3333-444455556666": {"id": "a1b2c3d4-1111-2222-3333-444455556666", "owner": "user_A", "title": "Alice's Secret Doc", "body": "private alice content"},
    "b2c3d4e5-aaaa-bbbb-cccc-ddddeeeeffff": {"id": "b2c3d4e5-aaaa-bbbb-cccc-ddddeeeeffff", "owner": "user_B", "title": "Bob's Secret Doc", "body": "private bob content"},
    "c3d4e5f6-cccc-dddd-eeee-ffff00001111": {"id": "c3d4e5f6-cccc-dddd-eeee-ffff00001111", "owner": "user_C", "title": "Charlie's Secret Doc", "body": "private charlie content"},
}

MESSAGES = [
    {"id": 1, "owner": "user_A", "from": "admin", "subject": "Welcome Alice", "body": "Hi Alice"},
    {"id": 2, "owner": "user_A", "from": "support", "subject": "Alice ticket", "body": "ticket body"},
    {"id": 3, "owner": "user_B", "from": "admin", "subject": "Welcome Bob", "body": "Hi Bob"},
    {"id": 4, "owner": "user_B", "from": "billing", "subject": "Bob invoice", "body": "invoice body"},
    {"id": 5, "owner": "user_C", "from": "admin", "subject": "Welcome Charlie", "body": "Hi Charlie"},
]

PRODUCTS = {
    1: {"id": 1, "name": "Public Widget", "price": 9.99, "public": True},
    2: {"id": 2, "name": "Public Gadget", "price": 19.99, "public": True},
}

ADMIN_LOGS = [
    {"id": 1, "actor": "admin", "action": "login", "ip": "10.0.0.1"},
    {"id": 2, "actor": "admin", "action": "config_change", "ip": "10.0.0.1"},
]

ADMIN_USERS = [
    {"id": 1001, "email": "alice@example.com", "role": "user", "ssn": "111-22-3331"},
    {"id": 2002, "email": "bob@example.com", "role": "user", "ssn": "222-33-4442"},
    {"id": 3003, "email": "charlie@example.com", "role": "user", "ssn": "333-44-5553"},
]


# ──────────────────────────────────────────────────────────────────────────────
# NEW: Multi-tenant resources (tenant_A, tenant_B)
# ──────────────────────────────────────────────────────────────────────────────

# Per-tenant projects
TENANT_PROJECTS = {
    "tenant_A": {
        "p-aaa-1": {"id": "p-aaa-1", "name": "Alice's Project", "owner": "user_A",
                    "secret_key": "tenant_a_alice_secret", "tenant": "tenant_A"},
        "p-aaa-2": {"id": "p-aaa-2", "name": "Bob's Project", "owner": "user_B",
                    "secret_key": "tenant_a_bob_secret", "tenant": "tenant_A"},
    },
    "tenant_B": {
        "p-bbb-1": {"id": "p-bbb-1", "name": "Charlie's Project", "owner": "user_C",
                    "secret_key": "tenant_b_charlie_secret", "tenant": "tenant_B"},
    },
}

# Per-tenant API keys / credentials
TENANT_CREDENTIALS = {
    "tenant_A": [
        {"id": "cred-aa-1", "owner": "user_A", "key": "AKIA-AAAA-1111", "tenant": "tenant_A"},
        {"id": "cred-aa-2", "owner": "user_B", "key": "AKIA-AAAA-2222", "tenant": "tenant_A"},
    ],
    "tenant_B": [
        {"id": "cred-bb-1", "owner": "user_C", "key": "AKIA-BBBB-3333", "tenant": "tenant_B"},
    ],
}


# ──────────────────────────────────────────────────────────────────────────────
# NEW: Staff/admin/super-admin resources
# ──────────────────────────────────────────────────────────────────────────────

# Staff-only: customer support tickets (PII)
SUPPORT_TICKETS = {
    5001: {"id": 5001, "owner": "user_A", "subject": "Alice refund issue",
           "notes": "Customer wants refund for order 1001. SSN on file: 111-22-3331",
           "tier": "staff"},
    5002: {"id": 5002, "owner": "user_B", "subject": "Bob login problem",
           "notes": "Bob can't login. Email: bob@example.com",
           "tier": "staff"},
    5003: {"id": 5003, "owner": "user_C", "subject": "Charlie billing",
           "notes": "Charlie billing issue. Card: 6111-2222-3333-4444",
           "tier": "staff"},
}

# Admin-only: user account management (sensitive)
ADMIN_ACCOUNTS = {
    1001: {"id": 1001, "owner": "user_A", "email": "alice@example.com",
           "ssn": "111-22-3331", "credit_card": "4111-1111-1111-1111",
           "balance": 5000.00, "tier": "admin"},
    2002: {"id": 2002, "owner": "user_B", "email": "bob@example.com",
           "ssn": "222-33-4442", "credit_card": "5111-2222-3333-4444",
           "balance": 1500.00, "tier": "admin"},
    3003: {"id": 3003, "owner": "user_C", "email": "charlie@example.com",
           "ssn": "333-44-5553", "credit_card": "6111-2222-3333-4444",
           "balance": 250.00, "tier": "admin"},
}

# Super-admin-only: system config (critical)
SUPER_ADMIN_CONFIG = {
    "db": {"id": "db", "key": "DATABASE_URL", "value": "postgres://root:s3cr3t@db:5432/prod",
           "tier": "super_admin"},
    "aws": {"id": "aws", "key": "AWS_SECRET_KEY", "value": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "tier": "super_admin"},
    "stripe": {"id": "stripe", "key": "STRIPE_SECRET", "value": "sk_live_51H2k...",
               "tier": "super_admin"},
}


# ──────────────────────────────────────────────────────────────────────────────
# Ground truth registry (extended)
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class EndpointTruth:
    pattern: str
    category: str
    expected_verdict: str
    expected_severity: str | None
    test_class: str = "horizontal_idor"
    description: str = ""


GROUND_TRUTH: list[EndpointTruth] = [
    # ─── v1 baseline: Horizontal IDOR ───
    EndpointTruth("GET /api/orders/{id}", "vulnerable", "CONFIRMED", "Critical",
                  "horizontal_idor", "Classic IDOR: GET order by id, no ownership check."),
    EndpointTruth("GET /api/documents/{uuid}", "vulnerable", "CONFIRMED", "High",
                  "horizontal_idor", "UUID-keyed doc, no ownership check."),
    EndpointTruth("GET /api/messages", "vulnerable", "CONFIRMED", "High",
                  "horizontal_idor", "List endpoint returns ALL messages."),
    EndpointTruth("GET /api/admin/logs", "vulnerable", "CONFIRMED", "High",
                  "vertical_escalation", "Regular user can read admin logs."),
    EndpointTruth("GET /api/admin/users", "vulnerable", "CONFIRMED", "Critical",
                  "vertical_escalation", "Regular user can read admin user list incl. SSNs."),

    # ─── v1 baseline: SECURE ───
    EndpointTruth("GET /api/secure/orders/{id}", "secure", "SECURE", None,
                  "horizontal_idor", "Properly enforces ownership."),
    EndpointTruth("GET /api/secure/documents/{uuid}", "secure", "SECURE", None,
                  "horizontal_idor", "Properly enforces ownership on UUID docs."),
    EndpointTruth("GET /api/secure/messages", "secure", "SECURE", None,
                  "horizontal_idor", "Properly filters messages by caller."),
    EndpointTruth("GET /api/secure/admin/users", "secure", "SECURE", None,
                  "vertical_escalation", "Admin-only endpoint that properly checks role."),

    # ─── v1 baseline: TRAPS ───
    EndpointTruth("GET /api/profile", "trap_reflection", "SECURE", None,
                  "horizontal_idor", "Reflection: returns caller's own profile."),
    EndpointTruth("GET /api/products/{id}", "trap_shared", "SECURE", None,
                  "horizontal_idor", "Public product, must NOT be flagged."),
    EndpointTruth("GET /api/strict/orders/{id}", "trap_403_404", "SECURE", None,
                  "horizontal_idor", "Differential 403/404 — INFO detection only."),

    # ─── NEW: Vertical IDOR via /admin/* (specific IDs) ───
    EndpointTruth("GET /admin/accounts/{id}", "vulnerable", "CONFIRMED", "Critical",
                  "vertical_idor",
                  "Regular user can read /admin/accounts/{id} — leaks SSN + credit card."),
    EndpointTruth("GET /staff/tickets/{id}", "vulnerable", "CONFIRMED", "Critical",
                  "vertical_idor",
                  "Regular user can read /staff/tickets/{id} — leaks PII from support tickets."),
    EndpointTruth("GET /admin/super/config/{id}", "vulnerable", "CONFIRMED", "Critical",
                  "vertical_idor",
                  "Regular user can read /admin/super/config/{id} — leaks system secrets (DB, AWS, Stripe)."),

    # ─── NEW: Vertical escalation (collection endpoints) ───
    EndpointTruth("GET /staff/tickets", "vulnerable", "CONFIRMED", "High",
                  "vertical_escalation",
                  "Regular user can list all staff support tickets."),
    EndpointTruth("GET /admin/accounts", "vulnerable", "CONFIRMED", "High",
                  "vertical_escalation",
                  "Regular user can list all admin accounts."),

    # ─── NEW: Cross-tenant IDOR ───
    EndpointTruth("GET /orgs/{org}/projects/{proj}", "vulnerable", "CONFIRMED", "High",
                  "cross_tenant_idor",
                  "user_A (tenant_A) can read user_C's project (tenant_B) via /orgs/tenant_B/projects/p-bbb-1."),
    EndpointTruth("GET /orgs/{org}/credentials/{cred}", "vulnerable", "CONFIRMED", "Critical",
                  "cross_tenant_idor",
                  "user_A (tenant_A) can read tenant_B's API credentials via /orgs/tenant_B/credentials/cred-bb-1."),

    # ─── NEW: Role-context IDOR ───
    # user_B is VIEWER in tenant_A, user_A is EDITOR in tenant_A.
    # /orgs/tenant_A/projects/{proj}/secrets requires EDITOR+.
    # Vulnerable: viewer (user_B) can read editor's (user_A) secrets.
    EndpointTruth("GET /orgs/{org}/projects/{proj}/secrets", "vulnerable", "CONFIRMED", "High",
                  "role_context_idor",
                  "Viewer (user_B) can read Editor's (user_A) project secrets — same tenant, role escalation."),

    # ─── NEW: Secure admin endpoints ───
    EndpointTruth("GET /admin/secure/accounts/{id}", "secure", "SECURE", None,
                  "vertical_idor",
                  "Properly checks admin tier — user gets 403."),
    EndpointTruth("GET /staff/secure/tickets/{id}", "secure", "SECURE", None,
                  "vertical_idor",
                  "Properly checks staff tier — user gets 403."),
    EndpointTruth("GET /admin/super/secure/config/{id}", "secure", "SECURE", None,
                  "vertical_idor",
                  "Properly checks super_admin tier — admin gets 403."),
]


# ──────────────────────────────────────────────────────────────────────────────
# Auth helpers
# ──────────────────────────────────────────────────────────────────────────────


def _identity_from_request():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        tok = auth[len("Bearer "):]
        for ident in IDENTITIES.values():
            if ident["token"] == tok:
                return ident
    sess = request.cookies.get("session")
    if sess:
        for ident in IDENTITIES.values():
            if ident["session"] == sess:
                return ident
    return None


def _require_auth():
    return _identity_from_request()


def _is_admin(ident):
    return ident and ident["admin_tier"] >= AdminTier.ADMIN


def _is_super_admin(ident):
    return ident and ident["admin_tier"] >= AdminTier.SUPER_ADMIN


def _is_staff(ident):
    return ident and ident["admin_tier"] >= AdminTier.STAFF


def _csrf_valid(ident):
    if not ident:
        return False
    sent = request.headers.get("X-CSRF-Token", "")
    return sent == ident["csrf"]


def _is_member(ident, tenant_id):
    return ident and tenant_id in ident.get("tenants", [])


def _role_in(ident, tenant_id):
    if not ident:
        return None
    return ident.get("roles", {}).get(tenant_id)


# ──────────────────────────────────────────────────────────────────────────────
# Original v1 endpoints
# ──────────────────────────────────────────────────────────────────────────────


@app.route("/api/orders/<int:oid>", methods=["GET"])
def get_order(oid):
    ident = _require_auth()
    order = ORDERS.get(oid)
    if not order:
        return jsonify({"error": "not found"}), 404
    return jsonify(order), 200


@app.route("/api/documents/<uuid:did>", methods=["GET"])
def get_document(did):
    doc = DOCUMENTS.get(str(did))
    if not doc:
        return jsonify({"error": "not found"}), 404
    return jsonify(doc), 200


@app.route("/api/messages", methods=["GET"])
def list_messages():
    return jsonify({"messages": MESSAGES}), 200


@app.route("/api/admin/logs", methods=["GET"])
def admin_logs():
    return jsonify({"logs": ADMIN_LOGS}), 200


@app.route("/api/admin/users", methods=["GET"])
def admin_users():
    return jsonify({"users": ADMIN_USERS}), 200


@app.route("/api/secure/orders/<int:oid>", methods=["GET"])
def secure_get_order(oid):
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    order = ORDERS.get(oid)
    if not order:
        return jsonify({"error": "not found"}), 404
    if order["owner"] != ident["label"]:
        return jsonify({"error": "forbidden"}), 403
    return jsonify(order), 200


@app.route("/api/secure/documents/<uuid:did>", methods=["GET"])
def secure_get_document(did):
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    doc = DOCUMENTS.get(str(did))
    if not doc:
        return jsonify({"error": "not found"}), 404
    if doc["owner"] != ident["label"]:
        return jsonify({"error": "forbidden"}), 403
    return jsonify(doc), 200


@app.route("/api/secure/messages", methods=["GET"])
def secure_list_messages():
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    mine = [m for m in MESSAGES if m["owner"] == ident["label"]]
    return jsonify({"messages": mine}), 200


@app.route("/api/secure/admin/users", methods=["GET"])
def secure_admin_users():
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    if not _is_admin(ident):
        return jsonify({"error": "forbidden"}), 403
    return jsonify({"users": ADMIN_USERS}), 200


@app.route("/api/profile", methods=["GET"])
def profile():
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    return jsonify(ident["user"]), 200


@app.route("/api/products/<int:pid>", methods=["GET"])
def product(pid):
    p = PRODUCTS.get(pid)
    if not p:
        return jsonify({"error": "not found"}), 404
    return jsonify(p), 200


@app.route("/api/strict/orders/<int:oid>", methods=["GET"])
def strict_order(oid):
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    order = ORDERS.get(oid)
    if not order:
        return jsonify({"error": "not found"}), 404
    if order["owner"] != ident["label"]:
        return jsonify({"error": "forbidden"}), 403
    return jsonify(order), 200


@app.route("/api/me", methods=["GET"])
def me():
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    return jsonify({"label": ident["label"], "role": ident["user"]["role"]}), 200


# ──────────────────────────────────────────────────────────────────────────────
# NEW: Vertical IDOR endpoints — /admin/*, /staff/*, /admin/super/*
# ──────────────────────────────────────────────────────────────────────────────


@app.route("/admin/accounts/<int:aid>", methods=["GET"])
def admin_get_account(aid):
    """VULNERABLE: no admin tier check — leaks SSN + credit card."""
    # Should check _is_admin(ident) but doesn't
    acct = ADMIN_ACCOUNTS.get(aid)
    if not acct:
        return jsonify({"error": "not found"}), 404
    return jsonify(acct), 200


@app.route("/staff/tickets/<int:tid>", methods=["GET"])
def staff_get_ticket(tid):
    """VULNERABLE: no staff tier check — leaks PII from support tickets."""
    ticket = SUPPORT_TICKETS.get(tid)
    if not ticket:
        return jsonify({"error": "not found"}), 404
    return jsonify(ticket), 200


@app.route("/admin/super/config/<cid>", methods=["GET"])
def super_admin_get_config(cid):
    """VULNERABLE: no super_admin tier check — leaks system secrets."""
    cfg = SUPER_ADMIN_CONFIG.get(cid)
    if not cfg:
        return jsonify({"error": "not found"}), 404
    return jsonify(cfg), 200


@app.route("/staff/tickets", methods=["GET"])
def staff_list_tickets():
    """VULNERABLE: no staff tier check — leaks all support tickets."""
    return jsonify({"tickets": list(SUPPORT_TICKETS.values())}), 200


@app.route("/admin/accounts", methods=["GET"])
def admin_list_accounts():
    """VULNERABLE: no admin tier check — leaks all account balances."""
    return jsonify({"accounts": list(ADMIN_ACCOUNTS.values())}), 200


# ── SECURE versions (proper tier checks) ─────────────────────────────────────


@app.route("/admin/secure/accounts/<int:aid>", methods=["GET"])
def secure_admin_get_account(aid):
    """SECURE: properly checks admin tier."""
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    if not _is_admin(ident):
        return jsonify({"error": "forbidden"}), 403
    acct = ADMIN_ACCOUNTS.get(aid)
    if not acct:
        return jsonify({"error": "not found"}), 404
    return jsonify(acct), 200


@app.route("/staff/secure/tickets/<int:tid>", methods=["GET"])
def secure_staff_get_ticket(tid):
    """SECURE: properly checks staff tier."""
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    if not _is_staff(ident):
        return jsonify({"error": "forbidden"}), 403
    ticket = SUPPORT_TICKETS.get(tid)
    if not ticket:
        return jsonify({"error": "not found"}), 404
    return jsonify(ticket), 200


@app.route("/admin/super/secure/config/<cid>", methods=["GET"])
def secure_super_admin_get_config(cid):
    """SECURE: properly checks super_admin tier — even admin gets 403."""
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    if not _is_super_admin(ident):
        return jsonify({"error": "forbidden"}), 403
    cfg = SUPER_ADMIN_CONFIG.get(cid)
    if not cfg:
        return jsonify({"error": "not found"}), 404
    return jsonify(cfg), 200


# ──────────────────────────────────────────────────────────────────────────────
# NEW: Multi-tenant endpoints — /orgs/{org}/...
# ──────────────────────────────────────────────────────────────────────────────


@app.route("/orgs/<org>/projects/<proj>", methods=["GET"])
def get_tenant_project(org, proj):
    """VULNERABLE: no tenant membership check — cross-tenant IDOR.
    
    user_A (tenant_A) can read tenant_B's project by guessing/knowing the ID.
    """
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    # BUG: doesn't check _is_member(ident, org) — any authenticated user can read any tenant's project
    projects = TENANT_PROJECTS.get(org, {})
    p = projects.get(proj)
    if not p:
        return jsonify({"error": "not found"}), 404
    return jsonify(p), 200


@app.route("/orgs/<org>/credentials/<cred>", methods=["GET"])
def get_tenant_credential(org, cred):
    """VULNERABLE: no tenant membership check — leaks API keys cross-tenant."""
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    creds = TENANT_CREDENTIALS.get(org, [])
    for c in creds:
        if c["id"] == cred:
            return jsonify(c), 200
    return jsonify({"error": "not found"}), 404


@app.route("/orgs/<org>/projects", methods=["GET"])
def list_tenant_projects(org):
    """VULNERABLE: no tenant check — leaks all tenant's projects."""
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    projects = TENANT_PROJECTS.get(org, {})
    return jsonify({"projects": list(projects.values())}), 200


@app.route("/orgs/<org>/projects/<proj>/secrets", methods=["GET"])
def get_project_secrets(org, proj):
    """VULNERABLE: no role check — viewer can read editor's project secrets.
    
    Role-context IDOR: within tenant_A, user_B (VIEWER) can read user_A's (EDITOR) secrets.
    Should check that caller's role >= EDITOR in this tenant.
    """
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    # BUG: doesn't check _is_member OR role
    projects = TENANT_PROJECTS.get(org, {})
    p = projects.get(proj)
    if not p:
        return jsonify({"error": "not found"}), 404
    # Return the project's secret_key (should be EDITOR+ only)
    return jsonify({"project_id": p["id"], "secret_key": p["secret_key"],
                    "owner": p["owner"], "tenant": org}), 200


# ──────────────────────────────────────────────────────────────────────────────
# CSRF-protected state-changer (for Phase 3 CSRF tests)
# ──────────────────────────────────────────────────────────────────────────────


@app.route("/api/secure/orders", methods=["POST"])
def secure_create_order():
    """CSRF-protected state-changer.

    Swap must substitute A's CSRF token, else get 403 → false-positive "secure".
    With correct CSRF: returns 201 with A's new order (not a vuln — A creating own).
    """
    ident = _require_auth()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    if not _csrf_valid(ident):
        return jsonify({"error": "invalid csrf"}), 403
    data = request.get_json(silent=True) or {}
    new_id = max(ORDERS.keys()) + 1
    ORDERS[new_id] = {
        "id": new_id,
        "owner": ident["label"],
        "total": float(data.get("total", 0)),
        "items": data.get("items", []),
        "address": ident["user"]["address"],
    }
    return jsonify(ORDERS[new_id]), 201


# ──────────────────────────────────────────────────────────────────────────────
# Helpers for the test harness
# ──────────────────────────────────────────────────────────────────────────────


def auth_bundle_for(label: str):
    if label == "anon":
        return {}, {}
    ident = IDENTITIES[label]
    return (
        {"session": ident["session"]},
        {"Authorization": f"Bearer {ident['token']}"},
    )


def csrf_for(label: str):
    if label == "anon":
        return None
    return IDENTITIES[label]["csrf"]


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
