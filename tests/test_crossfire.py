"""
Unit tests for crossfire.py — matrix generation + clean auth swap.

Design §5: crossfire builds the test matrix and executes it. The clean
auth swap (no stale victim material) is the most critical safety property.
"""

from __future__ import annotations

import json
import pytest

from adect.models import (
    AuthBundle, CrossFireAttempt, Endpoint, HTTPMethod, IdentifierType,
    OwnershipLabel, PrivilegeLevel, Request, Resource, Response,
)
from adect.identity import IdentityRegistry, make_identity, make_anonymous
from adect.graph import OwnershipGraph, ResourceKey, build_ownership_graph
from adect.capture import CaptureEntry, build_surface_map
from adect.harvest import Harvester, harvest_all
from adect.crossfire import build_matrix, CrossFireMatrix, CrossFireExecutor
from adect.scope import Scope, ScopeRule, Policy, SafetyPolicy


# ──────────────────────────────────────────────────────────────────────────────
# Fixtures
# ──────────────────────────────────────────────────────────────────────────────


def _identities():
    reg = IdentityRegistry()
    reg.add(make_identity(
        "user_A", PrivilegeLevel.USER,
        cookies={"session": "sess_A"}, headers={"Authorization": "Bearer tok_A"},
    ))
    reg.add(make_identity(
        "user_B", PrivilegeLevel.USER,
        cookies={"session": "sess_B"}, headers={"Authorization": "Bearer tok_B"},
    ))
    reg.add(make_anonymous())
    return reg


def _graph_with_b_owned():
    """Build a graph where B owns order 2001."""
    entries = [
        CaptureEntry(
            identity_label="user_B",
            request=Request(method=HTTPMethod.GET, url="https://x.test/api/orders/2001",
                            cookies={"session": "sess_B"},
                            headers={"Authorization": "Bearer tok_B"},
                            issued_by="user_B"),
            response=Response(status=200, body=b'{"id":2001,"email":"bob@example.com"}',
                              headers={"Content-Type": "application/json"}),
        ),
    ]
    sm = build_surface_map(entries)
    h = Harvester()
    harvests = {"user_B": h.harvest(entries, "user_B")}
    return build_ownership_graph(sm, harvests)


# ──────────────────────────────────────────────────────────────────────────────
# Matrix generation
# ──────────────────────────────────────────────────────────────────────────────


class TestBuildMatrix:
    def test_includes_attacker_a_against_victim_b(self):
        reg = _identities()
        g = _graph_with_b_owned()
        m = build_matrix(g, reg, include_anonymous=False, include_vertical=False)
        attackers = {a.attacker for a in m.attempts}
        assert "user_A" in attackers

    def test_includes_anonymous_attacker(self):
        reg = _identities()
        g = _graph_with_b_owned()
        m = build_matrix(g, reg, include_anonymous=True, include_vertical=False)
        attackers = {a.attacker for a in m.attempts}
        assert "anon" in attackers

    def test_excludes_anonymous_when_disabled(self):
        reg = _identities()
        g = _graph_with_b_owned()
        m = build_matrix(g, reg, include_anonymous=False, include_vertical=False)
        attackers = {a.attacker for a in m.attempts}
        assert "anon" not in attackers

    def test_does_not_test_owner_against_self(self):
        reg = _identities()
        g = _graph_with_b_owned()
        m = build_matrix(g, reg, include_anonymous=False, include_vertical=False)
        for a in m.attempts:
            assert a.attacker != a.victim

    def test_swapped_request_has_attacker_auth(self):
        """Critical: the swapped request MUST carry attacker's auth, NOT victim's."""
        reg = _identities()
        g = _graph_with_b_owned()
        m = build_matrix(g, reg, include_anonymous=False, include_vertical=False)
        for a in m.attempts:
            if a.attacker == "user_A":
                # The swapped request must have A's auth
                assert a.request.cookies.get("session") == "sess_A"
                assert a.request.headers.get("Authorization") == "Bearer tok_A"
                # And NOT B's auth
                assert a.request.cookies.get("session") != "sess_B"
                assert a.request.headers.get("Authorization") != "Bearer tok_B"

    def test_anonymous_swapped_request_has_no_auth(self):
        reg = _identities()
        g = _graph_with_b_owned()
        m = build_matrix(g, reg, include_anonymous=True)
        for a in m.attempts:
            if a.attacker == "anon":
                # No auth cookies/headers
                assert "session" not in a.request.cookies
                assert "Authorization" not in a.request.headers

    def test_victim_legit_response_carried(self):
        """resp_b_legit must be carried for the oracle."""
        reg = _identities()
        g = _graph_with_b_owned()
        m = build_matrix(g, reg, include_anonymous=False, include_vertical=False)
        for a in m.attempts:
            if a.victim == "user_B":
                assert a.resp_b_legit is not None
                assert b"bob@example.com" in a.resp_b_legit.body

    def test_safe_methods_only_skips_state_changing(self):
        """If safe_methods_only=True, POST/DELETE etc. are skipped."""
        reg = _identities()
        # Build a graph with a POST resource owned by B
        entries = [
            CaptureEntry(
                identity_label="user_B",
                request=Request(method=HTTPMethod.POST, url="https://x.test/api/orders",
                                cookies={"session": "sess_B"}, issued_by="user_B", body=b'{}'),
                response=Response(status=201, body=b'{"id":2001}'),
            ),
        ]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {"user_B": h.harvest(entries, "user_B")}
        g = build_ownership_graph(sm, harvests)
        m = build_matrix(g, reg, include_anonymous=False, include_vertical=False,
                         safe_methods_only=True)
        # No attempts should be generated for POST resources
        for a in m.attempts:
            assert a.request.method.is_safe_idempotent


# ──────────────────────────────────────────────────────────────────────────────
# Execution (against an in-process WSGI app)
# ──────────────────────────────────────────────────────────────────────────────


class TestCrossFireExecutor:
    def test_executes_against_wsgi(self):
        """End-to-end: build matrix, execute against a tiny WSGI app."""
        from flask import Flask, jsonify
        app = Flask("test")

        @app.route("/api/orders/<int:oid>", methods=["GET"])
        def get_order(oid):
            # VULNERABLE: returns any order regardless of caller
            orders = {2001: {"id": 2001, "owner": "user_B", "email": "bob@example.com"}}
            if oid in orders:
                return jsonify(orders[oid]), 200
            return jsonify({"error": "not found"}), 404

        import httpx
        from adect.http import make_wsgi_client

        reg = _identities()
        g = _graph_with_b_owned()
        m = build_matrix(g, reg, include_anonymous=False, include_vertical=False)

        client = make_wsgi_client(app)
        policy = Policy(
            scope=Scope.from_strings(["adect.test:/"]),
            safety=SafetyPolicy(),
        )
        # Patch: our URLs use x.test, but WSGI client base_url is adect.test.
        # Rewrite URLs in the matrix to match base_url.
        for a in m.attempts:
            object.__setattr__(a, "request", Request(
                method=a.request.method,
                url=a.request.url.replace("https://x.test", "http://adect.test"),
                headers=a.request.headers,
                cookies=a.request.cookies,
                body=a.request.body,
                issued_by=a.request.issued_by,
            ))

        from adect.http import HttpClient
        http = HttpClient(policy, client=client)
        executor = CrossFireExecutor(http, policy)
        results, report = executor.execute(m)
        assert report.sent >= 1
        assert all(r.response is not None for r in results if not r.scope_blocked)
        # A should have gotten 200 with bob's data
        a_results = [r for r in results if r.attempt.attacker == "user_A"]
        assert any(r.response and r.response.status == 200 for r in a_results)

    def test_scope_blocks_out_of_scope(self):
        """Out-of-scope attempts must be blocked at execution."""
        import httpx
        from adect.http import make_wsgi_client, HttpClient
        from flask import Flask

        app = Flask("test")

        @app.route("/api/orders/<int:oid>", methods=["GET"])
        def get_order(oid):
            return {"id": oid}, 200

        reg = _identities()
        g = _graph_with_b_owned()
        m = build_matrix(g, reg, include_anonymous=False, include_vertical=False)
        # URLs are x.test — scope only allows other.test
        policy = Policy(
            scope=Scope.from_strings(["other.test:/"]),
            safety=SafetyPolicy(),
        )
        client = make_wsgi_client(app)
        http = HttpClient(policy, client=client)
        executor = CrossFireExecutor(http, policy)
        results, report = executor.execute(m)
        assert report.scope_blocked == len(m)
        assert report.sent == 0
