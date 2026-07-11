"""
Unit tests for models.py — the data contract every stage relies on.

If these fail, NOTHING downstream can be trusted. So we test the contract
hard: immutability, atomic auth swap (no stale victim material), curl
rendering, redaction.
"""

from __future__ import annotations

import pytest

from adect.models import (
    HTTPMethod, IdentifierType, PrivilegeLevel, OwnershipLabel,
    Verdict, Severity,
    Request, Response,
    AuthBundle, Identity,
    Endpoint, HarvestedIdentifier, Resource,
    CrossFireAttempt, AttemptResult,
    ReproBundle, Finding,
)


# ──────────────────────────────────────────────────────────────────────────────
# HTTPMethod safety classification
# ──────────────────────────────────────────────────────────────────────────────


class TestHTTPMethod:
    def test_safe_methods_are_get_head_options(self):
        assert HTTPMethod.GET.is_safe_idempotent
        assert HTTPMethod.HEAD.is_safe_idempotent
        assert HTTPMethod.OPTIONS.is_safe_idempotent

    def test_state_changing_methods(self):
        assert HTTPMethod.POST.is_state_changing
        assert HTTPMethod.PUT.is_state_changing
        assert HTTPMethod.PATCH.is_state_changing
        assert HTTPMethod.DELETE.is_state_changing

    def test_safe_methods_are_not_state_changing(self):
        for m in (HTTPMethod.GET, HTTPMethod.HEAD, HTTPMethod.OPTIONS):
            assert not m.is_state_changing


# ──────────────────────────────────────────────────────────────────────────────
# Request immutability + auth swap (the SAFETY property)
# ──────────────────────────────────────────────────────────────────────────────


class TestRequestImmutability:
    def test_request_is_frozen(self):
        req = Request(method=HTTPMethod.GET, url="https://x.test/api/orders/1")
        with pytest.raises(Exception):
            req.url = "https://other.test/"  # type: ignore

    def test_auth_swap_does_not_mutate_original(self):
        """Design §3, §5: clean auth swap, no stale victim material.

        The original request MUST be untouched after a swap. This is the
        regression test for Failure 5 (auth-material contamination).
        """
        original = Request(
            method=HTTPMethod.GET,
            url="https://x.test/api/orders/1001",
            headers={"Authorization": "Bearer VICTIM_TOKEN", "X-Custom": "keep"},
            cookies={"session": "VICTIM_SESSION"},
        )
        bundle_a = AuthBundle(
            cookies={"session": "ATTACKER_SESSION"},
            headers={"Authorization": "Bearer ATTACKER_TOKEN"},
        )
        swapped = bundle_a.apply_to_request(original)

        # Original is unchanged
        assert original.headers["Authorization"] == "Bearer VICTIM_TOKEN"
        assert original.cookies["session"] == "VICTIM_SESSION"
        # Swapped has A's material
        assert swapped.headers["Authorization"] == "Bearer ATTACKER_TOKEN"
        assert swapped.cookies["session"] == "ATTACKER_SESSION"
        # Non-auth header preserved
        assert swapped.headers["X-Custom"] == "keep"
        # URL preserved
        assert swapped.url == original.url

    def test_auth_swap_strips_all_auth_shaped_headers(self):
        """Every auth-shaped header from the victim must be removed."""
        original = Request(
            method=HTTPMethod.GET,
            url="https://x.test/api/x",
            headers={
                "Authorization": "Bearer VICTIM",
                "Cookie": "session=VICTIM",
                "X-CSRF-Token": "VICTIM_CSRF",
                "X-XSRF-Token": "VICTIM_XSRF",
                "Content-Type": "application/json",  # NOT auth — keep
            },
            cookies={"session": "VICTIM"},
        )
        bundle_a = AuthBundle(
            cookies={"session": "ATTACKER"},
            headers={"Authorization": "Bearer ATTACKER"},
        )
        swapped = bundle_a.apply_to_request(original)

        # Auth-shaped headers from victim are GONE
        assert "X-CSRF-Token" not in swapped.headers
        assert "X-XSRF-Token" not in swapped.headers
        # Cookie header (which carries victim session) is stripped
        # because we replace via cookies dict, not headers
        # The replacement bundle's auth is in place
        assert swapped.headers["Authorization"] == "Bearer ATTACKER"
        assert swapped.cookies["session"] == "ATTACKER"
        # Non-auth preserved
        assert swapped.headers["Content-Type"] == "application/json"

    def test_csrf_token_substituted_on_state_changing(self):
        """Design §6: CSRF — substitute A's own valid CSRF token."""
        original = Request(
            method=HTTPMethod.POST,
            url="https://x.test/api/orders",
            headers={"Content-Type": "application/json"},
            cookies={"session": "VICTIM"},
            body=b'{"title": "x"}',
        )
        bundle_a = AuthBundle(
            cookies={"session": "ATTACKER"},
            headers={"Authorization": "Bearer ATTACKER"},
            csrf_header_name="X-CSRF-Token",
            csrf_token_value="ATTACKER_CSRF",
        )
        swapped = bundle_a.apply_to_request(original)
        assert swapped.headers["X-CSRF-Token"] == "ATTACKER_CSRF"

    def test_csrf_token_not_added_on_get(self):
        """CSRF header should not be injected for safe methods."""
        original = Request(
            method=HTTPMethod.GET,
            url="https://x.test/api/orders/1",
            cookies={"session": "VICTIM"},
        )
        bundle_a = AuthBundle(
            cookies={"session": "ATTACKER"},
            csrf_header_name="X-CSRF-Token",
            csrf_token_value="ATTACKER_CSRF",
        )
        swapped = bundle_a.apply_to_request(original)
        assert "X-CSRF-Token" not in swapped.headers


# ──────────────────────────────────────────────────────────────────────────────
# Curl rendering + redaction
# ──────────────────────────────────────────────────────────────────────────────


class TestCurlRendering:
    def test_basic_curl(self):
        req = Request(
            method=HTTPMethod.GET,
            url="https://x.test/api/orders/1",
            headers={"Authorization": "Bearer secret123"},
        )
        c = req.to_curl()
        assert "curl" in c
        assert "-X" in c
        assert "GET" in c
        assert "Authorization: Bearer secret123" in c
        assert "https://x.test/api/orders/1" in c

    def test_curl_redaction(self):
        req = Request(
            method=HTTPMethod.GET,
            url="https://x.test/api/orders/1",
            headers={"Authorization": "Bearer secret123"},
            cookies={"session": "abc"},
        )
        c = req.to_curl(redact=True)
        assert "secret123" not in c
        assert "abc" not in c
        assert "REDACTED" in c

    def test_curl_with_body(self):
        req = Request(
            method=HTTPMethod.POST,
            url="https://x.test/api/orders",
            body=b'{"name": "test"}',
        )
        c = req.to_curl()
        assert "--data-raw" in c
        assert "test" in c


# ──────────────────────────────────────────────────────────────────────────────
# Response helpers
# ──────────────────────────────────────────────────────────────────────────────


class TestResponse:
    def test_status_classification(self):
        assert Response(status=200).is_success
        assert Response(status=201).is_success
        assert not Response(status=300).is_success
        assert Response(status=301).is_redirect
        assert Response(status=403).is_client_error
        assert Response(status=404).is_client_error
        assert Response(status=500).is_server_error

    def test_json_parse(self):
        r = Response(status=200, body=b'{"id": 1, "name": "alice"}')
        assert r.json() == {"id": 1, "name": "alice"}

    def test_json_parse_invalid(self):
        r = Response(status=200, body=b"not json")
        assert r.json() is None


# ──────────────────────────────────────────────────────────────────────────────
# Identity / AuthBundle
# ──────────────────────────────────────────────────────────────────────────────


class TestIdentity:
    def test_anonymous_detection(self):
        anon = Identity(
            label="anon", privilege=PrivilegeLevel.ANONYMOUS, auth_bundle=AuthBundle(),
        )
        assert anon.is_anonymous
        user = Identity(
            label="u", privilege=PrivilegeLevel.USER, auth_bundle=AuthBundle(),
        )
        assert not user.is_anonymous

    def test_privilege_ordering(self):
        assert PrivilegeLevel.ANONYMOUS < PrivilegeLevel.USER
        assert PrivilegeLevel.USER < PrivilegeLevel.ADMIN


# ──────────────────────────────────────────────────────────────────────────────
# Endpoint & Resource
# ──────────────────────────────────────────────────────────────────────────────


class TestEndpoint:
    def test_endpoint_key(self):
        ep = Endpoint(method=HTTPMethod.GET, pattern="/api/orders/{id}")
        assert ep.key() == "GET /api/orders/{id}"


class TestResource:
    def test_resource_default_label(self):
        ep = Endpoint(method=HTTPMethod.GET, pattern="/api/orders/{id}")
        r = Resource(endpoint=ep, identifier="1001", id_type=IdentifierType.SEQUENTIAL_INT)
        assert r.label == OwnershipLabel.OWNED
        assert r.owner is None


# ──────────────────────────────────────────────────────────────────────────────


class TestFinding:
    def test_finding_serializes(self):
        ep = Endpoint(method=HTTPMethod.GET, pattern="/api/orders/{id}")
        res = Resource(endpoint=ep, identifier="1001", id_type=IdentifierType.SEQUENTIAL_INT)
        f = Finding(
            resource=res,
            attacker="user_A",
            victim="user_B",
            verdict=Verdict.CONFIRMED,
            severity=Severity.HIGH,
            leaked_fields=["email"],
            rationale="A read B's order",
        )
        d = f.to_dict()
        assert d["verdict"] == "CONFIRMED"
        assert d["severity"] == "High"
