"""
Unit tests for scope.py — the safety layer.

Scope enforcement is non-negotiable (Design §8). If these tests fail, the
tool CANNOT be used safely against live targets.
"""

from __future__ import annotations

import time
import pytest

from adect.models import HTTPMethod, Request
from adect.scope import (
    Scope, ScopeRule, ScopeViolation,
    SafetyPolicy, SafetyViolation,
    RateLimiter, Backoff, Policy,
)


# ──────────────────────────────────────────────────────────────────────────────
# Scope rules
# ──────────────────────────────────────────────────────────────────────────────


class TestScopeRule:
    def test_exact_host_match(self):
        r = ScopeRule(host="api.example.com", path_prefix="/")
        assert r.matches("https://api.example.com/v1/orders")
        assert not r.matches("https://other.example.com/v1/orders")
        assert not r.matches("https://api.example.com.evil.com/v1/orders")

    def test_wildcard_host(self):
        r = ScopeRule(host="*.example.com", path_prefix="/")
        assert r.matches("https://api.example.com/x")
        assert r.matches("https://app.example.com/x")
        assert r.matches("https://app.api.example.com/x")  # nested subdomain
        # Wildcard *.example.com must NOT match the bare domain — only subdomains.
        # This is the security-correct behavior (matching DNS wildcard semantics).
        assert not r.matches("https://example.com/x")  # bare domain — NOT a subdomain
        assert not r.matches("https://example.com.evil.com/x")  # suffix attack
        assert not r.matches("https://notexample.com/x")  # lookalike domain

    def test_path_prefix(self):
        r = ScopeRule(host="api.example.com", path_prefix="/api/")
        assert r.matches("https://api.example.com/api/orders")
        assert not r.matches("https://api.example.com/admin/users")
        # /api (no trailing slash) should NOT match /api/ rule — careful
        assert not r.matches("https://api.example.com/api")


class TestScope:
    def test_empty_scope_refused(self):
        """Design §8: scope is non-negotiable. An empty scope = scan the internet."""
        with pytest.raises(ValueError, match="empty scope"):
            Scope(rules=())

    def test_any_rule_matches(self):
        s = Scope(rules=(
            ScopeRule(host="a.example.com", path_prefix="/"),
            ScopeRule(host="b.example.com", path_prefix="/api/"),
        ))
        assert s.is_in_scope("https://a.example.com/anything")
        assert s.is_in_scope("https://b.example.com/api/x")
        assert not s.is_in_scope("https://b.example.com/admin")  # wrong path
        assert not s.is_in_scope("https://c.example.com/")  # wrong host

    def test_enforce_raises_on_violation(self):
        s = Scope(rules=(ScopeRule(host="api.example.com", path_prefix="/"),))
        req = Request(method=HTTPMethod.GET, url="https://evil.com/x")
        with pytest.raises(ScopeViolation):
            s.enforce(req)

    def test_enforce_passes_in_scope(self):
        s = Scope(rules=(ScopeRule(host="api.example.com", path_prefix="/"),))
        req = Request(method=HTTPMethod.GET, url="https://api.example.com/x")
        s.enforce(req)  # should not raise

    def test_from_strings(self):
        s = Scope.from_strings(["api.example.com:/api/", "*.example.com:/"])
        assert s.is_in_scope("https://api.example.com/api/orders")
        assert s.is_in_scope("https://app.example.com/anything")


# ──────────────────────────────────────────────────────────────────────────────
# Safety policy — safe-method gating
# ──────────────────────────────────────────────────────────────────────────────


class TestSafetyPolicy:
    def test_get_allowed_by_default(self):
        p = SafetyPolicy()
        req = Request(method=HTTPMethod.GET, url="https://x.test/")
        p.enforce(req)  # no raise

    def test_post_blocked_by_default(self):
        p = SafetyPolicy()
        req = Request(method=HTTPMethod.POST, url="https://x.test/", body=b"{}")
        with pytest.raises(SafetyViolation):
            p.enforce(req)

    def test_delete_blocked_by_default(self):
        p = SafetyPolicy()
        req = Request(method=HTTPMethod.DELETE, url="https://x.test/x")
        with pytest.raises(SafetyViolation):
            p.enforce(req)

    def test_state_changing_allowed_when_opted_in(self):
        p = SafetyPolicy(allow_state_changing=True)
        req = Request(method=HTTPMethod.POST, url="https://x.test/", body=b"{}")
        p.enforce(req)


# ──────────────────────────────────────────────────────────────────────────────
# Rate limiter — token bucket
# ──────────────────────────────────────────────────────────────────────────────


class TestRateLimiter:
    def test_burst_allowed_without_waiting(self):
        rl = RateLimiter(rps=100, burst=5)
        t0 = time.monotonic()
        for _ in range(5):
            rl.acquire("https://x.test/a")
        elapsed = time.monotonic() - t0
        # 5 requests within burst should be near-instant
        assert elapsed < 0.1, f"Took {elapsed}s — burst not honored"

    def test_throttles_when_burst_exhausted(self):
        rl = RateLimiter(rps=10, burst=2)
        rl.acquire("https://x.test/a")
        rl.acquire("https://x.test/a")
        t0 = time.monotonic()
        rl.acquire("https://x.test/a")  # this should block ~0.1s
        elapsed = time.monotonic() - t0
        assert elapsed >= 0.08, f"Did not throttle: {elapsed}s"

    def test_per_host_isolation(self):
        rl = RateLimiter(rps=100, burst=2)
        # Exhaust host A
        rl.acquire("https://a.test/x")
        rl.acquire("https://a.test/x")
        # Host B should still have its own bucket
        t0 = time.monotonic()
        rl.acquire("https://b.test/x")
        rl.acquire("https://b.test/x")
        elapsed = time.monotonic() - t0
        assert elapsed < 0.05  # B has its own burst

    def test_invalid_config(self):
        with pytest.raises(ValueError):
            RateLimiter(rps=0, burst=1)
        with pytest.raises(ValueError):
            RateLimiter(rps=1, burst=0)


# ──────────────────────────────────────────────────────────────────────────────
# Backoff
# ──────────────────────────────────────────────────────────────────────────────


class TestBackoff:
    def test_should_backoff_on_429_503(self):
        b = Backoff()
        assert b.should_backoff(429)
        assert b.should_backoff(503)
        assert not b.should_backoff(200)
        assert not b.should_backoff(403)

    def test_exponential_increase(self):
        b = Backoff(base=0.1, cap=10, factor=2)
        d1 = b.next_delay("a.test")
        d2 = b.next_delay("a.test")
        d3 = b.next_delay("a.test")
        assert d2 > d1
        assert d3 > d2

    def test_cap(self):
        b = Backoff(base=0.1, cap=1.0, factor=10)
        for _ in range(10):
            b.next_delay("a.test")
        assert b.next_delay("a.test") <= 1.0

    def test_reset(self):
        b = Backoff()
        b.next_delay("a.test")
        b.next_delay("a.test")
        b.reset("a.test")
        # After reset, delay should be back to base
        assert abs(b.next_delay("a.test") - 0.5) < 0.01


# ──────────────────────────────────────────────────────────────────────────────
# Combined policy
# ──────────────────────────────────────────────────────────────────────────────


class TestPolicy:
    def test_enforce_request_checks_both_scope_and_safety(self):
        s = Scope(rules=(ScopeRule(host="api.example.com", path_prefix="/"),))
        p = Policy(scope=s)
        # In scope, safe method → ok
        p.enforce_request(Request(method=HTTPMethod.GET, url="https://api.example.com/x"))
        # Out of scope → blocked
        with pytest.raises(ScopeViolation):
            p.enforce_request(Request(method=HTTPMethod.GET, url="https://evil.com/x"))
        # Unsafe method → blocked
        with pytest.raises(SafetyViolation):
            p.enforce_request(Request(method=HTTPMethod.DELETE, url="https://api.example.com/x"))

    def test_policy_default_is_read_only(self):
        s = Scope(rules=(ScopeRule(host="api.example.com", path_prefix="/"),))
        p = Policy(scope=s)
        assert p.safety.allow_state_changing is False
