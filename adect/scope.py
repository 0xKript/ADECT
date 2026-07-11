"""
ADECT — Scope enforcement, safe-method gating, rate limiting.

This is the safety layer. (Design §8.)

Scope is enforced in TWO places:
  1. At matrix generation (crossfire) — we never even build an attempt
     whose target URL is out of scope.
  2. At execution time (HTTP layer) — we refuse to send any request whose
     URL is out of scope, even if matrix generation had a bug.

Defense in depth: even if a bug slips past #1, #2 stops it. This is the
"non-negotiable" property from Design §8.

Safe-method gating: by default only GET/HEAD/OPTIONS are sent. State-changing
methods require explicit opt-in. This is so we never DELETE B's data while
proving A can reach it.

Rate limiting: token-bucket per host. Configurable. Backoff on 429/503.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .models import HTTPMethod, Request


# ──────────────────────────────────────────────────────────────────────────────
# Scope
# ──────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ScopeRule:
    """One allow-list rule. A request is in-scope iff it matches at least one rule."""

    host: str                               # exact host or *.example.com suffix
    path_prefix: str = "/"                  # path must start with this

    def matches(self, url: str) -> bool:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        path = parsed.path or "/"

        # Host match: exact, or wildcard suffix
        if self.host.startswith("*."):
            # Wildcard: *.example.com must match a SUBDOMAIN of example.com
            # (e.g. api.example.com, www.example.com) — but NOT the bare domain
            # (example.com) and NOT a subdomain of a different domain
            # (e.g. notevilexample.com).
            suffix = self.host[1:]  # ".example.com"
            # host must end with ".example.com" (with the dot — this is what
            # makes it a subdomain rather than the bare domain or a lookalike).
            if not host.endswith(suffix):
                return False
            # The part before ".example.com" must be non-empty (i.e. there
            # must be a subdomain).
            prefix = host[:-len(suffix)]
            if not prefix:
                return False
        else:
            if host != self.host:
                return False

        # Path prefix match (case-sensitive — paths usually are)
        if not path.startswith(self.path_prefix):
            return False

        return True


@dataclass
class Scope:
    """The full scope allow-list. A request is in-scope iff ANY rule matches."""

    rules: tuple[ScopeRule, ...] = ()

    def __post_init__(self):
        if not self.rules:
            raise ValueError(
                "ADECT refuses to run with an empty scope. "
                "Add at least one ScopeRule. (Design §8: scope is non-negotiable.)"
            )

    def is_in_scope(self, url: str) -> bool:
        return any(r.matches(url) for r in self.rules)

    def enforce(self, req: Request) -> None:
        """Raise if request is out of scope. Called before every send."""
        if not self.is_in_scope(req.url):
            raise ScopeViolation(
                f"Request to {req.url} is OUT OF SCOPE. Refusing to send. "
                f"Allowed rules: {[r.host + r.path_prefix for r in self.rules]}"
            )

    @classmethod
    def from_strings(cls, specs: list[str]) -> "Scope":
        """Build a Scope from strings like 'example.com:/api/' or '*.example.com:/'."""
        rules = []
        for spec in specs:
            if ":" in spec:
                host, _, path = spec.partition(":")
                path = path or "/"
            else:
                host, path = spec, "/"
            if not host:
                raise ValueError(f"Bad scope spec (empty host): {spec!r}")
            rules.append(ScopeRule(host=host.lower(), path_prefix=path))
        return cls(rules=tuple(rules))


class ScopeViolation(RuntimeError):
    """Raised when a request falls outside the configured scope."""


# ──────────────────────────────────────────────────────────────────────────────
# Safe-method gate
# ──────────────────────────────────────────────────────────────────────────────


class SafetyViolation(RuntimeError):
    """Raised when a state-changing method is attempted without opt-in."""


@dataclass
class SafetyPolicy:
    """Controls what HTTP methods are permitted. (Design §8.)"""

    allow_state_changing: bool = False  # default: read-only
    allowed_methods: frozenset[HTTPMethod] = frozenset({
        HTTPMethod.GET, HTTPMethod.HEAD, HTTPMethod.OPTIONS,
    })

    def enforce(self, req: Request) -> None:
        if req.method not in self.allowed_methods and not (
            req.method.is_state_changing and self.allow_state_changing
        ):
            raise SafetyViolation(
                f"Method {req.method.value} is not permitted under the current "
                f"safety policy (allow_state_changing={self.allow_state_changing}). "
                f"State-changing tests must be explicitly opted in."
            )


# ──────────────────────────────────────────────────────────────────────────────
# Rate limiter — token bucket per host
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class RateLimiter:
    """Token-bucket rate limiter, per host. Thread-safe.

    Configurable requests-per-second and burst. Blocks (sleeps) when the
    bucket is empty — never silently drops or errors. This is so the tool
    never DoSes the target (Design §8).
    """

    rps: float = 5.0           # sustained rate
    burst: int = 10            # max burst
    _buckets: dict[str, tuple[float, float]] = field(default_factory=dict)
    # bucket = (tokens, last_refill_time)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self):
        if self.rps <= 0:
            raise ValueError("rps must be positive")
        if self.burst <= 0:
            raise ValueError("burst must be positive")

    def acquire(self, url: str) -> None:
        """Block until a token is available for this URL's host.

        Thread-safe: the lock is held only for the bucket arithmetic, NOT
        during the sleep. Other threads can proceed (or sleep themselves)
        concurrently. After sleeping, we re-check the bucket to consume the
        token atomically — this prevents the previous bug where the wait
        time was wasted (the bucket was set to 0.0 regardless of how long
        we actually slept).
        """
        host = (urlparse(url).hostname or "").lower()
        while True:
            with self._lock:
                now = time.monotonic()
                tokens, last = self._buckets.get(host, (float(self.burst), now))
                # Refill based on actual elapsed time since last refill
                elapsed = now - last
                tokens = min(self.burst, tokens + elapsed * self.rps)
                if tokens >= 1.0:
                    # Consume one token
                    tokens -= 1.0
                    self._buckets[host] = (tokens, now)
                    return
                # Not enough tokens — compute wait time
                wait = (1.0 - tokens) / self.rps
                # Save the refilled state (so other threads see updated tokens)
                self._buckets[host] = (tokens, now)
            # Sleep OUTSIDE the lock so other threads can proceed
            time.sleep(wait)


# ──────────────────────────────────────────────────────────────────────────────
# Backoff handler — for 429 / 503
# ──────────────────────────────────────────────────────────────────────────────


class Backoff:
    """Exponential backoff for 429/503 responses. (Design §8.)

    Thread-safe: all mutations of _attempts are guarded by a lock.
    """

    def __init__(self, base: float = 0.5, cap: float = 30.0, factor: float = 2.0):
        self.base = base
        self.cap = cap
        self.factor = factor
        self._attempts: dict[str, int] = {}
        self._lock = threading.Lock()

    def should_backoff(self, status: int) -> bool:
        return status in (429, 503)

    def next_delay(self, host: str) -> float:
        with self._lock:
            n = self._attempts.get(host, 0)
            delay = min(self.cap, self.base * (self.factor ** n))
            self._attempts[host] = n + 1
            return delay

    def reset(self, host: str) -> None:
        with self._lock:
            self._attempts.pop(host, None)


# ──────────────────────────────────────────────────────────────────────────────
# Combined policy — what a typical scan carries around
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class Policy:
    """Bundles all safety/scope/rate controls. Passed through the pipeline."""

    scope: Scope
    safety: SafetyPolicy = field(default_factory=SafetyPolicy)
    rate_limiter: RateLimiter = field(default_factory=RateLimiter)
    backoff: Backoff = field(default_factory=Backoff)
    max_retries: int = 3
    request_timeout: float = 30.0
    # TLS certificate verification. Default off because pentest targets often use
    # self-signed certs; set True to validate certificates (recommended for prod).
    verify_tls: bool = False

    def enforce_request(self, req: Request) -> None:
        """Full pre-flight check. Called before every HTTP send."""
        self.scope.enforce(req)
        self.safety.enforce(req)
