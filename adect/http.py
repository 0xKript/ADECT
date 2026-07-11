"""
ADECT — HTTP execution layer.

Wraps httpx with the policy (scope + safety + rate limit + backoff).
This is the ONLY place in the codebase that actually sends HTTP. Every
other module goes through `HttpClient.send()`.

Design §8: scope is enforced at execution time too (defense in depth),
in addition to matrix-generation-time checks.
"""

from __future__ import annotations

import time
from typing import Optional

import httpx

from .models import HTTPMethod, Request, Response
from .scope import Policy, ScopeViolation, SafetyViolation


class HttpClient:
    """Synchronous HTTP client with policy enforcement.

    Synchronous is intentional: the test matrix is bounded and per-request
    latency dominates. Async would complicate the policy enforcement (rate
    limiter, backoff) for no real win at v1 scale. (Design §3.6 — no feature
    bloat; choose simple over clever.)
    """

    def __init__(self, policy: Policy, client: Optional[httpx.Client] = None):
        self.policy = policy
        # Allow caller to inject a custom client (e.g. ASGI transport for tests)
        self._client = client or httpx.Client(
            timeout=policy.request_timeout,
            follow_redirects=False,
            # Default off (pentest targets often have self-signed certs); the
            # operator can turn verification on via policy.verify_tls.
            verify=policy.verify_tls,
        )
        self._closed = False

    def send(self, req: Request, enforce_policy: bool = True) -> Response:
        """Send a request, return Response. Enforces scope+safety+rate.

        On 429/503: backs off and retries up to policy.max_retries.
        On network error: returns Response(status=0, ...) — caller decides.
        """
        if enforce_policy:
            self.policy.enforce_request(req)

        host = self._host_of(req.url)
        last_response: Optional[Response] = None

        for attempt in range(self.policy.max_retries + 1):
            # Rate limit (blocks until token available)
            self.policy.rate_limiter.acquire(req.url)

            try:
                raw = self._client.request(
                    method=req.method.value,
                    url=req.url,
                    headers=self._merge_headers(req),
                    content=req.body,
                )
                resp = Response(
                    status=raw.status_code,
                    headers=dict(raw.headers),
                    body=raw.content,
                    elapsed_ms=raw.elapsed.total_seconds() * 1000.0,
                )
            except Exception as e:
                # Network error: return zero-status response
                return Response(status=0, body=str(e).encode(), elapsed_ms=0.0)

            last_response = resp

            if self.policy.backoff.should_backoff(resp.status) and attempt < self.policy.max_retries:
                delay = self.policy.backoff.next_delay(host)
                time.sleep(delay)
                continue

            # Success or non-backoff error → done
            self.policy.backoff.reset(host)
            return resp

        # Exhausted retries
        self.policy.backoff.reset(host)
        return last_response or Response(status=0)

    def _merge_headers(self, req: Request) -> dict[str, str]:
        """Merge Request.headers and Request.cookies into one headers dict.

        Cookies are passed via the Cookie header (httpx ≥0.28 deprecates
        per-request cookies=). This keeps a single transport channel and
        avoids any ambiguity about which cookies get sent.
        """
        h = dict(req.headers)
        if req.cookies:
            # If a Cookie header is already present, append; else create
            existing = h.get("Cookie", "") or h.get("cookie", "")
            new = "; ".join(f"{k}={v}" for k, v in req.cookies.items())
            h["Cookie"] = f"{existing}; {new}".strip("; ") if existing else new
        return h

    @staticmethod
    def _host_of(url: str) -> str:
        from urllib.parse import urlparse
        return (urlparse(url).hostname or "").lower()

    def close(self):
        if not self._closed:
            self._client.close()
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


# ──────────────────────────────────────────────────────────────────────────────
# Test transport — routes requests to a WSGI app (the benchmark) in-process
# ──────────────────────────────────────────────────────────────────────────────


class WSGITestClient(httpx.Client):
    """httpx.Client that routes through a WSGI app — for in-process testing.

    Lets us run ADECT against the benchmark Flask app without a network.
    """


def make_wsgi_client(wsgi_app, *, base_url: str = "http://adect.test") -> httpx.Client:
    """Build an httpx.Client backed by a WSGI app. Used in tests/benchmark."""
    transport = httpx.WSGITransport(app=wsgi_app)
    return httpx.Client(transport=transport, base_url=base_url, follow_redirects=False)
