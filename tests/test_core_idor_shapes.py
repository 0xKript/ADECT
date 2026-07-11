"""
Regression tests for CORE IDOR-shape coverage — the tool's fundamental job.

These lock in five fixes for real bugs found by attacking the core idea with the
data shapes real apps actually use (not just the JSON/path-id happy path):

  1. Query-string IDOR   — GET /api/orders?id=5001   must produce a testable resource
  2. Body/POST IDOR      — POST /api/fetch {"invoice_id":..} must produce a testable resource
  3. Non-JSON (HTML) PII — a private HTML page must NOT be mis-downgraded to SHARED
  4. base64 HAR content  — Burp/Chrome base64 bodies must be decoded, not stored raw
  5. No-op auth swap     — auth-in-URL / empty attacker creds must NEVER be CONFIRMED

Each mirrors a scenario where a correct scanner must behave a specific way.
"""

from __future__ import annotations

import json
import base64
import tempfile
from pathlib import Path

from adect.models import (
    AttemptResult, CrossFireAttempt, Endpoint, HTTPMethod, IdentifierType,
    OwnershipLabel, Request, Resource, Response, Verdict,
)
from adect.models import TestClass as TClass  # aliased so pytest doesn't try to collect it
from adect.capture import CaptureEntry, build_surface_map, import_har
from adect.harvest import Harvester
from adect.graph import (
    build_ownership_graph, _response_has_owner_linkage, _query_or_body_resource_id,
)
from adect.oracle import Oracle, OracleInput


def _get_entry(label, url, response_body):
    req = Request(method=HTTPMethod.GET, url=url, headers={}, issued_by=label)
    resp = Response(status=200, body=response_body.encode(),
                    headers={"Content-Type": "application/json"})
    return CaptureEntry(identity_label=label, request=req, response=resp)


def _graph_for(entries):
    sm = build_surface_map(entries)
    h = Harvester()
    harvests = {e.identity_label: h.harvest(entries, e.identity_label) for e in entries}
    return build_ownership_graph(sm, harvests)


# ── Bug 1: query-string IDOR ────────────────────────────────────────────────

class TestQueryStringIdor:
    def test_query_id_creates_testable_resource(self):
        """GET /api/orders?id=5001 must yield an OWNED resource WITH a legit_response
        (else build_matrix skips it and query-string IDOR is silently missed)."""
        entries = [
            _get_entry("alice", "https://x.test/api/orders?id=5001",
                       json.dumps({"order_id": "5001", "owner": "alice", "ssn": "601-11-2233"})),
            _get_entry("bob", "https://x.test/api/orders?id=5002",
                       json.dumps({"order_id": "5002", "owner": "bob", "ssn": "602-44-5566"})),
        ]
        g = _graph_for(entries)
        res = {r.identifier: r for r in g.all_owned()}
        assert "5001" in res and "5002" in res
        assert res["5001"].owner == "alice"
        assert res["5001"].legit_response is not None  # the fix
        assert res["5001"].identifier != "__collection__"

    def test_pagination_param_is_not_a_resource(self):
        """?page= / ?limit= must NOT be promoted to a resource id (no phantom / FP)."""
        req = Request(method=HTTPMethod.GET, url="https://x.test/api/feed?page=2&limit=10",
                      issued_by="alice")
        assert _query_or_body_resource_id(req) is None


# ── Bug 2: body/POST IDOR ───────────────────────────────────────────────────

class TestBodyIdor:
    def test_json_body_id_creates_testable_resource(self):
        body = json.dumps({"invoice_id": "5001"}).encode()
        req = Request(method=HTTPMethod.POST, url="https://x.test/api/fetch",
                      headers={"Content-Type": "application/json"}, body=body, issued_by="alice")
        resp = Response(status=200, headers={"Content-Type": "application/json"},
                        body=json.dumps({"invoice_id": "5001", "owner": "alice", "ssn": "601-11-2233"}).encode())
        entry = CaptureEntry(identity_label="alice", request=req, response=resp)
        assert _query_or_body_resource_id(req) == "5001"
        g = _graph_for([entry])
        # The POST-method resource for id 5001 must exist WITH a legit_response so
        # build_matrix can cross-test it (a harmless GET-keyed harvest duplicate may
        # also exist; select the POST one specifically).
        post_res = [r for r in g.all_owned()
                    if r.identifier == "5001" and r.endpoint.method == HTTPMethod.POST]
        assert post_res, "POST body-id resource was not created"
        assert post_res[0].legit_response is not None


# ── Bug 3: non-JSON (HTML) private resource must stay OWNED ──────────────────

class TestHtmlPiiLinkage:
    def test_html_with_ssn_is_private(self):
        resp = Response(status=200, headers={"Content-Type": "text/html"},
                        body=b"<html><body>Name: Alice N. SSN: 601-11-2233</body></html>")
        assert _response_has_owner_linkage(resp) is True

    def test_public_html_without_pii_is_not_private(self):
        resp = Response(status=200, headers={"Content-Type": "text/html"},
                        body=b"<html><body><h1>Wireless Mouse</h1><p>$19.99 In stock</p></body></html>")
        assert _response_has_owner_linkage(resp) is False

    def test_private_html_pages_stay_owned(self):
        """Two users each viewing their own private HTML account page (with PII) must
        stay OWNED (cross-testable), not be downgraded to a public SHARED surface."""
        entries = [
            CaptureEntry("alice",
                         Request(HTTPMethod.GET, "https://x.test/account/5001", issued_by="alice"),
                         Response(200, {"Content-Type": "text/html"},
                                  b"<html>Account 5001 SSN: 601-11-2233</html>")),
            CaptureEntry("bob",
                         Request(HTTPMethod.GET, "https://x.test/account/5002", issued_by="bob"),
                         Response(200, {"Content-Type": "text/html"},
                                  b"<html>Account 5002 SSN: 602-44-5566</html>")),
        ]
        g = _graph_for(entries)
        owned_ids = {r.identifier for r in g.all_owned()}
        assert "5001" in owned_ids and "5002" in owned_ids


# ── Bug 4: base64-encoded HAR content must be decoded ────────────────────────

class TestBase64Har:
    def test_response_base64_content_decoded(self):
        payload = json.dumps({"invoice_id": "5001", "owner": "alice", "ssn": "601-11-2233"})
        har = {"log": {"version": "1.2", "entries": [{
            "request": {"method": "GET", "url": "http://x.test/api/invoices/5001", "headers": []},
            "response": {"status": 200,
                         "headers": [{"name": "Content-Type", "value": "application/json"}],
                         "content": {"text": base64.b64encode(payload.encode()).decode(),
                                     "encoding": "base64"}},
        }]}}
        p = Path(tempfile.mkdtemp()) / "b64.har"
        p.write_text(json.dumps(har), encoding="utf-8")
        entries = import_har(p, identity_label="alice")
        body = entries[0].response.body.decode("utf-8", errors="replace")
        assert "601-11-2233" in body and '"owner": "alice"' in body

    def test_plain_text_content_still_works(self):
        har = {"log": {"entries": [{
            "request": {"method": "GET", "url": "http://x.test/api/x/1", "headers": []},
            "response": {"status": 200, "content": {"text": '{"id":"1"}'}},
        }]}}
        p = Path(tempfile.mkdtemp()) / "plain.har"
        p.write_text(json.dumps(har), encoding="utf-8")
        entries = import_har(p, identity_label="alice")
        assert entries[0].response.body == b'{"id":"1"}'


# ── Bug 5: no-op auth swap must never be CONFIRMED ──────────────────────────

class TestNoopSwap:
    def _resource(self, seen_via_req, legit):
        return Resource(
            endpoint=Endpoint(method=HTTPMethod.GET, pattern="/api/orders/{id}"),
            identifier="5001", id_type=IdentifierType.SEQUENTIAL_INT,
            owner="bob", label=OwnershipLabel.OWNED, accessed_by=("bob",),
            seen_via=seen_via_req, legit_response=legit,
        )

    def test_identical_wire_swap_is_review_not_confirmed(self):
        """If the attacker's replayed request is wire-identical to the victim's, the
        swap is a no-op (auth in URL / empty creds) and must NOT be CONFIRMED."""
        victim_body = json.dumps({"order_id": "5001", "owner": "bob", "ssn": "602-44-5566"})
        seen_via = Request(HTTPMethod.GET, "https://x.test/api/tok_bob/orders/5001",
                           headers={}, cookies={}, issued_by="bob")
        legit = Response(200, {"Content-Type": "application/json"}, victim_body.encode())
        resource = self._resource(seen_via, legit)
        # swapped request: identical wire (attacker contributed nothing)
        swapped = Request(HTTPMethod.GET, "https://x.test/api/tok_bob/orders/5001",
                          headers={}, cookies={}, issued_by="alice")
        attempt = CrossFireAttempt(attacker="alice", victim="bob", resource=resource,
                                   request=swapped, resp_b_legit=legit,
                                   test_class=TClass.HORIZONTAL)
        result = AttemptResult(attempt=attempt, response=legit)  # server returns victim data
        finding = Oracle().judge(OracleInput(attempt=attempt, result=result, resp_b_legit=legit))
        assert finding.verdict == Verdict.REVIEW  # NOT CONFIRMED

    def test_real_swap_still_confirms(self):
        """Control: a genuine swap (attacker auth differs) with leaked victim data
        must still be CONFIRMED — the guard must not suppress real findings."""
        victim_body = json.dumps({"order_id": "5001", "owner": "bob", "ssn": "602-44-5566"})
        seen_via = Request(HTTPMethod.GET, "https://x.test/api/orders/5001",
                           headers={"Authorization": "Bearer bob"}, cookies={}, issued_by="bob")
        legit = Response(200, {"Content-Type": "application/json"}, victim_body.encode())
        resource = self._resource(seen_via, legit)
        swapped = Request(HTTPMethod.GET, "https://x.test/api/orders/5001",
                          headers={"Authorization": "Bearer alice"}, cookies={}, issued_by="alice")
        attempt = CrossFireAttempt(attacker="alice", victim="bob", resource=resource,
                                   request=swapped, resp_b_legit=legit,
                                   test_class=TClass.HORIZONTAL)
        result = AttemptResult(attempt=attempt, response=legit)
        finding = Oracle().judge(OracleInput(attempt=attempt, result=result, resp_b_legit=legit))
        assert finding.verdict == Verdict.CONFIRMED
