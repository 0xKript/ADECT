"""
Unit tests for graph.py — the false-positive killer.

Design §4: the ownership graph distinguishes:
  - OWNED: accessible to exactly one identity → fair game for crossfire
  - SHARED: accessible to multiple identities OR anonymous → NEVER reported
  - REFLECTION: the identity's own (used as oracle reference)

The SHARED label is the master false-positive killer. If it fails, the
entire precision claim collapses.
"""

from __future__ import annotations

import json
import pytest

from adect.models import (
    HTTPMethod, OwnershipLabel, Request, Response, IdentifierType,
)
from adect.capture import CaptureEntry, build_surface_map
from adect.harvest import Harvester, harvest_all
from adect.graph import build_ownership_graph, ResourceKey, OwnershipGraph


def _entry(label, url, *, body=None, response_body=None):
    req = Request(
        method=HTTPMethod.GET,
        url=url,
        headers={},
        body=body,
        issued_by=label,
    )
    resp = Response(
        status=200,
        body=(response_body or "").encode(),
        headers={"Content-Type": "application/json"},
    )
    return CaptureEntry(identity_label=label, request=req, response=resp)


class TestOwnershipLabels:
    def test_single_accessor_is_owned(self):
        """A resource accessed only by B → OWNED by B."""
        entries = [
            _entry("user_B", "https://x.test/api/orders/2001",
                   response_body=json.dumps({"id": 2001, "owner": "user_B"})),
        ]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {"user_B": h.harvest(entries, "user_B")}
        g = build_ownership_graph(sm, harvests)
        owned = g.owned_by("user_B")
        ids = {r.identifier for r in owned}
        assert "2001" in ids
        # Verify label
        for r in owned:
            if r.identifier == "2001":
                assert r.label == OwnershipLabel.OWNED
                assert r.owner == "user_B"

    def test_anonymous_access_makes_shared(self):
        """If anonymous accessed a resource, it's SHARED (never reported)."""
        entries = [
            _entry("user_B", "https://x.test/api/orders/2001",
                   response_body=json.dumps({"id": 2001, "owner": "user_B"})),
            _entry("anon", "https://x.test/api/orders/2001",
                   response_body=json.dumps({"id": 2001, "owner": "user_B"})),
        ]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {
            "user_B": h.harvest(entries, "user_B"),
            "anon": h.harvest(entries, "anon"),
        }
        g = build_ownership_graph(sm, harvests)
        shared = g.shared()
        ids = {r.identifier for r in shared}
        assert "2001" in ids

    def test_multiple_users_make_shared(self):
        """If A and B both accessed the same resource, it's SHARED."""
        entries = [
            _entry("user_A", "https://x.test/api/products/1",
                   response_body=json.dumps({"id": 1, "name": "Widget"})),
            _entry("user_B", "https://x.test/api/products/1",
                   response_body=json.dumps({"id": 1, "name": "Widget"})),
        ]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {
            "user_A": h.harvest(entries, "user_A"),
            "user_B": h.harvest(entries, "user_B"),
        }
        g = build_ownership_graph(sm, harvests)
        shared = g.shared()
        ids = {r.identifier for r in shared}
        assert "1" in ids

    def test_owned_not_in_shared(self):
        """A owned-by-B private resource is NOT in shared()."""
        entries = [
            _entry("user_B", "https://x.test/api/orders/2001",
                   response_body=json.dumps({"id": 2001, "owner": "user_B"})),
            _entry("user_A", "https://x.test/api/orders/1001",
                   response_body=json.dumps({"id": 1001, "owner": "user_A"})),
        ]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {
            "user_A": h.harvest(entries, "user_A"),
            "user_B": h.harvest(entries, "user_B"),
        }
        g = build_ownership_graph(sm, harvests)
        shared_ids = {r.identifier for r in g.shared()}
        assert "1001" not in shared_ids
        assert "2001" not in shared_ids

    def test_public_catalog_different_ids_is_shared(self):
        """Public catalog reached by different users at DIFFERENT ids → SHARED."""
        entries = [
            _entry("user_A", "https://x.test/api/products/1",
                   response_body=json.dumps({"id": 1, "name": "Widget", "price": 9.99})),
            _entry("user_A", "https://x.test/api/products/2",
                   response_body=json.dumps({"id": 2, "name": "Gadget", "price": 19.99})),
            _entry("user_B", "https://x.test/api/products/3",
                   response_body=json.dumps({"id": 3, "name": "Gizmo", "price": 29.99})),
        ]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {"user_A": h.harvest(entries, "user_A"),
                    "user_B": h.harvest(entries, "user_B")}
        g = build_ownership_graph(sm, harvests)
        shared_ids = {r.identifier for r in g.shared()}
        assert {"1", "2", "3"} <= shared_ids
        assert g.all_owned() == []

    def test_private_pii_without_owner_field_stays_owned(self):
        """A PII resource (ssn) with NO owner field must stay OWNED (IDOR target)."""
        entries = [
            _entry("user_A", "https://x.test/api/accounts/9001",
                   response_body=json.dumps({"id": "9001", "ssn": "111-22-3333"})),
            _entry("user_B", "https://x.test/api/accounts/9002",
                   response_body=json.dumps({"id": "9002", "ssn": "222-33-4444"})),
        ]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {"user_A": h.harvest(entries, "user_A"),
                    "user_B": h.harvest(entries, "user_B")}
        g = build_ownership_graph(sm, harvests)
        owned_ids = {r.identifier for r in g.all_owned()}
        assert "9001" in owned_ids and "9002" in owned_ids


class TestLegitResponse:
    def test_owner_response_stored(self):
        """The graph stores B's legit response for the oracle."""
        body = json.dumps({"id": 2001, "owner": "user_B", "address": "34 Bob Ave"})
        entries = [_entry("user_B", "https://x.test/api/orders/2001", response_body=body)]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {"user_B": h.harvest(entries, "user_B")}
        g = build_ownership_graph(sm, harvests)
        owned = g.owned_by("user_B")
        for r in owned:
            if r.identifier == "2001":
                assert r.legit_response is not None
                assert b"34 Bob Ave" in r.legit_response.body


class TestIsOwnedBy:
    def test_is_owned_by_true(self):
        entries = [_entry("user_B", "https://x.test/api/orders/2001",
                          response_body=json.dumps({"id": 2001}))]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {"user_B": h.harvest(entries, "user_B")}
        g = build_ownership_graph(sm, harvests)
        assert g.is_owned_by("2001", "user_B")
        assert not g.is_owned_by("2001", "user_A")

    def test_is_owned_by_for_list_check(self):
        """The oracle uses is_owned_by to confirm list-endpoint IDOR."""
        entries = [
            _entry("user_A", "https://x.test/api/orders/1001",
                   response_body='{"id":1001,"owner":"user_A"}'),
            _entry("user_B", "https://x.test/api/orders/2001",
                   response_body='{"id":2001,"owner":"user_B"}'),
        ]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {
            "user_A": h.harvest(entries, "user_A"),
            "user_B": h.harvest(entries, "user_B"),
        }
        g = build_ownership_graph(sm, harvests)
        assert g.is_owned_by("1001", "user_A")
        assert g.is_owned_by("2001", "user_B")
        assert not g.is_owned_by("1001", "user_B")


class TestPatternToIdentifiers:
    def test_indexes_identifiers_per_pattern(self):
        entries = [
            _entry("user_A", "https://x.test/api/orders/1001", response_body='{"id":1001}'),
            _entry("user_A", "https://x.test/api/orders/1002", response_body='{"id":1002}'),
            _entry("user_B", "https://x.test/api/orders/2001", response_body='{"id":2001}'),
        ]
        sm = build_surface_map(entries)
        h = Harvester()
        harvests = {
            "user_A": h.harvest(entries, "user_A"),
            "user_B": h.harvest(entries, "user_B"),
        }
        g = build_ownership_graph(sm, harvests)
        ids = g.identifiers_for_pattern("/api/orders/{id}")
        assert "1001" in ids
        assert "1002" in ids
        assert "2001" in ids
