"""
Unit tests for capture.py — HAR import + surface map building.

These tests verify the surface map can be built from captured traffic
correctly, which the harvest stage depends on.
"""

from __future__ import annotations

import json
import pytest
from pathlib import Path

from adect.models import HTTPMethod, Request, Response
from adect.capture import (
    CaptureEntry, SurfaceMap, build_surface_map,
    import_har, _endpoint_from_request, _looks_like_id,
)


# ──────────────────────────────────────────────────────────────────────────────
# ID segment detection
# ──────────────────────────────────────────────────────────────────────────────


class TestLooksLikeId:
    def test_digits(self):
        assert _looks_like_id("1001")

    def test_uuid(self):
        assert _looks_like_id("a1b2c3d4-1111-2222-3333-444455556666")

    def test_hashid(self):
        assert _looks_like_id("abc12345")

    def test_literal_route(self):
        assert not _looks_like_id("api")
        assert not _looks_like_id("v1")
        assert not _looks_like_id("orders")

    def test_empty(self):
        assert not _looks_like_id("")


# ──────────────────────────────────────────────────────────────────────────────
# Endpoint pattern inference
# ──────────────────────────────────────────────────────────────────────────────


class TestEndpointInference:
    def test_sequential_id_pattern(self):
        req = Request(method=HTTPMethod.GET, url="https://x.test/api/orders/1001")
        ep = _endpoint_from_request(req)
        assert ep.pattern == "/api/orders/{id}"
        assert ep.parameter_slots.get(1) == ["1001"]

    def test_uuid_pattern(self):
        uuid = "a1b2c3d4-1111-2222-3333-444455556666"
        req = Request(method=HTTPMethod.GET, url=f"https://x.test/api/documents/{uuid}")
        ep = _endpoint_from_request(req)
        assert ep.pattern == "/api/documents/{id}"
        assert ep.parameter_slots.get(1) == [uuid]

    def test_no_id_pattern(self):
        req = Request(method=HTTPMethod.GET, url="https://x.test/api/messages")
        ep = _endpoint_from_request(req)
        assert ep.pattern == "/api/messages"
        assert ep.parameter_slots == {}


# ──────────────────────────────────────────────────────────────────────────────
# Surface map
# ──────────────────────────────────────────────────────────────────────────────


def _entry(label, url, body=None, response_body=None):
    req = Request(method=HTTPMethod.GET, url=url, body=body, issued_by=label)
    resp = Response(status=200, body=(response_body or "").encode())
    return CaptureEntry(identity_label=label, request=req, response=resp)


class TestSurfaceMap:
    def test_add_entry_indexes_endpoint(self):
        sm = SurfaceMap()
        sm.add_entry(_entry("user_A", "https://x.test/api/orders/1001"))
        assert "GET /api/orders/{id}" in sm.endpoint_keys()

    def test_add_entry_merges_parameter_slots(self):
        sm = SurfaceMap()
        sm.add_entry(_entry("user_A", "https://x.test/api/orders/1001"))
        sm.add_entry(_entry("user_A", "https://x.test/api/orders/1002"))
        ep = sm.endpoints["GET /api/orders/{id}"]
        assert set(ep.parameter_slots[1]) == {"1001", "1002"}

    def test_add_entry_indexes_by_identity(self):
        sm = SurfaceMap()
        sm.add_entry(_entry("user_A", "https://x.test/api/orders/1001"))
        sm.add_entry(_entry("user_B", "https://x.test/api/orders/2001"))
        assert len(sm.entries_for("/api/orders/{id}", "user_A")) == 1
        assert len(sm.entries_for("/api/orders/{id}", "user_B")) == 1

    def test_untagged_entry_rejected(self):
        """CaptureEntry requires identity_label — untagged traffic is useless."""
        with pytest.raises(ValueError):
            CaptureEntry(
                identity_label="",
                request=Request(method=HTTPMethod.GET, url="https://x.test/x"),
                response=Response(status=200),
            )


# ──────────────────────────────────────────────────────────────────────────────
# HAR import
# ──────────────────────────────────────────────────────────────────────────────


class TestHarImport:
    def test_imports_har(self, tmp_path: Path):
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://x.test/api/orders/1001",
                            "headers": [{"name": "Authorization", "value": "Bearer x"}],
                            "cookies": [{"name": "session", "value": "abc"}],
                        },
                        "response": {
                            "status": 200,
                            "headers": [{"name": "Content-Type", "value": "application/json"}],
                            "content": {"text": '{"id":1001}'},
                        },
                    },
                ]
            }
        }
        p = tmp_path / "test.har"
        p.write_text(json.dumps(har))
        entries = import_har(p, identity_label="user_A")
        assert len(entries) == 1
        e = entries[0]
        assert e.identity_label == "user_A"
        assert e.request.method == HTTPMethod.GET
        assert e.request.url == "https://x.test/api/orders/1001"
        assert e.request.headers["Authorization"] == "Bearer x"
        assert e.request.cookies["session"] == "abc"
        assert e.response.status == 200
        assert b'"id":1001' in e.response.body
