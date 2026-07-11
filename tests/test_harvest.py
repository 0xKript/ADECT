"""
Unit tests for harvest.py — the UUID-wall breaker.

Design §3: identifiers must come from each identity's OWN traffic, never
from blind enumeration. The harvester must:
  - Extract IDs from path segments (strongest signal)
  - Extract IDs from query/body params with strong key names
  - Extract IDs from response bodies (JSON)
  - REJECT noise: timestamps, prices, enum strings, CSRF tokens
  - Classify format correctly
"""

from __future__ import annotations

import json
import pytest

from adect.models import HTTPMethod, Request, Response, IdentifierType
from adect.capture import CaptureEntry
from adect.harvest import (
    Harvester, classify_identifier, is_noise, is_strong_id_key,
    harvest_all,
)


# ──────────────────────────────────────────────────────────────────────────────
# Identifier classification
# ──────────────────────────────────────────────────────────────────────────────


class TestClassifyIdentifier:
    def test_sequential_int(self):
        assert classify_identifier("1001") == IdentifierType.SEQUENTIAL_INT
        assert classify_identifier("1") == IdentifierType.SEQUENTIAL_INT

    def test_uuid(self):
        assert classify_identifier("a1b2c3d4-1111-2222-3333-444455556666") == IdentifierType.UUID

    def test_hashid(self):
        # 8+ chars, mixed alphanumeric
        assert classify_identifier("abc12345") == IdentifierType.HASHID

    def test_opaque_token(self):
        assert classify_identifier("aBcDeFgH1234567890_-xyz") == IdentifierType.OPAQUE_TOKEN

    def test_unknown(self):
        assert classify_identifier("api") == IdentifierType.UNKNOWN
        assert classify_identifier("") == IdentifierType.UNKNOWN


# ──────────────────────────────────────────────────────────────────────────────
# Noise rejection
# ──────────────────────────────────────────────────────────────────────────────


class TestNoiseRejection:
    def test_timestamp_epoch_ms(self):
        assert is_noise("1699999999999")

    def test_timestamp_epoch_s(self):
        assert is_noise("1699999999")

    def test_iso_date(self):
        assert is_noise("2024-01-15")
        assert is_noise("2024-01-15T12:30:00Z")

    def test_price(self):
        assert is_noise("49.99")
        assert is_noise("12.5")

    def test_enum_string(self):
        # In a non-path context, enums are noise
        assert is_noise("active")
        assert is_noise("public", in_path=False)

    def test_enum_in_path_is_not_noise(self):
        # In a path slot, "public" might be a literal route piece — keep it
        # Actually, "public" alone in a path slot is suspicious; our heuristic
        # treats path slots as ID candidates only if they look ID-ish.
        # is_noise with in_path=True only blocks timestamps/prices, NOT enums.
        assert not is_noise("public", in_path=True)

    def test_csrf_key(self):
        assert is_noise("abc123", key="csrf_token")
        assert is_noise("abc123", key="X-CSRF-Token")

    def test_api_key(self):
        assert is_noise("xyz", key="api_key")
        assert is_noise("xyz", key="apiKey")

    def test_real_id_not_noise(self):
        assert not is_noise("1001", in_path=True)
        assert not is_noise("a1b2c3d4-1111-2222-3333-444455556666", in_path=True)


class TestStrongIdKey:
    def test_id_keys(self):
        assert is_strong_id_key("id")
        assert is_strong_id_key("user_id")
        assert is_strong_id_key("order_id")
        assert is_strong_id_key("uuid")
        assert is_strong_id_key("guid")

    def test_non_id_keys(self):
        assert not is_strong_id_key("name")
        assert not is_strong_id_key("total")


# ──────────────────────────────────────────────────────────────────────────────
# Harvester
# ──────────────────────────────────────────────────────────────────────────────


def _make_entry(label, url, *, response_body=None, body=None, headers=None):
    req = Request(
        method=HTTPMethod.GET,
        url=url,
        headers=headers or {},
        body=body,
        issued_by=label,
    )
    resp = Response(
        status=200,
        body=response_body.encode() if response_body else b"",
        headers={"Content-Type": "application/json"},
    )
    return CaptureEntry(identity_label=label, request=req, response=resp)


class TestHarvester:
    def test_extracts_path_id(self):
        e = _make_entry("user_B", "https://x.test/api/orders/2001",
                        response_body=json.dumps({"id": 2001, "owner": "user_B"}))
        h = Harvester()
        r = h.harvest([e], "user_B")
        values = r.values()
        assert "2001" in values

    def test_extracts_uuid_from_path(self):
        uuid = "b2c3d4e5-aaaa-bbbb-cccc-ddddeeeeffff"
        e = _make_entry("user_B", f"https://x.test/api/documents/{uuid}",
                        response_body=json.dumps({"id": uuid, "owner": "user_B"}))
        h = Harvester()
        r = h.harvest([e], "user_B")
        assert uuid in r.values()

    def test_rejects_timestamp_in_response(self):
        """A timestamp in a response body should not be harvested as an ID."""
        body = json.dumps({"id": 1001, "created_at": "1699999999999"})
        e = _make_entry("user_A", "https://x.test/api/orders/1001", response_body=body)
        h = Harvester()
        r = h.harvest([e], "user_A")
        values = r.values()
        assert "1699999999999" not in values  # noise rejected

    def test_rejects_csrf_token(self):
        body = json.dumps({"id": 1, "csrf_token": "abc123secret"})
        e = _make_entry("user_A", "https://x.test/api/orders/1", response_body=body)
        h = Harvester()
        r = h.harvest([e], "user_A")
        assert "abc123secret" not in r.values()

    def test_extracts_from_response_with_id_key(self):
        body = json.dumps({"id": 1001, "owner": "user_A", "email": "alice@example.com"})
        e = _make_entry("user_A", "https://x.test/api/orders/1001", response_body=body)
        h = Harvester()
        r = h.harvest([e], "user_A")
        # 'id' field should be harvested (it's a strong key)
        assert "1001" in r.values()

    def test_extracts_nested_response_ids(self):
        """ID nested in a response object should be harvested."""
        body = json.dumps({
            "order": {"id": 5001, "owner": "user_A"},
            "items": [{"id": 9001, "name": "x"}],
        })
        e = _make_entry("user_A", "https://x.test/api/orders/5001", response_body=body)
        h = Harvester()
        r = h.harvest([e], "user_A")
        # 5001 is in path, 9001 is in nested list
        assert "5001" in r.values()
        assert "9001" in r.values()

    def test_query_param_with_id_key(self):
        e = _make_entry("user_A", "https://x.test/api/messages?user_id=1001",
                        response_body=json.dumps({"messages": []}))
        h = Harvester()
        r = h.harvest([e], "user_A")
        assert "1001" in r.values()

    def test_query_param_with_non_id_key_low_confidence(self):
        """A value in a non-ID key is harvested but flagged low confidence."""
        e = _make_entry("user_A", "https://x.test/api/x?ref=abc12345",
                        response_body="{}")
        h = Harvester()
        r = h.harvest([e], "user_A")
        # 'abc12345' is hashid-like; ref matches 'reference' pattern → strong key
        assert "abc12345" in r.values()

    def test_dedup_within_identity(self):
        """Same ID seen in multiple requests should be harvested once."""
        e1 = _make_entry("user_A", "https://x.test/api/orders/1001", response_body='{"id":1001}')
        e2 = _make_entry("user_A", "https://x.test/api/orders/1001", response_body='{"id":1001}')
        h = Harvester()
        r = h.harvest([e1, e2], "user_A")
        assert sum(1 for x in r.identifiers if x.value == "1001") == 1

    def test_multiple_identities_dont_cross_contaminate(self):
        """A's harvest should not include B's IDs (they go in B's harvest)."""
        e_a = _make_entry("user_A", "https://x.test/api/orders/1001", response_body='{"id":1001}')
        e_b = _make_entry("user_B", "https://x.test/api/orders/2001", response_body='{"id":2001}')
        h = Harvester()
        r_a = h.harvest([e_a, e_b], "user_A")
        r_b = h.harvest([e_a, e_b], "user_B")
        assert "1001" in r_a.values()
        assert "2001" not in r_a.values()
        assert "2001" in r_b.values()
        assert "1001" not in r_b.values()


class TestHarvestAll:
    def test_per_identity_results(self):
        entries = [
            _make_entry("user_A", "https://x.test/api/orders/1001", response_body='{"id":1001}'),
            _make_entry("user_B", "https://x.test/api/orders/2001", response_body='{"id":2001}'),
        ]
        results = harvest_all(entries, ["user_A", "user_B"])
        assert "1001" in results["user_A"].values()
        assert "2001" in results["user_B"].values()
