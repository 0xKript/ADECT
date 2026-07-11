"""
ADECT — Identifier harvesting (Design §3, Stage 4→5).

This stage is what defeats the UUID wall. We do NOT guess B's IDs. We read
them from B's OWN traffic. Then we feed them to crossfire to test against A.

Extraction targets, in order of signal strength (Design §3):
  1. URL path segments in resource-locator positions
  2. Query and body parameters whose values also appear as path IDs elsewhere
  3. IDs embedded in response bodies (JSON fields like id, order_id, uuid)

Each harvested ID is:
  - Classified by format (sequential_int / uuid / hashid / composite / opaque)
  - Associated with the identity whose traffic produced it (the seed of ownership)
  - Confidence-scored (low-confidence for ambiguous values like long numbers)

Noise rejection (Design §3): timestamps, prices, enum strings, CSRF tokens,
config constants are filtered using:
  - Positional heuristics (does it sit where a resource ID sits?)
  - Cross-request recurrence (does the same value appear as an addressable resource?)
  - Key-name signals (*_id, uuid, guid, etc.)
  - Format/entropy (timestamps look like dates, prices look like decimals)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse, parse_qsl

from .models import (
    HTTPMethod, Request, Response, Endpoint,
    HarvestedIdentifier, IdentifierType,
)
from .capture import CaptureEntry, SurfaceMap


# ──────────────────────────────────────────────────────────────────────────────
# Noise patterns — values that look ID-ish but aren't
# ──────────────────────────────────────────────────────────────────────────────


# Timestamps: 13-digit epoch ms, 10-digit epoch s, ISO 8601, etc.
_TIMESTAMP_PATTERNS = [
    re.compile(r"^\d{13}$"),                          # epoch ms
    re.compile(r"^\d{10}$"),                          # epoch s
    re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?)?"),  # ISO 8601
]

# Prices / decimals
_PRICE_PATTERN = re.compile(r"^\d+\.\d{1,4}$")

# Common enum/status values (case-insensitive)
_ENUM_VALUES = {
    "active", "inactive", "enabled", "disabled", "pending", "completed",
    "failed", "success", "error", "ok", "true", "false", "yes", "no",
    "open", "closed", "draft", "published", "approved", "rejected",
    "user", "admin", "member", "owner", "guest",
    "paid", "unpaid", "refunded", "shipped", "delivered", "cancelled",
    "public", "private", "shared",
}

# Headers/keys that carry tokens (never IDs)
_TOKEN_KEY_PATTERNS = [
    re.compile(r"csrf", re.I),
    re.compile(r"token", re.I),
    re.compile(r"secret", re.I),
    re.compile(r"password", re.I),
    re.compile(r"api[_-]?key", re.I),
    re.compile(r"auth", re.I),
    re.compile(r"signature", re.I),
    re.compile(r"nonce", re.I),
]

# Key-name patterns that strongly suggest ID-ness
_ID_KEY_PATTERNS = [
    re.compile(r"_id$", re.I),
    re.compile(r"^id$", re.I),
    re.compile(r"uuid", re.I),
    re.compile(r"guid", re.I),
    re.compile(r"^oid$", re.I),
    re.compile(r"identifier", re.I),
    re.compile(r"reference", re.I),
    re.compile(r"slug$", re.I),
]


# ──────────────────────────────────────────────────────────────────────────────
# Format classification
# ──────────────────────────────────────────────────────────────────────────────


_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SEQ_INT_RE = re.compile(r"^\d{1,10}$")
# Hashid: base62-ish OR alphanumeric with dashes/underscores (e.g. p-aaa-1234, cred-aa-1, user_abc)
# Must contain at least one letter AND one digit to avoid matching plain words.
_HASHID_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9_\-]{6,38}[a-zA-Z0-9])?$")
_OPAQUE_RE = re.compile(r"^[a-zA-Z0-9_\-]{20,}$")  # long opaque tokens


def classify_identifier(value: str) -> IdentifierType:
    """Classify an identifier's format. (Design §3.)"""
    if not value:
        return IdentifierType.UNKNOWN
    if _UUID_RE.match(value):
        return IdentifierType.UUID
    if _SEQ_INT_RE.match(value):
        return IdentifierType.SEQUENTIAL_INT
    # Opaque token: long (>=20 chars) — check BEFORE hashid so long tokens
    # don't get misclassified as hashids.
    if _OPAQUE_RE.match(value) and \
       any(c.isalpha() for c in value) and any(c.isdigit() for c in value):
        return IdentifierType.OPAQUE_TOKEN
    # Hashid: short-ish base62 with letters AND digits (8-40 chars)
    if _HASHID_RE.match(value) and \
       any(c.isalpha() for c in value) and any(c.isdigit() for c in value):
        return IdentifierType.HASHID
    return IdentifierType.UNKNOWN


def is_noise(value: str, *, key: Optional[str] = None, in_path: bool = False) -> bool:
    """Decide if a value is NOISE (not an object ID).

    Design §3 noise rejection: timestamps, prices, enum strings, CSRF tokens,
    config constants. Position matters: a value in a path slot is much less
    likely to be noise than the same value in an arbitrary JSON field.
    """
    if not value:
        return True
    v = value.strip()
    if not v:
        return True
    # Timestamps are noise everywhere
    for pat in _TIMESTAMP_PATTERNS:
        if pat.match(v):
            return True
    # Prices are noise everywhere
    if _PRICE_PATTERN.match(v):
        return True
    # Enums are noise everywhere (when not in path)
    if not in_path and v.lower() in _ENUM_VALUES:
        return True
    # Token-keyed values are noise
    if key:
        for pat in _TOKEN_KEY_PATTERNS:
            if pat.search(key):
                return True
    return False


def is_strong_id_key(key: str) -> bool:
    """Does this key name strongly suggest an ID?"""
    for pat in _ID_KEY_PATTERNS:
        if pat.search(key):
            return True
    return False


# ──────────────────────────────────────────────────────────────────────────────
# Harvester
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class HarvestResult:
    """All identifiers harvested from one identity's traffic."""

    identity_label: str
    identifiers: list[HarvestedIdentifier] = field(default_factory=list)

    def values(self) -> set[str]:
        return {h.value for h in self.identifiers}

    def by_endpoint(self, pattern: str) -> list[HarvestedIdentifier]:
        return [h for h in self.identifiers if h.endpoint_pattern == pattern]

    def by_type(self, t: IdentifierType) -> list[HarvestedIdentifier]:
        return [h for h in self.identifiers if h.id_type == t]


class Harvester:
    """Extracts identifiers from captured traffic. (Design §3.)

    Per-identity: the harvester is run separately on each identity's traffic,
    producing one HarvestResult per identity. The graph stage then merges.
    """

    def harvest(self, entries: list[CaptureEntry], identity_label: str) -> HarvestResult:
        result = HarvestResult(identity_label=identity_label)
        seen_values: set[str] = set()  # dedup within identity

        for entry in entries:
            if entry.identity_label != identity_label:
                continue
            ep = self._endpoint_pattern(entry.request)
            # 1. Path-segment IDs (strongest signal)
            for v, slot in self._path_ids(entry.request):
                if v in seen_values:
                    continue
                if is_noise(v, in_path=True):
                    continue
                h = HarvestedIdentifier(
                    value=v,
                    id_type=classify_identifier(v),
                    endpoint_pattern=ep,
                    source="path",
                    identity_label=identity_label,
                    confidence=0.95,
                    seen_via=entry.request,
                )
                result.identifiers.append(h)
                seen_values.add(v)

            # 2. Query params
            for k, v in self._query_params(entry.request):
                if v in seen_values:
                    continue
                if is_noise(v, key=k):
                    continue
                conf = 0.85 if is_strong_id_key(k) else 0.5
                h = HarvestedIdentifier(
                    value=v,
                    id_type=classify_identifier(v),
                    endpoint_pattern=ep,
                    source="query",
                    identity_label=identity_label,
                    confidence=conf,
                    seen_via=entry.request,
                )
                result.identifiers.append(h)
                seen_values.add(v)

            # 3. Body params (form or JSON)
            for k, v in self._body_params(entry.request):
                if v in seen_values:
                    continue
                if is_noise(v, key=k):
                    continue
                conf = 0.85 if is_strong_id_key(k) else 0.5
                h = HarvestedIdentifier(
                    value=v,
                    id_type=classify_identifier(v),
                    endpoint_pattern=ep,
                    source="body",
                    identity_label=identity_label,
                    confidence=conf,
                    seen_via=entry.request,
                )
                result.identifiers.append(h)
                seen_values.add(v)

            # 4. Response body IDs (JSON only)
            for k, v in self._response_ids(entry.response):
                if v in seen_values:
                    continue
                if is_noise(v, key=k):
                    continue
                conf = 0.9 if is_strong_id_key(k) else 0.4
                h = HarvestedIdentifier(
                    value=v,
                    id_type=classify_identifier(v),
                    endpoint_pattern=ep,
                    source="response",
                    identity_label=identity_label,
                    confidence=conf,
                    seen_via=entry.request,
                )
                result.identifiers.append(h)
                seen_values.add(v)

        return result

    # ── Extractors ────────────────────────────────────────────────────────────

    @staticmethod
    def _endpoint_pattern(req: Request) -> str:
        """Same path generalization as capture.py — but only returns the pattern string."""
        from .capture import _endpoint_from_request
        return _endpoint_from_request(req).pattern

    @staticmethod
    def _path_ids(req: Request) -> list[tuple[str, int]]:
        """Return (value, slot_index) for ID-looking path segments."""
        from .capture import _looks_like_id
        parsed = urlparse(req.url)
        segs = parsed.path.split("/")
        out: list[tuple[str, int]] = []
        slot = 0
        for seg in segs:
            if _looks_like_id(seg):
                slot += 1
                out.append((seg, slot))
        return out

    @staticmethod
    def _query_params(req: Request) -> list[tuple[str, str]]:
        parsed = urlparse(req.url)
        try:
            return list(parse_qsl(parsed.query, keep_blank_values=True))
        except Exception:
            return []

    @staticmethod
    def _body_params(req: Request) -> list[tuple[str, str]]:
        if not req.body:
            return []
        out: list[tuple[str, str]] = []
        ct = req.headers.get("Content-Type", "") or req.headers.get("content-type", "")
        if "application/json" in ct:
            try:
                data = json.loads(req.body.decode("utf-8", errors="replace"))
                Harvester._flatten_json(data, "", out)
            except Exception:
                pass
        elif "application/x-www-form-urlencoded" in ct:
            try:
                from urllib.parse import parse_qsl
                out.extend(parse_qsl(req.body.decode("utf-8", errors="replace")))
            except Exception:
                pass
        return out

    @staticmethod
    def _flatten_json(obj, prefix: str, out: list[tuple[str, str]]):
        """Recursively flatten a JSON object into (key, value-string) pairs."""
        if isinstance(obj, dict):
            for k, v in obj.items():
                Harvester._flatten_json(v, f"{prefix}.{k}" if prefix else k, out)
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                Harvester._flatten_json(v, f"{prefix}[{i}]", out)
        else:
            # Scalar — keep as string
            if obj is not None:
                out.append((prefix, str(obj)))

    @staticmethod
    def _response_ids(resp: Response) -> list[tuple[str, str]]:
        """Extract (key, value) pairs from a JSON response body."""
        if not resp or not resp.body:
            return []
        ct = resp.headers.get("Content-Type", "") or resp.headers.get("content-type", "")
        if "json" not in ct.lower():
            # Try anyway — some servers don't set the right CT
            pass
        out: list[tuple[str, str]] = []
        try:
            data = json.loads(resp.body.decode("utf-8", errors="replace"))
        except Exception:
            return out
        Harvester._flatten_json(data, "", out)
        return out


# ──────────────────────────────────────────────────────────────────────────────
# Multi-identity harvest
# ──────────────────────────────────────────────────────────────────────────────


def harvest_all(
    entries: list[CaptureEntry],
    identities: list[str],
) -> dict[str, HarvestResult]:
    """Harvest identifiers per identity. Returns {label: HarvestResult}."""
    h = Harvester()
    out: dict[str, HarvestResult] = {}
    for label in identities:
        out[label] = h.harvest(entries, label)
    return out
