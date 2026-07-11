"""
ADECT — Traffic capture & surface mapping (Design §4, Stage 2).

The PRIMARY source of truth is observed traffic, not a blind crawler.
This module imports captured traffic and emits a SurfaceMap — every
endpoint, method, and parameter observed, tagged with which identity
legitimately exercised it.

Two input modes (Design §2):
  - HAR import (preferred for tests + replay): ingest a HAR file tagged
    per identity.
  - Programmatic: tests can construct CaptureEntry objects directly.

Proxy mode (mitmproxy) is the production path, but it's optional and
pluggable — the core engine only consumes CaptureEntry, regardless of
how the entries were produced.

NOTE on tagging: each captured request MUST be associated with an identity.
This is what makes the ownership graph possible. An untagged request is
rejected — we never guess who issued it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, parse_qsl

from .models import HTTPMethod, Request, Response, Endpoint


# ──────────────────────────────────────────────────────────────────────────────
# Capture entry — one observed request/response pair, tagged by identity
# ──────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class CaptureEntry:
    """One captured HTTP exchange, tagged by which identity issued it.

    `identity_label` is MANDATORY — the surface map and ownership graph
    depend on knowing who legitimately accessed what. An untagged entry
    is useless and is rejected at construction.
    """

    identity_label: str
    request: Request
    response: Response

    def __post_init__(self):
        if not self.identity_label:
            raise ValueError(
                "CaptureEntry requires identity_label. Untagged traffic is "
                "useless — the ownership graph needs to know who issued it."
            )


# ──────────────────────────────────────────────────────────────────────────────
# Surface map — the output of this stage
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class SurfaceMap:
    """Every endpoint+method observed, with the identities that exercised them.

    This is the input to the harvest stage.
    """

    # method + pattern → Endpoint (with parameter_slots populated)
    endpoints: dict[str, Endpoint] = field(default_factory=dict)
    # (method, pattern, identity_label) → list of CaptureEntry
    entries: dict[tuple[str, str], list[CaptureEntry]] = field(default_factory=dict)

    def add_entry(self, entry: CaptureEntry) -> None:
        """Index an entry by endpoint pattern and identity."""
        ep = _endpoint_from_request(entry.request)
        key = ep.key()
        # Merge parameter slots
        if key in self.endpoints:
            existing = self.endpoints[key]
            merged_slots = dict(existing.parameter_slots)
            for slot, vals in ep.parameter_slots.items():
                merged = set(merged_slots.get(slot, [])) | set(vals)
                merged_slots[slot] = sorted(merged)
            self.endpoints[key] = Endpoint(
                method=existing.method,
                pattern=existing.pattern,
                parameter_slots=merged_slots,
                admin_tier_required=existing.admin_tier_required or ep.admin_tier_required,
                tenant_path_slot=existing.tenant_path_slot or ep.tenant_path_slot,
            )
        else:
            self.endpoints[key] = ep

        # Index entries by (pattern, identity)
        ek = (ep.pattern, entry.identity_label)
        self.entries.setdefault(ek, []).append(entry)

    def all_entries(self) -> list[CaptureEntry]:
        out: list[CaptureEntry] = []
        for v in self.entries.values():
            out.extend(v)
        return out

    def entries_for(self, pattern: str, identity_label: str) -> list[CaptureEntry]:
        return self.entries.get((pattern, identity_label), [])

    def endpoint_keys(self) -> list[str]:
        return sorted(self.endpoints.keys())


# ──────────────────────────────────────────────────────────────────────────────
# Endpoint pattern inference
# ──────────────────────────────────────────────────────────────────────────────


# Path segments that look like IDs (replaced with {id}, {id2}, ...).
# Conservative: we'd rather over-generalize (lose precision in pattern) than
# under-generalize (treat two calls to the same endpoint as different).
def _looks_like_id(seg: str) -> bool:
    """Decide if a URL path segment is an identifier vs a literal route piece.

    Heuristics (any one is sufficient):
      - All digits             → ID
      - UUID format            → ID
      - Long alphanumeric (>=8 chars, has digit) → ID (hashid/opaque)
      - Has a digit AND a dash/underscore (e.g. p-aaa-1, cred-aa-1, tenant_A1) → ID
      - Starts with a known ID prefix (p-, cred-, akia-, etc.) → ID
      - Long enough (>=12 chars) with mixed case or symbols → ID
    """
    if not seg:
        return False
    # All digits
    if seg.isdigit():
        return True
    # UUID-like (8-4-4-4-12 hex)
    if len(seg) == 36 and seg.count("-") == 4:
        return True
    # Long mixed alphanumeric with at least one digit (likely hashid/opaque)
    if len(seg) >= 8 and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg):
        return True
    # Has digit AND dash/underscore (e.g. p-aaa-1, cred-aa-1, user_1)
    if any(c.isdigit() for c in seg) and any(c in "-_" for c in seg) and any(c.isalpha() for c in seg):
        return True
    # Known ID prefixes (tenant_A, p-aaa-1, cred-aa-1, etc.)
    # These appear after a known resource word in the path
    _ID_PREFIXES = ("p-", "cred-", "akia-", "sk-", "tok_", "sess_", "csrf_")
    seg_lower = seg.lower()
    if any(seg_lower.startswith(p) for p in _ID_PREFIXES):
        return True
    # tenant_X pattern (tenant_A, tenant_B, etc.)
    if seg_lower.startswith("tenant_") and len(seg) > len("tenant_"):
        return True
    return False


def _endpoint_from_request(req: Request) -> Endpoint:
    """Normalize a request's URL into an Endpoint pattern.

    Example: GET https://x.test/api/orders/1001?foo=bar
      → Endpoint(GET, "/api/orders/{id}", parameter_slots={1: ["1001"]},
                 admin_tier_required=NONE, tenant_path_slot=0)

    Enhanced for vertical IDOR + multi-tenancy:
      - Infers admin_tier_required from path prefix (/admin/*, /staff/*, etc.)
      - Infers tenant_path_slot from /orgs/{org}/... or /tenants/{t}/... patterns
    """
    parsed = urlparse(req.url)
    segments = parsed.path.split("/")
    new_segs: list[str] = []
    slots: dict[int, list[str]] = {}
    slot_idx = 0
    # Track which slot (1-indexed) holds a tenant ID, if any
    tenant_path_slot = 0

    # Segments after these path components are treated as IDs even if they don't
    # look like IDs. Two kinds: key-style (/config/db, /keys/stripe) and tenant
    # containers (/orgs/acme, /tenants/globex) so real tenant names collapse to a
    # single {id} pattern (otherwise cross-tenant findings fragment per tenant).
    _KEY_STYLE_PARENTS = {
        "config", "credentials", "keys", "secrets", "tokens", "api-keys",
        "orgs", "tenants", "workspaces", "teams", "companies", "organizations", "accounts",
    }
    expecting_key_id = False

    for seg in segments:
        if expecting_key_id and seg and not _looks_like_id(seg):
            # Force-treat this segment as an ID (e.g. "db", "aws", "stripe")
            slot_idx += 1
            new_segs.append("{id}" if slot_idx == 1 else f"{{id{slot_idx}}}")
            slots[slot_idx] = [seg]
            expecting_key_id = False
            continue
        expecting_key_id = seg.lower() in _KEY_STYLE_PARENTS

        if _looks_like_id(seg):
            slot_idx += 1
            new_segs.append("{id}" if slot_idx == 1 else f"{{id{slot_idx}}}")
            slots[slot_idx] = [seg]
        else:
            new_segs.append(seg)

    pattern = "/".join(new_segs)
    # Normalize: ensure leading /
    if not pattern.startswith("/"):
        pattern = "/" + pattern

    # Infer admin tier required from path prefix
    admin_tier = _infer_admin_tier(pattern)

    # Infer tenant path slot: look for /orgs/{id}/, /tenants/{id}/, /workspaces/{id}/
    # The slot BEFORE the second path component after "orgs"/"tenants"/etc is the tenant.
    tenant_path_slot = _infer_tenant_path_slot(pattern, parsed.path)

    return Endpoint(
        method=req.method,
        pattern=pattern,
        parameter_slots=slots,
        admin_tier_required=admin_tier,
        tenant_path_slot=tenant_path_slot,
    )


# Admin path prefixes → required admin tier.
# Order matters: most specific first (super_admin before admin).
_ADMIN_PATH_PREFIXES = [
    ("/admin/super/", "super_admin"),
    ("/admin/", "admin"),
    ("/staff/", "staff"),
    ("/api/internal/", "admin"),   # internal APIs = admin-level
    ("/api/admin/", "admin"),
    ("/api/staff/", "staff"),
    ("/manage/", "admin"),
    ("/dashboard/admin/", "admin"),
]


def _infer_admin_tier(pattern: str) -> "AdminTier":
    """Infer the admin tier required to access this endpoint from its path.

    Returns AdminTier.NONE for regular user endpoints.
    """
    from .models import AdminTier
    pat_lower = pattern.lower()
    for prefix, tier_name in _ADMIN_PATH_PREFIXES:
        if pat_lower.startswith(prefix):
            return {
                "staff": AdminTier.STAFF,
                "admin": AdminTier.ADMIN,
                "super_admin": AdminTier.SUPER_ADMIN,
            }[tier_name]
    return AdminTier.NONE


# Path prefixes that indicate the next path segment is a tenant ID.
# Example: "/orgs/{tenant_id}/projects/..." → tenant_path_slot points to {tenant_id}
_TENANT_PATH_PREFIXES = (
    "/orgs/", "/tenants/", "/workspaces/", "/teams/", "/companies/",
    "/organizations/", "/accounts/",
)


def _infer_tenant_path_slot(pattern: str, original_path: str) -> int:
    """Infer which path slot (1-indexed) holds the tenant ID, if any.

    For /orgs/{id}/projects/{id2}: returns 1 (the first {id} is the tenant).
    For /api/orders/{id}: returns 0 (no tenant).
    """
    pat_lower = pattern.lower()
    for prefix in _TENANT_PATH_PREFIXES:
        if pat_lower.startswith(prefix):
            # The slot right after the prefix is the tenant ID.
            # In /orgs/{id}/..., {id} is the first slot → return 1.
            return 1
    return 0


# ──────────────────────────────────────────────────────────────────────────────
# HAR import
# ──────────────────────────────────────────────────────────────────────────────


def _decode_har_text(text, encoding) -> bytes:
    """Decode a HAR content/postData `text` field into raw bytes.

    HAR 1.2 allows `encoding: "base64"` on response content (and some tools use it
    on request bodies too). If we don't decode it, the harvester and oracle see a
    base64 blob instead of the real JSON/HTML → systematic false negatives on any
    HAR exported by Burp/Chrome/Firefox that base64-encoded the body.
    """
    if text is None:
        return b""
    if (str(encoding or "").lower() == "base64"):
        try:
            import base64 as _b64
            return _b64.b64decode(text)
        except Exception:
            # Not valid base64 after all — fall back to treating it as literal text.
            pass
    return str(text).encode("utf-8", errors="replace")


def import_har(har_path: str | Path, *, identity_label: str) -> list[CaptureEntry]:
    """Import a HAR file as a list of CaptureEntry, all attributed to one identity.

    The HAR must come from one identity's browsing session. Tag it accordingly.

    HAR 1.2 spec: entries[].request.{method,url,headers}, entries[].response.{status,headers,content}
    """
    har_path = Path(har_path)
    with har_path.open("r", encoding="utf-8") as f:
        har = json.load(f)

    raw_entries = har.get("log", {}).get("entries", [])
    out: list[CaptureEntry] = []
    for raw in raw_entries:
        # Robustness: real HAR exports are messy (null fields, missing keys).
        # One malformed entry must never abort the whole import — skip it.
        try:
            req_raw = raw.get("request") or {}
            resp_raw = raw.get("response") or {}
            # HTTPMethod may raise ValueError on unknown methods (CONNECT, TRACE,
            # custom verbs). Default to GET and never let one weird HAR entry
            # abort the entire import.
            method_str = (req_raw.get("method") or "GET").upper()
            try:
                method = HTTPMethod(method_str)
            except ValueError:
                # Unknown method — skip this entry rather than crashing the scan
                continue
            url = req_raw.get("url") or ""
            if not url:
                continue
            # Headers
            headers: dict[str, str] = {}
            for h in (req_raw.get("headers") or []):
                n = h.get("name")
                v = h.get("value")
                if n and v:
                    headers[n] = v
            # Cookies from HAR
            cookies: dict[str, str] = {}
            for c in (req_raw.get("cookies") or []):
                n = c.get("name")
                v = c.get("value")
                if n and v:
                    cookies[n] = v
            # Body (honour HAR base64 encoding — Burp/Chrome/Firefox exports often
            # base64-encode bodies; treating the base64 string as the literal body
            # would hide the real content from the harvester and oracle).
            body: Optional[bytes] = None
            post_data = req_raw.get("postData") or {}
            if post_data.get("text"):
                body = _decode_har_text(post_data.get("text"), post_data.get("encoding"))

            req = Request(
                method=method,
                url=url,
                headers=headers,
                cookies=cookies,
                body=body,
                issued_by=identity_label,
            )

            # Response — coerce a null / missing / non-numeric status to 0.
            try:
                resp_status = int(resp_raw.get("status") or 0)
            except (TypeError, ValueError):
                resp_status = 0
            resp_headers: dict[str, str] = {}
            for h in (resp_raw.get("headers") or []):
                n = h.get("name")
                v = h.get("value")
                if n and v:
                    resp_headers[n] = v
            resp_body = b""
            content = resp_raw.get("content") or {}
            if content.get("text"):
                resp_body = _decode_har_text(content.get("text"), content.get("encoding"))
            resp = Response(
                status=resp_status,
                headers=resp_headers,
                body=resp_body,
            )

            out.append(CaptureEntry(identity_label=identity_label, request=req, response=resp))
        except Exception:
            continue  # defensive: never let one bad entry break the whole HAR

    return out


def build_surface_map(entries: list[CaptureEntry]) -> SurfaceMap:
    """Build a SurfaceMap from a list of CaptureEntry."""
    sm = SurfaceMap()
    for e in entries:
        sm.add_entry(e)
    return sm
