"""
ADECT — Ownership graph (Design §4, Stage 4).

This is the false-positive killer. The graph models who legitimately has
access to what. With it, the tool can distinguish:
  - "A touched B's thing"     → BREACH
  - "A touched a thing everyone can touch" → NOTHING

Labels (Design §4):
  OWNED      — accessible to exactly one identity (and not anonymous)
  SHARED     — accessible to multiple unrelated identities, OR anonymous
               (the master false-positive killer — never reported as a finding)
  REFLECTION — the identity's own resource (used as the oracle's reference)

Construction:
  1. For each (identity, endpoint, identifier), record an access edge.
  2. For each unique (endpoint, identifier), compute the set of identities
     that accessed it.
  3. Label:
       - If anonymous accessed it → SHARED (always; anon can never own)
       - If >1 non-anon identity accessed it → SHARED
       - Else → OWNED by the single accessor

The graph also tracks `legit_response` per resource — B's original response
for that resource, used by the oracle as `resp_B_legit`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional
from collections import defaultdict

from .models import (
    Endpoint, HTTPMethod, HarvestedIdentifier, IdentifierType,
    OwnershipLabel, Request, Resource, Response, AdminTier,
)
from .capture import CaptureEntry, SurfaceMap, _endpoint_from_request
from .harvest import HarvestResult


# ──────────────────────────────────────────────────────────────────────────────
# Graph data structures
# ──────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ResourceKey:
    """Composite key: (method, pattern, identifier)."""

    method: HTTPMethod
    pattern: str
    identifier: str

    def __str__(self) -> str:
        return f"{self.method.value} {self.pattern} :: {self.identifier}"


@dataclass
class OwnershipGraph:
    """The tool's model of who legitimately has access to what.

    Resources are keyed by (method, pattern, identifier). Each has:
      - owner: the identity that legitimately accessed it (or None for SHARED)
      - label: OWNED / SHARED / REFLECTION
      - accessed_by: tuple of identity labels
      - legit_response: the response observed when the owner accessed it
        (used by the oracle as resp_B_legit)
    """

    resources: dict[ResourceKey, Resource] = field(default_factory=dict)
    # Per-endpoint-pattern: which identifiers appeared (for list-endpoint checks)
    pattern_to_identifiers: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))

    def add(self, key: ResourceKey, resource: Resource) -> None:
        self.resources[key] = resource
        self.pattern_to_identifiers[key.pattern].add(key.identifier)

    def get(self, key: ResourceKey) -> Optional[Resource]:
        return self.resources.get(key)

    def owned_by(self, identity_label: str) -> list[Resource]:
        """All resources owned by a given identity (label == OWNED, owner == identity)."""
        return [
            r for r in self.resources.values()
            if r.label == OwnershipLabel.OWNED and r.owner == identity_label
        ]

    def shared(self) -> list[Resource]:
        return [r for r in self.resources.values() if r.label == OwnershipLabel.SHARED]

    def all_owned(self) -> list[Resource]:
        """All OWNED resources (excluding SHARED). Used to build the crossfire matrix."""
        return [r for r in self.resources.values() if r.label == OwnershipLabel.OWNED]

    def identifiers_for_pattern(self, pattern: str) -> set[str]:
        return self.pattern_to_identifiers.get(pattern, set())

    def is_owned_by(self, identifier: str, identity_label: str) -> bool:
        """Used by the oracle for list-endpoint checks: does this ID belong to B?"""
        for r in self.resources.values():
            if r.identifier == identifier and r.owner == identity_label:
                return True
        return False


# ──────────────────────────────────────────────────────────────────────────────
# Graph construction
# ──────────────────────────────────────────────────────────────────────────────


def build_ownership_graph(
    surface_map: SurfaceMap,
    harvest_results: dict[str, HarvestResult],
    *,
    anonymous_label: str = "anon",
) -> OwnershipGraph:
    """Build the ownership graph from a surface map + per-identity harvests.

    Algorithm:
      1. For each CaptureEntry, identify the resource accessed:
         - endpoint pattern (from surface map)
         - identifier (from path IDs in that request)
      2. Index by (method, pattern, identifier) → set of accessing identities.
         Also store the response from the legitimate access (legit_response).
      3. Label each resource:
         - If anon accessed → SHARED
         - If >1 non-anon identity accessed → SHARED
         - Else → OWNED by the single accessor
      4. For harvested IDs not seen as path IDs (e.g. response-embedded IDs):
         still register them in pattern_to_identifiers so list-endpoint checks
         can find them, but they have no legit_response.
    """
    # Step 1-2: collect access edges
    # key → {identity_label → legit_response}
    access_map: dict[ResourceKey, dict[str, Optional[Response]]] = defaultdict(dict)
    # key → Request (the canonical seen_via for the resource)
    seen_via_map: dict[ResourceKey, Request] = {}
    # key → id_type
    id_type_map: dict[ResourceKey, IdentifierType] = {}
    # NEW (v2): key → admin_tier_required, key → tenant_id
    _resource_admin_tier: dict[ResourceKey, "AdminTier"] = {}
    _resource_tenant: dict[ResourceKey, Optional[str]] = {}
    # pattern → set of identifiers (for list-endpoint checks; includes
    # response-body-harvested IDs that don't establish ownership)
    graph_pattern_to_ids: dict[str, set[str]] = defaultdict(set)

    for entry in surface_map.all_entries():
        ep = _endpoint_from_request(entry.request)
        path_ids = _path_id_values(entry.request)
        if not path_ids:
            # No path ID. Before falling back to "__collection__", check whether the
            # request addresses a SPECIFIC object via a query or body id parameter
            # (e.g. GET /api/orders?id=5001  or  POST /api/fetch {"invoice_id":"5001"}).
            # These are extremely common IDOR shapes. If we don't key a real resource
            # here (WITH this entry's response as legit_response), the object never gets
            # cross-tested and query/body IDOR is silently missed.
            qid = _query_or_body_resource_id(entry.request)
            if qid is not None:
                key = ResourceKey(method=ep.method, pattern=ep.pattern, identifier=qid)
                access_map[key][entry.identity_label] = entry.response
                seen_via_map[key] = entry.request
                id_type_map[key] = classify_id_safe(qid)
                _resource_admin_tier[key] = ep.admin_tier_required
                _resource_tenant[key] = _extract_tenant_from_request(entry.request, ep)
                continue
            # Collection endpoint (no path/query/body ID) — e.g. GET /api/messages.
            identifier = "__collection__"
            key = ResourceKey(method=ep.method, pattern=ep.pattern, identifier=identifier)
            access_map[key][entry.identity_label] = entry.response
            seen_via_map[key] = entry.request
            id_type_map[key] = IdentifierType.UNKNOWN
            # Store admin_tier + tenant for this resource
            _resource_admin_tier[key] = ep.admin_tier_required
            _resource_tenant[key] = _extract_tenant_from_request(entry.request, ep)
            continue
        # Use the LAST path ID as the resource identifier (most specific).
        identifier = path_ids[-1]
        key = ResourceKey(method=ep.method, pattern=ep.pattern, identifier=identifier)
        access_map[key][entry.identity_label] = entry.response
        seen_via_map[key] = entry.request
        id_type_map[key] = classify_id_safe(identifier)
        # Store admin_tier + tenant for this resource
        _resource_admin_tier[key] = ep.admin_tier_required
        _resource_tenant[key] = _extract_tenant_from_request(entry.request, ep)

    # Also fold in harvested IDs that didn't appear as path IDs.
    # IMPORTANT: only PATH-source harvests establish ownership. Response-body
    # harvests do NOT — seeing id=1001 inside admin's response to /api/orders/1001
    # doesn't mean 1001 is admin's; it means admin browsed Alice's order.
    # So response-source harvests only go into pattern_to_identifiers (for
    # list-endpoint checks), never as OWNED resources.
    for label, result in harvest_results.items():
        for h in result.identifiers:
            if h.source == "response":
                # Response-body harvest: register only in pattern_to_identifiers index,
                # NOT as an owned resource. This prevents false ownership claims.
                # We still note it so list-endpoint checks can find it.
                graph_pattern_to_ids.setdefault(h.endpoint_pattern, set()).add(h.value)
                continue
            # Path / query / body harvests: register as a candidate resource
            key = ResourceKey(method=HTTPMethod.GET, pattern=h.endpoint_pattern, identifier=h.value)
            if key not in access_map:
                access_map[key][label] = None
                seen_via_map.setdefault(key, h.seen_via or Request(
                    method=HTTPMethod.GET, url=f"<harvested>/{h.value}", issued_by=label
                ))
                id_type_map[key] = h.id_type

    # Per-pattern aggregates for public-surface detection (Design §4, precision).
    # A public/shared catalog is reached by multiple identities (often at
    # different IDs) and carries no per-user ownership field. A private object
    # carries ownership linkage (owner/user/account/tenant/...) or a PII field.
    pattern_accessors: dict[str, set[str]] = defaultdict(set)
    pattern_owner_scoped: dict[str, bool] = defaultdict(bool)
    for key, accesses in access_map.items():
        for lbl, resp in accesses.items():
            pattern_accessors[key.pattern].add(lbl)
            if _response_has_owner_linkage(resp):
                pattern_owner_scoped[key.pattern] = True

    # Step 3: label
    graph = OwnershipGraph()
    for key, accesses in access_map.items():
        accessors = set(accesses.keys())
        # If anonymous accessed → SHARED
        if anonymous_label in accessors:
            label = OwnershipLabel.SHARED
            owner = None
        elif len(accessors) > 1:
            # Multiple non-anon identities → SHARED
            label = OwnershipLabel.SHARED
            owner = None
        elif len(accessors) == 1:
            label = OwnershipLabel.OWNED
            owner = next(iter(accessors))
        else:
            # No accessors (shouldn't happen) — skip
            continue

        # Public-surface downgrade (the master false-positive killer, extended):
        # a non-admin resource whose endpoint pattern is reached by ≥2 distinct
        # identities but carries NO ownership/PII linkage anywhere is a public/
        # shared catalog, not a private object. Admin-path resources are exempt.
        if (label == OwnershipLabel.OWNED
                and _resource_admin_tier.get(key, AdminTier.NONE) == AdminTier.NONE
                and len(pattern_accessors.get(key.pattern, ())) >= 2
                and not pattern_owner_scoped.get(key.pattern, False)):
            label = OwnershipLabel.SHARED
            owner = None

        # Find a legit_response: prefer the owner's, else any non-anon
        legit_resp: Optional[Response] = None
        if owner and owner in accesses:
            legit_resp = accesses[owner]
        else:
            for lbl, resp in accesses.items():
                if lbl != anonymous_label and resp is not None:
                    legit_resp = resp
                    break

        ep = Endpoint(method=key.method, pattern=key.pattern,
                      admin_tier_required=_resource_admin_tier.get(key, AdminTier.NONE),
                      tenant_path_slot=0)
        res = Resource(
            endpoint=ep,
            identifier=key.identifier,
            id_type=id_type_map.get(key, IdentifierType.UNKNOWN),
            owner=owner,
            label=label,
            accessed_by=tuple(sorted(accessors)),
            seen_via=seen_via_map.get(key),
            legit_response=legit_resp,
            tenant_id=_resource_tenant.get(key),
            admin_tier_required=_resource_admin_tier.get(key, AdminTier.NONE),
        )
        graph.add(key, res)
        # Also index in pattern_to_identifiers
        graph.pattern_to_identifiers[key.pattern].add(key.identifier)

    # Merge in response-body-harvested IDs (no ownership, just for list checks)
    for pattern, ids in graph_pattern_to_ids.items():
        graph.pattern_to_identifiers[pattern].update(ids)

    return graph


# ──────────────────────────────────────────────────────────────────────────────
# Public-surface detection (precision — Design §4)
# ──────────────────────────────────────────────────────────────────────────────


# Owner-scoped (private) if the response carries an ownership-linking key OR a
# sensitive/PII field. The PII signal catches private objects that leak data
# without ever naming an "owner" field (avoids a bad false negative).
_OWNER_LINK_KEY_RE = re.compile(
    r"(^|[._\[])(owner|owned_by|user|user_?id|account|account_id|tenant|tenant_id|"
    r"created_by|author|username|org|org_id|customer|customer_id)$",
    re.I,
)
_SENSITIVE_KEY_RE = re.compile(
    r"(ssn|social|e?mail|phone|tel\b|mobile|address|addr|credit|card|cvv|iban|"
    r"routing|balance|salary|dob|birth|passport|license|secret|token|password|"
    r"private|medical|diagnos|patient|prescription|tax_id|national_id)",
    re.I,
)


def _key_is_private(key: str) -> bool:
    return bool(_OWNER_LINK_KEY_RE.search(key) or _SENSITIVE_KEY_RE.search(key))


def _keys_show_private_linkage(obj) -> bool:
    """True if any (possibly nested) JSON key names an ownership or sensitive field."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _key_is_private(str(k)):
                return True
            if _keys_show_private_linkage(v):
                return True
    elif isinstance(obj, list):
        for v in obj:
            if _keys_show_private_linkage(v):
                return True
    return False


# Strong private-data signals for NON-JSON bodies (HTML/text/XML). Deliberately
# narrow — words that essentially never appear on a public/shared catalog page, so
# a private HTML page (account/invoice/record) that leaks them is kept OWNED (and
# thus cross-tested) instead of being mis-downgraded to a public SHARED surface.
# Ambiguous words (email/name/address/phone) are intentionally excluded to avoid
# false positives on genuinely public pages.
_STRONG_PII_TEXT_RE = re.compile(
    r"(ssn|social security|credit\s*card|\bcvv\b|\biban\b|routing number|passport|"
    r"driver'?s? licen[cs]e|national[_ ]?id|tax[_ ]?id|diagnos|prescription|"
    r"medical record|patient|date of birth|\bdob\b|salary)",
    re.I,
)


def _response_has_owner_linkage(resp: Optional[Response]) -> bool:
    if resp is None or not resp.body:
        return False
    text = resp.body.decode("utf-8", errors="replace")
    try:
        import json as _json
        data = _json.loads(text)
    except Exception:
        # Non-JSON (HTML/text/XML): we can't inspect JSON keys, so a private page
        # that leaks PII would otherwise be treated as having "no linkage" and be
        # downgraded to a public SHARED surface (never cross-tested). Fall back to a
        # narrow strong-PII text scan so private HTML/text leaks stay OWNED.
        return bool(_STRONG_PII_TEXT_RE.search(text))
    return _keys_show_private_linkage(data)


# ──────────────────────────────────────────────────────────────────────────────
# Helpers (re-used from capture, kept here to avoid circular imports)
# ──────────────────────────────────────────────────────────────────────────────


def _path_id_values(req: Request) -> list[str]:
    """Return the list of ID-looking path segments in a request URL."""
    from .capture import _looks_like_id
    from urllib.parse import urlparse
    parsed = urlparse(req.url)
    segs = parsed.path.split("/")
    return [seg for seg in segs if _looks_like_id(seg)]


def _query_or_body_resource_id(req: Request) -> Optional[str]:
    """If a request addresses a specific object via a query or JSON-body id param,
    return that identifier value. Else None.

    We only treat a param as a resource identifier when its KEY strongly signals an
    id (id, *_id, uuid, guid, ref, slug, ...) and its value is not noise — so
    pagination/filter params (page, limit, q, sort) never create phantom resources.
    Query params take priority over body params. This is what lets query-string and
    POST-body IDOR be cross-tested (path-based IDOR already works).
    """
    from urllib.parse import urlparse, parse_qsl
    from .harvest import is_strong_id_key, is_noise
    # 1. Query string
    try:
        parsed = urlparse(req.url)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False):
            if v and is_strong_id_key(k) and not is_noise(v, key=k):
                return v
    except Exception:
        pass
    # 2. JSON body (read-via-POST and similar)
    if req.body:
        try:
            import json as _json
            data = _json.loads(req.body.decode("utf-8", errors="replace"))
        except Exception:
            data = None
        if isinstance(data, dict):
            for k, v in data.items():
                if v is None or isinstance(v, (dict, list, bool)):
                    continue
                sv = str(v)
                if is_strong_id_key(str(k)) and sv and not is_noise(sv, key=str(k)):
                    return sv
    return None


# Path prefixes that indicate the next path segment is a tenant ID.
_TENANT_PREFIXES = ("/orgs/", "/tenants/", "/workspaces/", "/teams/",
                    "/companies/", "/organizations/", "/accounts/")


def _extract_tenant_from_request(req: Request, ep: Endpoint) -> Optional[str]:
    """Extract the tenant ID from a request URL, if the endpoint is tenant-scoped.

    For /orgs/tenant_A/projects/p-aaa-1: returns "tenant_A".
    For /api/orders/1001: returns None (no tenant).
    """
    from urllib.parse import urlparse
    parsed = urlparse(req.url)
    path = parsed.path.lower()
    for prefix in _TENANT_PREFIXES:
        if path.startswith(prefix):
            # The segment right after the prefix is the tenant ID
            rest = parsed.path[len(prefix):]
            # Take up to the next /
            tenant = rest.split("/", 1)[0]
            return tenant if tenant else None
    return None


def classify_id_safe(value: str) -> IdentifierType:
    """Classify, never raising."""
    try:
        from .harvest import classify_identifier
        return classify_identifier(value)
    except Exception:
        return IdentifierType.UNKNOWN
