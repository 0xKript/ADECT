"""
ADECT — Differential Oracle (Design §5) — v1.

The verdict engine. Given A's response to B's resource, decide with
confidence whether a real violation occurred.

This is v1 — Phase 1 first-cut oracle (Design §10 Phase 1):
  - HTTP status check
  - Structural shape comparison vs resp_B_legit
  - Reflection check vs resp_A_self
  - Basic sensitive-data match (B's distinctive values appearing in A's resp)

Phase 2 will add: per-endpoint baseline learning, full distinctive-data
extraction with common-value subtraction, confidence tiering, severity-by-
data-class, collection/list-endpoint detection.

Decision tree (Design §5):
  1. resp_A ≈ baseline_denied?         → SECURE
  2. resp_A ≈ baseline_notfound?       → SECURE (not a breach)
  3. resp_A success-shaped?
     3a. Contains B's distinctive data? → CONFIRMED
     3b. Matches A's own data?          → SECURE (reflection)
     3c. Otherwise                      → SUSPECTED
  4. Anything unclassified              → REVIEW
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Optional, Any

from .models import (
    AttemptResult, CrossFireAttempt, Finding, HTTPMethod,
    Resource, Response, Severity, Verdict,
)
from .graph import OwnershipGraph


# ──────────────────────────────────────────────────────────────────────────────
# Structural shape comparison
# ──────────────────────────────────────────────────────────────────────────────


def _try_parse_json(resp: Optional[Response]) -> Optional[Any]:
    if resp is None or not resp.body:
        return None
    try:
        return json.loads(resp.body.decode("utf-8", errors="replace"))
    except Exception:
        return None


def _json_shape(obj: Any) -> Any:
    """Reduce a JSON object to its 'shape' — keys and types, no values.

    Example:
      {"id": 1, "name": "alice", "addr": {"city": "X", "zip": "Y"}}
      → {"id": "num", "name": "str", "addr": {"city": "str", "zip": "str"}}

    Lists: use the shape of the first element (or "empty_list" if no elements).
    """
    if isinstance(obj, dict):
        return {k: _json_shape(v) for k, v in obj.items()}
    if isinstance(obj, list):
        if not obj:
            return "empty_list"
        return [_json_shape(obj[0])]
    if isinstance(obj, bool):
        return "bool"
    if isinstance(obj, int):
        return "num"
    if isinstance(obj, float):
        return "num"
    if obj is None:
        return "null"
    return "str"


def shapes_match(a: Any, b: Any) -> bool:
    """Compare two JSON shapes. Returns True if structurally identical."""
    return _json_shape(a) == _json_shape(b)


def _flatten_json_values(obj: Any, prefix: str = "") -> dict[str, str]:
    """Flatten a JSON object to {path: string_value}."""
    out: dict[str, str] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else k
            out.update(_flatten_json_values(v, p))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            p = f"{prefix}[{i}]"
            out.update(_flatten_json_values(v, p))
    else:
        if obj is not None:
            out[prefix] = str(obj)
    return out


# ──────────────────────────────────────────────────────────────────────────────
# Distinctive data extraction (v1 — basic; Phase 2 will harden)
# ──────────────────────────────────────────────────────────────────────────────


# Keys whose values are usually distinctive (PII / IDs / tokens)
_DISTINCTIVE_KEY_PATTERNS = [
    re.compile(r"(email|mail)$", re.I),
    re.compile(r"(name)$", re.I),
    re.compile(r"(address|addr)", re.I),
    re.compile(r"(ssn|social)", re.I),
    re.compile(r"(phone|tel)", re.I),
    re.compile(r"(credit|card)", re.I),
    re.compile(r"(uuid|guid|id)$", re.I),
    re.compile(r"(token|secret)", re.I),
    re.compile(r"(subject|body|content|text)", re.I),
    re.compile(r"(owner|user)", re.I),
    re.compile(r"(total|amount|price)", re.I),  # for amounts — distinctive in financial context
]

# Common-value set: values that appear everywhere and are never distinctive.
# Phase 2 will make this configurable per-endpoint.
_COMMON_VALUES = {
    "true", "false", "null", "0", "1",
    "active", "inactive", "enabled", "disabled",
    "user", "admin", "member", "owner", "guest",
    "ok", "success", "error", "pending", "completed",
    "public", "private", "shared",
    "yes", "no",
}


def is_distinctive_key(key: str) -> bool:
    return any(pat.search(key) for pat in _DISTINCTIVE_KEY_PATTERNS)


def extract_distinctive_values(
    b_legit: Optional[Response],
    a_self: Optional[Response] = None,
    common_values: Optional[set[str]] = None,
) -> dict[str, str]:
    """Extract B's distinctive values from resp_B_legit.

    Subtracts:
      - Values that appear in resp_A_self (A's own data — not distinctive of B)
      - Values in the common-values set (boilerplate)

    Returns {field_path: value} — values unique to B.
    """
    b_json = _try_parse_json(b_legit)
    if b_json is None:
        # Non-JSON: fall back to whole-body distinctive substrings.
        # For v1 we don't do this — we only confirm via JSON.
        return {}
    b_flat = _flatten_json_values(b_json)
    a_flat: dict[str, str] = {}
    if a_self is not None:
        a_json = _try_parse_json(a_self)
        if a_json is not None:
            a_flat = _flatten_json_values(a_json)

    common = common_values if common_values is not None else _COMMON_VALUES
    a_values = set(a_flat.values())

    out: dict[str, str] = {}
    for k, v in b_flat.items():
        if not is_distinctive_key(k):
            continue
        if v.lower() in common:
            continue
        if v in a_values:
            continue  # also in A's own data — not distinctive
        out[k] = v
    return out


def find_leaked_fields(
    a_response: Optional[Response],
    b_distinctive: dict[str, str],
) -> list[str]:
    """Which of B's distinctive values appear in A's response?

    Returns the list of field paths whose values are leaked.
    """
    if not a_response or not b_distinctive:
        return []
    a_json = _try_parse_json(a_response)
    if a_json is None:
        # Non-JSON: do raw substring match
        a_text = a_response.text()
        return [k for k, v in b_distinctive.items() if v in a_text]
    a_flat = _flatten_json_values(a_json)
    a_values = set(a_flat.values())
    return [k for k, v in b_distinctive.items() if v in a_values]


# ──────────────────────────────────────────────────────────────────────────────
# Verdict helpers
# ──────────────────────────────────────────────────────────────────────────────


def _is_denied(resp: Optional[Response]) -> bool:
    """A 'denied' response: 401, 403."""
    return resp is not None and resp.status in (401, 403)


def _is_notfound(resp: Optional[Response]) -> bool:
    return resp is not None and resp.status == 404


def _is_success(resp: Optional[Response]) -> bool:
    return resp is not None and 200 <= resp.status < 300


def _is_redirect_to_login(resp: Optional[Response]) -> bool:
    """302 to /login is also 'denied' in practice."""
    if resp is None:
        return False
    if resp.status in (301, 302, 303, 307, 308):
        loc = resp.headers.get("Location", "") or resp.headers.get("location", "")
        if any(s in loc.lower() for s in ("login", "signin", "auth")):
            return True
    return False


# ──────────────────────────────────────────────────────────────────────────────
# Severity
# ──────────────────────────────────────────────────────────────────────────────


# Field-name patterns → severity
# PII: personally identifiable information (SSN, credit cards, phones, addresses, etc.)
_PII_PATTERNS = [re.compile(p, re.I) for p in (
    r"ssn", r"social", r"credit", r"card", r"phone", r"mobile", r"tel\b",
    r"address", r"addr", r"passport", r"license", r"national_id", r"tax_id",
    r"dob", r"birth", r"iban", r"routing", r"cvv",
)]
# Financial: monetary values and invoice data
_FINANCIAL_PATTERNS = [re.compile(p, re.I) for p in (
    r"total", r"amount", r"price", r"balance", r"invoice", r"salary",
)]
# Health: medical data (HIPAA-protected)
_HEALTH_PATTERNS = [re.compile(p, re.I) for p in (
    r"diagnos", r"medic", r"health", r"patient", r"prescription",
)]


def severity_for_leaked_fields(fields: list[str]) -> Severity:
    """Determine severity based on which fields leaked. (Design §5.)"""
    if not fields:
        return Severity.LOW
    all_fields = " ".join(fields).lower()
    # PII / financial / health → Critical
    if any(p.search(all_fields) for p in _PII_PATTERNS + _FINANCIAL_PATTERNS + _HEALTH_PATTERNS):
        return Severity.CRITICAL
    # Other private object data (email, name, subject, body, owner, id)
    if any(p.search(all_fields) for p in (
        re.compile(r"email", re.I), re.compile(r"name", re.I),
        re.compile(r"subject|body|content", re.I),
        re.compile(r"owner|user", re.I), re.compile(r"id$", re.I),
    )):
        return Severity.HIGH
    # Metadata
    return Severity.MEDIUM


# ──────────────────────────────────────────────────────────────────────────────
# Oracle — v1
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class OracleInput:
    """All inputs the oracle needs to judge one attempt."""

    attempt: CrossFireAttempt
    result: AttemptResult
    # Optional references (filled in by Phase 2 baseline learning)
    resp_b_legit: Optional[Response] = None
    resp_a_self: Optional[Response] = None
    baseline_denied: Optional[Response] = None
    baseline_notfound: Optional[Response] = None


class Oracle:
    """The verdict engine. (Design §5.)

    v1: status + structural shape + reflection check + basic data match.
    Phase 2 will harden distinctive-data extraction and add baselines.
    """

    def __init__(self, graph: Optional[OwnershipGraph] = None):
        self.graph = graph

    def judge(self, inp: OracleInput) -> Optional[Finding]:
        """Judge one attempt. Returns a Finding (verdict may be SECURE/REVIEW).

        Returns None only if the attempt should be dropped silently (which
        should be rare — Design §3.1 says "evidence or it didn't happen",
        and §5 step 4 says "never silently dropped").
        """
        resp_a = inp.result.response
        attempt = inp.attempt
        resource = attempt.resource

        # ─── Step 0: was the auth swap a NO-OP? ─────────────────────────────
        # If the attacker's replayed request is byte-identical on the wire to the
        # victim's original request, the swap contributed no distinct auth material.
        # This happens when auth is embedded in the URL/query (e.g. /api/<token>/…,
        # ?api_key=…) or the attacker identity has no credentials — in which case the
        # request is still authenticated AS THE VICTIM and any "leak" is an artifact,
        # not proof. Never CONFIRMED from a no-op swap; surface for manual review.
        if resource.seen_via is not None and _same_wire(attempt.request, resource.seen_via):
            return Finding(
                resource=resource,
                attacker=attempt.attacker,
                victim=attempt.victim,
                verdict=Verdict.REVIEW,
                severity=Severity.INFO,
                leaked_fields=[],
                rationale=(
                    f"Auth swap for {attempt.attacker}→{attempt.victim} on "
                    f"{resource.endpoint.pattern} was a NO-OP: the replayed request is "
                    f"identical to {attempt.victim}'s original, so it is still "
                    f"authenticated as {attempt.victim}. This usually means auth is "
                    f"embedded in the URL/query (token in path, ?api_key=…) or the "
                    f"attacker identity has no credentials. Cannot prove a violation — "
                    f"manual review needed (provide the attacker's real auth)."
                ),
                attempt=inp.result,
                endpoint_key=resource.endpoint.key(),
                test_class=attempt.test_class,
                attacker_tenant=attempt.attacker_tenant,
                victim_tenant=attempt.victim_tenant,
            )

        # ─── Step 1: resp_A ≈ baseline_denied? ──────────────────────────────
        if inp.baseline_denied is not None and _responses_equivalent(resp_a, inp.baseline_denied):
            return self._secure_finding(attempt, inp.result,
                "Response matches the denied baseline — properly blocked.")

        # Also: direct status-code denied (v1: 401/403 always = SECURE)
        if _is_denied(resp_a) or _is_redirect_to_login(resp_a):
            return self._secure_finding(attempt, inp.result,
                f"Response status {resp_a.status if resp_a else '?'} — properly denied.")

        # ─── Step 2: resp_A ≈ baseline_notfound? ────────────────────────────
        if inp.baseline_notfound is not None and _responses_equivalent(resp_a, inp.baseline_notfound):
            return self._secure_finding(attempt, inp.result,
                "Response matches the not-found baseline — resource not exposed.")

        if _is_notfound(resp_a):
            # Differential 403/404 check (Design §5 step 2, §6):
            # If the app returns 403 for existing-but-not-yours and 404 for
            # nonexistent, the 404 here means "doesn't exist" — no data leak.
            # But if we have a baseline_denied that's observably DIFFERENT from
            # the 404, and resp_A is 404, that's interesting: the app told us
            # "doesn't exist" which itself leaks existence info IF we know the
            # resource DOES exist (which we do — it's in B's traffic).
            # This is a LOW-severity enumeration finding, separate from data breach.
            if inp.baseline_denied is not None and _is_denied(inp.baseline_denied):
                # We have both 403 (denied) and 404 (notfound) fingerprints.
                # A returned 404 for a resource we KNOW exists (B accessed it)
                # means the app is leaking "doesn't exist" instead of "forbidden"
                # — existence leak.
                return Finding(
                    resource=resource,
                    attacker=attempt.attacker,
                    victim=attempt.victim,
                    verdict=Verdict.INFO,
                    severity=Severity.LOW,
                    leaked_fields=[],
                    rationale=(
                        f"Resource {resource.identifier} exists (proven by "
                        f"{attempt.victim}'s traffic) but {attempt.attacker} "
                        f"received 404 instead of 403. The app leaks existence "
                        f"information: an attacker can enumerate resources by "
                        f"distinguishing 403 (exists) from 404 (doesn't exist). "
                        f"No data leaked; low-severity info disclosure."
                    ),
                    attempt=inp.result,
                    endpoint_key=resource.endpoint.key(),
                )
            return self._secure_finding(attempt, inp.result,
                f"404 Not Found — resource not exposed to {attempt.attacker}.")

        # ─── Step 3: resp_A success-shaped? ─────────────────────────────────
        if _is_success(resp_a):
            # 3a. Contains B's distinctive data?
            b_legit = inp.resp_b_legit or attempt.resp_b_legit
            b_distinctive = extract_distinctive_values(
                b_legit,
                inp.resp_a_self or attempt.resp_a_self,
            )
            leaked = find_leaked_fields(resp_a, b_distinctive)

            if leaked:
                severity = severity_for_leaked_fields(leaked)
                # Boost severity for vertical/cross-tenant/role-context (worse than horizontal)
                severity = _boost_severity_for_test_class(severity, attempt.test_class)
                rationale = _build_rationale(
                    attempt, resource, leaked,
                    proof_type="distinctive_data",
                )
                return Finding(
                    resource=resource,
                    attacker=attempt.attacker,
                    victim=attempt.victim,
                    verdict=Verdict.CONFIRMED,
                    severity=severity,
                    leaked_fields=leaked,
                    rationale=rationale,
                    attempt=inp.result,
                    endpoint_key=resource.endpoint.key(),
                    test_class=attempt.test_class,
                    attacker_tenant=attempt.attacker_tenant,
                    victim_tenant=attempt.victim_tenant,
                )

            # 3a-ii. Body-overlap check
            if b_legit is not None and _body_overlap(resp_a, b_legit):
                a_self = inp.resp_a_self or attempt.resp_a_self
                if a_self is None or not _body_overlap(resp_a, a_self):
                    severity = _severity_for_response(b_legit)
                    severity = _boost_severity_for_test_class(severity, attempt.test_class)
                    rationale = _build_rationale(
                        attempt, resource, _summarize_leaked(resp_a, b_legit),
                        proof_type="body_overlap",
                    )
                    return Finding(
                        resource=resource,
                        attacker=attempt.attacker,
                        victim=attempt.victim,
                        verdict=Verdict.CONFIRMED,
                        severity=severity,
                        leaked_fields=_summarize_leaked(resp_a, b_legit),
                        rationale=rationale,
                        attempt=inp.result,
                        endpoint_key=resource.endpoint.key(),
                        test_class=attempt.test_class,
                        attacker_tenant=attempt.attacker_tenant,
                        victim_tenant=attempt.victim_tenant,
                    )

            # 3b. Reflection check
            if inp.resp_a_self is not None or attempt.resp_a_self is not None:
                a_self = inp.resp_a_self or attempt.resp_a_self
                if _responses_share_distinctive_values(resp_a, a_self):
                    return self._secure_finding(attempt, inp.result,
                        f"Response matches {attempt.attacker}'s own data — "
                        "server scoped to session (reflection), ignored the ID.")

            # 3c. List-endpoint IDOR via graph
            if self.graph is not None and _looks_like_list_response(resp_a):
                b_owned_ids = self.graph.owned_by(attempt.victim)
                b_ids = {r.identifier for r in b_owned_ids}
                a_json = _try_parse_json(resp_a)
                if a_json is not None:
                    a_flat = _flatten_json_values(a_json)
                    a_values = set(a_flat.values())
                    leaked_ids = b_ids & a_values
                    if leaked_ids:
                        severity = Severity.HIGH
                        severity = _boost_severity_for_test_class(severity, attempt.test_class)
                        rationale = _build_rationale(
                            attempt, resource,
                            [f"id:{lid}" for lid in sorted(leaked_ids)[:5]],
                            proof_type="list_endpoint",
                        )
                        return Finding(
                            resource=resource,
                            attacker=attempt.attacker,
                            victim=attempt.victim,
                            verdict=Verdict.CONFIRMED,
                            severity=severity,
                            leaked_fields=[f"id:{lid}" for lid in sorted(leaked_ids)[:5]],
                            rationale=rationale,
                            attempt=inp.result,
                            endpoint_key=resource.endpoint.key(),
                            test_class=attempt.test_class,
                            attacker_tenant=attempt.attacker_tenant,
                            victim_tenant=attempt.victim_tenant,
                        )

            # 3c. Suspected — success but no clear data match
            return Finding(
                resource=resource,
                attacker=attempt.attacker,
                victim=attempt.victim,
                verdict=Verdict.SUSPECTED,
                severity=Severity.LOW,
                leaked_fields=[],
                rationale=_build_rationale(attempt, resource, [], proof_type="suspected"),
                attempt=inp.result,
                endpoint_key=resource.endpoint.key(),
                test_class=attempt.test_class,
                attacker_tenant=attempt.attacker_tenant,
                victim_tenant=attempt.victim_tenant,
            )

        # ─── Step 4: unclassified (5xx, redirects, weird) ───────────────────
        return Finding(
            resource=resource,
            attacker=attempt.attacker,
            victim=attempt.victim,
            verdict=Verdict.REVIEW,
            severity=Severity.INFO,
            leaked_fields=[],
            rationale=_build_rationale(attempt, resource, [], proof_type="review"),
            attempt=inp.result,
            endpoint_key=resource.endpoint.key(),
            test_class=attempt.test_class,
            attacker_tenant=attempt.attacker_tenant,
            victim_tenant=attempt.victim_tenant,
        )

    # ─── Helpers ─────────────────────────────────────────────────────────────

    def _secure_finding(
        self, attempt: CrossFireAttempt, result: AttemptResult, rationale: str,
    ) -> Finding:
        return Finding(
            resource=attempt.resource,
            attacker=attempt.attacker,
            victim=attempt.victim,
            verdict=Verdict.SECURE,
            severity=Severity.INFO,
            leaked_fields=[],
            rationale=rationale,
            attempt=result,
            endpoint_key=attempt.resource.endpoint.key(),
            test_class=attempt.test_class,
            attacker_tenant=attempt.attacker_tenant,
            victim_tenant=attempt.victim_tenant,
        )


# ──────────────────────────────────────────────────────────────────────────────
# Rationale + Severity helpers for test classes
# ──────────────────────────────────────────────────────────────────────────────


# Test class display names + severity boost
_TEST_CLASS_INFO = {
    "horizontal_idor": {
        "label": "Horizontal IDOR",
        "description": "same-privilege user accessed another user's resource",
        "severity_boost": 0,  # no boost
    },
    "vertical_escalation": {
        "label": "Vertical Privilege Escalation",
        "description": "lower-privilege user reached an admin/staff endpoint",
        "severity_boost": 1,  # boost by one level
    },
    "vertical_idor": {
        "label": "Vertical IDOR",
        "description": "lower-privilege user accessed a specific higher-privilege resource",
        "severity_boost": 1,
    },
    "cross_tenant_idor": {
        "label": "Cross-Tenant IDOR",
        "description": "user from one tenant accessed another tenant's resource",
        "severity_boost": 1,
    },
    "role_context_idor": {
        "label": "Role-Context IDOR",
        "description": "lower-role user accessed higher-role user's resource (same tenant)",
        "severity_boost": 1,
    },
    "unauthenticated_exposure": {
        "label": "Unauthenticated Exposure",
        "description": "anonymous user accessed an authenticated resource",
        "severity_boost": 1,
    },
}


def _boost_severity_for_test_class(severity: Severity, test_class) -> Severity:
    """Boost severity by one level for vertical/cross-tenant/role-context attacks.

    These are worse than horizontal IDOR because they indicate a fundamental
    access-control failure (role/tenant boundary bypass), not just a per-resource
    ownership check bug.
    """
    info = _TEST_CLASS_INFO.get(test_class.value if hasattr(test_class, 'value') else test_class)
    if info is None or info["severity_boost"] == 0:
        return severity
    order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    try:
        idx = order.index(severity)
    except ValueError:
        return severity
    new_idx = min(idx + info["severity_boost"], len(order) - 1)
    return order[new_idx]


def _build_rationale(
    attempt: CrossFireAttempt,
    resource: Resource,
    leaked: list[str],
    *,
    proof_type: str,
) -> str:
    """Build a human-readable rationale that includes the test class context.

    proof_type is one of: 'distinctive_data', 'body_overlap', 'list_endpoint',
    'suspected', 'review'.
    """
    info = _TEST_CLASS_INFO.get(
        attempt.test_class.value if hasattr(attempt.test_class, 'value') else attempt.test_class,
        {"label": "IDOR", "description": "accessed another user's resource"}
    )
    label = info["label"]
    desc = info["description"]

    # Tenant context for cross-tenant findings
    tenant_str = ""
    if attempt.attacker_tenant and attempt.victim_tenant and attempt.attacker_tenant != attempt.victim_tenant:
        tenant_str = f" [attacker tenant: {attempt.attacker_tenant}, victim tenant: {attempt.victim_tenant}]"
    elif attempt.attacker_tenant and attempt.victim_tenant and attempt.attacker_tenant == attempt.victim_tenant:
        tenant_str = f" [tenant: {attempt.victim_tenant}]"

    # Role context for role-context findings
    role_str = ""
    if attempt.attacker_role:
        role_str = f" [attacker role: {attempt.attacker_role.value}]"

    if proof_type == "distinctive_data":
        leaked_str = ", ".join(leaked[:5]) + ("…" if len(leaked) > 5 else "")
        return (
            f"[{label}] {attempt.attacker} {desc} — "
            f"accessed {attempt.victim}'s resource "
            f"({resource.endpoint.pattern} id={resource.identifier}){tenant_str}{role_str} "
            f"and the response contained {attempt.victim}'s distinctive data: {leaked_str}."
        )
    elif proof_type == "body_overlap":
        return (
            f"[{label}] {attempt.attacker} {desc} — "
            f"accessed {attempt.victim}'s resource ({resource.endpoint.pattern}){tenant_str}{role_str} "
            f"and the response body substantially matches {attempt.victim}'s legitimate "
            f"response (≥60% body overlap). This proves {attempt.victim}'s data was "
            f"returned to {attempt.attacker}."
        )
    elif proof_type == "list_endpoint":
        ids_str = ", ".join(leaked[:5])
        return (
            f"[{label}] {attempt.attacker} {desc} — "
            f"accessed list endpoint {resource.endpoint.pattern}{tenant_str}{role_str} "
            f"and the response contained object IDs owned by {attempt.victim}: {ids_str}."
        )
    elif proof_type == "suspected":
        return (
            f"[{label}] {attempt.attacker} {desc}{tenant_str}{role_str} — "
            f"received a success response for {attempt.victim}'s resource, but no "
            f"distinctive data match was found. Manual review recommended."
        )
    elif proof_type == "review":
        return (
            f"[{label}] {attempt.attacker} {desc}{tenant_str}{role_str} — "
            f"unclassified response; manual review needed."
        )
    return f"{label}: {desc}"


# ──────────────────────────────────────────────────────────────────────────────
# Internal helpers
# ──────────────────────────────────────────────────────────────────────────────


def _same_wire(a, b) -> bool:
    """True if two Requests are identical on the wire (method, url, headers, cookies,
    body) — i.e. an auth swap between them changed nothing. `issued_by` is ignored
    (it's bookkeeping, not sent). Used to detect no-op swaps (auth-in-URL / empty
    attacker credentials) so they are never reported as CONFIRMED breaches.
    """
    if a is None or b is None:
        return False
    try:
        if a.method != b.method or a.url != b.url:
            return False
        # Case-insensitive header-name comparison (HTTP header names are case-insensitive).
        ah = {k.lower(): v for k, v in (a.headers or {}).items()}
        bh = {k.lower(): v for k, v in (b.headers or {}).items()}
        if ah != bh:
            return False
        if (a.cookies or {}) != (b.cookies or {}):
            return False
        if (a.body or b"") != (b.body or b""):
            return False
        return True
    except Exception:
        return False


def _responses_equivalent(a: Optional[Response], b: Optional[Response]) -> bool:
    """v1: same status + same body length ± 10%. Phase 2 will use shape matching."""
    if a is None or b is None:
        return False
    if a.status != b.status:
        return False
    la, lb = len(a.body), len(b.body)
    if la == 0 and lb == 0:
        return True
    if la == 0 or lb == 0:
        return False
    ratio = min(la, lb) / max(la, lb)
    return ratio > 0.9


def _responses_share_distinctive_values(
    a: Optional[Response], b: Optional[Response],
) -> bool:
    """Do a and b share enough distinctive values to be 'the same data'?

    Used for reflection check: does A's response to /api/x?id=B contain
    A's own data?
    """
    a_json = _try_parse_json(a)
    b_json = _try_parse_json(b)
    if a_json is None or b_json is None:
        # Non-JSON: compare raw bodies
        if a is None or b is None:
            return False
        return a.body == b.body
    a_flat = _flatten_json_values(a_json)
    b_flat = _flatten_json_values(b_json)
    # Distinctive overlap: keys with distinctive patterns whose values match
    a_distinct = {k: v for k, v in a_flat.items() if is_distinctive_key(k)}
    b_distinct = {k: v for k, v in b_flat.items() if is_distinctive_key(k)}
    if not a_distinct or not b_distinct:
        return False
    shared = 0
    for k, v in a_distinct.items():
        if k in b_distinct and b_distinct[k] == v:
            shared += 1
    return shared >= 1  # at least one distinctive value matches


def _looks_like_list_response(resp: Optional[Response]) -> bool:
    """Does this response look like a list/collection? (Design §5.)"""
    j = _try_parse_json(resp)
    if j is None:
        return False
    if isinstance(j, list):
        return True
    if isinstance(j, dict):
        for k, v in j.items():
            if isinstance(v, list) and len(v) > 0 and isinstance(v[0], (dict, list)):
                return True
    return False


# ──────────────────────────────────────────────────────────────────────────────
# Body-overlap check (for collection / vertical-escalation cases)
# ──────────────────────────────────────────────────────────────────────────────


def _body_overlap(a: Optional[Response], b: Optional[Response], threshold: float = 0.6) -> bool:
    """Does A's response body substantially contain B's response body?

    "Substantially" = ≥threshold of B's body bytes appear as a substring in A's body.
    This is the proof that B's data was returned to A, when field-level matching
    is weak (e.g. admin logs with non-PII fields).

    Conservative: both bodies must be non-trivial (≥16 bytes) to avoid matching
    on boilerplate like '{"ok":true}'.
    """
    if a is None or b is None:
        return False
    if len(a.body) < 16 or len(b.body) < 16:
        return False
    # For JSON, always compare DISTINCTIVE (non-common) values — never accept a raw
    # substring match, which would false-positive when B's response is entirely
    # boilerplate (e.g. two users both getting {"status":"active","role":"user"}).
    a_json = _try_parse_json(a)
    b_json = _try_parse_json(b)
    if a_json is not None and b_json is not None:
        a_flat = set(_flatten_json_values(a_json).values())
        b_flat = set(_flatten_json_values(b_json).values())
        if not b_flat:
            return False
        # Drop common/boilerplate values (case-insensitive) — 'True', 'Active', etc.
        b_distinct = {v for v in b_flat if v.lower() not in _COMMON_VALUES}
        if not b_distinct:
            return False  # B's response is all boilerplate — nothing to prove
        overlap = b_distinct & a_flat
        ratio = len(overlap) / len(b_distinct)
        return ratio >= threshold
    # Non-JSON: a raw substring is a legitimate signal (real content, not JSON keys).
    if b.body in a.body:
        return True
    # Non-JSON: substring-based overlap (sliding window)
    # For simplicity, check if ≥threshold of B's body chars appear in A's body
    # (this is approximate but conservative for non-JSON)
    b_text = b.body.decode("utf-8", errors="replace")
    a_text = a.body.decode("utf-8", errors="replace")
    # Sample 10 substrings from B, count how many appear in A
    if len(b_text) < 20:
        return False
    sample_size = min(20, len(b_text) // 2)
    hits = 0
    samples = 10
    for i in range(samples):
        start = (i * len(b_text)) // samples
        end = start + sample_size
        if end > len(b_text):
            start = max(0, len(b_text) - sample_size)
            end = len(b_text)
        if b_text[start:end] in a_text:
            hits += 1
    return hits / samples >= threshold


def _severity_for_response(resp: Optional[Response]) -> Severity:
    """Determine severity based on the data class in a response body.

    Used when we've confirmed a breach via body-overlap but don't have
    field-level leak info. Scans the response for PII / financial / health
    indicators.
    """
    if resp is None:
        return Severity.LOW
    text = resp.text().lower()
    # PII / financial / health
    if any(p.search(text) for p in (re.compile(r"ssn|social", re.I),
                                     re.compile(r"credit|card", re.I),
                                     re.compile(r"phone|tel", re.I),
                                     re.compile(r"address|addr", re.I))):
        return Severity.CRITICAL
    if any(p.search(text) for p in (re.compile(r"email", re.I),
                                     re.compile(r"\bname\b", re.I),
                                     re.compile(r"subject|body|content", re.I))):
        return Severity.HIGH
    return Severity.HIGH  # default for confirmed breach with non-trivial data


def _summarize_leaked(a: Optional[Response], b: Optional[Response]) -> list[str]:
    """Summarize which fields from B's response appear in A's response.

    Used for body-overlap confirmations where we don't have field-level
    distinctive extraction. Returns up to 5 field paths.
    """
    b_json = _try_parse_json(b)
    a_json = _try_parse_json(a)
    if b_json is None or a_json is None:
        return ["<body-overlap>"]
    b_flat = _flatten_json_values(b_json)
    a_flat = set(_flatten_json_values(a_json).values())
    out = []
    for k, v in b_flat.items():
        if v in a_flat and not is_distinctive_key(k):
            continue
        if v in a_flat and is_distinctive_key(k):
            out.append(k)
            if len(out) >= 5:
                break
    if not out:
        out = ["<body-overlap>"]
    return out


# ──────────────────────────────────────────────────────────────────────────────
# Batch judging
# ──────────────────────────────────────────────────────────────────────────────


def judge_all(
    oracle: Oracle,
    results: list[AttemptResult],
    *,
    resp_a_self_resolver=None,
    baseline_resolver=None,
) -> list[Finding]:
    """Judge all attempt results. Returns a list of Findings (one per attempt).

    Resolvers are optional callables that fill in resp_a_self and baselines
    for an attempt. Phase 2 will use these for per-endpoint baseline learning.
    """
    findings: list[Finding] = []
    for r in results:
        inp = OracleInput(
            attempt=r.attempt,
            result=r,
            resp_b_legit=r.attempt.resp_b_legit,
            resp_a_self=r.attempt.resp_a_self,
            baseline_denied=r.attempt.baseline_denied,
            baseline_notfound=r.attempt.baseline_notfound,
        )
        if resp_a_self_resolver is not None:
            inp.resp_a_self = resp_a_self_resolver(r.attempt) or inp.resp_a_self
        if baseline_resolver is not None:
            den, nf = baseline_resolver(r.attempt)
            inp.baseline_denied = den or inp.baseline_denied
            inp.baseline_notfound = nf or inp.baseline_notfound
        f = oracle.judge(inp)
        if f is not None:
            findings.append(f)
    return findings
