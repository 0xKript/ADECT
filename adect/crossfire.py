"""
ADECT — Cross-fire execution (Design §5, Stage 5).

For every object OWNED by B and not SHARED, replay the exact request that
legitimately accesses it — but with the auth context swapped to A.
Everything else is byte-identical.

Test matrix (Design §5):
  - A → B's resources              (horizontal / IDOR)
  - Anonymous → B's resources      (unauthenticated exposure — usually most severe)
  - Lower-priv → higher-priv resources (vertical escalation)

The swap is COMPLETE and CLEAN (Design §3, §5, Failure 5):
  - All of A's auth material goes in
  - None of B's remains
  - CSRF token (if state-changing) is A's own

By default, only safe idempotent methods fire (Design §8). State-changing
tests are opt-in via the safety policy.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse

from .models import (
    AuthBundle, CrossFireAttempt, AttemptResult, Endpoint, HTTPMethod,
    Identity, OwnershipLabel, PrivilegeLevel, Request, Resource, Response,
    AdminTier, Role, TestClass,
)
from .scope import Policy, Scope
from .graph import OwnershipGraph
from .identity import IdentityRegistry


# ──────────────────────────────────────────────────────────────────────────────
# Matrix generation
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class CrossFireMatrix:
    """The test plan: a list of CrossFireAttempt to execute."""

    attempts: list[CrossFireAttempt] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.attempts)

    def by_attacker(self, label: str) -> list[CrossFireAttempt]:
        return [a for a in self.attempts if a.attacker == label]


def build_matrix(
    graph: OwnershipGraph,
    registry: IdentityRegistry,
    *,
    include_anonymous: bool = True,
    include_vertical: bool = True,
    include_horizontal: bool = True,
    include_vertical_idor: bool = True,         # NEW: vertical IDOR via /admin/*
    include_cross_tenant: bool = True,           # NEW: cross-tenant IDOR
    include_role_context: bool = True,           # NEW: role-context IDOR
    safe_methods_only: bool = True,
    scope: Optional["Scope"] = None,             # NEW: scope filter for matrix generation
) -> CrossFireMatrix:
    """Generate the test matrix from the ownership graph + identity registry.

    Six test classes (Design: Vertical IDOR + Multi-tenancy + Role-context):
      1. HORIZONTAL              — user_A → user_B's resource (same priv, same tenant)
      2. VERTICAL_PRIV_ESCALATION — user → /admin/* endpoint (collection)
      3. VERTICAL_IDOR           — user → /admin/users/{B_id} (specific ID)
      4. CROSS_TENANT            — tenant_A user → tenant_B resource
      5. ROLE_CONTEXT            — viewer → editor's resource (same tenant, diff role)
      6. UNAUTHENTICATED         — anon → authenticated resource

    For each OWNED resource, the matrix tries every eligible (attacker, victim)
    pair. Each attempt is classified with its test_class so the oracle and
    report can phrase findings correctly.
    """
    matrix = CrossFireMatrix()
    anon = registry.anonymous()

    # Precompute each identity's OWN legitimate response per endpoint pattern, so
    # the oracle's reflection check (resp_a_self) can rule out reflection
    # endpoints (server ignores the ID and returns the caller's own resource).
    own_response: dict[tuple[str, str], Response] = {}
    for owned in graph.all_owned():
        if owned.owner and owned.legit_response is not None:
            own_response.setdefault(
                (owned.owner, owned.endpoint.pattern), owned.legit_response
            )

    for resource in graph.all_owned():
        if resource.owner is None:
            continue  # SHARED, skip
        victim_label = resource.owner
        victim = registry.get(victim_label)
        if victim is None:
            continue
        if resource.seen_via is None:
            continue  # no template request to swap
        if resource.legit_response is None:
            continue  # no legit B response to compare against

        # ── The resource's admin tier requirement ────────────────────────────
        resource_admin_tier = resource.admin_tier_required or resource.endpoint.admin_tier_required
        # ── The resource's tenant (if multi-tenancy) ──────────────────────────
        resource_tenant = resource.tenant_id

        # Try every other identity as attacker
        for attacker in registry.all():
            if attacker.label == victim_label:
                continue  # don't test owner against self

            # Safe-method gating (applies to all test classes)
            if safe_methods_only and not resource.seen_via.method.is_safe_idempotent:
                continue

            # ── Classify the test ─────────────────────────────────────────────
            test_class = _classify_attempt(
                attacker=attacker, victim=victim, resource=resource,
                resource_admin_tier=resource_admin_tier,
                resource_tenant=resource_tenant,
            )
            if test_class is None:
                continue  # skip downward attacks (admin → user) — correct behavior

            # Filter by include flags
            if test_class == TestClass.HORIZONTAL and not include_horizontal:
                continue
            if test_class == TestClass.UNAUTHENTICATED and not include_anonymous:
                continue
            if test_class == TestClass.VERTICAL_PRIV_ESCALATION and not include_vertical:
                continue
            if test_class == TestClass.VERTICAL_IDOR and not include_vertical_idor:
                continue
            if test_class == TestClass.CROSS_TENANT and not include_cross_tenant:
                continue
            if test_class == TestClass.ROLE_CONTEXT and not include_role_context:
                continue

            # Build the swapped request
            swapped_req = attacker.auth_bundle.apply_to_request(
                resource.seen_via, new_issued_by=attacker.label
            )

            # Scope pre-filter (Design §8: scope is non-negotiable).
            # Even though HttpClient enforces scope at send-time (defense in depth),
            # we also filter at matrix-generation time so the matrix is clean and
            # out-of-scope attempts never appear in reports or curl repro.
            if scope is not None and not scope.is_in_scope(swapped_req.url):
                continue

            # Determine attacker's tenant + role in victim's tenant (for report)
            attacker_tenant = None
            attacker_role = None
            if resource_tenant and attacker.is_member_of(resource_tenant):
                attacker_tenant = resource_tenant
                attacker_role = attacker.role_in(resource_tenant)
            elif resource_tenant and not attacker.is_anonymous:
                # Cross-tenant attack: attacker is from a different tenant
                if attacker.tenants:
                    attacker_tenant = attacker.tenants[0]

            attempt = CrossFireAttempt(
                attacker=attacker.label,
                victim=victim_label,
                resource=resource,
                request=swapped_req,
                resp_b_legit=resource.legit_response,
                resp_a_self=own_response.get((attacker.label, resource.endpoint.pattern)),
                baseline_denied=None,
                baseline_notfound=None,
                test_class=test_class,
                attacker_tenant=attacker_tenant,
                victim_tenant=resource_tenant,
                attacker_role=attacker_role,
            )
            matrix.attempts.append(attempt)

    return matrix


def _classify_attempt(
    *,
    attacker: Identity,
    victim: Identity,
    resource: Resource,
    resource_admin_tier: "AdminTier",
    resource_tenant: Optional[str],
) -> Optional[TestClass]:
    """Classify an (attacker, victim, resource) triple into a TestClass.

    Returns None if the attempt should be skipped (e.g. downward attacks).

    Classification priority (most specific first):
      1. UNAUTHENTICATED       — attacker is anonymous
      2. CROSS_TENANT          — resource has tenant, attacker is from a different tenant
      3. VERTICAL_IDOR         — resource is on /admin/* AND has a specific ID
      4. VERTICAL_PRIV_ESCALATION — resource is on /admin/* AND is a collection
      5. ROLE_CONTEXT          — same tenant, but attacker has lower role than victim
      6. HORIZONTAL            — same privilege, same tenant (or no tenant)
      None                     — attacker has higher privilege than victim (downward = correct)
    """
    from .models import AdminTier, TestClass as TC

    # 1. Anonymous attacker
    if attacker.is_anonymous:
        return TC.UNAUTHENTICATED

    # 2. Cross-tenant: resource belongs to a tenant, attacker is from a different one
    if resource_tenant and not attacker.is_member_of(resource_tenant):
        # Only count as cross-tenant if attacker actually belongs to SOME tenant
        if attacker.tenants:
            return TC.CROSS_TENANT

    # 3 & 4. Vertical: resource is on an admin path
    if resource_admin_tier != AdminTier.NONE:
        # If attacker doesn't have the required admin tier → vertical test
        attacker_tier_value = attacker.admin_tier.value if hasattr(attacker, 'admin_tier') else 0
        if attacker_tier_value < resource_admin_tier.value:
            # Has a specific ID? → VERTICAL_IDOR (e.g. /admin/users/{id})
            # Is a collection? → VERTICAL_PRIV_ESCALATION (e.g. /admin/users)
            if resource.identifier == "__collection__":
                return TC.VERTICAL_PRIV_ESCALATION
            else:
                return TC.VERTICAL_IDOR
        # Attacker has the tier — same-tier access is fine, skip
        # (don't test super_admin → admin's resource, that's correct behavior)
        return None

    # 5. Role-context: same tenant, but attacker has a lower role than victim
    if resource_tenant:
        attacker_role = attacker.role_in(resource_tenant)
        victim_role = victim.role_in(resource_tenant) if victim.is_member_of(resource_tenant) else None
        if attacker_role and victim_role and attacker_role != victim_role:
            if attacker_role.privilege_rank < victim_role.privilege_rank:
                return TC.ROLE_CONTEXT
            else:
                return None  # attacker has higher role — correct behavior, skip

    # 6. Horizontal: same privilege level (no admin tier, no tenant diff, same role)
    if attacker.privilege.value == victim.privilege.value:
        return TC.HORIZONTAL

    # 7. Privilege differential (no admin tier involved)
    # Lower priv → higher priv owner = vertical escalation (basic, no admin path)
    if attacker.privilege.value < victim.privilege.value:
        return TC.VERTICAL_PRIV_ESCALATION

    # Higher priv → lower priv owner = downward (correct behavior, skip)
    return None


# ──────────────────────────────────────────────────────────────────────────────
# Execution
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class ExecutionReport:
    """Summary of a crossfire execution run."""

    total: int = 0
    sent: int = 0
    scope_blocked: int = 0
    safety_blocked: int = 0
    errors: int = 0
    duration_s: float = 0.0


# ──────────────────────────────────────────────────────────────────────────────
# List-endpoint IDOR scan
# ──────────────────────────────────────────────────────────────────────────────


def scan_list_endpoints(
    surface_map,
    graph: OwnershipGraph,
    registry: IdentityRegistry,
) -> list:
    """Scan list endpoints for cross-identity data leakage. (Design §5.)

    For each list endpoint (collection endpoint, identifier='__collection__'),
    for each identity that browsed it, check if the response contains items
    (object IDs) owned by OTHER identities. If yes, that's a confirmed
    list-endpoint IDOR.

    This is a STATIC analysis of captured responses — no new HTTP requests.
    It catches the case where A legitimately browses /api/messages but the
    server returns ALL messages (including B's), which the regular crossfire
    matrix misses because the endpoint is labeled SHARED.

    Returns a list of Findings.
    """
    from .models import Finding, Verdict, Severity, Endpoint, HTTPMethod, Resource, IdentifierType, OwnershipLabel
    findings: list[Finding] = []

    # Find all collection endpoints in the graph
    collection_resources = [
        r for r in graph.resources.values()
        if r.identifier == "__collection__"
    ]

    for resource in collection_resources:
        pattern = resource.endpoint.pattern
        # For each identity that browsed this endpoint
        for accessor in resource.accessed_by:
            if accessor == "anon":
                continue
            # Get the captured response for this identity
            entries = surface_map.entries_for(pattern, accessor)
            if not entries:
                continue
            entry = entries[-1]
            resp = entry.response
            if resp is None or not resp.is_success:
                continue

            from .oracle import _try_parse_json, _flatten_json_values
            j = _try_parse_json(resp)
            if j is None:
                continue

            # IMPORTANT: only treat as a list endpoint if the response actually
            # contains a LIST of objects. A single-object response (like
            # /api/profile returning one user dict) is NOT a list endpoint,
            # and applying list-endpoint IDOR logic here would create false
            # positives (e.g. /api/profile?id=B returns A's own profile —
            # the reflection trap).
            items = _extract_list_items(j)
            if not items:
                continue  # not a list response — skip

            flat = _flatten_json_values(j)
            response_values = set(flat.values())

            # Strategy 1: owner-field check. If list items expose an `owner`
            # field, check if any item's owner != caller. This is the most
            # direct proof of list-endpoint IDOR.
            accessor_ident = registry.get(accessor)
            leaked_owners: dict[str, list[str]] = {}  # victim_label → list of item IDs
            items = _extract_list_items(j)
            for item in items:
                if not isinstance(item, dict):
                    continue
                item_owner = item.get("owner") or item.get("user") or item.get("userId")
                item_id = item.get("id")
                if item_owner and item_id and item_owner != accessor:
                    # Map owner field value to identity label.
                    victim_label = _resolve_identity_label(item_owner, registry)
                    if victim_label and victim_label != accessor:
                        # Skip if accessor has higher privilege (admin seeing
                        # user data is correct behavior, not a breach).
                        victim_ident = registry.get(victim_label)
                        if victim_ident and accessor_ident and \
                           accessor_ident.privilege.value > victim_ident.privilege.value:
                            continue
                        leaked_owners.setdefault(victim_label, []).append(str(item_id))

            # Strategy 2: graph-based check. If any ID in the response is
            # path-owned by another identity, that's also a leak.
            for other in registry.identities:
                if other == accessor:
                    continue
                # Skip if accessor has higher privilege (admin seeing user data
                # is correct behavior, not a breach) — same rule as the matrix.
                other_ident = registry.get(other)
                if other_ident and accessor_ident and \
                   accessor_ident.privilege.value > other_ident.privilege.value:
                    continue
                other_owned = graph.owned_by(other)
                other_ids = {r.identifier for r in other_owned
                             if r.identifier != "__collection__"}
                leaked_ids = other_ids & response_values
                if leaked_ids:
                    leaked_owners.setdefault(other, []).extend(
                        str(lid) for lid in sorted(leaked_ids)
                    )

            # Emit findings (one per victim)
            for victim_label, item_ids in leaked_owners.items():
                # Deduplicate item IDs
                item_ids = sorted(set(item_ids))[:5]
                ep = Endpoint(method=resource.endpoint.method, pattern=pattern)
                list_resource = Resource(
                    endpoint=ep,
                    identifier="__collection__",
                    id_type=IdentifierType.UNKNOWN,
                    owner=accessor,
                    label=OwnershipLabel.SHARED,
                    accessed_by=resource.accessed_by,
                    seen_via=entry.request,
                    legit_response=resp,
                )
                # Severity: check if any leaked item has PII
                severity = Severity.HIGH
                for item in items:
                    if isinstance(item, dict):
                        item_str = str(item).lower()
                        if any(p in item_str for p in ("ssn", "credit", "address", "phone", "email")):
                            severity = Severity.CRITICAL
                            break

                # Build an AttemptResult so this finding has a curl repro.
                # The request is the accessor's actual request to the list endpoint
                # (with the accessor's own auth — that's what produced the leak).
                # The response is the actual server response that contained the leaked IDs.
                from .models import CrossFireAttempt, AttemptResult
                repro_attempt = CrossFireAttempt(
                    attacker=accessor,
                    victim=victim_label,
                    resource=list_resource,
                    request=entry.request,
                    resp_b_legit=resp,
                    test_class=TestClass.HORIZONTAL,
                )
                repro_result = AttemptResult(
                    attempt=repro_attempt,
                    response=resp,
                    elapsed_ms=0.0,
                )

                findings.append(Finding(
                    resource=list_resource,
                    attacker=accessor,
                    victim=victim_label,
                    verdict=Verdict.CONFIRMED,
                    severity=severity,
                    leaked_fields=[f"id:{iid}" for iid in item_ids],
                    rationale=(
                        f"{accessor} accessed list endpoint {pattern} and the "
                        f"response contained object IDs owned by {victim_label}: "
                        f"{', '.join(item_ids)}."
                    ),
                    attempt=repro_result,
                    endpoint_key=f"{resource.endpoint.method.value} {pattern}",
                ))

    return findings


def _extract_list_items(j) -> list:
    """Extract list items from a JSON response.

    Handles:
      - Top-level list: [item1, item2, ...]
      - Wrapped list: {"items": [...], "messages": [...], "data": [...]}
    """
    if isinstance(j, list):
        return j
    if isinstance(j, dict):
        for k, v in j.items():
            if isinstance(v, list) and len(v) > 0 and isinstance(v[0], (dict, list)):
                return v
    return []


def _resolve_identity_label(owner_value: str, registry: IdentityRegistry) -> str | None:
    """Resolve an owner-field value to an identity label.

    Tries exact match first, then substring match.
    """
    if owner_value in registry.identities:
        return owner_value
    # Try case-insensitive
    for label in registry.identities:
        if label.lower() == owner_value.lower():
            return label
    # Try substring (e.g. owner_value is an email or user ID)
    for label in registry.identities:
        if label.lower() in owner_value.lower() or owner_value.lower() in label.lower():
            return label
    return None


class CrossFireExecutor:
    """Executes a CrossFireMatrix against a target via HttpClient.

    Enforces scope + safety + rate at every request (defense in depth).
    """

    def __init__(self, http_client, policy: Policy):
        self.http = http_client
        self.policy = policy

    def execute(self, matrix: CrossFireMatrix) -> tuple[list[AttemptResult], ExecutionReport]:
        """Execute all attempts. Returns (results, report)."""
        results: list[AttemptResult] = []
        report = ExecutionReport(total=len(matrix))
        t0 = time.monotonic()

        for attempt in matrix.attempts:
            report.total += 0  # already counted
            # Scope pre-check (defense in depth — also enforced in HttpClient)
            if not self.policy.scope.is_in_scope(attempt.request.url):
                results.append(AttemptResult(
                    attempt=attempt, response=None, scope_blocked=True,
                ))
                report.scope_blocked += 1
                continue
            # Safety pre-check
            try:
                self.policy.safety.enforce(attempt.request)
            except Exception:
                results.append(AttemptResult(
                    attempt=attempt, response=None, scope_blocked=False,
                ))
                report.safety_blocked += 1
                continue

            # Send
            try:
                resp = self.http.send(attempt.request, enforce_policy=True)
                results.append(AttemptResult(
                    attempt=attempt,
                    response=resp,
                    sent_at=time.time(),
                    elapsed_ms=resp.elapsed_ms if resp else 0.0,
                ))
                report.sent += 1
                if resp.status == 0:
                    report.errors += 1
            except Exception as e:
                results.append(AttemptResult(
                    attempt=attempt, response=None, error=str(e),
                ))
                report.errors += 1

        report.duration_s = time.monotonic() - t0
        return results, report
