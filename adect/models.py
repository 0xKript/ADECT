"""
ADECT — Core data models.

Every module in the pipeline speaks in these types. They are the contract
between stages, so they are designed to be:
  - Immutable where possible (frozen dataclasses) so a stage cannot silently
    mutate another stage's records.
  - Self-describing — every record carries enough provenance to reproduce
    itself later in evidence/reporting.
  - Typed — pydantic-ish strictness via dataclasses with validators, without
    the pydantic runtime cost in hot loops.

Design notes:
  - We use stdlib dataclasses + typing. No third-party deps for the model
    layer — keeps the contract stable and fast.
  - `AuthBundle` is the atomic swap unit. NEVER split it. (Design §3, §5.)
  - `Resource.owner` + `Finding.leaked_fields` are where precision lives.
    (Design §7.)
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Optional


# ──────────────────────────────────────────────────────────────────────────────
# Enums — kept as plain Enum (not StrEnum) for 3.10 compat; .value is a str.
# ──────────────────────────────────────────────────────────────────────────────


class HTTPMethod(str, Enum):
    """HTTP methods grouped by safety property. (Design §8.)"""

    GET = "GET"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"

    @property
    def is_safe_idempotent(self) -> bool:
        """Safe + idempotent — allowed in default read-only mode."""
        return self in {HTTPMethod.GET, HTTPMethod.HEAD, HTTPMethod.OPTIONS}

    @property
    def is_state_changing(self) -> bool:
        return self in {HTTPMethod.POST, HTTPMethod.PUT, HTTPMethod.PATCH, HTTPMethod.DELETE}


class IdentifierType(str, Enum):
    """Format classification of an identifier. (Design §3, Stage 3.)"""

    SEQUENTIAL_INT = "sequential_int"      # 1001, 1002 — enumerable
    UUID = "uuid"                          # 7f3a91e2-...
    HASHID = "hashid"                      # encoded ints — looks random
    COMPOSITE = "composite"                # org/project/task style paths
    OPAQUE_TOKEN = "opaque_token"          # random, no structure
    UNKNOWN = "unknown"


class PrivilegeLevel(int, Enum):
    """Ordering for vertical tests. Higher number = higher privilege."""

    ANONYMOUS = 0
    USER = 10
    POWER_USER = 20
    ADMIN = 100


class AdminTier(int, Enum):
    """Multi-level admin hierarchy. (Design: Vertical IDOR via /admin/*, /staff/*, /api/internal/*.)

    Real apps often have layered admin access:
      - STAFF        — first-line support, can view user data but not config
      - ADMIN        — full admin, can manage users + config
      - SUPER_ADMIN  — root, can manage other admins + system config

    The tool tests whether a lower tier (or regular user) can reach a higher
    tier's resources via IDOR. Higher number = higher privilege.
    """

    NONE = 0           # regular user (no admin tier)
    STAFF = 10         # /staff/* endpoints
    ADMIN = 20         # /admin/* endpoints
    SUPER_ADMIN = 30   # /admin/* AND /admin/super/* endpoints


class Role(str, Enum):
    """Fine-grained roles within a tenant. (Design: Role-context IDOR.)

    Same user can have different roles in different tenants. Roles are
    orderable by privilege within a tenant:
      VIEWER  — read-only
      EDITOR  — read + write own resources
      MANAGER — manage team members
      OWNER   — full tenant control
    """

    VIEWER = "viewer"
    EDITOR = "editor"
    MANAGER = "manager"
    OWNER = "owner"

    @property
    def privilege_rank(self) -> int:
        return {Role.VIEWER: 10, Role.EDITOR: 20,
                Role.MANAGER: 30, Role.OWNER: 40}[self]


class OwnershipLabel(str, Enum):
    """The three ownership states. (Design §4, Stage 4.)"""

    OWNED = "owned"            # owned by exactly one identity
    SHARED = "shared"          # accessible to multiple unrelated identities (or anonymous)
    REFLECTION = "reflection"  # the identity's own resource (used as reference set)


class Verdict(str, Enum):
    """The oracle's verdict. (Design §5.)"""

    CONFIRMED = "CONFIRMED"    # B's distinctive data found in A's response
    SUSPECTED = "SUSPECTED"    # success-shaped but no clear data match
    SECURE = "SECURE"          # properly denied, not-found, or reflection
    REVIEW = "REVIEW"          # unclassified — manual review appendix
    INFO = "INFO"              # informational (e.g. differential 403/404 enumeration)


class Severity(str, Enum):
    """Severity by leaked data class. (Design §5.)"""

    CRITICAL = "Critical"   # PII / financial / health
    HIGH = "High"           # other private object data
    MEDIUM = "Medium"       # metadata only
    LOW = "Low"             # behavioral / enumeration signal
    INFO = "Info"           # informational findings


# ──────────────────────────────────────────────────────────────────────────────
# HTTP primitives
# ──────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Request:
    """A single HTTP request, immutable. Used as the unit of replay.

    Frozen so that when crossfire swaps auth, it MUST build a new Request —
    you cannot accidentally mutate the original. This is a deliberate safety
    property (Design §3, §5: clean auth swap, no stale victim material).
    """

    method: HTTPMethod
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    body: Optional[bytes] = None
    # The identity that legitimately issued this request (provenance).
    issued_by: Optional[str] = None  # identity label

    def with_auth(self, auth_bundle: "AuthBundle", issued_by: Optional[str] = None) -> "Request":
        """Return a new Request with the auth bundle swapped in atomically.

        This is the ONLY sanctioned way to swap identities. It:
          - Removes ALL of the original request's auth-carrying headers/cookies.
          - Substitutes the new identity's full auth bundle.
          - Substitutes the new identity's CSRF token if state-changing.
        Returns a fresh Request; the original is untouched.
        """
        return auth_bundle.apply_to_request(self, new_issued_by=issued_by)

    def to_curl(self, redact: bool = False) -> str:
        """Render as a copy-paste curl command. Used by evidence stage."""
        parts = ["curl", "-X", self.method.value]
        for k, v in self.headers.items():
            val = v if not redact else _redact_header(k, v)
            parts += ["-H", f"{k}: {val}"]
        if self.cookies:
            cookie_str = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            if redact:
                cookie_str = _redact_cookies(cookie_str)
            parts += ["-H", f"Cookie: {cookie_str}"]
        parts.append(f"'{self.url}'")
        if self.body:
            try:
                body_str = self.body.decode("utf-8", errors="replace")
                parts += ["--data-raw", f"'{body_str}'"]
            except Exception:
                pass
        return " ".join(parts)


@dataclass(frozen=True)
class Response:
    """A captured HTTP response."""

    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed_ms: float = 0.0

    @property
    def is_success(self) -> bool:
        return 200 <= self.status < 300

    @property
    def is_redirect(self) -> bool:
        return 300 <= self.status < 400

    @property
    def is_client_error(self) -> bool:
        return 400 <= self.status < 500

    @property
    def is_server_error(self) -> bool:
        return 500 <= self.status < 600

    def text(self, encoding: str = "utf-8") -> str:
        try:
            return self.body.decode(encoding, errors="replace")
        except Exception:
            return ""

    def json(self) -> Any:
        """Best-effort JSON parse. Returns None if not JSON."""
        import json as _json
        try:
            return _json.loads(self.body.decode("utf-8", errors="replace"))
        except Exception:
            return None


# ──────────────────────────────────────────────────────────────────────────────
# Identity & Auth
# ──────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class AuthBundle:
    """The atomic auth context for one identity. (Design §1, §5.)

    Contains EVERYTHING needed to authenticate as that identity:
      - cookies (session cookies)
      - headers (Authorization, custom auth headers)
      - csrf_token_name + csrf_token_value (for state-changing requests)
      - csrf_header_name (where to put the CSRF token, if header-based)

    The bundle is applied ATOMICALLY — apply_to_request strips any auth-shaped
    field from the original request and substitutes the bundle's. This is the
    mechanism that defeats Failure 5 (auth-material contamination).
    """

    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    # CSRF: many apps use a header like X-CSRF-Token or a form field _csrf
    csrf_header_name: Optional[str] = None       # e.g. "X-CSRF-Token"
    csrf_token_value: Optional[str] = None       # the token itself
    # Some apps put CSRF in a cookie that's paired with a header
    csrf_cookie_name: Optional[str] = None

    # Auth-shaped header names we STRIP from the original request before applying
    # our bundle. Explicit names (exact, case-insensitive). Better to over-strip
    # than to let a single victim credential survive the swap (Failure 5).
    _AUTH_HEADERS_TO_STRIP: tuple = (
        "authorization", "authentication", "proxy-authorization", "www-authenticate",
        "cookie",
        "x-csrf-token", "x-csrf-header", "x-xsrf-token", "x-xsrf-header",
        "csrf-token", "xsrf-token", "anti-csrf-token",
        "x-api-key", "api-key", "apikey", "x-apikey", "x-api-token",
        "x-auth-token", "x-auth", "auth-token", "x-access-token", "access-token",
        "x-session-token", "x-session-id", "x-sessionid", "x-id-token", "id-token",
        "bearer", "x-token", "token", "x-secret-key",
        "origin",  # bound to original identity's origin often
    )

    # Substring hints — ANY header whose (lowercased) name contains one of these is
    # treated as auth-carrying and stripped too. This catches exotic/custom auth
    # headers the explicit list can't enumerate. Over-stripping a header on a
    # replayed request is harmless; leaking the victim's credential is not.
    _AUTH_NAME_HINTS: tuple = (
        "auth", "csrf", "xsrf", "cookie", "session", "bearer",
        "api-key", "apikey", "api_key", "-key", "_key",
        "token", "credential", "secret", "jwt",
    )

    def _is_auth_header(self, name: str) -> bool:
        n = name.lower()
        if n in {h.lower() for h in self._AUTH_HEADERS_TO_STRIP}:
            return True
        return any(hint in n for hint in self._AUTH_NAME_HINTS)

    def apply_to_request(self, req: Request, new_issued_by: Optional[str] = None) -> Request:
        """Atomically swap auth on a request. Returns a NEW Request.

        Steps:
          1. Strip all auth-shaped headers from the original (lowercased compare).
          2. Strip ALL original cookies — never inherit any.
          3. Apply this bundle's cookies.
          4. Apply this bundle's headers.
          5. If state-changing AND we have a CSRF token: substitute it.
        """
        # 1. Strip every auth-shaped header from the victim's request (explicit
        #    names + heuristic hints, so custom auth headers can't survive).
        kept_headers = {
            k: v for k, v in req.headers.items() if not self._is_auth_header(k)
        }

        # 2. Drop original cookies entirely — never inherit victim's.
        # 3. Apply our cookies.
        new_cookies = dict(self.cookies)

        # 4. Apply our headers (Authorization etc.)
        new_headers = {**kept_headers, **self.headers}

        # 5. CSRF handling for state-changing methods
        if req.method.is_state_changing and self.csrf_token_value:
            if self.csrf_header_name:
                new_headers[self.csrf_header_name] = self.csrf_token_value
            if self.csrf_cookie_name and self.csrf_cookie_name not in new_cookies:
                # Pair the CSRF cookie with the header (double-submit pattern)
                new_cookies[self.csrf_cookie_name] = self.csrf_token_value

        return Request(
            method=req.method,
            url=req.url,
            headers=new_headers,
            cookies=new_cookies,
            body=req.body,
            issued_by=new_issued_by if new_issued_by is not None else req.issued_by,
        )


@dataclass(frozen=True)
class Tenant:
    """A tenant (organization/workspace) in a multi-tenant app.

    (Design: Multi-tenancy — multiple organizations on the same platform.)

    Resources are scoped to a tenant. Cross-tenant IDOR = user in tenant_A
    accessing resources owned by tenant_B.
    """

    id: str                                 # "tenant_A", "org_acme", etc.
    name: str = ""                          # human-readable
    # Path prefix where this tenant's resources live, if the app uses path-scoped tenancy.
    # Example: "/orgs/acme/" — all resources under this prefix belong to this tenant.
    # Empty string = no path-scoping (tenant is determined by auth token / subdomain).
    path_prefix: str = ""


@dataclass(frozen=True)
class RoleAssignment:
    """A user's role in a specific tenant. (Design: Role-context IDOR.)

    Same user can have different roles in different tenants:
      alice: viewer in tenant_A, owner in tenant_B
    """

    user_label: str                         # which identity this is
    tenant_id: str                          # which tenant
    role: Role


@dataclass
class Identity:
    """A tested identity. (Design §1, Stage 1.)

    Mutable because liveness state changes during a scan; the auth_bundle
    itself is frozen so it cannot be mutated mid-swap.

    Enhanced for vertical IDOR + multi-tenancy + role-context:
      - admin_tier: STAFF/ADMIN/SUPER_ADMIN/NONE — for /admin/* layered access
      - tenants: list of tenants this identity belongs to
      - role_assignments: per-tenant roles (viewer/editor/manager/owner)
    """

    label: str                              # "user_A", "admin", "anon"
    privilege: PrivilegeLevel
    auth_bundle: AuthBundle
    liveness_probe: Optional[Request] = None  # GET /api/me or similar
    # If the probe returns this status (and optional body fragment), we're alive
    liveness_expected_status: int = 200
    is_alive: bool = True                    # updated during scan
    # Optional re-auth callable (for long scans). Not used in v1 core.
    reauth: Optional[Any] = None

    # ── Vertical IDOR: multi-level admin tiers ──────────────────────────────
    admin_tier: AdminTier = AdminTier.NONE   # STAFF / ADMIN / SUPER_ADMIN / NONE

    # ── Multi-tenancy: which tenants this identity belongs to ───────────────
    tenants: tuple[str, ...] = ()           # tenant IDs this user is a member of

    # ── Role-context: per-tenant roles ──────────────────────────────────────
    role_assignments: tuple[RoleAssignment, ...] = ()

    @property
    def is_anonymous(self) -> bool:
        return self.privilege == PrivilegeLevel.ANONYMOUS

    @property
    def is_admin(self) -> bool:
        """Any admin tier (STAFF/ADMIN/SUPER_ADMIN) counts as 'admin'."""
        return self.admin_tier != AdminTier.NONE or self.privilege == PrivilegeLevel.ADMIN

    def role_in(self, tenant_id: str) -> Optional[Role]:
        """The role this identity has in a specific tenant, or None."""
        for ra in self.role_assignments:
            if ra.tenant_id == tenant_id:
                return ra.role
        return None

    def is_member_of(self, tenant_id: str) -> bool:
        return tenant_id in self.tenants


# ──────────────────────────────────────────────────────────────────────────────
# Surface map & harvested identifiers
# ──────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Endpoint:
    """A normalized endpoint pattern. (Design §4, Stage 2.)

    Example: GET /api/orders/{id}
    The pattern is the URL with concrete IDs replaced by {id} placeholders.

    Enhanced for vertical IDOR + multi-tenancy:
      - admin_tier_required: which admin tier is *supposed* to access this.
        Inferred from the path prefix: /admin/* → ADMIN, /staff/* → STAFF, etc.
      - tenant_path_slot: which path slot holds the tenant ID, if any.
        For /orgs/{org}/projects/{proj}: slot 1 = tenant.
    """

    method: HTTPMethod
    pattern: str                            # /api/orders/{id}
    # Identifiers observed at each {id} slot — keyed by slot index.
    # E.g. for /orgs/{org}/projects/{proj}: {0: ["acme"], 1: ["p-123"]}
    parameter_slots: dict[int, list[str]] = field(default_factory=dict)
    # Inferred admin tier required (from path prefix). NONE = no admin needed.
    admin_tier_required: AdminTier = AdminTier.NONE
    # Which path slot holds the tenant ID (1-indexed), or 0 if no tenant in path.
    # For /orgs/{org}/projects/{proj}: tenant_path_slot = 1
    tenant_path_slot: int = 0

    def key(self) -> str:
        return f"{self.method.value} {self.pattern}"


@dataclass(frozen=True)
class HarvestedIdentifier:
    """A single identifier extracted from traffic. (Design §3, Stage 3.)

    `source` tells us where it came from (path / query / body / response_body),
    `confidence` is the harvester's belief that this is a real object ID
    (not noise).
    """

    value: str
    id_type: IdentifierType
    endpoint_pattern: str                   # where it was seen
    source: str                             # "path" | "query" | "body" | "response"
    identity_label: str                     # whose traffic produced it
    confidence: float = 1.0                 # 0.0-1.0
    # The full request that exposed this ID (provenance)
    seen_via: Optional[Request] = None
    # Which tenant this ID belongs to (if multi-tenancy is active)
    tenant_id: Optional[str] = None


@dataclass(frozen=True)
class Resource:
    """An object in the ownership graph. (Design §4, §7.)

    A Resource is one concrete object (with a concrete ID) that the tool knows
    about. Its `owner` is the identity that legitimately accessed it (from
    that identity's own traffic). The `label` is computed by graph.py.

    Enhanced for vertical IDOR + multi-tenancy:
      - tenant_id: which tenant owns this resource (for cross-tenant IDOR)
      - admin_tier_required: which admin tier is supposed to access it
    """

    endpoint: Endpoint
    identifier: str                         # the concrete ID value
    id_type: IdentifierType
    owner: Optional[str] = None             # identity label, or None until labeled
    label: OwnershipLabel = OwnershipLabel.OWNED
    # All identities that legitimately accessed this resource
    accessed_by: tuple[str, ...] = ()
    # The legitimate request that reached it (provenance)
    seen_via: Optional[Request] = None
    # B's legitimate response for this resource (reference for the oracle)
    legit_response: Optional[Response] = None
    # ── Multi-tenancy ────────────────────────────────────────────────────────
    tenant_id: Optional[str] = None         # which tenant owns this resource
    # ── Vertical IDOR ─────────────────────────────────────────────────────────
    # The admin tier that is *supposed* to access this resource.
    # If a lower-tier identity (or regular user) accesses it → vertical IDOR.
    admin_tier_required: AdminTier = AdminTier.NONE


# ──────────────────────────────────────────────────────────────────────────────
# Cross-fire test & attempt
# ──────────────────────────────────────────────────────────────────────────────


class TestClass(str, Enum):
    """What kind of access-control violation this attempt tests.

    Used by the oracle to phrase the rationale correctly, and by the report
    to group findings.
    """

    HORIZONTAL = "horizontal_idor"              # A → B's resource (same priv)
    VERTICAL_PRIV_ESCALATION = "vertical_escalation"  # user → /admin/* endpoint
    VERTICAL_IDOR = "vertical_idor"             # user → /admin/users/{B_id} (specific ID)
    CROSS_TENANT = "cross_tenant_idor"          # tenant_A user → tenant_B resource
    ROLE_CONTEXT = "role_context_idor"          # viewer → editor's resource (same tenant)
    UNAUTHENTICATED = "unauthenticated_exposure"  # anon → authenticated resource


@dataclass(frozen=True)
class CrossFireAttempt:
    """One cell of the test matrix. (Design §5, Stage 5.)

    The attacker tries to access a resource owned by the victim.
    """

    attacker: str                           # identity label
    victim: str                             # identity label
    resource: Resource
    request: Request                        # the swapped request to send
    # Reference responses the oracle will compare against
    resp_b_legit: Optional[Response] = None
    resp_a_self: Optional[Response] = None  # A's own analogous resource resp
    baseline_denied: Optional[Response] = None
    baseline_notfound: Optional[Response] = None
    # ── Enhanced: what kind of test is this? ─────────────────────────────────
    test_class: TestClass = TestClass.HORIZONTAL
    # For multi-tenancy: the tenant of the attacker and victim (if applicable)
    attacker_tenant: Optional[str] = None
    victim_tenant: Optional[str] = None
    # For role-context: the attacker's role in the victim's tenant
    attacker_role: Optional[Role] = None


@dataclass(frozen=True)
class AttemptResult:
    """The outcome of executing a CrossFireAttempt."""

    attempt: CrossFireAttempt
    response: Optional[Response]
    sent_at: float = 0.0
    elapsed_ms: float = 0.0
    error: Optional[str] = None             # network error etc.
    # Was the request blocked by scope? (Shouldn't happen — scope is checked
    # at matrix generation — but we double-check at execution.)
    scope_blocked: bool = False


# ──────────────────────────────────────────────────────────────────────────────
# Findings
# ──────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ReproBundle:
    """Reproduction material for a finding. (Design §3, §7.)"""

    curl_command: str
    raw_request: Request
    raw_response: Optional[Response]


@dataclass(frozen=True)
class Finding:
    """A single finding. (Design §7.)

    `verdict` is the oracle's classification. Only CONFIRMED findings go to
    the headline report. SUSPECTED/REVIEW go to an appendix.

    Enhanced: `test_class` tells you WHAT KIND of access-control violation
    this is (horizontal IDOR, vertical IDOR, cross-tenant, etc.) — so the
    report can group findings by attack type.
    """

    resource: Resource
    attacker: str
    victim: str
    verdict: Verdict
    severity: Severity
    leaked_fields: list[str] = field(default_factory=list)
    repro: Optional[ReproBundle] = None
    rationale: str = ""
    # The attempt that produced this finding (full chain of evidence)
    attempt: Optional[AttemptResult] = None
    # What kind of access-control violation was tested
    test_class: TestClass = TestClass.HORIZONTAL
    # Multi-tenancy context (for cross-tenant findings)
    attacker_tenant: Optional[str] = None
    victim_tenant: Optional[str] = None
    # Endpoint pattern key for dedup
    endpoint_key: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # asdict can't handle frozen Response/Request cleanly for JSON; flatten
        d["verdict"] = self.verdict.value
        d["severity"] = self.severity.value
        d["id_type"] = self.resource.id_type.value
        d["label"] = self.resource.label.value
        return d


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────


_REDACT_HEADER_NAMES = {"authorization", "cookie", "x-csrf-token", "x-xsrf-token"}


def _redact_header(name: str, value: str) -> str:
    if name.lower() in _REDACT_HEADER_NAMES:
        # Keep enough to identify the scheme, mask the secret
        if " " in value:
            scheme, _, _ = value.partition(" ")
            return f"{scheme} <REDACTED>"
        return "<REDACTED>"
    return value


def _redact_cookies(cookie_str: str) -> str:
    parts = cookie_str.split("; ")
    redacted = []
    for p in parts:
        if "=" in p:
            k, _, _ = p.partition("=")
            redacted.append(f"{k}=<REDACTED>")
        else:
            redacted.append("<REDACTED>")
    return "; ".join(redacted)
