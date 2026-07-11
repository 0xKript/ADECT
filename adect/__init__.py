"""
ADECT — Evidence-driven Broken Access Control prover.

A tool that PROVES (not guesses) IDOR / horizontal & vertical privilege
violations in web applications and APIs.

Pipeline (Design §4):
    1. Identity Provisioning      → identity.py
    2. Capture & Surface Mapping  → capture.py
    3. Identifier Harvesting      → harvest.py
    4. Ownership Graph            → graph.py
    5. Cross-Access Execution     → crossfire.py
    6. Differential Oracle        → oracle.py
    7. Evidence & Reporting       → evidence.py + report.py

Cross-cutting:
    - scope.py     — scope enforcement, safe-method gating, rate limiting
    - models.py    — the typed data contract between stages
    - http.py      — HTTP execution with policy enforcement
    - cli.py       — command-line interface
"""

from .models import (
    # Enums
    HTTPMethod, IdentifierType, PrivilegeLevel, OwnershipLabel, Verdict, Severity,
    AdminTier, Role, TestClass,
    # HTTP
    Request, Response,
    # Identity
    AuthBundle, Identity, Tenant, RoleAssignment,
    # Surface
    Endpoint, HarvestedIdentifier, Resource,
    # Cross-fire
    CrossFireAttempt, AttemptResult,
    # Findings
    ReproBundle, Finding,
)
from .scope import (
    Scope, ScopeRule, ScopeViolation,
    SafetyPolicy, SafetyViolation,
    RateLimiter, Backoff, Policy,
)
from .http import HttpClient, make_wsgi_client
from .identity import (
    IdentityRegistry, make_identity, make_anonymous,
    check_liveness, ensure_alive, LivenessError,
)
from .capture import (
    CaptureEntry, SurfaceMap, import_har, build_surface_map,
)
from .harvest import (
    Harvester, HarvestResult, harvest_all,
    classify_identifier, is_noise, is_strong_id_key,
)
from .graph import (
    OwnershipGraph, ResourceKey, build_ownership_graph,
)
from .crossfire import (
    CrossFireMatrix, CrossFireExecutor, ExecutionReport, build_matrix,
    scan_list_endpoints,
)
from .oracle import (
    Oracle, OracleInput, judge_all,
    extract_distinctive_values, find_leaked_fields,
    severity_for_leaked_fields,
)
from .evidence import (
    DedupedFinding, build_repro, dedup_findings,
    redact_text, redact_response,
)
from .report import Report

__version__ = "2.1.0"
__all__ = [
    # Models
    "HTTPMethod", "IdentifierType", "PrivilegeLevel", "OwnershipLabel",
    "Verdict", "Severity", "AdminTier", "Role", "TestClass",
    "Request", "Response",
    "AuthBundle", "Identity", "Tenant", "RoleAssignment",
    "Endpoint", "HarvestedIdentifier", "Resource",
    "CrossFireAttempt", "AttemptResult",
    "ReproBundle", "Finding",
    # Scope
    "Scope", "ScopeRule", "ScopeViolation",
    "SafetyPolicy", "SafetyViolation",
    "RateLimiter", "Backoff", "Policy",
]
