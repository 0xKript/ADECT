"""
ADECT — Identity provisioning (Design §1, Stage 1).

An Identity is the atomic unit of "who is making this request." Each carries:
  - An AuthBundle (frozen) — the complete auth context to swap in.
  - A liveness probe — a request that, if it returns the expected status,
    confirms the session is still alive. A dead session must NEVER masquerade
    as an "access denied" result (which would produce a false negative).
  - A privilege level (anonymous / user / admin) used for vertical tests.

This module also provides the IdentityRegistry — a small container that
makes the crossfire matrix generation cleaner.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .models import (
    AuthBundle, Identity, HTTPMethod, PrivilegeLevel, Request, Response,
)


# ──────────────────────────────────────────────────────────────────────────────
# Identity construction helpers
# ──────────────────────────────────────────────────────────────────────────────


def make_identity(
    label: str,
    privilege: PrivilegeLevel,
    *,
    cookies: Optional[dict[str, str]] = None,
    headers: Optional[dict[str, str]] = None,
    csrf_header_name: Optional[str] = None,
    csrf_token_value: Optional[str] = None,
    csrf_cookie_name: Optional[str] = None,
    liveness_url: Optional[str] = None,
    liveness_expected_status: int = 200,
    admin_tier: "AdminTier | None" = None,
    tenants: tuple[str, ...] = (),
    role_assignments: tuple = (),
) -> Identity:
    """Build an Identity with sensible defaults.

    For anonymous: leave cookies/headers empty.
    For users: pass cookies+headers (and optionally CSRF).
    Liveness probe defaults to GET <liveness_url>.

    Enhanced for v2 (Vertical IDOR + Multi-tenancy + Role-context):
      - admin_tier: STAFF/ADMIN/SUPER_ADMIN/NONE
      - tenants: tuple of tenant IDs this identity belongs to
      - role_assignments: tuple of RoleAssignment(user_label, tenant_id, role)
    """
    from .models import AdminTier  # local import to avoid circular

    bundle = AuthBundle(
        cookies=cookies or {},
        headers=headers or {},
        csrf_header_name=csrf_header_name,
        csrf_token_value=csrf_token_value,
        csrf_cookie_name=csrf_cookie_name,
    )
    liveness_probe: Optional[Request] = None
    if liveness_url:
        liveness_probe = Request(
            method=HTTPMethod.GET,
            url=liveness_url,
            cookies=cookies or {},
            headers=headers or {},
            issued_by=label,
        )
    return Identity(
        label=label,
        privilege=privilege,
        auth_bundle=bundle,
        liveness_probe=liveness_probe,
        liveness_expected_status=liveness_expected_status,
        admin_tier=admin_tier if admin_tier is not None else AdminTier.NONE,
        tenants=tenants,
        role_assignments=role_assignments,
    )


def make_anonymous(label: str = "anon") -> Identity:
    """Anonymous identity — empty auth bundle, lowest privilege."""
    return Identity(
        label=label,
        privilege=PrivilegeLevel.ANONYMOUS,
        auth_bundle=AuthBundle(),
        liveness_probe=None,  # anon has no liveness probe
        liveness_expected_status=0,  # never checked
        is_alive=True,
    )


# ──────────────────────────────────────────────────────────────────────────────
# IdentityRegistry
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class IdentityRegistry:
    """Container for all identities in a scan. Order = privilege ascending.

    The registry is the source of truth for who exists. Crossfire reads it
    to build the test matrix.
    """

    identities: dict[str, Identity] = field(default_factory=dict)

    def add(self, identity: Identity) -> None:
        if identity.label in self.identities:
            raise ValueError(f"Duplicate identity label: {identity.label!r}")
        self.identities[identity.label] = identity

    def get(self, label: str) -> Identity:
        if label not in self.identities:
            raise KeyError(f"Unknown identity: {label!r}")
        return self.identities[label]

    def all(self) -> list[Identity]:
        """All identities, ordered by privilege ascending."""
        return sorted(self.identities.values(), key=lambda i: i.privilege.value)

    def users(self) -> list[Identity]:
        """Non-anonymous identities."""
        return [i for i in self.identities.values() if not i.is_anonymous]

    def anonymous(self) -> Optional[Identity]:
        for i in self.identities.values():
            if i.is_anonymous:
                return i
        return None

    def by_privilege(self, min_priv: PrivilegeLevel) -> list[Identity]:
        return [i for i in self.all() if i.privilege.value >= min_priv.value]

    def __len__(self) -> int:
        return len(self.identities)

    def __contains__(self, label: str) -> bool:
        return label in self.identities


# ──────────────────────────────────────────────────────────────────────────────
# Liveness checking
# ──────────────────────────────────────────────────────────────────────────────


class LivenessError(RuntimeError):
    """Raised when an identity's session is dead and cannot be re-authenticated."""


def _probe_says_dead(resp) -> bool:
    """A probe indicates a DEAD/expired session only on an explicit auth failure.

    A 401/403 (or a redirect to a login page) means the session is no longer
    authenticated. Any other non-200 (e.g. a 404 because the probe path does not
    exist on this API) is inconclusive — it must NOT be treated as a dead session,
    or a mis-configured probe path would abort every scan.
    """
    if resp is None:
        return False
    if resp.status in (401, 403):
        return True
    if resp.status in (301, 302, 303, 307, 308):
        loc = resp.headers.get("Location", "") or resp.headers.get("location", "")
        if any(s in loc.lower() for s in ("login", "signin", "auth")):
            return True
    return False


def check_liveness(identity: Identity, http_client) -> bool:
    """Check if `identity`'s session is still alive by sending its probe.

    Returns True if alive, False otherwise. Updates identity.is_alive.

    Design §1: "A dead session is re-authenticated or the scan pauses —
    it is never allowed to masquerade as an access denied result."

    Only an explicit auth failure (401/403 or a login redirect) is treated as a
    dead session. A different non-200 status (typically a 404 from a probe path
    that does not exist on the target API) is inconclusive and the identity is
    assumed usable — otherwise a wrong probe path would abort an authorized scan.

    However, an inconclusive probe is NOT silent: we emit a stderr warning so
    the operator knows the liveness check was not actually performed. This
    prevents ADECT from silently pretending the session is alive when the
    liveness_path is misconfigured.
    """
    if identity.is_anonymous or identity.liveness_probe is None:
        # Anonymous has no probe; always "alive" (or always dead, depending on
        # how you look at it — but we treat anon as always usable).
        identity.is_alive = True
        return True

    # Build the probe with the identity's bundle applied (fresh swap)
    probe = identity.auth_bundle.apply_to_request(
        identity.liveness_probe, new_issued_by=identity.label
    )
    # Enforce scope + safety on the probe too (Design §8: scope is non-negotiable
    # — never send out of scope, even for a liveness check).
    resp = http_client.send(probe, enforce_policy=True)
    is_dead = _probe_says_dead(resp)
    identity.is_alive = not is_dead

    # Inconclusive-probe warning: if the probe returned something other than
    # 200 or an explicit auth-failure, we cannot actually confirm the session
    # is alive. Warn the operator so they know the liveness check was not
    # performed properly. This is honest: we say "alive (assumed)" rather
    # than silently claiming "alive (verified)".
    if not is_dead and (resp is None or resp.status not in (200, 301, 302, 303, 307, 308)):
        import sys
        status_str = resp.status if resp is not None else "no response"
        url_str = probe.url
        sys.stderr.write(
            f"WARNING: liveness probe for {identity.label!r} returned status "
            f"{status_str} (URL: {url_str}).\n"
            f"         This is INCONCLUSIVE — ADECT will proceed assuming the "
            f"session is alive, but cannot verify it.\n"
            f"         If the liveness_path is wrong, fix it with -L <path> "
            f"or in the config file (liveness_path: ...).\n"
        )
    return identity.is_alive


def ensure_alive(identity: Identity, http_client, *, max_rechecks: int = 1) -> None:
    """Raise LivenessError if identity is dead after re-check.

    In v1 we don't auto-reauth (re-auth requires app-specific logic).
    Instead we surface the failure loudly so the operator can fix it.
    """
    for _ in range(max_rechecks + 1):
        if check_liveness(identity, http_client):
            return
    raise LivenessError(
        f"Identity {identity.label!r} session is DEAD — the liveness probe was "
        f"rejected with an auth failure (401/403 or login redirect). "
        f"Re-authenticate (refresh the token/cookie) before scanning. "
        f"A dead session must never count as 'access denied'."
    )
