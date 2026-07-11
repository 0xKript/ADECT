"""
ADECT — Command-line interface.

Usage (verbose, explicit):
  adect scan --target https://app.test --scope app.test:/api \\
      --identity "user_A|user|session=abc|Authorization:Bearer tok_A|X-CSRF-Token|csrf_A" \\
      --identity "user_B|user|session=def|Authorization:Bearer tok_B|X-CSRF-Token|csrf_B" \\
      --har user_A:a.har --har user_B:b.har \\
      --report-format json,html,markdown --report-dir ./reports

Usage (short flags):
  adect scan -t https://app.test -s app.test:/api \\
      -i "user_A|user|session=abc|Authorization:Bearer tok_A|X-CSRF-Token|csrf_A" \\
      -i "user_B|user|session=def|Authorization:Bearer tok_B|X-CSRF-Token|csrf_B" \\
      -H user_A:a.har -H user_B:b.har -o ./reports -yA

Usage (config file):
  adect quick ./target.yaml

Usage (auto-scope from target):
  adect scan -t https://app.example.com -i ... -H ... -yA
  # scope is auto-derived as "app.example.com:/"

Usage (benchmark):
  adect score  # run against the built-in benchmark
"""

from __future__ import annotations

import sys
import os
import json
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlparse

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from . import __version__
from .models import (
    HTTPMethod, PrivilegeLevel, Request, Response, Verdict, Severity,
    AdminTier, Role, RoleAssignment,
)
from .identity import IdentityRegistry, make_identity, make_anonymous, ensure_alive
from .capture import CaptureEntry, build_surface_map, import_har
from .harvest import Harvester, harvest_all
from .graph import build_ownership_graph
from .crossfire import build_matrix, CrossFireExecutor, scan_list_endpoints
from .oracle import Oracle, judge_all
from .scope import Scope, ScopeRule, Policy, SafetyPolicy, RateLimiter, Backoff
from .http import HttpClient
from .evidence import dedup_findings
from .report import Report


console = Console()


# ──────────────────────────────────────────────────────────────────────────────
# Banner — ADECT luxury cyberpunk terminal (burgundy + gold + 3D shadow)
# ──────────────────────────────────────────────────────────────────────────────


# ANSI 24-bit colours — ADECT burgundy/gold luxury palette.
# Darker, more masculine palette: deep oxblood wine + antique brass + gunmetal
# steel, kept alive by a warm ember spark (so it reads rugged, not dry/flat).
_BURGUNDY = '\033[38;2;78;6;22m'           # deep oxblood — primary
_BRIGHT_BURGUNDY = '\033[38;2;116;12;30m'  # dark wine — logo face
_SHADOW_BURGUNDY = '\033[38;2;40;2;12m'    # near-black wine — deep rules / depth
_LOGO_BEVEL = '\033[38;2;196;74;92m'       # lifted rose-wine — VISIBLE 3D edge of the wordmark
_GOLD = '\033[38;2;170;132;58m'            # antique brass — accents + success
_BRIGHT_GOLD = '\033[38;2;206;168;96m'     # aged gold — highlights
_SILVER = '\033[38;2;174;176;182m'         # steel grey — body text
_DIM = '\033[38;2;92;98;106m'              # gunmetal — brackets / rules
_ORANGE = '\033[38;2;208;104;36m'          # ember — the spark (warm, not neon)
_STEEL = '\033[38;2;122;130;140m'          # brushed steel — rugged metal accent
_DARK_SHADOW = '\033[38;2;18;5;8m'         # near-black — drop shadow
_RESET = '\033[0m'
_BOLD = '\033[1m'

# Blood-drip gradient — bright wet blood at the letters, drying/darkening as it
# runs down. Brighter than the wordmark so the bleed is clearly visible.
_BLOOD = (
    '\033[38;2;185;28;50m',   # 0 — wet, bright blood right at the wound
    '\033[38;2;158;20;42m',   # 1
    '\033[38;2;132;15;34m',   # 2
    '\033[38;2;108;11;28m',   # 3
    '\033[38;2;86;9;22m',     # 4
    '\033[38;2;64;7;17m',     # 5
    '\033[38;2;46;5;13m',     # 6
    '\033[38;2;32;4;10m',     # 7 — nearly dried at the droplet tip
)

# ADECT wordmark — "ANSI Shadow" block font. Each letter is 6 rows tall with
# built-in bevel glyphs (╗╝╔╚═║); rendered two-tone (bright face + dark bevel)
# for a solid 3D look. The letters spell exactly  A - D - E - C - T.
_LOGO_LETTERS = {
    "A": [" █████╗ ", "██╔══██╗", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"],
    "D": ["██████╗ ", "██╔══██╗", "██║  ██║", "██║  ██║", "██████╔╝", "╚═════╝ "],
    "E": ["███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"],
    "C": [" ██████╗", "██╔════╝", "██║     ", "██║     ", "╚██████╗", " ╚═════╝"],
    "T": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
}


def _print_banner():
    """Render the ADECT luxury banner: a burgundy 3D block wordmark, a barcode
    'melt' drip, a status header, a boot sequence and a progress bar.

    Animations (typewriter / bar fill) only play on an interactive TTY, so
    captured or piped output stays clean and instant (tests, CI, files).
    """
    import sys
    import time

    is_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # box-drawing safe on Windows
    except Exception:
        pass

    def emit(s: str = "") -> None:
        sys.stdout.write(s + "\n")
        sys.stdout.flush()

    W = 60

    # ── 1. ADECT block wordmark — two-tone bevel (bright face + dark depth) ──
    emit()
    for r in range(6):
        line = "".join(_LOGO_LETTERS[c][r] for c in "ADECT")
        buf = []
        for ch in line:
            if ch == "█":
                buf.append(f"{_BRIGHT_BURGUNDY}{_BOLD}█{_RESET}")
            elif ch in "╗╝╔╚═║":
                buf.append(f"{_LOGO_BEVEL}{_BOLD}{ch}{_RESET}")
            else:
                buf.append(" ")
        emit("   " + "".join(buf))
        if is_tty:
            time.sleep(0.02)

    # ── 2. Blood drip — ADECT bleeds; a dithered melt streams from the ink ────
    # The letters dissolve into blood: it wells up from the ink of the lower letter
    # body (rows 3-4), then runs down as a pixel-dithered melt that thins to thin
    # streaks and droplets. Column lengths vary so the bottom edge is jagged, and
    # the dither breaks up the solid block so it reads as running liquid, not a
    # second word. Darkens as it falls (drying blood).
    word_rows = ["".join(_LOGO_LETTERS[c][r] for c in "ADECT") for r in range(6)]
    width = len(word_rows[0])
    low_ink = {x for x, ch in enumerate(word_rows[4]) if ch == "█"} | \
              {x for x, ch in enumerate(word_rows[3]) if ch == "█"}
    drip_len = {x: 3 + (x * 5 + 2) % 6 for x in low_ink}       # 3..8, irregular

    def _drip_glyph(x: int, d: int, length: int) -> str:
        t = d / max(1, length - 1)          # 0 at the wound … 1 at the tip
        h = (x * 13 + d * 7) % 5             # deterministic pixel dither
        if t < 0.25:
            return "█▓█▓▒"[h]
        if t < 0.50:
            return "▓▒▓░▒"[h]
        if t < 0.75:
            return "▒░│╎░"[h]
        return "╎┊·│ "[h]

    for depth in range(max(drip_len.values())):
        colour = _BLOOD[min(depth, len(_BLOOD) - 1)]
        row = "".join(
            _drip_glyph(x, depth, drip_len[x]) if depth < drip_len.get(x, 0) else " "
            for x in range(width)
        )
        emit(f"   {colour}{row}{_RESET}")
        if is_tty:
            time.sleep(0.02)
    emit()

    # ── 3. Status header ─────────────────────────────────────────────────────
    emit(f" {_DIM}[ {_ORANGE}{_BOLD}⚡{_RESET} {_GOLD}{_BOLD}ADECT ENGINE{_RESET} "
         f"{_STEEL}//{_RESET} {_SILVER}BROKEN ACCESS CONTROL PROVER{_RESET} {_DIM}]{_RESET}")
    emit(f" {_DIM}[ {_SILVER}SYSTEM INTEGRITY: {_GOLD}100%{_RESET} {_DIM}│{_RESET} "
         f"{_SILVER}MODE: {_GOLD}EVIDENCE-DRIVEN{_RESET} {_DIM}]{_RESET}")
    emit(f" {_SHADOW_BURGUNDY}{'━' * W}{_RESET}")
    emit(f" {_BURGUNDY}{'━' * W}{_RESET}")
    emit()

    # ── 4. Boot sequence (typewriter on a TTY) ──────────────────────────────
    for label in ("Initializing ADECT core",
                  "Loading detection modules & oracle",
                  "Establishing evidence pipeline"):
        sys.stdout.write(f" {_SILVER}▸ ")
        for ch in f"{label}...":
            sys.stdout.write(ch)
            if is_tty:
                sys.stdout.flush()
                time.sleep(0.0015)
        pad = max(1, 52 - (3 + len(label) + 3))
        sys.stdout.write(f"{_RESET}{' ' * pad}{_GOLD}[ {_BRIGHT_GOLD}OK{_GOLD} ]{_RESET}\n")
        sys.stdout.flush()
    emit(f" {_SHADOW_BURGUNDY}{'━' * W}{_RESET}")
    emit()

    # ── 5. Progress bar (burgundy → gold gradient) ──────────────────────────
    track = 46
    sys.stdout.write("   ")
    for i in range(track):
        col = _GOLD if i >= track * 0.82 else _BURGUNDY
        sys.stdout.write(f"{col}█{_RESET}")
        if is_tty:
            sys.stdout.flush()
            time.sleep(0.006)
    sys.stdout.write(f"  {_BRIGHT_GOLD}{_BOLD}100% READY{_RESET}\n")
    emit()
    emit(f" {_BURGUNDY}{'━' * W}{_RESET}")
    emit()


# ──────────────────────────────────────────────────────────────────────────────
# Config file support (YAML)
# ──────────────────────────────────────────────────────────────────────────────


def _load_yaml(path: Path) -> dict:
    """Load a YAML file. Uses PyYAML if available, else a minimal parser."""
    try:
        import yaml
        with path.open("r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except ImportError:
        # Minimal fallback: only handles the simple structure we use
        return _minimal_yaml_parse(path.read_text(encoding="utf-8"))


def _minimal_yaml_parse(text: str) -> dict:
    """A *very* minimal YAML parser for our config format only.

    Supports:
      key: value
      key:
        - item1
        - item2
      nested:
        key: value
    """
    result: dict = {}
    current_list: list | None = None
    current_list_key: str | None = None

    for line in text.splitlines():
        # Strip comments
        if "#" in line:
            line = line.split("#", 1)[0]
        stripped = line.rstrip()
        if not stripped:
            continue

        # List item
        if stripped.lstrip().startswith("- "):
            if current_list is not None:
                val = stripped.lstrip()[2:].strip()
                # Strip quotes
                if val.startswith('"') and val.endswith('"'):
                    val = val[1:-1]
                elif val.startswith("'") and val.endswith("'"):
                    val = val[1:-1]
                current_list.append(val)
            continue

        # Key: value
        if ":" in stripped:
            # Dedent handling: top-level only (we don't need deep nesting)
            indent = len(stripped) - len(stripped.lstrip())
            key, _, val = stripped.partition(":")
            key = key.strip()
            val = val.strip()

            if val == "":
                # Start a list or nested dict
                current_list = []
                current_list_key = key
                result[key] = current_list
            else:
                # Strip quotes
                if val.startswith('"') and val.endswith('"'):
                    val = val[1:-1]
                elif val.startswith("'") and val.endswith("'"):
                    val = val[1:-1]
                result[key] = val
                current_list = None
                current_list_key = None

    return result


def _load_config(path: Path) -> dict:
    """Load a target config file. Returns a dict with keys:
    target, scope (list), identities (list of specs), hars (list of 'label:path'),
    report_format, report_dir, redact, allow_state_changing, rps.
    """
    if not path.exists():
        raise click.BadParameter(f"Config file not found: {path}")
    cfg = _load_yaml(path)

    # Normalize
    out = {
        "target": cfg.get("target", ""),
        "scope": list(cfg.get("scope", [])) if isinstance(cfg.get("scope"), list)
                  else ([cfg["scope"]] if cfg.get("scope") else []),
        "identities": list(cfg.get("identities", [])),
        "hars": list(cfg.get("hars", [])),
        "report_format": cfg.get("report_format", "json,markdown,html"),
        "report_dir": cfg.get("report_dir", "./reports"),
        "redact": bool(cfg.get("redact", False)),
        "allow_state_changing": bool(cfg.get("allow_state_changing", False)),
        "rps": float(cfg.get("rps", 5.0)),
        "liveness_path": cfg.get("liveness_path", "/api/me"),
        "verify_tls": bool(cfg.get("verify_tls", False)),
    }
    return out


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────


_IDENTITY_SPEC_HELP = (
    "Fields are separated by '|':\n"
    "  label|privilege|cookies|headers|csrf_header|csrf_value[|extra=...]\n"
    "    label       any name, e.g. user_A\n"
    "    privilege   anon | user | power_user | admin\n"
    "    cookies     name=value;name=value   or -\n"
    "    headers     Name:Value;Name:Value   or -\n"
    "    csrf_header header name (e.g. X-CSRF-Token)   or -\n"
    "    csrf_value  the token value   or -\n"
    "  Optional v2 attributes as trailing key=value fields (any order):\n"
    "    admin_tier=none|staff|admin|super_admin\n"
    "    tenants=acme,globex\n"
    "    roles=acme:editor,globex:viewer\n"
    "Example:\n"
    "  user_A|user|session=abc|Authorization:Bearer tok_A|X-CSRF-Token|csrf_A|tenants=acme|roles=acme:editor\n"
    "Anonymous: anon|anon"
)

_ADMIN_TIER_MAP = {
    "none": AdminTier.NONE, "staff": AdminTier.STAFF,
    "admin": AdminTier.ADMIN, "super_admin": AdminTier.SUPER_ADMIN,
    "superadmin": AdminTier.SUPER_ADMIN,
}
_ROLE_MAP = {
    "viewer": Role.VIEWER, "editor": Role.EDITOR,
    "manager": Role.MANAGER, "owner": Role.OWNER,
}


def _parse_identity_spec(spec: str) -> dict:
    """Parse an identity spec: label|priv[|cookies|headers|csrf_header|csrf_value].

    The field delimiter is '|' (not ':') so header values — which almost always
    contain a colon, e.g. ``Authorization: Bearer <token>`` — parse correctly.
    Header pairs keep the natural ``Name:Value`` syntax. Optional trailing
    key=value fields add v2 attributes: admin_tier, tenants, roles.
    """
    if "|" not in spec:
        raise click.BadParameter(
            f"Invalid identity spec: {spec!r}. Fields must be separated by '|'.\n"
            + _IDENTITY_SPEC_HELP
        )
    parts = spec.split("|")

    def _field(i: int) -> str:
        return parts[i].strip() if len(parts) > i else ""

    label = _field(0)
    if not label:
        raise click.BadParameter(f"Identity spec is missing a label: {spec!r}")
    if len(parts) < 2 or not _field(1):
        raise click.BadParameter(
            f"Identity spec is missing a privilege: {spec!r}.\n" + _IDENTITY_SPEC_HELP
        )

    priv_str = _field(1).lower()
    priv_map = {
        "anon": PrivilegeLevel.ANONYMOUS,
        "anonymous": PrivilegeLevel.ANONYMOUS,
        "user": PrivilegeLevel.USER,
        "power_user": PrivilegeLevel.POWER_USER,
        "poweruser": PrivilegeLevel.POWER_USER,
        "admin": PrivilegeLevel.ADMIN,
    }
    if priv_str not in priv_map:
        raise click.BadParameter(
            f"Unknown privilege {priv_str!r} in {spec!r}. "
            "Expected one of: anon, user, power_user, admin."
        )
    priv = priv_map[priv_str]

    cookies: dict[str, str] = {}
    headers: dict[str, str] = {}
    csrf_header = None
    csrf_value = None

    cookie_field = _field(2)
    if cookie_field and cookie_field != "-":
        for kv in cookie_field.split(";"):
            kv = kv.strip()
            if "=" in kv:
                k, v = kv.split("=", 1)
                cookies[k.strip()] = v.strip()

    header_field = _field(3)
    if header_field and header_field != "-":
        for kv in header_field.split(";"):
            kv = kv.strip()
            if ":" in kv:
                k, v = kv.split(":", 1)
                headers[k.strip()] = v.strip()

    if _field(4) and _field(4) != "-":
        csrf_header = _field(4)
    if _field(5) and _field(5) != "-":
        csrf_value = _field(5)

    admin_tier = None
    tenants: tuple[str, ...] = ()
    roles: list[tuple[str, "Role"]] = []
    for extra in parts[6:]:
        extra = extra.strip()
        if not extra or extra == "-" or "=" not in extra:
            continue
        k, v = extra.split("=", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "admin_tier":
            if v.lower() not in _ADMIN_TIER_MAP:
                raise click.BadParameter(
                    f"Unknown admin_tier {v!r} in {spec!r}. "
                    "Expected: none, staff, admin, super_admin."
                )
            admin_tier = _ADMIN_TIER_MAP[v.lower()]
        elif k == "tenants":
            tenants = tuple(t.strip() for t in v.split(",") if t.strip())
        elif k == "roles":
            for pair in v.split(","):
                pair = pair.strip()
                if ":" not in pair:
                    continue
                tid, rname = pair.split(":", 1)
                rname = rname.strip().lower()
                if rname not in _ROLE_MAP:
                    raise click.BadParameter(
                        f"Unknown role {rname!r} in {spec!r}. "
                        "Expected: viewer, editor, manager, owner."
                    )
                roles.append((tid.strip(), _ROLE_MAP[rname]))
        else:
            raise click.BadParameter(
                f"Unknown identity attribute {k!r} in {spec!r}. "
                "Expected: admin_tier, tenants, roles."
            )

    return {
        "label": label, "privilege": priv,
        "cookies": cookies, "headers": headers,
        "csrf_header": csrf_header, "csrf_value": csrf_value,
        "admin_tier": admin_tier, "tenants": tenants, "roles": roles,
    }


def _build_registry(identities: list[dict], base_url: str,
                    liveness_path: str = "/api/me") -> IdentityRegistry:
    lp = "/" + liveness_path.lstrip("/") if liveness_path else ""
    reg = IdentityRegistry()
    for spec in identities:
        if spec["privilege"] == PrivilegeLevel.ANONYMOUS:
            reg.add(make_anonymous(spec["label"]))
        else:
            role_assignments = tuple(
                RoleAssignment(user_label=spec["label"], tenant_id=tid, role=role)
                for tid, role in spec.get("roles", ())
            )
            reg.add(make_identity(
                spec["label"], spec["privilege"],
                cookies=spec["cookies"], headers=spec["headers"],
                csrf_header_name=spec["csrf_header"],
                csrf_token_value=spec["csrf_value"],
                liveness_url=f"{base_url}{lp}" if (base_url and lp) else None,
                admin_tier=spec.get("admin_tier"),
                tenants=spec.get("tenants", ()),
                role_assignments=role_assignments,
            ))
    if not any(i.is_anonymous for i in reg.all()):
        reg.add(make_anonymous())
    return reg


def _load_har_entries(har_specs: list[str]) -> list[CaptureEntry]:
    """Load HAR files. Each spec is 'label:path.har'."""
    entries: list[CaptureEntry] = []
    for spec in har_specs:
        if ":" not in spec:
            raise click.BadParameter(f"HAR spec must be 'label:path': {spec!r}")
        label, path = spec.split(":", 1)
        if not Path(path).exists():
            raise click.BadParameter(f"HAR file not found: {path}")
        try:
            entries.extend(import_har(path, identity_label=label))
        except json.JSONDecodeError as e:
            raise click.BadParameter(
                f"HAR file {path!r} is not valid JSON: {e}. "
                "Export it from your browser/proxy as HAR 1.2."
            )
        except (OSError, ValueError, KeyError) as e:
            raise click.BadParameter(f"Could not import HAR file {path!r}: {e}")
    return entries


def _auto_scope(target: str) -> list[str]:
    """Auto-derive scope from target URL: host:/ """
    parsed = urlparse(target)
    host = parsed.hostname
    if not host:
        raise click.BadParameter(f"Cannot derive scope from target: {target!r}")
    return [f"{host}:/"]


# ──────────────────────────────────────────────────────────────────────────────
# Core scan logic — shared between `scan` and `quick`
# ──────────────────────────────────────────────────────────────────────────────


def _run_scan(
    *,
    target: str,
    scope: list[str],
    identity_specs: list[str],
    har_specs: list[str],
    report_format: str,
    report_dir: str,
    redact: bool,
    allow_state_changing: bool,
    rps: float,
    dry_run: bool,
    i_am_authorized: bool,
    verbose: bool = False,
    liveness_path: str = "/api/me",
    verify_tls: bool = False,
):
    """The actual scan logic, shared between `scan` and `quick` commands."""

    _print_banner()

    # Authorization affirmation (Design §8)
    if not i_am_authorized and not dry_run:
        console.print(Panel.fit(
            "[bold red]AUTHORIZATION REQUIRED[/]\n\n"
            "ADECT runs against live systems and sends requests that probe "
            "for access-control violations.\n\n"
            "Add [bold]-y[/] (or [bold]--i-am-authorized[/]) to affirm you are "
            "authorized to test this target.\n\n"
            "Or use [bold]-n[/] (or [bold]--dry-run[/]) to preview without sending.",
            border_style="red",
        ))
        sys.exit(2)

    # Auto-scope if not provided
    if not scope and target:
        scope = _auto_scope(target)
        if verbose:
            console.print(f"[dim]Auto-scope: {scope}[/]")

    # Build policy
    try:
        built_scope = Scope.from_strings(scope)
    except ValueError as e:
        console.print(f"[bold red]Scope error:[/] {e}")
        console.print(
            "Provide a target with [bold]-t[/] (scope is auto-derived) or one or "
            "more [bold]-s host:/path[/] rules."
        )
        sys.exit(1)
    policy = Policy(
        scope=built_scope,
        safety=SafetyPolicy(allow_state_changing=allow_state_changing),
        rate_limiter=RateLimiter(rps=rps),
        verify_tls=verify_tls,
    )

    # Build identities
    identities = [_parse_identity_spec(s) for s in identity_specs]
    registry = _build_registry(identities, target, liveness_path=liveness_path)

    # Load HAR files
    entries = _load_har_entries(har_specs)

    if not entries:
        console.print("[yellow]No HAR files provided. The scan needs observed traffic.[/]")
        console.print("Capture traffic as each identity (via proxy or browser export) "
                       "and pass -H label:path.har")
        sys.exit(1)

    console.print(f"[bold rgb(78,6,22)]ADECT scan[/] — target: {target or '(not specified)'}")
    console.print(f"  Identities: {', '.join(registry.identities.keys())}")
    console.print(f"  Capture entries: {len(entries)}")
    console.print(f"  Scope: {', '.join(scope)}")
    console.print(f"  State-changing: {'ALLOWED' if allow_state_changing else 'read-only (default)'}")
    console.print(f"  Rate limit: {rps} rps/host")
    console.print(f"  Redact: {redact}")
    console.print(f"  Dry-run: {dry_run}")
    console.print()

    # ── Pipeline ────────────────────────────────────────────────────────────
    console.print("[bold rgb(170,132,58)]Stage 2:[/] Building surface map...")
    sm = build_surface_map(entries)
    console.print(f"  → {len(sm.endpoints)} endpoints discovered")

    console.print("[bold rgb(170,132,58)]Stage 3:[/] Harvesting identifiers...")
    harvests = harvest_all(entries, list(registry.identities.keys()))
    total_ids = sum(len(h.identifiers) for h in harvests.values())
    console.print(f"  → {total_ids} identifiers harvested")

    console.print("[bold rgb(170,132,58)]Stage 4:[/] Building ownership graph...")
    graph = build_ownership_graph(sm, harvests)
    console.print(f"  → {len(graph.resources)} resources, "
                  f"{len(graph.all_owned())} owned, {len(graph.shared())} shared")

    console.print("[bold rgb(170,132,58)]Stage 5:[/] Generating test matrix...")
    matrix = build_matrix(graph, registry,
                          include_anonymous=True, include_vertical=True,
                          include_horizontal=True,
                          safe_methods_only=not allow_state_changing,
                          scope=built_scope)
    console.print(f"  → {len(matrix)} cross-fire attempts")

    if dry_run:
        console.print("\n[bold]DRY RUN — test matrix (no requests sent):[/]")
        for i, a in enumerate(matrix.attempts[:50], 1):
            console.print(f"  {i:3d}. {a.attacker:8s} → {a.victim:8s}  "
                          f"{a.request.method.value:6s} {a.request.url}")
        if len(matrix) > 50:
            console.print(f"  ... and {len(matrix) - 50} more")
        return

    # ── Execute ─────────────────────────────────────────────────────────────
    console.print(f"\n[bold rgb(170,132,58)]Stage 5b:[/] Executing {len(matrix)} attempts...")
    started_at = datetime.now(timezone.utc)
    with HttpClient(policy) as http:
        console.print("[bold rgb(170,132,58)]Stage 1b:[/] Checking identity liveness...")
        for ident in registry.users():
            try:
                ensure_alive(ident, http)
                console.print(f"  ✓ {ident.label}: alive")
            except Exception as e:
                console.print(f"  [red]✗ {ident.label}: DEAD[/] — {e}")
                sys.exit(1)

        executor = CrossFireExecutor(http, policy)
        results, exec_report = executor.execute(matrix)

    duration = (datetime.now(timezone.utc) - started_at).total_seconds()
    console.print(f"  → sent: {exec_report.sent}, "
                  f"scope_blocked: {exec_report.scope_blocked}, "
                  f"errors: {exec_report.errors}, "
                  f"duration: {exec_report.duration_s:.2f}s")

    # ── Oracle ──────────────────────────────────────────────────────────────
    console.print("[bold rgb(170,132,58)]Stage 6:[/] Running differential oracle...")
    oracle = Oracle(graph=graph)
    findings = judge_all(oracle, results)

    console.print("[bold rgb(170,132,58)]Stage 6b:[/] Scanning list endpoints...")
    list_findings = scan_list_endpoints(sm, graph, registry)
    findings.extend(list_findings)

    confirmed = [f for f in findings if f.verdict == Verdict.CONFIRMED]
    console.print(f"  → {len(findings)} total findings, {len(confirmed)} confirmed")

    # ── Report ──────────────────────────────────────────────────────────────
    console.print("[bold rgb(170,132,58)]Stage 7:[/] Generating reports...")
    report = Report(
        findings=findings,
        target=target,
        scope=scope,
        identities=list(registry.identities.keys()),
        redact=redact,
        started_at=started_at,
        duration_s=duration,
        matrix_size=len(matrix),
        requests_sent=exec_report.sent,
    )

    out_dir = Path(report_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    formats = [f.strip() for f in report_format.split(",")]
    written = []
    if "json" in formats:
        p = out_dir / "adect-report.json"
        report.write_json(p)
        written.append(str(p))
    if "markdown" in formats:
        p = out_dir / "adect-report.md"
        report.write_markdown(p)
        written.append(str(p))
    if "html" in formats:
        p = out_dir / "adect-report.html"
        report.write_html(p)
        written.append(str(p))

    # Summary table
    console.print()
    table = Table(title="ADECT - Findings Summary", style="rgb(78,6,22)", border_style="rgb(78,6,22)", header_style="bold rgb(170,132,58)")
    table.add_column("Verdict", style="bold")
    table.add_column("Count", justify="right", style="rgb(174,176,182)")
    for verdict in (Verdict.CONFIRMED, Verdict.SUSPECTED, Verdict.REVIEW, Verdict.INFO, Verdict.SECURE):
        count = sum(1 for f in findings if f.verdict == verdict)
        if count:
            color = {"CONFIRMED": "red", "SUSPECTED": "yellow",
                     "REVIEW": "blue", "INFO": "cyan", "SECURE": "green"}[verdict.value]
            table.add_row(f"[{color}]{verdict.value}[/]", str(count))
    console.print(table)

    if confirmed:
        sev_table = Table(title="Confirmed Findings by Severity", style="rgb(78,6,22)", border_style="rgb(78,6,22)", header_style="bold rgb(170,132,58)")
        sev_table.add_column("Severity")
        sev_table.add_column("Count", justify="right", style="rgb(174,176,182)")
        sc = report.severity_counts()
        for sev in ("Critical", "High", "Medium", "Low", "Info"):
            if sc.get(sev, 0) > 0:
                color = {"Critical": "red", "High": "yellow",
                         "Medium": "cyan", "Low": "white", "Info": "blue"}[sev]
                sev_table.add_row(f"[{color}]{sev}[/]", str(sc[sev]))
        console.print(sev_table)

    console.print(f"\n[bold rgb(170,132,58)]Reports written:[/]")
    for p in written:
        console.print(f"  → {p}")


# ──────────────────────────────────────────────────────────────────────────────
# CLI commands
# ──────────────────────────────────────────────────────────────────────────────


@click.group()
@click.version_option(__version__, prog_name="adect")
def main():
    """ADECT — Evidence-driven Broken Access Control prover.

    Proves (not guesses) IDOR / horizontal & vertical privilege violations
    in web applications and APIs.

    Quick start:
      adect score              # test against built-in benchmark
      adect quick target.yaml  # scan from a config file
      adect scan -t URL -i ... -H ... -yA   # explicit scan
    """


# ──────────────────────────────────────────────────────────────────────────────
# scan — explicit, with short flags
# ──────────────────────────────────────────────────────────────────────────────


@main.command()
@click.option("-t", "--target", default="", help="Target base URL (auto-derives scope if -s not given).")
@click.option("-s", "--scope", multiple=True,
              help="Scope rule: 'host:/path' or '*.host:/'. Repeatable. Auto-derived from -t if omitted.")
@click.option("-i", "--identity", multiple=True,
              help="Identity: 'label|priv[|cookies|headers|csrf_header|csrf_value]'. "
                   "Repeatable. Quote it. E.g. "
                   "'user_A|user|session=abc|Authorization:Bearer tok|X-CSRF-Token|csrf'.")
@click.option("-H", "--har", multiple=True,
              help="HAR file: 'label:path.har'. Repeatable.")
@click.option("-f", "--report-format", default="json,markdown,html",
              help="Comma-separated: json,markdown,html")
@click.option("-o", "--report-dir", default="./reports",
              help="Directory to write reports.")
@click.option("-R", "--redact", is_flag=True, default=False,
              help="Redact PII/secrets in reports.")
@click.option("-w", "--write/--no-write", "allow_state_changing", default=False,
              help="Allow POST/PUT/PATCH/DELETE tests (DANGEROUS).")
@click.option("-r", "--rps", default=5.0, help="Max requests per second per host.")
@click.option("-n", "--dry-run", is_flag=True, default=False,
              help="Print the test matrix without sending.")
@click.option("-y", "--i-am-authorized", "i_am_authorized", is_flag=True, default=False,
              help="Affirm you are authorized to test this target.")
@click.option("-A", "--all-formats", is_flag=True, default=False,
              help="Shortcut: same as -f json,markdown,html.")
@click.option("-L", "--liveness-path", default="/api/me",
              help="Path of the 'who am I' endpoint used to verify each session "
                   "is still authenticated (default: /api/me).")
@click.option("--verify-tls/--no-verify-tls", "verify_tls", default=False,
              help="Verify TLS certificates (default: off, for self-signed pentest targets).")
@click.option("-v", "--verbose", is_flag=True, default=False)
def scan(target, scope, identity, har, report_format, report_dir,
         redact, allow_state_changing, rps, dry_run, i_am_authorized,
         all_formats, liveness_path, verify_tls, verbose):
    """Run an ADECT scan against a target."""
    if all_formats:
        report_format = "json,markdown,html"
    _run_scan(
        target=target,
        scope=list(scope),
        identity_specs=list(identity),
        har_specs=list(har),
        report_format=report_format,
        report_dir=report_dir,
        redact=redact,
        allow_state_changing=allow_state_changing,
        rps=rps,
        dry_run=dry_run,
        i_am_authorized=i_am_authorized,
        verbose=verbose,
        liveness_path=liveness_path,
        verify_tls=verify_tls,
    )


# ──────────────────────────────────────────────────────────────────────────────
# quick — scan from a config file
# ──────────────────────────────────────────────────────────────────────────────


@main.command()
@click.argument("config", type=click.Path(exists=True, dir_okay=False))
@click.option("-n", "--dry-run", is_flag=True, default=False,
              help="Print the test matrix without sending.")
@click.option("-y", "--i-am-authorized", "i_am_authorized", is_flag=True, default=False,
              help="Affirm you are authorized to test this target.")
@click.option("-o", "--report-dir", default=None,
              help="Override report dir from config.")
@click.option("-R", "--redact", is_flag=True, default=False,
              help="Override: redact PII in reports.")
@click.option("-A", "--all-formats", is_flag=True, default=False,
              help="Override report formats to json,markdown,html.")
@click.option("-v", "--verbose", is_flag=True, default=False)
def quick(config, dry_run, i_am_authorized, report_dir, redact, all_formats, verbose):
    """Scan a target from a YAML config file.

    Example config (target.yaml):

    \b
      target: https://app.example.com
      scope:
        - app.example.com:/api/
      identities:
        - user_A|user|session=abc|Authorization:Bearer tok_A|X-CSRF-Token|csrf_A
        - user_B|user|session=def|Authorization:Bearer tok_B|X-CSRF-Token|csrf_B
      hars:
        - user_A:user_A.har
        - user_B:user_B.har
      report_format: json,markdown,html
      report_dir: ./reports
      rps: 5
      # redact: true
      # allow_state_changing: false
    """
    cfg = _load_config(Path(config))
    if report_dir:
        cfg["report_dir"] = report_dir
    if redact:
        cfg["redact"] = True
    if all_formats:
        cfg["report_format"] = "json,markdown,html"

    _run_scan(
        target=cfg["target"],
        scope=cfg["scope"],
        identity_specs=cfg["identities"],
        har_specs=cfg["hars"],
        report_format=cfg["report_format"],
        report_dir=cfg["report_dir"],
        redact=cfg["redact"],
        allow_state_changing=cfg["allow_state_changing"],
        rps=cfg["rps"],
        dry_run=dry_run,
        i_am_authorized=i_am_authorized,
        verbose=verbose,
        liveness_path=cfg.get("liveness_path", "/api/me"),
        verify_tls=cfg.get("verify_tls", False),
    )


# ──────────────────────────────────────────────────────────────────────────────
# init — generate a sample config file
# ──────────────────────────────────────────────────────────────────────────────


@main.command()
@click.argument("path", default="adect-target.yaml")
def init(path):
    """Generate a sample config file to edit.

    \b
      adect init my-target.yaml
      # edit my-target.yaml, then:
      adect quick my-target.yaml -yA
    """
    sample = """# ADECT target config — edit and run: adect quick this-file.yaml -yA

target: https://app.example.com

# Scope rules (allow-list). If omitted, auto-derived from target.
scope:
  - app.example.com:/api/

# Identities: label|priv|cookies|headers|csrf_header|csrf_value[|extra=...]
# Fields are separated by '|'. Use "-" to skip a field. Anonymous: "anon|anon"
# Optional v2 attributes (any order): admin_tier=staff|admin|super_admin,
#   tenants=acme,globex, roles=acme:editor,globex:viewer
identities:
  - user_A|user|session=abc123|Authorization:Bearer tok_A|X-CSRF-Token|csrf_A
  - user_B|user|session=def456|Authorization:Bearer tok_B|X-CSRF-Token|csrf_B
  # - user_C|user|-|Authorization:Bearer tok_C|-|-|tenants=globex|roles=globex:editor
  # - admin|admin|session=xyz|Authorization:Bearer tok_admin|X-CSRF-Token|csrf_admin|admin_tier=admin

# HAR files: label:path
hars:
  - user_A:user_A.har
  - user_B:user_B.har

# Report options
report_format: json,markdown,html
report_dir: ./reports
rps: 5

# Connection / session
# liveness_path: /api/me    # 'who am I' endpoint used to verify sessions
# verify_tls: false         # set true to validate TLS certificates

# Safety / privacy
# redact: true              # mask PII in reports
# allow_state_changing: false  # enable POST/PUT/DELETE tests (DANGEROUS)
"""
    p = Path(path)
    if p.exists():
        if not click.confirm(f"{path} exists. Overwrite?", default=False):
            return
    p.write_text(sample)
    console.print(f"[green]✓[/] Sample config written to {p}")
    console.print(f"Edit it, then run: [bold]adect quick {p} -yA[/]")


# ──────────────────────────────────────────────────────────────────────────────
# score — run against the built-in benchmark
# ──────────────────────────────────────────────────────────────────────────────


@main.command()
def score():
    """Run ADECT against the built-in benchmark and print precision/recall."""
    _print_banner()
    import sys as _sys
    from pathlib import Path as _Path
    _pkg_root = _Path(__file__).resolve().parent.parent
    if str(_pkg_root) not in _sys.path:
        _sys.path.insert(0, str(_pkg_root))
    from benchmark.scoring import run_pipeline, score as score_fn
    console.print("[bold rgb(78,6,22)]Running ADECT against the benchmark...[/]")
    console.print("[rgb(174,176,182)](All 6 test classes: Horizontal + Vertical IDOR + Cross-Tenant + Role-Context + Unauth)[/]\n")
    findings, report, matrix_size = run_pipeline()
    result = score_fn(findings)

    table = Table(title="Confusion Matrix", style="rgb(78,6,22)", border_style="rgb(78,6,22)", header_style="bold rgb(170,132,58)")
    table.add_column("Metric", style="rgb(174,176,182)")
    table.add_column("Value", justify="right", style="rgb(170,132,58)")
    table.add_row("True Positives", str(result["tp"]))
    table.add_row("False Positives", str(result["fp"]))
    table.add_row("True Negatives", str(result["tn"]))
    table.add_row("False Negatives", str(result["fn"]))
    table.add_row("[bold]Precision[/]", f"[bold]{result['precision']:.1%}[/]")
    table.add_row("[bold]Recall[/]", f"[bold]{result['recall']:.1%}[/]")
    console.print(table)

    # Per-class breakdown
    if result.get("per_class"):
        class_table = Table(title="Per Test Class", style="rgb(78,6,22)", border_style="rgb(78,6,22)", header_style="bold rgb(170,132,58)")
        class_table.add_column("Test Class", style="rgb(174,176,182)")
        class_table.add_column("TP", justify="right", style="rgb(170,132,58)")
        class_table.add_column("FP", justify="right", style="rgb(174,176,182)")
        class_table.add_column("TN", justify="right", style="rgb(174,176,182)")
        class_table.add_column("FN", justify="right", style="rgb(174,176,182)")
        class_table.add_column("Precision", justify="right", style="rgb(170,132,58)")
        class_table.add_column("Recall", justify="right", style="rgb(170,132,58)")
        for tc, counts in sorted(result["per_class"].items()):
            tp, fp, tn, fn = counts["tp"], counts["fp"], counts["tn"], counts["fn"]
            p = tp / (tp + fp) if (tp + fp) else 1.0
            r = tp / (tp + fn) if (tp + fn) else 1.0
            class_table.add_row(tc, str(tp), str(fp), str(tn), str(fn),
                                f"{p:.1%}", f"{r:.1%}")
        console.print(class_table)

    if result["precision"] >= 0.99 and result["recall"] >= 0.95:
        console.print(f"\n[bold rgb(170,132,58)]✓ PASS[/] [rgb(174,176,182)]— precision ≥99% AND recall ≥95%[/]")
    else:
        console.print(f"\n[bold rgb(78,6,22)]✗ NEEDS WORK[/]")


# ──────────────────────────────────────────────────────────────────────────────
# info — show ADECT info
# ──────────────────────────────────────────────────────────────────────────────


@main.command()
def info():
    """Show ADECT info."""
    _print_banner()

    def _sect(tag: str, desc: str = "") -> None:
        tail = f" {_SILVER}{desc}{_RESET}" if desc else ""
        print(f" {_BURGUNDY}{_BOLD}[{_BRIGHT_BURGUNDY}{tag}{_BURGUNDY}]{_RESET}{tail}")

    def _item(mark: str, text: str, last: bool = False) -> None:
        branch = "└──" if last else "├──"
        # `text` is a plain string (NOT an f-string), so literal { } are safe.
        print(f"  {_SHADOW_BURGUNDY}{branch}{_RESET} {_GOLD}{mark}{_RESET} "
              f"{_SILVER}{text}{_RESET}")

    _sect("AUTH-CORE", "Identity & Access Management")
    _item("✓", "Evidence-driven — proves, never guesses")
    _item("✓", "CONFIRMED only when a victim's data is in the attacker's response")
    _item("✓", "Read-only by default; scope enforcement is non-negotiable", last=True)
    print()
    _sect("DETECT-GRID", "Detection Capabilities")
    _item(">", "Horizontal IDOR (A -> B's resource)")
    _item(">", "Vertical Privilege Escalation (user -> /admin/*)")
    _item(">", "Vertical IDOR (user -> /admin/users/{id})")
    _item(">", "Cross-Tenant IDOR (tenant_A -> tenant_B)")
    _item(">", "Role-Context IDOR (viewer -> editor)")
    _item(">", "Unauthenticated Exposure (anon -> authenticated resource)", last=True)
    print()
    _sect("COMMANDS")
    for cmd, desc, last in (
        ("adect score", "run the built-in benchmark", False),
        ("adect init <file>", "generate a config file", False),
        ("adect quick <file>", "scan from a YAML config", False),
        ("adect scan -t URL", "explicit scan with flags", True),
    ):
        branch = "└──" if last else "├──"
        print(f"  {_SHADOW_BURGUNDY}{branch}{_RESET} {_GOLD}{cmd:<20}{_RESET}"
              f"{_SILVER}{desc}{_RESET}")
    print()
    _sect("FLAGS")
    print(f"  {_SILVER}-t target  -s scope  -i identity  -H har  -o report-dir{_RESET}")
    print(f"  {_SILVER}-y authorized  -n dry-run  -R redact  -w write  -r rps  -A all{_RESET}")
    print(f"  {_SILVER}-L liveness-path  --verify-tls{_RESET}")
    print()
    print(f" {_BURGUNDY}{'━' * 60}{_RESET}")


if __name__ == "__main__":
    main()
