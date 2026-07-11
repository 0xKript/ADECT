"""
ADECT v2 Benchmark Scoring — Extended for Vertical IDOR + Multi-tenancy + Role-context.

Runs ADECT against the v2 benchmark app and scores findings against GROUND_TRUTH.
Reports confusion matrix + precision/recall, broken down by test class.
"""

from __future__ import annotations

import sys
import re
from pathlib import Path
from collections import defaultdict

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adect.models import (
    HTTPMethod, PrivilegeLevel, AdminTier, Role, RoleAssignment,
    Verdict, Severity, Request, Response,
)
from adect.identity import IdentityRegistry, make_identity, make_anonymous
from adect.capture import CaptureEntry, build_surface_map
from adect.harvest import Harvester, harvest_all
from adect.graph import build_ownership_graph
from adect.crossfire import build_matrix, CrossFireExecutor, scan_list_endpoints
from adect.oracle import Oracle, judge_all
from adect.scope import Scope, ScopeRule, Policy, SafetyPolicy, RateLimiter
from adect.http import HttpClient, make_wsgi_client

from benchmark.app_v2 import app, IDENTITIES, auth_bundle_for, csrf_for, GROUND_TRUTH


BASE_URL = "http://adect.test"


def _drive_identity(label, client):
    cookies, headers = auth_bundle_for(label)
    h = dict(headers)
    if cookies:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if label != "anon":
        h["X-CSRF-Token"] = csrf_for(label)

    entries = []

    def _get(path, method=HTTPMethod.GET, body=None):
        if method == HTTPMethod.GET:
            r = client.get(f"{BASE_URL}{path}", headers=h)
        else:
            r = client.request(method.value, f"{BASE_URL}{path}", content=body, headers=h)
        resp = Response(status=r.status_code, headers=dict(r.headers), body=r.content)
        req = Request(method=method, url=f"{BASE_URL}{path}", headers=dict(h),
                      cookies=cookies, body=body, issued_by=label)
        entries.append(CaptureEntry(identity_label=label, request=req, response=resp))
        return resp

    if label == "user_A":
        _get("/api/orders/1001"); _get("/api/orders/1002")
        _get("/api/documents/a1b2c3d4-1111-2222-3333-444455556666")
        _get("/api/messages"); _get("/api/profile"); _get("/api/me"); _get("/api/products/1")
        _get("/orgs/tenant_A/projects/p-aaa-1")
        _get("/orgs/tenant_A/projects/p-aaa-1/secrets")
        _get("/orgs/tenant_A/credentials/cred-aa-1")
    elif label == "user_B":
        _get("/api/orders/2001"); _get("/api/orders/2002")
        _get("/api/documents/b2c3d4e5-aaaa-bbbb-cccc-ddddeeeeffff")
        _get("/api/messages"); _get("/api/profile"); _get("/api/me"); _get("/api/products/1")
        _get("/orgs/tenant_A/projects/p-aaa-2")
    elif label == "user_C":
        _get("/api/orders/3001")
        _get("/api/documents/c3d4e5f6-cccc-dddd-eeee-ffff00001111")
        _get("/api/messages"); _get("/api/profile"); _get("/api/me"); _get("/api/products/1")
        _get("/orgs/tenant_B/projects/p-bbb-1")
        _get("/orgs/tenant_B/projects/p-bbb-1/secrets")
        _get("/orgs/tenant_B/credentials/cred-bb-1")
    elif label == "staff":
        _get("/staff/tickets/5001"); _get("/staff/tickets/5002"); _get("/staff/tickets/5003")
        _get("/staff/tickets"); _get("/api/me"); _get("/api/products/1")
    elif label == "admin":
        _get("/api/admin/logs"); _get("/api/admin/users")
        _get("/admin/accounts/1001"); _get("/admin/accounts/2002"); _get("/admin/accounts/3003")
        _get("/admin/accounts"); _get("/api/me"); _get("/api/products/1")
    elif label == "super_admin":
        _get("/admin/super/config/db"); _get("/admin/super/config/aws"); _get("/admin/super/config/stripe")
        _get("/admin/accounts/1001")
        _get("/api/me"); _get("/api/products/1")
    elif label == "anon":
        _get("/api/products/1"); _get("/api/products/2")

    return entries


def _build_registry():
    reg = IdentityRegistry()
    for label in ("user_A", "user_B", "user_C"):
        ident = IDENTITIES[label]
        roles = tuple(
            RoleAssignment(user_label=label, tenant_id=tid, role=r)
            for tid, r in ident["roles"].items()
        )
        reg.add(make_identity(
            label, PrivilegeLevel.USER,
            cookies={"session": ident["session"]},
            headers={"Authorization": f"Bearer {ident['token']}"},
            csrf_header_name="X-CSRF-Token",
            csrf_token_value=ident["csrf"],
            liveness_url=f"{BASE_URL}/api/me",
            admin_tier=ident["admin_tier"],
            tenants=tuple(ident["tenants"]),
            role_assignments=roles,
        ))
    for label in ("staff", "admin", "super_admin"):
        ident = IDENTITIES[label]
        reg.add(make_identity(
            label, PrivilegeLevel.ADMIN if label != "staff" else PrivilegeLevel.USER,
            cookies={"session": ident["session"]},
            headers={"Authorization": f"Bearer {ident['token']}"},
            csrf_header_name="X-CSRF-Token",
            csrf_token_value=ident["csrf"],
            liveness_url=f"{BASE_URL}/api/me",
            admin_tier=ident["admin_tier"],
            tenants=tuple(ident["tenants"]),
            role_assignments=(),
        ))
    reg.add(make_anonymous())
    return reg


def run_pipeline():
    """Run the full ADECT pipeline against the v2 benchmark."""
    app.config["TESTING"] = True
    client = make_wsgi_client(app)

    all_entries = []
    for label in ("user_A", "user_B", "user_C", "staff", "admin", "super_admin", "anon"):
        all_entries.extend(_drive_identity(label, client))

    sm = build_surface_map(all_entries)
    reg = _build_registry()
    harvests = harvest_all(all_entries, list(reg.identities.keys()))
    graph = build_ownership_graph(sm, harvests)
    matrix = build_matrix(graph, reg,
                          include_anonymous=True, include_vertical=True,
                          include_horizontal=True,
                          include_vertical_idor=True,
                          include_cross_tenant=True,
                          include_role_context=True,
                          safe_methods_only=True)

    policy = Policy(
        scope=Scope.from_strings(["adect.test:/"]),
        safety=SafetyPolicy(),
        rate_limiter=RateLimiter(rps=1000, burst=1000),
    )
    http = HttpClient(policy, client=client)
    executor = CrossFireExecutor(http, policy)
    results, report = executor.execute(matrix)

    oracle = Oracle(graph=graph)
    findings = judge_all(oracle, results)
    findings.extend(scan_list_endpoints(sm, graph, reg))

    return findings, report, len(matrix)


def _normalize_pattern(pattern: str) -> str:
    """Normalize endpoint patterns to a canonical form for comparison.

    ADECT produces {id}, {id2}, {id3} for multiple slots; ground truth uses
    {id}, {uuid}, etc. Normalize ALL {xxx} placeholders to {id} so we compare
    the structural pattern, not the placeholder naming.
    """
    return re.sub(r"\{[^}]+\}", "{id}", pattern)


def score(findings):
    """Score findings against GROUND_TRUTH. Returns (matrix, per_test_class)."""
    truth_by_pattern = {}
    for t in GROUND_TRUTH:
        parts = t.pattern.split(" ", 1)
        if len(parts) == 2:
            method, pattern = parts
            norm = _normalize_pattern(pattern)
            truth_by_pattern.setdefault(norm, []).append(t)

    tp = fp = tn = fn = 0
    per_class = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})

    confirmed_patterns = set()
    for f in findings:
        if f.verdict == Verdict.CONFIRMED:
            # Normalize the ADECT pattern too, so /orgs/{id}/projects/{id2}
            # matches ground truth /orgs/{id}/projects/{id}
            confirmed_patterns.add(_normalize_pattern(f.resource.endpoint.pattern))

    for pattern, truths in truth_by_pattern.items():
        for t in truths:
            tc = t.test_class
            if t.expected_verdict == "CONFIRMED":
                if pattern in confirmed_patterns:
                    tp += 1
                    per_class[tc]["tp"] += 1
                else:
                    fn += 1
                    per_class[tc]["fn"] += 1
            elif t.expected_verdict == "SECURE":
                if pattern in confirmed_patterns:
                    fp += 1
                    per_class[tc]["fp"] += 1
                else:
                    tn += 1
                    per_class[tc]["tn"] += 1

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0

    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision, "recall": recall,
        "per_class": dict(per_class),
    }


def main():
    print("=" * 78)
    print("ADECT v2 — Extended Benchmark Scoring")
    print("(Vertical IDOR + Multi-tenancy + Role-context)")
    print("=" * 78)

    findings, report, matrix_size = run_pipeline()

    print(f"\nMatrix size:        {matrix_size} attempts")
    print(f"Requests sent:      {report.sent}")
    print(f"Duration:           {report.duration_s:.2f}s")

    # Findings breakdown
    by_verdict = defaultdict(int)
    by_class = defaultdict(int)
    by_severity = defaultdict(int)
    for f in findings:
        by_verdict[f.verdict.value] += 1
        if f.verdict == Verdict.CONFIRMED:
            by_class[f.test_class.value] += 1
            by_severity[f.severity.value] += 1

    print(f"\nFindings by verdict:")
    for v, c in sorted(by_verdict.items()):
        print(f"  {v:12s}  {c}")

    print(f"\nConfirmed findings by test class:")
    for tc, c in sorted(by_class.items()):
        print(f"  {tc:30s}  {c}")

    print(f"\nConfirmed findings by severity:")
    for s, c in sorted(by_severity.items()):
        print(f"  {s:10s}  {c}")

    # Score
    result = score(findings)
    print("\n" + "-" * 78)
    print("Confusion Matrix (overall):")
    print("-" * 78)
    print(f"  True Positives  (TP): {result['tp']}  — vulnerable correctly confirmed")
    print(f"  False Positives (FP): {result['fp']}  — secure wrongly flagged")
    print(f"  True Negatives  (TN): {result['tn']}  — secure correctly cleared")
    print(f"  False Negatives (FN): {result['fn']}  — vulnerable missed")
    print()
    print(f"  Precision: {result['precision']:.1%}  (target: ≥99%)")
    print(f"  Recall:    {result['recall']:.1%}  (target: ≥95%)")

    print("\n" + "-" * 78)
    print("Per test class breakdown:")
    print("-" * 78)
    print(f"  {'Test class':30s}  {'TP':>3s}  {'FP':>3s}  {'TN':>3s}  {'FN':>3s}  {'Prec':>6s}  {'Rec':>6s}")
    for tc, counts in sorted(result["per_class"].items()):
        tp, fp, tn, fn = counts["tp"], counts["fp"], counts["tn"], counts["fn"]
        p = tp / (tp + fp) if (tp + fp) else 1.0
        r = tp / (tp + fn) if (tp + fn) else 1.0
        print(f"  {tc:30s}  {tp:>3d}  {fp:>3d}  {tn:>3d}  {fn:>3d}  {p:>5.1%}  {r:>5.1%}")

    print("\n" + "=" * 78)
    if result["precision"] >= 0.99 and result["recall"] >= 0.95:
        print("✓ PASS — precision ≥99% AND recall ≥95%")
    else:
        gaps = []
        if result["precision"] < 0.99:
            gaps.append(f"precision {result['precision']:.1%} < 99%")
        if result["recall"] < 0.95:
            gaps.append(f"recall {result['recall']:.1%} < 95%")
        print(f"✗ NEEDS WORK — {', '.join(gaps)}")
    print("=" * 78)

    return 0 if (result["precision"] >= 0.99 and result["recall"] >= 0.95) else 1


if __name__ == "__main__":
    sys.exit(main())
