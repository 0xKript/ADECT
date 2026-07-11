"""
ADECT — Evidence assembly (Design §3, §7, Stage 7).

Every Confirmed finding is packaged as:
  - Reproduction: a ready-to-run curl command + raw request/response pair.
  - Attribution: which identity was used, which resource, who owns it.
  - Proof: the specific leaked fields, with optional redaction.
  - Classification: confidence tier + severity + plain-English rationale.

Dedup is MANDATORY for signal quality (Design §7):
  A broken endpoint is ONE finding with N supporting examples — not N findings.
  Results are grouped by endpoint pattern.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Optional

from .models import Finding, ReproBundle, Request, Response, Verdict, Severity


# ──────────────────────────────────────────────────────────────────────────────
# Repro bundle generation
# ──────────────────────────────────────────────────────────────────────────────


def build_repro(finding: Finding, *, redact: bool = False) -> Optional[ReproBundle]:
    """Build a ReproBundle (curl + raw req/resp) for a finding.

    Returns None if the finding has no attempt (e.g. list-endpoint static scan
    findings don't have an attempt with a response).
    """
    if finding.attempt is None or finding.attempt.response is None:
        return None
    raw_req = finding.attempt.attempt.request
    raw_resp = finding.attempt.response
    curl = raw_req.to_curl(redact=redact)
    return ReproBundle(
        curl_command=curl,
        raw_request=raw_req,
        raw_response=raw_resp,
    )


# ──────────────────────────────────────────────────────────────────────────────
# Redaction
# ──────────────────────────────────────────────────────────────────────────────


_REDACT_PATTERNS = [
    # Emails
    (re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"), "<email>"),
    # SSN
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "<ssn>"),
    # Credit card (basic). Lookarounds prevent matching a 16-digit run that is
    # part of a longer token such as a UUID (e.g. ...-3333-444455556666).
    (re.compile(r"(?<![\w-])(?:\d{4}[-\s]?){3}\d{4}(?![\w-])"), "<card>"),
    # Phone. Lookarounds keep it from matching digit groups inside a longer token.
    (re.compile(r"(?<![\w-])\+?\d{1,3}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{4}(?![\w-])"), "<phone>"),
    # Bearer tokens (Authorization: Bearer xxx)
    (re.compile(r"Bearer\s+[A-Za-z0-9._-]+", re.I), "Bearer <token>"),
    # Generic Authorization header values (Token xxx, Basic xxx, etc.)
    (re.compile(r"(Authorization\s*:\s*(?:Token|Basic|Digest|Negotiate)\s+)[A-Za-z0-9._+/=-]+", re.I),
     r"\1<token>"),
    # Session cookies (common names)
    (re.compile(r"(session|sess|sid)=[A-Za-z0-9._-]+", re.I), r"\1=<redacted>"),
    # JWT tokens (eyJ... three base64 segments separated by dots)
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "<jwt>"),
    # AWS access keys
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<aws-access-key>"),
    # AWS secret keys (40-char base64-ish, prefixed by aws_secret or in obvious context)
    (re.compile(r"(?i)aws_secret[_\w]*\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"), "<aws-secret-key>"),
    # Stripe keys
    (re.compile(r"\b(?:sk|pk|rk)_(?:test_|live_)[A-Za-z0-9]{24,}\b"), "<stripe-key>"),
    # GitHub tokens
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"), "<github-token>"),
    # Slack tokens
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]+\b"), "<slack-token>"),
    # Generic API key patterns (key=xxx, api_key=xxx, apikey=xxx)
    (re.compile(r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9_+/=-]{16,}['\"]?"),
     r"\1=<redacted>"),
    # PEM private key blocks (multi-line)
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----.*?-----END (?:RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----",
                re.DOTALL), "<private-key>"),
    # Password in JSON-like contexts ("password":"xxx")
    (re.compile(r"(?i)[\"']?password[\"']?\s*[:=]\s*[\"']?[^\s\"']{4,}[\"']?"), "password=<redacted>"),
]


def redact_text(text: str) -> str:
    """Redact PII / secrets in a text string."""
    for pat, repl in _REDACT_PATTERNS:
        text = pat.sub(repl, text)
    return text


def redact_response(resp: Response) -> Response:
    """Return a redacted copy of a Response."""
    redacted_body = redact_text(resp.text()).encode("utf-8", errors="replace")
    return Response(
        status=resp.status,
        headers={k: redact_text(v) for k, v in resp.headers.items()},
        body=redacted_body,
        elapsed_ms=resp.elapsed_ms,
    )


# ──────────────────────────────────────────────────────────────────────────────
# Dedup — group findings by endpoint pattern
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class DedupedFinding:
    """One finding per endpoint pattern, with N supporting examples.

    Design §7: "A broken endpoint is ONE finding with N supporting examples —
    not N findings."
    """

    endpoint_key: str                              # "GET /api/orders/{id}"
    pattern: str                                   # "/api/orders/{id}"
    method: str                                    # "GET"
    verdict: Verdict
    severity: Severity
    victim: str                                    # primary victim
    attackers: list[str]                           # all attackers that confirmed
    leaked_fields: list[str]                       # union of leaked fields
    rationale: str
    examples: list[Finding] = field(default_factory=list)  # up to N supporting examples
    repro: Optional[ReproBundle] = None            # primary repro (first example)


def dedup_findings(
    findings: list[Finding],
    *,
    max_examples: int = 3,
    redact: bool = False,
) -> list[DedupedFinding]:
    """Group findings by endpoint pattern, keeping up to max_examples per group.

    Only CONFIRMED findings are deduped (they go to the headline report).
    SUSPECTED / REVIEW findings are returned as-is (one per finding) for the
    appendix.
    """
    # Group by (endpoint pattern, victim). Grouping by endpoint alone would union
    # attackers across different victims under one pattern, producing an incoherent
    # finding where the victim can appear among its own attackers.
    confirmed: dict[tuple[str, str], list[Finding]] = {}
    others: list[Finding] = []

    for f in findings:
        if f.verdict == Verdict.CONFIRMED:
            confirmed.setdefault((f.endpoint_key, f.victim), []).append(f)
        else:
            others.append(f)

    out: list[DedupedFinding] = []

    for (endpoint_key, _victim), group in confirmed.items():
        # Pick primary: highest severity (lowest index in Severity enum), then most leaked fields
        severity_order = list(Severity)  # [CRITICAL, HIGH, MEDIUM, LOW, INFO]
        primary = min(group, key=lambda f: (
            severity_order.index(f.severity) if f.severity in severity_order else 99,
            -len(f.leaked_fields),
        ))
        # Collect attackers
        attackers = sorted({f.attacker for f in group})
        # Union of leaked fields (deduped, top 10)
        all_leaked: list[str] = []
        seen: set[str] = set()
        for f in group:
            for lf in f.leaked_fields:
                if lf not in seen:
                    all_leaked.append(lf)
                    seen.add(lf)
                if len(all_leaked) >= 10:
                    break
            if len(all_leaked) >= 10:
                break

        # Pick up to max_examples supporting examples (diverse attackers)
        examples: list[Finding] = []
        seen_attackers: set[str] = set()
        for f in sorted(group, key=lambda f: f.attacker):
            if f.attacker not in seen_attackers:
                examples.append(f)
                seen_attackers.add(f.attacker)
            if len(examples) >= max_examples:
                break

        # Build repro from primary
        repro = build_repro(primary, redact=redact)

        # Parse endpoint_key into method + pattern
        parts = endpoint_key.split(" ", 1)
        method = parts[0] if len(parts) == 2 else "GET"
        pattern = parts[1] if len(parts) == 2 else endpoint_key

        out.append(DedupedFinding(
            endpoint_key=endpoint_key,
            pattern=pattern,
            method=method,
            verdict=primary.verdict,
            severity=primary.severity,
            victim=primary.victim,
            attackers=attackers,
            leaked_fields=all_leaked,
            rationale=primary.rationale,
            examples=examples,
            repro=repro,
        ))

    # Sort: Critical first, then High, Medium, Low
    severity_order = {Severity.CRITICAL: 0, Severity.HIGH: 1,
                      Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
    out.sort(key=lambda d: (severity_order.get(d.severity, 99), d.endpoint_key))

    return out
