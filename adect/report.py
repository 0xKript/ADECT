"""
ADECT — Reporting (Design §7, Stage 7).

Outputs:
  - JSON  : machine-readable, for pipelines (CI/CD, SARIF-like).
  - HTML  : human-readable, for engagement reports.
  - Markdown : human-readable, for git/markdown-based reports.

The report has:
  - Executive summary (counts by severity).
  - Confirmed findings (deduped, one per endpoint) with curl repro.
  - Appendix: SUSPECTED / REVIEW findings (manual review).
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .models import Finding, Verdict, Severity
from .evidence import DedupedFinding, dedup_findings, build_repro, redact_response, redact_text


# ──────────────────────────────────────────────────────────────────────────────
# Report data structure
# ──────────────────────────────────────────────────────────────────────────────


class Report:
    """A complete ADECT report."""

    def __init__(
        self,
        findings: list[Finding],
        *,
        target: str = "",
        scope: list[str] | None = None,
        identities: list[str] | None = None,
        redact: bool = False,
        started_at: Optional[datetime] = None,
        duration_s: float = 0.0,
        matrix_size: int = 0,
        requests_sent: int = 0,
    ):
        self.findings = findings
        self.target = target
        self.scope = scope or []
        self.identities = identities or []
        self.redact = redact
        self.started_at = started_at or datetime.now(timezone.utc)
        self.duration_s = duration_s
        self.matrix_size = matrix_size
        self.requests_sent = requests_sent

        # Split findings
        self.confirmed = [f for f in findings if f.verdict == Verdict.CONFIRMED]
        self.suspected = [f for f in findings if f.verdict == Verdict.SUSPECTED]
        self.review = [f for f in findings if f.verdict == Verdict.REVIEW]
        self.info = [f for f in findings if f.verdict == Verdict.INFO]
        self.secure = [f for f in findings if f.verdict == Verdict.SECURE]

        # Dedup confirmed findings
        self.deduped_confirmed = dedup_findings(self.confirmed, redact=redact)

    @property
    def total_confirmed(self) -> int:
        return len(self.confirmed)

    @property
    def total_deduped(self) -> int:
        return len(self.deduped_confirmed)

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for d in self.deduped_confirmed:
            counts[d.severity.value] = counts.get(d.severity.value, 0) + 1
        return counts

    # ── JSON ─────────────────────────────────────────────────────────────────

    def to_json(self) -> str:
        """Machine-readable JSON report."""
        def _finding_to_dict(f: Finding) -> dict:
            d = {
                "endpoint": f.resource.endpoint.pattern,
                "method": f.resource.endpoint.method.value,
                "identifier": f.resource.identifier,
                "attacker": f.attacker,
                "victim": f.victim,
                "verdict": f.verdict.value,
                "severity": f.severity.value,
                "leaked_fields": f.leaked_fields,
                "rationale": f.rationale,
            }
            if f.attempt and f.attempt.response:
                resp = f.attempt.response
                d["response"] = {
                    "status": resp.status,
                    "body": redact_text(resp.text()) if self.redact else resp.text(),
                }
                if f.attempt.attempt:
                    d["curl"] = f.attempt.attempt.request.to_curl(redact=self.redact)
            return d

        def _deduped_to_dict(d: DedupedFinding) -> dict:
            return {
                "endpoint": d.endpoint_key,
                "pattern": d.pattern,
                "method": d.method,
                "verdict": d.verdict.value,
                "severity": d.severity.value,
                "victim": d.victim,
                "attackers": d.attackers,
                "leaked_fields": d.leaked_fields,
                "rationale": d.rationale,
                "examples": [_finding_to_dict(f) for f in d.examples],
                "curl": d.repro.curl_command if d.repro else None,
            }

        from . import __version__
        report = {
            "tool": "ADECT",
            "version": __version__,
            "generated_at": self.started_at.isoformat(),
            "target": self.target,
            "scope": self.scope,
            "identities": self.identities,
            "summary": {
                "matrix_size": self.matrix_size,
                "requests_sent": self.requests_sent,
                "duration_s": round(self.duration_s, 2),
                "total_findings": len(self.findings),
                "confirmed": len(self.confirmed),
                "confirmed_deduped": len(self.deduped_confirmed),
                "suspected": len(self.suspected),
                "review": len(self.review),
                "info": len(self.info),
                "secure": len(self.secure),
                "severity_counts": self.severity_counts(),
            },
            "confirmed_findings": [_deduped_to_dict(d) for d in self.deduped_confirmed],
            "appendix": {
                "suspected": [_finding_to_dict(f) for f in self.suspected],
                "review": [_finding_to_dict(f) for f in self.review],
                "info": [_finding_to_dict(f) for f in self.info],
            },
        }
        return json.dumps(report, indent=2, default=str)

    # ── Markdown ──────────────────────────────────────────────────────────────

    def to_markdown(self) -> str:
        """Human-readable Markdown report."""
        lines: list[str] = []
        lines.append("# ADECT — Access Control Assessment Report")
        lines.append("")
        lines.append(f"**Target:** `{self.target}`  ")
        lines.append(f"**Generated:** {self.started_at.strftime('%Y-%m-%d %H:%M:%S UTC')}  ")
        lines.append(f"**Scope:** {', '.join(self.scope) if self.scope else '(none)'}  ")
        lines.append(f"**Identities tested:** {', '.join(self.identities) if self.identities else '(none)'}  ")
        lines.append(f"**Duration:** {self.duration_s:.2f}s  ")
        lines.append(f"**Requests sent:** {self.requests_sent}  ")
        lines.append("")

        # Executive summary
        lines.append("## Executive Summary")
        lines.append("")
        sc = self.severity_counts()
        lines.append(f"| Severity | Count |")
        lines.append(f"|----------|-------|")
        for sev in ("Critical", "High", "Medium", "Low", "Info"):
            lines.append(f"| {sev} | {sc.get(sev, 0)} |")
        lines.append("")
        lines.append(f"- **Confirmed findings (deduped):** {len(self.deduped_confirmed)}")
        lines.append(f"- **Suspected (manual review):** {len(self.suspected)}")
        lines.append(f"- **Review (unclassified):** {len(self.review)}")
        lines.append(f"- **Info (low-sev):** {len(self.info)}")
        lines.append(f"- **Secure (cleared):** {len(self.secure)}")
        lines.append("")

        if not self.deduped_confirmed:
            lines.append("## No Confirmed Findings")
            lines.append("")
            lines.append("ADECT found no confirmed access-control violations. ")
            lines.append("All tested endpoints were either properly secured, returned 403/404, ")
            lines.append("or were shared/public resources correctly excluded from findings.")
            lines.append("")
            return "\n".join(lines)

        # Confirmed findings
        lines.append("## Confirmed Findings")
        lines.append("")
        lines.append("Each finding below is **proven** — ADECT observed one identity's ")
        lines.append("private data inside another identity's response. Reproduction commands ")
        lines.append("are provided.")
        lines.append("")

        for i, d in enumerate(self.deduped_confirmed, 1):
            lines.append(f"### {i}. [{d.severity.value}] `{d.endpoint_key}`")
            lines.append("")
            lines.append(f"**Verdict:** {d.verdict.value}  ")
            lines.append(f"**Severity:** {d.severity.value}  ")
            lines.append(f"**Victim (resource owner):** `{d.victim}`  ")
            lines.append(f"**Attackers who confirmed:** {', '.join(f'`{a}`' for a in d.attackers)}  ")
            if d.leaked_fields:
                lines.append(f"**Leaked fields:** {', '.join(f'`{lf}`' for lf in d.leaked_fields[:10])}")
            lines.append("")
            lines.append(f"**Rationale:** {d.rationale}")
            lines.append("")

            if d.repro:
                lines.append("**Reproduction (curl):**")
                lines.append("")
                lines.append("```bash")
                lines.append(d.repro.curl_command)
                lines.append("```")
                lines.append("")

            if d.examples:
                lines.append(f"**Supporting examples ({len(d.examples)} shown):**")
                lines.append("")
                for ex in d.examples:
                    resp_status = ex.attempt.response.status if ex.attempt and ex.attempt.response else "?"
                    lines.append(f"- `{ex.attacker}` → `{ex.victim}`: status {resp_status}, "
                                 f"leaked: {', '.join(ex.leaked_fields[:3]) or '(none)'}")
                lines.append("")

            lines.append("---")
            lines.append("")

        # Appendix
        if self.suspected or self.review or self.info:
            lines.append("## Appendix — Manual Review")
            lines.append("")
            lines.append("These findings did not meet the CONFIRMED bar (no distinctive data ")
            lines.append("match). They are included for completeness and manual review.")
            lines.append("")

            if self.suspected:
                lines.append("### Suspected (success-shaped, no data match)")
                lines.append("")
                for f in self.suspected[:20]:  # cap appendix size
                    lines.append(f"- `{f.attacker}` → `{f.victim}` on `{f.resource.endpoint.pattern}`: {f.rationale}")
                lines.append("")

            if self.info:
                lines.append("### Info (low-severity)")
                lines.append("")
                for f in self.info[:20]:
                    lines.append(f"- `{f.attacker}` → `{f.victim}` on `{f.resource.endpoint.pattern}`: {f.rationale}")
                lines.append("")

            if self.review:
                lines.append("### Review (unclassified)")
                lines.append("")
                for f in self.review[:20]:
                    lines.append(f"- `{f.attacker}` → `{f.victim}` on `{f.resource.endpoint.pattern}`: {f.rationale}")
                lines.append("")

        return "\n".join(lines)

    # ── HTML ──────────────────────────────────────────────────────────────────

    def to_html(self) -> str:
        """Human-readable HTML report (self-contained, inline CSS)."""
        md = self.to_markdown()
        # Minimal markdown→HTML: we use a simple converter for our specific subset
        return _markdown_to_html(md, title="ADECT — Access Control Assessment Report")

    # ── File writers ──────────────────────────────────────────────────────────

    def write_json(self, path: str | Path) -> Path:
        p = Path(path)
        p.write_text(self.to_json(), encoding="utf-8")
        return p

    def write_markdown(self, path: str | Path) -> Path:
        p = Path(path)
        p.write_text(self.to_markdown(), encoding="utf-8")
        return p

    def write_html(self, path: str | Path) -> Path:
        p = Path(path)
        p.write_text(self.to_html(), encoding="utf-8")
        return p


# ──────────────────────────────────────────────────────────────────────────────
# Minimal Markdown → HTML converter (no deps; handles our subset)
# ──────────────────────────────────────────────────────────────────────────────


def _markdown_to_html(md: str, *, title: str = "Report") -> str:
    """Convert our Markdown subset to a self-contained, PREMIUM HTML page.

    ADECT house style: warm parchment ground (never black-dominant), oxblood +
    antique-brass + charcoal, findings as cards, coloured severity chips. Black is
    used sparingly and deliberately (the wordmark band and the curl code blocks).
    Committed light theme — a luxury-document look.
    """
    import html as _html

    lines = md.split("\n")
    out: list[str] = []
    in_code = False
    in_table = False
    in_list = False
    in_finding = False
    _table_row_index = 0

    def close_inline():
        nonlocal in_list, in_table
        if in_list:
            out.append("</ul>"); in_list = False
        if in_table:
            out.append("</table></div>"); in_table = False

    def close_finding():
        nonlocal in_finding
        if in_finding:
            out.append("</article>"); in_finding = False

    for line in lines:
        if line.strip().startswith("```"):
            if in_code:
                out.append("</code></pre>"); in_code = False
            else:
                out.append("<pre><code>"); in_code = True
            continue
        if in_code:
            out.append(_html.escape(line)); continue

        if line.startswith("### "):
            close_inline(); close_finding()
            out.append('<article class="finding">')
            in_finding = True
            out.append(f"<h3>{_md_inline(line[4:])}</h3>")
        elif line.startswith("## "):
            close_inline(); close_finding()
            out.append(f"<h2>{_md_inline(line[3:])}</h2>")
        elif line.startswith("# "):
            close_inline(); close_finding()
            out.append(f"<h1>{_md_inline(line[2:])}</h1>")
        elif line.startswith("|") and "|" in line[1:]:
            if in_list: out.append("</ul>"); in_list = False
            if not in_table:
                out.append('<div class="table-wrap"><table>')
                in_table = True; _table_row_index = 0
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(re.match(r"^[-:\s]+$", c) for c in cells):
                continue
            tag = "th" if _table_row_index == 0 else "td"
            _table_row_index += 1
            out.append("<tr>" + "".join(f"<{tag}>{_md_inline(c)}</{tag}>" for c in cells) + "</tr>")
        elif line.startswith("- "):
            if in_table: out.append("</table></div>"); in_table = False
            if not in_list:
                out.append("<ul>"); in_list = True
            out.append(f"<li>{_md_inline(line[2:])}</li>")
        elif line.strip() == "---":
            close_inline(); close_finding()   # the rule closes a finding card
        elif line.strip() == "":
            close_inline()
            out.append("")
        else:
            close_inline()
            out.append(f"<p>{_md_inline(line)}</p>")

    close_inline(); close_finding()
    if in_code: out.append("</code></pre>")

    body = "\n".join(out)

    # Colour severity labels as chips (headings [Critical] + summary table cells)
    def _chip(m):
        sev = m.group(1)
        return f'<span class="sev sev-{sev.lower()}">{sev}</span>'
    body = re.sub(r"\[(Critical|High|Medium|Low|Info)\]", _chip, body)
    body = re.sub(r"<td>(Critical|High|Medium|Low|Info)</td>",
                  lambda m: f"<td>{_chip(m)}</td>", body)
    body = re.sub(r"(<strong>Verdict:</strong>)\s*(CONFIRMED|SECURE|SUSPECTED|REVIEW|INFO)",
                  lambda m: f'{m.group(1)} <span class="verdict v-{m.group(2).lower()}">{m.group(2)}</span>',
                  body)

    css = """
  :root{
    --bone:#F3EEE4; --paper:#FBF8F1; --ink:#241F1B; --ink-soft:#6E655A;
    --oxblood:#6E1226; --oxblood-deep:#4C0A17; --brass:#A9843C; --brass-lite:#C6A15A;
    --steel:#57616D; --line:#E5DBC9; --code-bg:#211C1A; --code-ink:#E7D9C2;
  }
  *{ box-sizing:border-box; }
  html{ -webkit-text-size-adjust:100%; }
  body{ margin:0; background:var(--bone); color:var(--ink); font-size:16px; line-height:1.62;
        font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
        -webkit-font-smoothing:antialiased; }
  .page{ max-width:880px; margin:0 auto; padding:0 20px 60px; }
  .brand{ margin:0 -20px; padding:30px 20px 22px; text-align:center;
          background:linear-gradient(180deg,#26211E 0%,#1B1714 100%);
          border-bottom:3px solid var(--oxblood); box-shadow:inset 0 1px 0 var(--brass); }
  .wordmark{ font-family:ui-monospace,"SF Mono","Cascadia Mono",Consolas,monospace;
             font-weight:800; font-size:34px; letter-spacing:.42em; text-indent:.42em;
             color:var(--brass-lite); text-shadow:0 1px 0 #000,0 0 18px rgba(169,132,60,.25); }
  .tagline{ margin-top:9px; font-size:11px; letter-spacing:.32em; text-transform:uppercase; color:#9a8f7f; }
  .report{ padding-top:26px; }
  h1{ font-size:22px; font-weight:700; letter-spacing:-.01em; margin:0 0 4px; color:var(--oxblood-deep); }
  h2{ font-size:13px; text-transform:uppercase; letter-spacing:.18em; font-weight:700; color:var(--ink);
      margin:38px 0 14px; padding-bottom:8px; border-bottom:1px solid var(--line);
      display:flex; align-items:center; gap:12px; }
  h2::before{ content:""; width:22px; height:3px; background:var(--brass); border-radius:2px; }
  h3{ font-size:16px; font-weight:700; margin:0 0 12px; color:var(--ink);
      display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
  h3 code{ color:var(--oxblood); }
  p{ margin:.5em 0; }
  .report p strong{ color:var(--steel); font-weight:600; }
  .finding{ background:var(--paper); border:1px solid var(--line); border-left:4px solid var(--oxblood);
            border-radius:10px; padding:20px 22px; margin:16px 0;
            box-shadow:0 6px 20px -14px rgba(60,20,20,.45); }
  .finding p{ font-size:14.5px; }
  .sev{ display:inline-block; font-size:11px; font-weight:700; letter-spacing:.06em; text-transform:uppercase;
        padding:2px 9px; border-radius:999px; vertical-align:middle; }
  .sev-critical{ background:var(--oxblood); color:#F4E7DA; }
  .sev-high{ background:var(--brass); color:#2A1E06; }
  .sev-medium{ background:var(--steel); color:#EEF1F4; }
  .sev-low{ background:#C9BFAD; color:#332C22; }
  .sev-info{ background:#8E8778; color:#F3EFE7; }
  .verdict{ font-weight:700; letter-spacing:.04em; }
  .v-confirmed{ color:var(--oxblood); } .v-secure{ color:#3F7D4F; }
  .v-suspected{ color:var(--brass); } .v-review,.v-info{ color:var(--steel); }
  .table-wrap{ overflow-x:auto; margin:14px 0; }
  table{ border-collapse:collapse; width:100%; font-size:14px; }
  th{ background:var(--oxblood); color:#F4E7DA; text-align:left; font-weight:600; letter-spacing:.03em; padding:9px 14px; }
  td{ padding:8px 14px; border-bottom:1px solid var(--line); }
  tr:nth-child(even) td{ background:#F6F1E8; }
  pre{ background:var(--code-bg); color:var(--code-ink); padding:14px 16px; border-radius:8px;
       overflow-x:auto; border-left:3px solid var(--brass); margin:12px 0; font-size:13px; }
  code{ font-family:ui-monospace,"SF Mono",Consolas,monospace; }
  p code, li code, td code{ background:#EEE7D8; color:var(--oxblood-deep); padding:1px 6px;
       border-radius:4px; font-size:.88em; border:1px solid var(--line); }
  pre code{ background:none; color:inherit; border:none; padding:0; }
  ul{ margin:.4em 0; padding-left:1.2em; } li{ margin:.2em 0; } li::marker{ color:var(--brass); }
  hr{ display:none; }
  a{ color:var(--oxblood); text-decoration:underline; text-underline-offset:2px; }
  .foot{ margin-top:40px; padding-top:16px; border-top:1px solid var(--line); text-align:center;
         font-size:12px; letter-spacing:.06em; color:var(--ink-soft); }
  .foot em{ color:var(--brass); font-style:italic; }
  @media (max-width:560px){ .wordmark{ font-size:26px; letter-spacing:.3em; text-indent:.3em; } .page{ padding:0 14px 44px; } }
"""

    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>" + _html.escape(title) + "</title>\n<style>" + css + "</style>\n</head>\n<body>\n"
        '<div class="page">\n'
        '<header class="brand"><div class="wordmark">ADECT</div>'
        '<div class="tagline">Evidence-Driven Access-Control Assessment</div></header>\n'
        '<main class="report">\n' + body + "\n</main>\n"
        '<footer class="foot">ADECT &middot; <em>evidence or it didn&#39;t happen</em></footer>\n'
        "</div>\n</body>\n</html>"
    )


def _md_inline(text: str) -> str:
    """Inline markdown: **bold**, `code`, [link](url)."""
    import html as _html
    import re
    # Escape HTML first
    text = _html.escape(text)
    # Bold
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    # Inline code
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    # Links
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    return text


# re is needed in _markdown_to_html
import re
