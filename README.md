<img width="487" height="290" alt="photo_2026-07-12_01-44-11" src="https://github.com/user-attachments/assets/d12474f4-b33f-4794-bc54-b562133e060a" />


<div align="center">

# ⚡ ADECT

### The engine that **proves** Broken Access Control — instead of guessing it.

*Evidence-driven detection of IDOR, horizontal & vertical privilege violations,*
*cross-tenant and role-context leaks in web apps and APIs.*

</div>

---

> **The one-line thesis**
>
> Ordinary access-control scanners **guess** — *"the two responses look similar,
> maybe it's an IDOR."* That guessing is why they drown you in false positives.
>
> **ADECT proves.** It only reports a violation when it can physically show you
> **one identity's private data sitting inside another identity's response** —
> and hands you the `curl` command to reproduce it.

---

## 📑 Table of contents

- [The idea in 60 seconds](#-the-idea-in-60-seconds)
- [What it detects](#-what-it-detects)
- [How it works — the pipeline](#-how-it-works--the-7-stage-pipeline)
- [The heart — the differential oracle](#️-the-heart--the-differential-oracle)
- [Proof it works](#-proof-it-works)
- [Installation](#-installation)
- [Quick start — three ways](#-quick-start--three-ways)
- [Commands](#-commands)
- [Flag reference](#-flag-reference)
- [Identity spec format](#-identity-spec-format)
- [Capturing HAR files](#-capturing-har-files)
- [The reports](#-the-reports)
- [Safety model](#-safety-model)
- [Architecture — every file explained](#-architecture--every-file-explained)
- [Design principles](#-design-principles)
- [Honest limitations](#️-honest-limitations)
- [License](#-license)

---

## 🧠 The idea in 60 seconds

Access control is the #1 risk in the OWASP Top 10, and its most common form is
**IDOR / BOLA**: you change an ID in a request and suddenly you're reading
someone else's invoice, basket, or medical record.

ADECT's method is disarmingly simple and rigorous:

```
         Take a request that identity B is ALLOWED to make …
                 GET /api/invoices/5001     (auth: B)
                              │
        … replay it byte-for-byte with identity A's auth swapped in …
                 GET /api/invoices/5001     (auth: A)   ← the "cross-fire"
                              │
        … then look at A's response and ask ONE question:
                              │
        ┌─────────────────────┴─────────────────────┐
        │  Is B's private data inside A's response?  │
        └─────────────────────┬─────────────────────┘
             YES ──► CONFIRMED (here are the leaked fields + a curl PoC)
             NO  ──► SECURE / REVIEW  (no drama, no false alarm)
```

The magic is in the **swap** (it must be atomic — *none* of B's auth may
survive) and in the **oracle** (it must distinguish a real leak from a
coincidence, a reflection, or shared public data). ADECT gets both right.

**Before ADECT** *(a typical scanner)*
> "⚠️ Possible IDOR on `/api/invoices/{id}` — response similar. Confidence: medium."
> *(You now spend an hour verifying it by hand. It was a false positive.)*

**With ADECT**
> "🔴 CONFIRMED — `bob` read `alice`'s invoice `/api/invoices/5001`. Leaked:
> `ssn`, `amount_due`, `insurance_id`. Reproduce: `curl -H 'Authorization: Bearer …' …`"
> *(You paste the curl, watch it leak, and file the bug.)*

---

## 🎯 What it detects

Six distinct classes of access-control failure — each phrased correctly in the report:

| Class | What it means | Example |
|---|---|---|
| **Horizontal (IDOR)** | Same-privilege user reads another user's object | `bob` reads `alice`'s `GET /api/invoices/5001` |
| **Vertical — escalation** | Low-privilege user reaches an admin collection | a customer hits `GET /api/admin/users` |
| **Vertical — IDOR** | Low-privilege user reads one privileged object | a customer reads `GET /admin/users/42` |
| **Cross-Tenant** | Tenant A reads Tenant B's resource | `GET /orgs/tenant_b/projects/p-9` from tenant A |
| **Role-Context** | Lower role reads a higher role's data (same tenant) | a *Viewer* reads an *Editor*'s secrets |
| **Unauthenticated Exposure** | Logged-out request retrieves a private object | `GET /api/orders/5001` with no token |

And it recognises the IDOR in whatever **shape** the real world throws at it —
identifiers in the **path** (`/x/5001`), the **query string** (`?id=5001`), or a
**JSON body** (`{"invoice_id":"5001"}`); responses in **JSON** *or* **HTML**; and
HAR bodies that are plain, **base64-encoded**, or wrapped in envelopes/arrays.

---

## 🔧 How it works — the 7-stage pipeline

Each stage's output is the next stage's input. Clean and linear.

```mermaid
flowchart LR
    A["1 · Identity<br/>Provisioning"] --> B["2 · Capture &<br/>Surface Map"]
    B --> C["3 · Identifier<br/>Harvesting"]
    C --> D["4 · Ownership<br/>Graph"]
    D --> E["5 · Cross-Access<br/>Execution"]
    E --> F["6 · Differential<br/>Oracle"]
    F --> G["7 · Evidence &<br/>Reporting"]
```

| # | Stage | What happens |
|---|---|---|
| 1 | **Identity Provisioning** | Each identity's auth is packed into an atomic `AuthBundle` (cookies + headers + CSRF). A liveness probe confirms the session is really alive — a dead session is never allowed to masquerade as "access denied". |
| 2 | **Capture & Surface Map** | Your HAR files are imported (base64-aware) and normalised into an endpoint map, generalising `/api/orders/1001` → `/api/orders/{id}`. |
| 3 | **Identifier Harvesting** | Real IDs are read from each identity's *own* traffic — path, query, body, response — with noise rejection (timestamps, prices, enums, CSRF tokens filtered out). **This is how ADECT beats the "UUID wall": it never blind-enumerates.** |
| 4 | **Ownership Graph** | Every resource is labelled `OWNED` (one identity), `SHARED` (public / multi-user), or `REFLECTION`. This is the **false-positive killer** — shared/public surfaces are never reported. |
| 5 | **Cross-Access Execution** | For every `OWNED` object, ADECT replays the owner's request with each *other* identity's auth cleanly swapped in. Safe (GET/HEAD/OPTIONS) by default. |
| 6 | **Differential Oracle** | The verdict engine (below) decides — with proof — whether a real violation occurred. |
| 7 | **Evidence & Reporting** | Confirmed findings are deduped (one per endpoint, N examples), redacted on request, and shipped as JSON + Markdown + a premium HTML report, each with a copy-paste `curl`. |

---

## ❤️ The heart — the differential oracle

The oracle is where "prove, don't guess" lives. It walks a strict decision tree,
and every branch is designed to **refuse to cry wolf**:

```mermaid
flowchart TD
    S{"Was the auth swap<br/>a no-op?"} -- yes --> RV["REVIEW<br/>(auth may be in the URL)"]
    S -- no --> D{"A's response<br/>denied? 401/403"}
    D -- yes --> SEC1["SECURE ✅"]
    D -- no --> NF{"404 Not Found?"}
    NF -- yes --> SEC2["SECURE ✅<br/>or INFO: existence leak"]
    NF -- no --> OK{"2xx success?"}
    OK -- "contains B's<br/>distinctive data" --> CONF["CONFIRMED 🔴<br/>leaked fields listed"]
    OK -- "matches A's<br/>OWN data" --> SEC3["SECURE ✅<br/>reflection — ID ignored"]
    OK -- "list holds B's<br/>owned IDs" --> CONF
    OK -- "otherwise" --> SUS["SUSPECTED<br/>manual review"]
```

The precision tricks that make this trustworthy:

- **Distinctive-value extraction** — B's data is only counted if it's *distinctive*:
  common/boilerplate values and A's own values are subtracted, so two users both
  having `"status":"active"` never triggers a finding.
- **Reflection trap** — if the server ignores the ID and simply returns *A's own*
  record, that's `SECURE`, not a leak. Most naïve scanners fail exactly here.
- **No-op-swap guard** — if the replayed request is byte-identical to the victim's
  (e.g. auth lives in the URL, or the attacker has no credentials), ADECT refuses
  to claim a breach and flags it for review instead of firing a false positive.

---

## 🏆 Proof it works

### Built-in benchmark — 100 % / 100 %

A bundled Flask app exposes **23 endpoints** across all six classes, each with
known ground truth: real vulnerabilities, secure endpoints, and deliberate
false-positive traps (reflection, shared data, 403/404 differential,
CSRF-protected, secure admin/super-admin tiers, cross-tenant, role-context).

```
True Positives  (TP): 13     False Positives (FP):  0
True Negatives  (TN): 10     False Negatives (FN):  0

Precision: 100.0%   Recall: 100.0%
```

Run it yourself in ~30 seconds:

```bash
adect score
```

### Real-world validation — OWASP Juice Shop

ADECT was run **blind, through the normal CLI**, against a genuine third-party
vulnerable app (**OWASP Juice Shop**, JWT-authenticated). Ground truth was
verified at the source for every endpoint:

| Endpoint | Reality | ADECT verdict | Result |
|---|---|---|---|
| `GET /rest/basket/{id}` | vulnerable (IDOR) | CONFIRMED | ✅ true positive |
| `GET /api/Users/{id}` | vulnerable (leaks e-mail) | CONFIRMED | ✅ true positive |
| `GET /api/Recycles/{id}` | vulnerable (IDOR + unauth) | CONFIRMED | ✅ true positive |
| `GET /api/Cards/{id}` | protected | *not flagged* | ✅ true negative |
| `GET /api/Addresss/{id}` | protected | *not flagged* | ✅ true negative |
| `GET /api/Complaints/{id}` | protected | *not flagged* | ✅ true negative |
| `GET /api/Deliverys/{id}` | public catalog | *not flagged* | ✅ true negative |
| `GET /rest/user/whoami` | self-scoped | SECURE | ✅ true negative |

**3 true positives · 5 true negatives · 0 false positives · 0 false negatives.**
Every confirmed finding shipped a `curl` that, when replayed, actually returned
the victim's data.

---

## 📦 Installation

```bash
cd adect
python3 -m venv .venv

# activate — pick your shell
source .venv/bin/activate           # macOS / Linux
.\.venv\Scripts\Activate.ps1         # Windows PowerShell

pip install -e ".[dev]"
```

Runtime dependencies are tiny and boring on purpose: `httpx`, `click`, `rich`,
`pyyaml`. That's it.

Verify:

```bash
adect --version      # adect, version 2.1.0
adect score          # runs the benchmark → 100% / 100%
```

---

## 🚀 Quick start — three ways

**① Score the benchmark (fastest — 30 s, no setup)**

```bash
adect score
```

**② Config file (recommended for real targets)**

```bash
adect init my-target.yaml        # generates a fully-commented template
# open my-target.yaml, fill in target + identities + HARs
adect quick my-target.yaml -yA   # run — all report formats
```

**③ Explicit scan with short flags**

```bash
adect scan -t https://app.example.com \
  -i "user_A|user|session=abc|Authorization:Bearer tok_A|X-CSRF-Token|csrf_A" \
  -i "user_B|user|session=def|Authorization:Bearer tok_B|X-CSRF-Token|csrf_B" \
  -H user_A:user_A.har \
  -H user_B:user_B.har \
  -o ./reports -yA
```

---

## 🖥 Commands

| Command | What it does |
|---|---|
| `adect score` | Run the full pipeline against the built-in benchmark and print the confusion matrix. |
| `adect init <file.yaml>` | Write a commented config template you can edit. |
| `adect quick <file.yaml>` | Run a scan described by a YAML config file. |
| `adect scan [flags]` | Run a scan configured entirely from the command line. |
| `adect info` | Print a summary of what ADECT is and how it thinks. |

`scan` and `quick` are the two ways to run a real assessment — one from flags,
one from a file. They share the exact same engine.

---

## 🚩 Flag reference

*(applies to `adect scan`; `quick` reads the same options from YAML)*

| Short | Long | Purpose |
|---|---|---|
| `-t` | `--target` | Target base URL (scope auto-derived if `-s` omitted) |
| `-s` | `--scope` | Scope rule `host:/path` or `*.host:/` — repeatable |
| `-i` | `--identity` | Identity spec, `\|`-separated — repeatable |
| `-H` | `--har` | HAR file as `label:path.har` — repeatable |
| `-o` | `--report-dir` | Output directory (default `./reports`) |
| `-f` | `--report-format` | Any of `json,markdown,html` |
| `-A` | `--all-formats` | Shortcut for all three formats |
| `-R` | `--redact` | Mask PII / secrets in the reports |
| `-w` | `--write` | Allow `POST/PUT/PATCH/DELETE` tests — **dangerous** |
| `-r` | `--rps` | Max requests per second, per host (default 5) |
| `-n` | `--dry-run` | Print the test matrix without sending anything |
| `-y` | `--i-am-authorized` | **Required** affirmation that you're authorised |
| `-L` | `--liveness-path` | The "who am I" endpoint (default `/api/me`) |
|   | `--verify-tls` | Verify TLS certs (default off, for self-signed targets) |
| `-v` | `--verbose` | Verbose output |

---

## 🪪 Identity spec format

```
label|privilege|cookies|headers|csrf_header|csrf_value[|extra=...]
```

| Field | Values | Notes |
|---|---|---|
| `label` | any name | e.g. `user_A`, `admin`, `viewer` |
| `privilege` | `anon` · `user` · `power_user` · `admin` | drives vertical-escalation logic |
| `cookies` | `k=v;k=v` or `-` | session cookies |
| `headers` | `Name:Value;Name:Value` or `-` | header **values may contain `:`** |
| `csrf_header` | header name or `-` | e.g. `X-CSRF-Token` |
| `csrf_value` | the token or `-` | used only for state-changing tests |
| `extra` *(optional, trailing)* | `admin_tier=…` · `tenants=…` · `roles=…` | v2 attributes |

**Why `|` and not `:`?** Header values almost always contain a colon
(`Authorization:Bearer <token>`), so `:` as a separator would shred them. `|` is
unambiguous. Use `-` to skip an optional field.

```bash
# anonymous identity
"anon|anon"

# multi-tenant editor
"user_C|user|-|Authorization:Bearer tok_C|-|-|tenants=globex|roles=globex:editor"

# admin tier
"admin|admin|session=xyz|Authorization:Bearer tok_admin|X-CSRF-Token|csrf|admin_tier=admin"
```

---

## 🎥 Capturing HAR files

ADECT reasons about **observed** traffic, so it needs a HAR per identity — each
captured while that user browses *their own* resources:

1. **Browser** — open DevTools → **Network** tab → log in and click around as the
   user → right-click the request list → **Save all as HAR**.
2. **Proxy** — capture with mitmproxy / Burp and export HAR.

Two rules: **one identity per HAR file**, and let each user touch the resources
they legitimately own (that's how ADECT learns who owns what). ADECT handles
real-world HARs — messy fields, base64-encoded bodies, missing keys — without
choking; one bad entry never aborts the import.

---

## 📄 The reports

Every run writes up to three files into `--report-dir`:

| File | Audience | Contents |
|---|---|---|
| `adect-report.json` | machines / CI | full structured results + summary |
| `adect-report.md` | humans / tickets | readable findings with curl PoCs |
| `adect-report.html` | sharing | a **premium, branded** report — parchment + oxblood + brass, severity chips, finding cards |

Each confirmed finding carries: the endpoint, victim & attacker(s), the exact
**leaked field paths**, a computed **severity** (PII / financial / health → Critical),
a human rationale, and a ready-to-run **`curl`** proof-of-concept. Add `-R` to
redact PII and secrets before you share.

---

## 🛡 Safety model

ADECT is built to be run against systems you're allowed to touch — and to make it
hard to hurt them:

- **Read-only by default** — only `GET / HEAD / OPTIONS` are sent. State-changing
  tests require the explicit `--write` flag.
- **Scope is non-negotiable** — every request is checked against the allow-list at
  both matrix-generation *and* send time. Out-of-scope requests are never sent.
- **Authorisation gate** — nothing runs without `-y` (or a `--dry-run` preview).
- **Rate-limited & polite** — token-bucket per host, exponential backoff on 429/503.
- **Redaction** — `-R` masks e-mails, SSNs, cards, phones, JWTs, AWS/Stripe/GitHub/
  Slack keys, passwords and private keys in every artifact.

---

## 🗂 Architecture — every file explained

```
adect/                     the engine (frozen dataclasses + a linear pipeline)
├── models.py       data contract: AuthBundle (atomic swap), Identity, Resource,
│                   Endpoint, Finding, Verdict, Severity, TestClass …
├── scope.py        scope allow-list, safe-method gate, token-bucket limiter, backoff
├── http.py         the ONLY place that sends HTTP; enforces policy; WSGI test transport
├── identity.py     AuthBundle-backed identities + liveness probing
├── capture.py      HAR import (base64-aware), surface map, endpoint pattern inference
├── harvest.py      identifier extraction (path/query/body/response) + noise rejection
├── graph.py        the ownership graph — OWNED / SHARED / REFLECTION (FP killer)
├── crossfire.py    test-matrix generation, the clean auth swap, list-endpoint scan
├── oracle.py       ❤️ the differential verdict engine (the heart)
├── evidence.py     curl repro, redaction, dedup (one finding, N examples)
├── report.py       JSON + Markdown + the premium HTML report
└── cli.py          the Click CLI + the ADECT terminal banner

benchmark/          a Flask target with KNOWN ground truth
├── app.py          23 endpoints across all six classes (+ FP traps)
├── scoring.py      runs the pipeline, prints precision/recall + confusion matrix
├── app_v2.py       extra vertical-IDOR / multi-tenant / role-context surfaces
└── test_*.py       gate tests + a CSRF end-to-end

tests/              unit tests for every module (+ test_core_idor_shapes.py, which
                    locks in query / body / HTML / base64 / no-op-swap coverage)

scripts/            generate_benchmark_hars.py · generate_sample_reports.py ·
                    score_benchmark.py
```

Nothing here is decorative — every module serves the one question: *can A reach
B's resource when A has no right to it?*

---

## 📐 Design principles

1. **Evidence or it didn't happen.** A finding is `CONFIRMED` only when the leaked
   data can be exhibited.
2. **Precision over recall.** One false positive destroys trust in every other
   finding.
3. **Every finding is reproducible** — it ships as a `curl` command.
4. **Ground truth from observed traffic, not guesswork.** IDs come from real
   sessions, never blind enumeration.
5. **Safe by default.** Read-only unless explicitly told otherwise.
6. **No feature bloat.** Every module must serve the core question.

---

## ⚖️ Honest limitations

Told plainly, because a security tool that oversells itself can't be trusted:

- ADECT reasons about **captured traffic** (HAR) — it is a precision detector, not
  an autonomous crawler. Give it good captures and it shines.
- It focuses on **read** access-control (safe methods) by default; write-based
  tests are opt-in and inherently riskier.
- A genuinely private object with **no distinctive fields at all** (no PII, no
  owner linkage, generic values) may be treated as shared — a deliberate
  precision-over-recall trade-off.
- Validation to date is the built-in benchmark (100 %/100 %) plus a real OWASP
  Juice Shop run (8 endpoints, 0 FP / 0 FN). Strong evidence — not a claim of
  omniscience across every app on earth.

---

## 📜 License

_Add your license here._

> Drop a `LICENSE` file in the repo root and state the license name in this
> section — this space is intentionally left for you to fill in.

---

<div align="center">

**ADECT** — *evidence or it didn't happen.*

</div>
