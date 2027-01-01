# ai-act-gate

**EU AI Act evidence-as-code CLI and GitHub Action.**

Available on **[GitHub Marketplace](https://github.com/marketplace/actions/eu-ai-act-evidence-gate)** (`uses: MohanSha/ai-act-gate-oss@v0.5.0`).

- **Demo & overview (20s video):** https://aigate.mohansha.com
- **Live sample scorecard:** https://aigate.mohansha.com/demo-dashboard
- **Printable 1-page CTO/DPO summary:** https://aigate.mohansha.com/one-pager

`ai-act-gate` scans repositories and pull request diffs for EU AI Act risk drift, Article 50 transparency gaps (including a lightweight UI widget disclosure check for `.html`, `.jsx`, `.tsx`, `.vue`, and `.svelte`), and AI SDK inventory—supporting **industry rule presets** (`hr`, `fintech-credit`, `healthcare`), **custom JSON rule packs**, **indicative ISO/IEC 42001 & NIST AI RMF control mappings**, **time-boxed manifest waivers**, ingesting **CycloneDX AI-BOMs** and **Promptfoo/DeepEval** eval reports, emitting **SARIF 2.1.0**, updating a **single PR comment**, generating **Annex IV technical-file drafts**, rolling up **multi-repo executive/DPO readiness dashboards with baseline trend diffs**, and appending to a **tamper-evident SHA-256 hash-chained evidence ledger** (with optional HMAC-SHA256 signing).

Zero third-party Python dependencies. Runs in seconds in CI or locally.

> **Disclaimer:** `ai-act-gate` provides automated engineering evidence and drift checks—it is **not** legal advice or a formal conformity assessment. Always review classifications and generated drafts with qualified counsel.

## Why now (Regulation (EU) 2026/1744)

| Milestone | Effective date | Status |
| :--- | :--- | :--- |
| Article 5 prohibited AI practices | Feb 2025 (new additions Dec 2, 2026) | Active |
| General-Purpose AI (GPAI) model obligations | Aug 2025 | Active |
| **Article 50 transparency & disclosure** | **Aug 2, 2026** *(legacy gen-AI marking buffer ended Dec 2, 2026)* | **Active** |
| **Annex III standalone high-risk systems** | **Dec 2, 2027** *(deferred by Digital Omnibus)* | **11-month build window** |
| Annex I embedded high-risk systems | Aug 2, 2028 | Upcoming |

## Quickstart (CLI)

```bash
# 1. Create a declarative manifest
PYTHONPATH=src python3 -m ai_act_gate init --name "My AI Service"

# 2. Scan a repo or PR diff + presets + framework mappings + custom rule pack + AI-BOM & evals
PYTHONPATH=src python3 -m ai_act_gate scan . \
  --config ai-act.config.json \
  --preset hr,fintech-credit \
  --framework iso42001,nist-ai-rmf \
  --rules-file examples/custom-rules.json \
  --aibom examples/sample-aibom.json \
  --eval-report examples/sample-promptfoo.json \
  --sarif-output ai-act-results.sarif \
  --evidence-ledger .ai-act-evidence/ledger.jsonl \
  --fail-on error

# 3. Verify the hash-chained evidence ledger
PYTHONPATH=src python3 -m ai_act_gate verify .ai-act-evidence/ledger.jsonl

# 4. Generate a draft Annex IV technical documentation bundle
PYTHONPATH=src python3 -m ai_act_gate annex-iv . \
  --config ai-act.config.json \
  --preset hr \
  --framework iso42001,nist-ai-rmf \
  --rules-file examples/custom-rules.json \
  --aibom examples/sample-aibom.json \
  --eval-report examples/sample-promptfoo.json \
  --evidence-ledger .ai-act-evidence/ledger.jsonl \
  --output docs/annex-iv-draft.md

# 5. Roll up multiple repos into a standalone executive/DPO readiness dashboard
#    (optionally diff against a prior rollup snapshot via --baseline)
PYTHONPATH=src python3 -m ai_act_gate rollup \
  reports/repo-a-scan.json \
  reports/repo-b-annex-iv.json \
  reports/repo-c-ledger.jsonl \
  --baseline reports/previous-rollup.json \
  --framework iso42001,nist-ai-rmf \
  --title "Q1 EU AI Act Readiness Portfolio" \
  --org "Example DPO Advisory" \
  --html-output reports/portfolio-dashboard.html \
  --markdown-output reports/portfolio-dashboard.md \
  --json-output reports/portfolio-rollup.json

# 6. Generate a self-contained SVG evidence badge (never claims legal compliance)
PYTHONPATH=src python3 -m ai_act_gate badge \
  --scan-json reports/repo-a-scan.json \
  --ledger .ai-act-evidence/ledger.jsonl \
  --output .ai-act-evidence/badge.svg
```

### Evidence badge (`ai-act-gate badge`)

Generate a self-contained, accessible shields-style SVG pill (`flat` or `flat-square`, zero external fonts/URLs/scripts) from `--scan-json`, `--ledger`, or both:

- Verified ledger only → `ledger verified (N)` (green)
- `0` errors, `0` warnings → `0 errors · ledger verified` or `0 errors · ready` (green)
- Warnings only → `review` or `review · ledger verified` (amber)
- Errors or tampered ledger → `action required · N err` or `ledger tampered` (red)

Commit or publish the SVG and embed it in your README:

```markdown
![EU AI Act Evidence](.ai-act-evidence/badge.svg)
```

> *Badges report automated engineering evidence status only — never legal compliance or certification.*

To sign ledger entries in CI, set `AI_ACT_SIGNING_KEY` (or pass `--signing-key-env`).

### Cross-framework control mappings (`--framework`)

Pass `--framework iso42001`, `--framework nist-ai-rmf`, `--framework iso42001,nist-ai-rmf`, or `--framework all` on `scan`, `annex-iv`, or `rollup` to annotate findings with **indicative engineering control references** (ISO/IEC 42001:2023 Annex A and NIST AI RMF 1.0). Custom rules may also attach a `controls` object (`{"iso42001": ["A.5.4"], "nist-ai-rmf": ["MAP 3.5"]}`).

> *Control mappings are indicative engineering references only — not formal certification, audit attestation, or legal advice.*

### Industry presets (`--preset`) & custom rule packs (`--rules-file`)

Enable packaged rule presets (repeatable or comma-separated) without maintaining your own JSON file:

- `hr` — interview emotion scoring, worker productivity/attrition scoring, automated layoff recommendations
- `fintech-credit` — automated lending denial, proxy features in scoring, adverse-action triggers
- `healthcare` — symptom triage/acuity routing, automated diagnosis/treatment recommendations, patient risk predictors

Combine presets with `--rules-file` for org- or industry-specific checks. See [`examples/custom-rules.json`](examples/custom-rules.json) for the full schema:

- Required fields per rule: `id`, `title`, `pattern` (Python regex).
- Optional fields: `article`, `severity` (`error` | `warning` | `note`), `category`, `description`, `remediation`, `deadline`, `caseInsensitive` (default `true`), `approvedCategory`, `extensions` (e.g. `[".py", ".ts"]`), and `controls`.
- Rule IDs cannot collide across built-ins, presets, or custom packs and are emitted in Markdown, JSON, SARIF 2.1.0, and evidence ledger records.

### Time-boxed manifest waivers

Record justified, expiring exceptions inside `ai-act.config.json` (see [`examples/ai-act.waivers.config.json`](examples/ai-act.waivers.config.json)):

```json
"waivers": [
  {
    "ruleId": "ORG-HR-002",
    "path": "app.py",
    "reason": "Retention notice update scheduled in Q1 privacy sprint.",
    "approver": "dpo@example.com",
    "expiresAt": "2027-06-30"
  }
]
```

- `ruleId`, `reason`, `approver`, and strict `YYYY-MM-DD` `expiresAt` are required (`path` is optional; trailing `/` matches a directory prefix).
- Active unexpired waivers suppress matching findings while preserving the full approver/reason/expiry audit trail in Markdown, JSON, Annex IV drafts, and the hash-chained ledger.
- Waivers expiring within 30 days emit `EUAI-WAIVER-EXP` (`warning`); expired waivers stop suppressing findings and emit `EUAI-WAIVER-EXP` (`error`). Pass `--as-of YYYY-MM-DD` for deterministic checks.

### Article 50 UI disclosure check (`EUAI-A50-UI`)

`ai-act-gate` checks `.html`, `.jsx`, `.tsx`, `.vue`, and `.svelte` files for chatbot or AI widget patterns (e.g. `ChatWidget`, `ai-assistant`, `Ask AI`, `copilot-panel`) missing nearby user-facing disclosure phrases (`AI-generated`, `powered by AI`, `automated assistant`, etc., within ±25 lines). Findings emit as non-blocking `warning` items under the default `--fail-on error`; opt into blocking with `--fail-on warning`.

## GitHub Action

```yaml
name: EU AI Act Gate
on: [pull_request]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  compliance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: MohanSha/ai-act-gate-oss@v0.5.0
        with:
          config: ai-act.config.json
          presets: hr,fintech-credit
          frameworks: iso42001,nist-ai-rmf
          rules-file: examples/custom-rules.json
          diff-base: origin/${{ github.base_ref }}
          aibom: bom.json
          eval-report: promptfoo-results.json
          annex-iv-output: annex-iv-draft.md
          badge-output: .ai-act-evidence/badge.svg
          post-pr-comment: "true"
          fail-on: error
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ai-act-results.sarif
```

## Managed pilots & DPO partner plans

For hands-on CI rollout, custom rule packs, and monthly DPO portfolio reviews, visit https://aigate.mohansha.com.

## Open-core roadmap

- **Open-source core (Apache-2.0):** CLI, GitHub Action, SARIF output, industry presets (`hr`, `fintech-credit`, `healthcare`), custom rule packs, indicative ISO/IEC 42001 & NIST AI RMF mappings, time-boxed manifest waivers, Article 50 UI check, AI-BOM & eval ingestion, Annex IV draft export, multi-repo static rollup with `--baseline` trend diffs, PR comment publisher, JSONL hash-chain ledger.
- **Planned commercial tier:** Hosted multi-repo org dashboard, approval workflows, auditor/customer Trust Portal, SSO/RBAC, immutable retention, and continuous compliance monitoring.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
