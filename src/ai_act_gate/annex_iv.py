"""Annex IV Technical Documentation draft generator (Markdown & JSON)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from . import __version__
from .frameworks import CONTROLS_DISCLAIMER, format_controls_inline
from .ingest import AibomSummary, EvalSummary
from .scanner import ScanResult

PLACEHOLDER = "[TO BE COMPLETED BY OWNER / COUNSEL]"


def build_annex_iv_dict(
    result: ScanResult,
    aibom: AibomSummary | None = None,
    eval_summary: EvalSummary | None = None,
    ledger_hash: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
  """Build a structured Annex IV technical-file draft dictionary."""
  ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
  m = result.manifest
  counts = result.counts()
  declared_models = [
      f"{item.get('name', 'unnamed')} ({item.get('provider', 'unknown')})"
      for item in (m.models if m else ())
  ]
  control_coverage: dict[str, dict[str, list[str]]] = {}
  for f in result.findings:
    for fw, cids in f.controls.items():
      fw_bucket = control_coverage.setdefault(fw, {})
      for cid in cids:
        fw_bucket.setdefault(cid, [])
        if f.rule_id not in fw_bucket[cid]:
          fw_bucket[cid].append(f.rule_id)
  for fw_bucket in control_coverage.values():
    for cid in fw_bucket:
      fw_bucket[cid].sort()

  return {
      "schemaVersion": "1.1",
      "regulation": "EU AI Act (Regulation (EU) 2024/1689, amended by (EU) 2026/1744)",
      "documentType": "Annex IV Technical Documentation (Draft)",
      "generatedAt": ts,
      "generator": {"name": "ai-act-gate", "version": __version__},
      "disclaimer": (
          "Automated engineering draft only — not legal advice or a formal "
          "conformity assessment. Complete placeholder sections with legal counsel."
      ),
      "sections": {
          "1_generalDescription": {
              "systemName": m.system_name if m else PLACEHOLDER,
              "providerRole": m.role if m else PLACEHOLDER,
              "owner": m.owner if m else PLACEHOLDER,
              "euMarket": m.eu_market if m else True,
              "declaredRiskTier": m.risk_tier if m else PLACEHOLDER,
              "annexIIICategories": list(m.annex_iii_categories) if m else [],
              "intendedPurposeAndLimitations": PLACEHOLDER,
              "detectedSdks": list(result.detected_sdks),
              "declaredModels": declared_models,
          },
          "2_designAndArchitecture": {
              "filesScanned": result.files_scanned,
              "aibom": aibom.to_dict() if aibom else None,
              "systemArchitectureSummary": PLACEHOLDER,
              "dataGovernanceAndTrainingProvenance": PLACEHOLDER,
          },
          "3_monitoringAndHumanOversight": {
              "article50": {
                  "userFacingChatbot": m.user_facing_chatbot if m else None,
                  "generatesSyntheticMedia": m.generates_synthetic_media if m else None,
                  "disclosureConfirmed": m.disclosure_confirmed if m else None,
              },
              "humanOversightMeasures": PLACEHOLDER,
              "postMarketMonitoringPlan": PLACEHOLDER,
          },
          "4_riskManagementAndValidation": {
              "scanSummary": counts,
              "highestSeverity": result.highest_severity,
              "presets": list(result.presets),
              "selectedFrameworks": list(result.frameworks),
              "controlsDisclaimer": CONTROLS_DISCLAIMER if result.frameworks else None,
              "controlCoverage": control_coverage,
              "waivers": result.waiver_summary_dict(),
              "openFindings": [
                  {
                      "ruleId": f.rule_id,
                      "article": f.article,
                      "severity": f.severity,
                      "category": f.category,
                      "location": f"{f.path}:{f.line}",
                      "deadline": f.deadline,
                      **({"controls": f.controls} if f.controls else {}),
                  }
                  for f in result.findings
              ],
              "evaluationSummary": eval_summary.to_dict() if eval_summary else None,
              "residualRiskSignOff": PLACEHOLDER,
          },
          "5_integrityAndTraceability": {
              "evidenceLedgerLatestHash": ledger_hash or PLACEHOLDER,
              "conformityAssessmentReference": PLACEHOLDER,
              "retentionPolicy": PLACEHOLDER,
          },
      },
  }


def render_annex_iv_markdown(doc: dict[str, Any]) -> str:
  """Render an Annex IV draft dict as readable Markdown."""
  s1 = doc["sections"]["1_generalDescription"]
  s2 = doc["sections"]["2_designAndArchitecture"]
  s3 = doc["sections"]["3_monitoringAndHumanOversight"]
  s4 = doc["sections"]["4_riskManagementAndValidation"]
  s5 = doc["sections"]["5_integrityAndTraceability"]

  lines = [
      f"# Annex IV Technical Documentation (Draft) — {s1['systemName']}",
      "",
      f"> **{doc['disclaimer']}**",
      "",
      f"- **Regulation:** {doc['regulation']}",
      f"- **Generated:** `{doc['generatedAt']}` by `ai-act-gate {doc['generator']['version']}`",
      "",
      "## 1. General Description",
      "",
      "| Field | Value |",
      "| :--- | :--- |",
      f"| System name | {s1['systemName']} |",
      f"| Owner | `{s1['owner']}` |",
      f"| Role | `{s1['providerRole']}` |",
      f"| EU market | `{s1['euMarket']}` |",
      f"| Declared risk tier | `{s1['declaredRiskTier']}` |",
      f"| Annex III categories | `{', '.join(s1['annexIIICategories']) or 'none declared'}` |",
      f"| Detected AI SDKs | `{', '.join(s1['detectedSdks']) or 'none'}` |",
      f"| Declared models | `{', '.join(s1['declaredModels']) or 'none declared'}` |",
      f"| Intended purpose & limitations | {s1['intendedPurposeAndLimitations']} |",
      "",
      "## 2. Design, Architecture & AI-BOM",
      "",
      f"- **Source files scanned:** `{s2['filesScanned']}`",
  ]
  if s2["aibom"]:
    bom = s2["aibom"]
    lines.append(
        f"- **Ingested AI-BOM:** `{bom['format']} {bom['specVersion']}` "
        f"(`{bom['componentCount']}` components, models: "
        f"`{', '.join(bom['modelComponents']) or 'none tagged'}`)"
    )
  else:
    lines.append(f"- **Ingested AI-BOM:** {PLACEHOLDER}")
  lines.extend([
      f"- **Architecture summary:** {s2['systemArchitectureSummary']}",
      f"- **Data governance & provenance:** {s2['dataGovernanceAndTrainingProvenance']}",
      "",
      "## 3. Article 50 Transparency & Human Oversight",
      "",
      "| Control | Status |",
      "| :--- | :--- |",
      f"| User-facing chatbot | `{s3['article50']['userFacingChatbot']}` |",
      f"| Generates synthetic media | `{s3['article50']['generatesSyntheticMedia']}` |",
      f"| Disclosure confirmed | `{s3['article50']['disclosureConfirmed']}` |",
      f"| Human oversight measures | {s3['humanOversightMeasures']} |",
      f"| Post-market monitoring plan | {s3['postMarketMonitoringPlan']} |",
      "",
      "## 4. Risk Management, Evaluations & Open Findings",
      "",
      f"- **Automated scan summary:** `{s4['scanSummary']['error']}` error · "
      f"`{s4['scanSummary']['warning']}` warning · `{s4['scanSummary']['note']}` note",
  ])
  if s4["evaluationSummary"]:
    ev = s4["evaluationSummary"]
    lines.append(
        f"- **Evaluation evidence ({ev['framework']}):** `{ev['passed']}/{ev['total']}` passed "
        f"(`{ev['passRate'] * 100:.1f}%`, failed: `{ev['failed']}`)"
    )
  else:
    lines.append(f"- **Evaluation evidence:** {PLACEHOLDER}")
  if s4.get("presets"):
    lines.append(f"- **Active presets:** `{', '.join(s4['presets'])}`")
  if s4.get("selectedFrameworks"):
    lines.append(
        f"- **Selected frameworks (indicative):** `{', '.join(s4['selectedFrameworks'])}`"
    )
    if s4.get("controlsDisclaimer"):
      lines.append(f"- **Mapping notice:** *{s4['controlsDisclaimer']}*")
  lines.append(f"- **Residual risk sign-off:** {s4['residualRiskSignOff']}")

  if s4["openFindings"]:
    if s4.get("selectedFrameworks"):
      lines.extend([
          "",
          "| Severity | Rule | Article | Controls *(indicative)* | Location | Deadline |",
          "| :--- | :--- | :--- | :--- | :--- | :--- |",
      ])
      for f in s4["openFindings"]:
        lines.append(
            f"| `{f['severity']}` | `{f['ruleId']}` | {f['article']} | "
            f"{format_controls_inline(f.get('controls') or {})} | `{f['location']}` | {f['deadline']} |"
        )
    else:
      lines.extend([
          "",
          "| Severity | Rule | Article | Location | Deadline |",
          "| :--- | :--- | :--- | :--- | :--- |",
      ])
      for f in s4["openFindings"]:
        lines.append(
            f"| `{f['severity']}` | `{f['ruleId']}` | {f['article']} | `{f['location']}` | {f['deadline']} |"
        )

  ctrl_cov = s4.get("controlCoverage") or {}
  if ctrl_cov:
    lines.extend([
        "",
        "### Cross-Framework Control References *(indicative)*",
        "",
        "| Framework | Control | Triggered Rules |",
        "| :--- | :--- | :--- |",
    ])
    for fw in sorted(ctrl_cov):
      for cid in sorted(ctrl_cov[fw]):
        rules_str = ", ".join(f"`{r}`" for r in ctrl_cov[fw][cid])
        lines.append(f"| `{fw}` | `{cid}` | {rules_str} |")

  waivers = s4.get("waivers") or {}
  suppressed_list = waivers.get("suppressed") or []
  if waivers.get("active") or waivers.get("expired") or suppressed_list:
    lines.extend([
        "",
        "### Time-Boxed Waivers & Suppressed Findings",
        "",
        f"- **Waiver counts (as of `{waivers.get('asOf') or 'n/a'}`):** "
        f"`{waivers.get('active', 0)}` active · `{waivers.get('suppressedCount', 0)}` suppressed · "
        f"`{waivers.get('expiringSoon', 0)}` expiring ≤30d · `{waivers.get('expired', 0)}` expired",
    ])
    if suppressed_list:
      lines.extend([
          "",
          "| Rule | Location | Approver | Expires | Reason |",
          "| :--- | :--- | :--- | :--- | :--- |",
      ])
      for item in suppressed_list:
        lines.append(
            f"| `{item['ruleId']}` | `{item['path']}:{item['line']}` | "
            f"`{item['approver']}` | `{item['expiresAt']}` | {item['reason']} |"
        )

  lines.extend([
      "",
      "## 5. Integrity & Traceability",
      "",
      f"- **Latest evidence ledger hash:** `{s5['evidenceLedgerLatestHash']}`",
      f"- **Conformity assessment ref:** {s5['conformityAssessmentReference']}",
      f"- **Evidence retention policy:** {s5['retentionPolicy']}",
      "",
  ])
  return "\n".join(lines)
