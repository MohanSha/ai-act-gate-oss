"""SARIF 2.1.0 serializer for GitHub Code Scanning / Security tab."""

from __future__ import annotations

from typing import Any

from . import __version__
from .frameworks import CONTROLS_DISCLAIMER, resolve_controls
from .rules import RULES
from .scanner import ScanResult


def to_sarif(result: ScanResult) -> dict[str, Any]:
  """Convert a ScanResult into a SARIF 2.1.0 document."""
  rules_meta: dict[str, dict[str, Any]] = {}
  for rule in RULES + result.custom_rules:
    props: dict[str, Any] = {
        "article": rule.article,
        "category": rule.category,
        "deadline": rule.deadline,
        "tags": ["eu-ai-act", rule.category],
    }
    if result.frameworks:
      ctrls = resolve_controls(rule.rule_id, result.frameworks, rule.controls)
      if ctrls:
        props["controls"] = ctrls
        props["controlsDisclaimer"] = CONTROLS_DISCLAIMER
    rules_meta[rule.rule_id] = {
        "id": rule.rule_id,
        "name": rule.rule_id,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {"text": rule.remediation},
        "defaultConfiguration": {"level": rule.severity},
        "properties": props,
    }

  # Include synthetic manifest check rule if emitted.
  if any(f.rule_id == "EUAI-A50-CFG" for f in result.findings):
    cfg_props: dict[str, Any] = {
        "article": "Article 50 (1)",
        "category": "article-50",
        "deadline": "2026-08-02",
        "tags": ["eu-ai-act", "article-50"],
    }
    if result.frameworks:
      ctrls = resolve_controls("EUAI-A50-CFG", result.frameworks)
      if ctrls:
        cfg_props["controls"] = ctrls
        cfg_props["controlsDisclaimer"] = CONTROLS_DISCLAIMER
    rules_meta["EUAI-A50-CFG"] = {
        "id": "EUAI-A50-CFG",
        "name": "EUAI-A50-CFG",
        "shortDescription": {"text": "Article 50 disclosure not confirmed in manifest"},
        "fullDescription": {
            "text": (
                "Manifest declares a user-facing EU chatbot without confirming "
                "Article 50 disclosure."
            )
        },
        "help": {
            "text": (
                "Document clear user-facing disclosure UX and set "
                "system.article50.disclosureConfirmed to true."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": cfg_props,
    }

  if any(f.rule_id == "EUAI-A50-UI" for f in result.findings):
    ui_props: dict[str, Any] = {
        "article": "Article 50 (1)",
        "category": "article-50",
        "deadline": "2026-08-02",
        "tags": ["eu-ai-act", "article-50", "ui"],
    }
    if result.frameworks:
      ctrls = resolve_controls("EUAI-A50-UI", result.frameworks)
      if ctrls:
        ui_props["controls"] = ctrls
        ui_props["controlsDisclaimer"] = CONTROLS_DISCLAIMER
    rules_meta["EUAI-A50-UI"] = {
        "id": "EUAI-A50-UI",
        "name": "EUAI-A50-UI",
        "shortDescription": {
            "text": "Article 50 UI check: AI/chatbot widget missing nearby disclosure"
        },
        "fullDescription": {
            "text": (
                "UI file references a chatbot or AI widget without nearby "
                "user-facing disclosure language."
            )
        },
        "help": {
            "text": (
                "Add clear, visible disclosure copy near the widget (e.g., "
                "'AI-generated', 'powered by AI', or 'automated assistant')."
            )
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": ui_props,
    }

  if any(f.rule_id == "EUAI-WAIVER-EXP" for f in result.findings):
    waiver_props: dict[str, Any] = {
        "article": "Governance / Article 9",
        "category": "governance",
        "deadline": "active",
        "tags": ["eu-ai-act", "governance", "waiver"],
    }
    if result.frameworks:
      ctrls = resolve_controls("EUAI-WAIVER-EXP", result.frameworks)
      if ctrls:
        waiver_props["controls"] = ctrls
        waiver_props["controlsDisclaimer"] = CONTROLS_DISCLAIMER
    rules_meta["EUAI-WAIVER-EXP"] = {
        "id": "EUAI-WAIVER-EXP",
        "name": "EUAI-WAIVER-EXP",
        "shortDescription": {"text": "Time-boxed manifest waiver expired or expiring soon"},
        "fullDescription": {
            "text": (
                "A documented waiver in ai-act.config.json has expired or is "
                "within 30 days of expiration."
            )
        },
        "help": {
            "text": (
                "Remediate the underlying finding, remove the stale waiver, or "
                "record a renewed time-boxed waiver with approver sign-off."
            )
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": waiver_props,
    }

  sarif_results: list[dict[str, Any]] = []
  for f in result.findings:
    res_props: dict[str, Any] = {
        "article": f.article,
        "deadline": f.deadline,
        "snippet": f.snippet,
    }
    if f.controls:
      res_props["controls"] = f.controls
      res_props["controlsDisclaimer"] = CONTROLS_DISCLAIMER
    sarif_results.append({
        "ruleId": f.rule_id,
        "level": f.severity,
        "message": {
            "text": f"[{f.article}] {f.title} — {f.remediation}"
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": f.path},
                "region": {"startLine": max(1, f.line)},
            }
        }],
        "properties": res_props,
    })

  run_obj: dict[str, Any] = {
      "tool": {
          "driver": {
              "name": "ai-act-gate",
              "version": __version__,
              "informationUri": "https://github.com/MohanSha/ai-act-gate-oss",
              "rules": [rules_meta[k] for k in sorted(rules_meta)],
          }
      },
      "results": sarif_results,
  }
  if result.frameworks:
    run_obj["properties"] = {
        "frameworks": list(result.frameworks),
        "controlsDisclaimer": CONTROLS_DISCLAIMER,
    }

  return {
      "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
      "version": "2.1.0",
      "runs": [run_obj],
  }
