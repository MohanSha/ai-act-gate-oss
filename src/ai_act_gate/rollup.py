"""Multi-repo executive and DPO compliance readiness rollup dashboard."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import html
import json
from pathlib import Path
from typing import Any

from . import __version__
from .annex_iv import PLACEHOLDER
from .evidence import verify_ledger
from .frameworks import CONTROLS_DISCLAIMER, format_controls_inline, resolve_controls

DISCLAIMER = (
    "Automated engineering evidence summary only — not legal advice, a formal "
    "conformity assessment, or proof of regulatory compliance. Review all findings "
    "with qualified counsel."
)


@dataclass(frozen=True)
class RepoRollupRecord:
  repo_id: str
  system_name: str
  source_type: str  # "scan-json" | "annex-iv-json" | "ledger-jsonl"
  source_file: str
  owner: str
  risk_tier: str
  eu_market: bool | None
  manifest_present: bool
  disclosure_status: str  # "confirmed" | "unconfirmed" | "unknown"
  files_scanned: int
  detected_sdks: tuple[str, ...]
  error_count: int
  warning_count: int
  note_count: int
  highest_severity: str
  findings: tuple[dict[str, Any], ...]
  aibom_present: bool
  aibom_components: int
  aibom_models: tuple[str, ...]
  eval_present: bool
  eval_framework: str | None
  eval_pass_rate: float | None
  eval_passed: int
  eval_total: int
  ledger_present: bool
  ledger_verified: bool | None
  ledger_entries: int
  evidence_hash: str | None
  timestamp: str | None
  readiness_score: int
  status: str  # "action-required" | "review" | "ready"
  waivers_active: int = 0
  waivers_suppressed: int = 0
  waivers_expiring_soon: int = 0
  waivers_expired: int = 0
  frameworks: tuple[str, ...] = ()

  def to_dict(self) -> dict[str, Any]:
    return {
        "repoId": self.repo_id,
        "systemName": self.system_name,
        "sourceType": self.source_type,
        "sourceFile": self.source_file,
        "owner": self.owner,
        "riskTier": self.risk_tier,
        "euMarket": self.eu_market,
        "manifestPresent": self.manifest_present,
        "disclosureStatus": self.disclosure_status,
        "filesScanned": self.files_scanned,
        "detectedSdks": list(self.detected_sdks),
        "frameworks": list(self.frameworks),
        "counts": {
            "error": self.error_count,
            "warning": self.warning_count,
            "note": self.note_count,
        },
        "highestSeverity": self.highest_severity,
        "findings": list(self.findings),
        "waivers": {
            "active": self.waivers_active,
            "suppressedCount": self.waivers_suppressed,
            "expiringSoon": self.waivers_expiring_soon,
            "expired": self.waivers_expired,
        },
        "aibom": {
            "present": self.aibom_present,
            "componentCount": self.aibom_components,
            "modelComponents": list(self.aibom_models),
        },
        "evaluation": {
            "present": self.eval_present,
            "framework": self.eval_framework,
            "passRate": round(self.eval_pass_rate, 4) if self.eval_pass_rate is not None else None,
            "passed": self.eval_passed,
            "total": self.eval_total,
        },
        "ledger": {
            "present": self.ledger_present,
            "verified": self.ledger_verified,
            "entries": self.ledger_entries,
            "latestHash": self.evidence_hash,
        },
        "timestamp": self.timestamp,
        "readinessScore": self.readiness_score,
        "status": self.status,
    }


def _compute_readiness_score(
    *,
    error_count: int,
    warning_count: int,
    manifest_present: bool,
    disclosure_status: str,
    aibom_present: bool,
    eval_present: bool,
    ledger_present: bool,
    ledger_verified: bool | None,
    findings: list[dict[str, Any]],
) -> tuple[int, str]:
  score = 0
  if error_count == 0:
    score += 30
  if warning_count == 0:
    score += 10
  if manifest_present:
    score += 15
  has_ui_gap = any(str(f.get("ruleId") or f.get("rule_id") or "") in ("EUAI-A50-UI", "EUAI-A50-CFG") for f in findings)
  if disclosure_status == "confirmed" or (disclosure_status == "unknown" and not has_ui_gap):
    score += 15
  if aibom_present:
    score += 10
  if eval_present:
    score += 10
  if ledger_present and (ledger_verified is None or ledger_verified):
    score += 10

  ledger_broken = ledger_present and ledger_verified is False
  if error_count > 0 or ledger_broken:
    status = "action-required"
  elif warning_count > 0 or disclosure_status == "unconfirmed":
    status = "review"
  else:
    status = "ready"
  return score, status


def _clean_placeholder(val: Any, fallback: str) -> str:
  text = str(val).strip() if val is not None else ""
  if not text or text == PLACEHOLDER:
    return fallback
  return text


def _normalize_finding(
    item: dict[str, Any],
    frameworks: tuple[str, ...] = (),
) -> dict[str, Any]:
  location = item.get("location")
  if not location:
    path = item.get("path", "")
    line = item.get("line", "")
    location = f"{path}:{line}" if path and line else str(path or "unknown")
  rule_id = str(item.get("ruleId") or item.get("rule_id") or "UNKNOWN")
  raw_controls = item.get("controls") if isinstance(item.get("controls"), dict) else {}
  if frameworks:
    controls = resolve_controls(
        rule_id,
        frameworks,
        {str(k).lower(): v for k, v in raw_controls.items() if isinstance(v, list)} or None,
    )
  else:
    controls = {
        str(k).lower(): [str(cid) for cid in v]
        for k, v in raw_controls.items()
        if isinstance(v, list) and v
    }
  out: dict[str, Any] = {
      "ruleId": rule_id,
      "article": str(item.get("article") or "Unspecified"),
      "severity": str(item.get("severity") or "note"),
      "category": str(item.get("category") or "custom"),
      "location": str(location),
      "deadline": str(item.get("deadline") or "active"),
  }
  if controls:
    out["controls"] = controls
  return out


def _extract_waiver_counts(raw_waivers: Any) -> tuple[int, int, int, int]:
  if not isinstance(raw_waivers, dict):
    return (0, 0, 0, 0)
  return (
      int(raw_waivers.get("active", 0)),
      int(raw_waivers.get("suppressedCount", len(raw_waivers.get("suppressed") or []))),
      int(raw_waivers.get("expiringSoon", 0)),
      int(raw_waivers.get("expired", 0)),
  )


def _highest_sev(error_count: int, warning_count: int, note_count: int) -> str:
  if error_count > 0:
    return "error"
  if warning_count > 0:
    return "warning"
  if note_count > 0:
    return "note"
  return "none"


def _disclosure_from_manifest(
    manifest: dict[str, Any] | None,
    findings: list[dict[str, Any]],
) -> str:
  has_cfg_or_ui_gap = any(
      f["ruleId"] in ("EUAI-A50-CFG", "EUAI-A50-UI") for f in findings
  )
  if manifest is None:
    return "unconfirmed" if has_cfg_or_ui_gap else "unknown"
  disc = manifest.get("disclosureConfirmed")
  if disc is True and not has_cfg_or_ui_gap:
    return "confirmed"
  if disc is False and (manifest.get("userFacingChatbot") or has_cfg_or_ui_gap):
    return "unconfirmed"
  if has_cfg_or_ui_gap:
    return "unconfirmed"
  if disc is True:
    return "confirmed"
  return "unknown"


def _parse_scan_json(
    raw: dict[str, Any],
    path: Path,
    frameworks: tuple[str, ...] = (),
) -> RepoRollupRecord:
  findings = [
      _normalize_finding(f, frameworks=frameworks)
      for f in (raw.get("findings") or [])
      if isinstance(f, dict)
  ]
  counts = raw.get("counts") if isinstance(raw.get("counts"), dict) else {}
  err_c = int(counts.get("error", sum(1 for f in findings if f["severity"] == "error")))
  warn_c = int(counts.get("warning", sum(1 for f in findings if f["severity"] == "warning")))
  note_c = int(counts.get("note", sum(1 for f in findings if f["severity"] == "note")))
  manifest = raw.get("manifest") if isinstance(raw.get("manifest"), dict) else None
  repo_id = str(raw.get("repository") or path.stem)
  system_name = str(manifest.get("systemName") if manifest else repo_id)
  owner = str(manifest.get("owner") if manifest else "unassigned")
  risk_tier = str(manifest.get("riskTier") if manifest else "undeclared")
  eu_market = bool(manifest.get("euMarket")) if manifest and "euMarket" in manifest else None
  disclosure = _disclosure_from_manifest(manifest, findings)
  aibom = raw.get("aibom") if isinstance(raw.get("aibom"), dict) else None
  ev = raw.get("evalSummary") if isinstance(raw.get("evalSummary"), dict) else None
  ev_hash = raw.get("evidenceHash")
  ledger_present = bool(ev_hash)
  w_act, w_sup, w_exp_soon, w_exp = _extract_waiver_counts(raw.get("waivers"))
  rec_frameworks = tuple(
      dict.fromkeys(
          list(frameworks)
          + [str(fw).lower() for fw in (raw.get("frameworks") or [])]
      )
  )
  score, status = _compute_readiness_score(
      error_count=err_c,
      warning_count=warn_c,
      manifest_present=manifest is not None,
      disclosure_status=disclosure,
      aibom_present=aibom is not None,
      eval_present=ev is not None,
      ledger_present=ledger_present,
      ledger_verified=None,
      findings=findings,
  )
  return RepoRollupRecord(
      repo_id=repo_id,
      system_name=system_name,
      source_type="scan-json",
      source_file=path.name,
      owner=owner,
      risk_tier=risk_tier,
      eu_market=eu_market,
      manifest_present=manifest is not None,
      disclosure_status=disclosure,
      files_scanned=int(raw.get("filesScanned", 0)),
      detected_sdks=tuple(sorted(set(str(s) for s in (raw.get("detectedSdks") or [])))),
      error_count=err_c,
      warning_count=warn_c,
      note_count=note_c,
      highest_severity=str(raw.get("highestSeverity") or _highest_sev(err_c, warn_c, note_c)),
      findings=tuple(findings),
      aibom_present=aibom is not None,
      aibom_components=int(aibom.get("componentCount", 0)) if aibom else 0,
      aibom_models=tuple(str(m) for m in (aibom.get("modelComponents") or [])) if aibom else (),
      eval_present=ev is not None,
      eval_framework=str(ev.get("framework")) if ev and ev.get("framework") else None,
      eval_pass_rate=float(ev["passRate"]) if ev and ev.get("passRate") is not None else None,
      eval_passed=int(ev.get("passed", 0)) if ev else 0,
      eval_total=int(ev.get("total", 0)) if ev else 0,
      ledger_present=ledger_present,
      ledger_verified=None,
      ledger_entries=1 if ledger_present else 0,
      evidence_hash=str(ev_hash) if ev_hash else None,
      timestamp=str(raw.get("timestamp")) if raw.get("timestamp") else None,
      readiness_score=score,
      status=status,
      waivers_active=w_act,
      waivers_suppressed=w_sup,
      waivers_expiring_soon=w_exp_soon,
      waivers_expired=w_exp,
      frameworks=rec_frameworks,
  )


def _parse_annex_iv_json(
    raw: dict[str, Any],
    path: Path,
    frameworks: tuple[str, ...] = (),
) -> RepoRollupRecord:
  sections = raw.get("sections") if isinstance(raw.get("sections"), dict) else {}
  s1 = sections.get("1_generalDescription") or {}
  s2 = sections.get("2_designAndArchitecture") or {}
  s3 = sections.get("3_monitoringAndHumanOversight") or {}
  s4 = sections.get("4_riskManagementAndValidation") or {}
  s5 = sections.get("5_integrityAndTraceability") or {}

  findings = [
      _normalize_finding(f, frameworks=frameworks)
      for f in (s4.get("openFindings") or [])
      if isinstance(f, dict)
  ]
  summary = s4.get("scanSummary") if isinstance(s4.get("scanSummary"), dict) else {}
  err_c = int(summary.get("error", sum(1 for f in findings if f["severity"] == "error")))
  warn_c = int(summary.get("warning", sum(1 for f in findings if f["severity"] == "warning")))
  note_c = int(summary.get("note", sum(1 for f in findings if f["severity"] == "note")))

  raw_name = s1.get("systemName")
  manifest_present = bool(raw_name and raw_name != PLACEHOLDER)
  system_name = _clean_placeholder(raw_name, path.stem)
  owner = _clean_placeholder(s1.get("owner"), "unassigned")
  risk_tier = _clean_placeholder(s1.get("declaredRiskTier"), "undeclared")
  eu_market = bool(s1.get("euMarket")) if "euMarket" in s1 else None

  art50 = s3.get("article50") if isinstance(s3.get("article50"), dict) else {}
  disclosure = _disclosure_from_manifest(art50 if art50 else None, findings)

  aibom = s2.get("aibom") if isinstance(s2.get("aibom"), dict) else None
  ev = s4.get("evaluationSummary") if isinstance(s4.get("evaluationSummary"), dict) else None
  raw_hash = s5.get("evidenceLedgerLatestHash")
  ev_hash = str(raw_hash) if raw_hash and raw_hash != PLACEHOLDER else None
  ledger_present = ev_hash is not None
  w_act, w_sup, w_exp_soon, w_exp = _extract_waiver_counts(s4.get("waivers"))
  rec_frameworks = tuple(
      dict.fromkeys(
          list(frameworks)
          + [str(fw).lower() for fw in (s4.get("selectedFrameworks") or [])]
      )
  )

  score, status = _compute_readiness_score(
      error_count=err_c,
      warning_count=warn_c,
      manifest_present=manifest_present,
      disclosure_status=disclosure,
      aibom_present=aibom is not None,
      eval_present=ev is not None,
      ledger_present=ledger_present,
      ledger_verified=None,
      findings=findings,
  )
  return RepoRollupRecord(
      repo_id=system_name,
      system_name=system_name,
      source_type="annex-iv-json",
      source_file=path.name,
      owner=owner,
      risk_tier=risk_tier,
      eu_market=eu_market,
      manifest_present=manifest_present,
      disclosure_status=disclosure,
      files_scanned=int(s2.get("filesScanned", 0)),
      detected_sdks=tuple(sorted(set(str(s) for s in (s1.get("detectedSdks") or [])))),
      error_count=err_c,
      warning_count=warn_c,
      note_count=note_c,
      highest_severity=str(s4.get("highestSeverity") or _highest_sev(err_c, warn_c, note_c)),
      findings=tuple(findings),
      aibom_present=aibom is not None,
      aibom_components=int(aibom.get("componentCount", 0)) if aibom else 0,
      aibom_models=tuple(str(m) for m in (aibom.get("modelComponents") or [])) if aibom else (),
      eval_present=ev is not None,
      eval_framework=str(ev.get("framework")) if ev and ev.get("framework") else None,
      eval_pass_rate=float(ev["passRate"]) if ev and ev.get("passRate") is not None else None,
      eval_passed=int(ev.get("passed", 0)) if ev else 0,
      eval_total=int(ev.get("total", 0)) if ev else 0,
      ledger_present=ledger_present,
      ledger_verified=None,
      ledger_entries=1 if ledger_present else 0,
      evidence_hash=ev_hash,
      timestamp=str(raw.get("generatedAt")) if raw.get("generatedAt") else None,
      readiness_score=score,
      status=status,
      waivers_active=w_act,
      waivers_suppressed=w_sup,
      waivers_expiring_soon=w_exp_soon,
      waivers_expired=w_exp,
      frameworks=rec_frameworks,
  )


def _parse_ledger_jsonl(
    path: Path,
    signing_key: str | None = None,
    frameworks: tuple[str, ...] = (),
) -> RepoRollupRecord:
  lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
  if not lines:
    raise ValueError(f"Ledger file is empty: {path}")
  latest = json.loads(lines[-1])
  if not isinstance(latest, dict) or "entryHash" not in latest:
    raise ValueError(f"Not a valid ai-act-gate evidence ledger: {path}")

  verified, _ = verify_ledger(path, signing_key=signing_key)
  findings = [
      _normalize_finding(f, frameworks=frameworks)
      for f in (latest.get("findings") or [])
      if isinstance(f, dict)
  ]
  summary = latest.get("summary") if isinstance(latest.get("summary"), dict) else {}
  err_c = int(summary.get("error", sum(1 for f in findings if f["severity"] == "error")))
  warn_c = int(summary.get("warning", sum(1 for f in findings if f["severity"] == "warning")))
  note_c = int(summary.get("note", sum(1 for f in findings if f["severity"] == "note")))
  manifest = latest.get("manifest") if isinstance(latest.get("manifest"), dict) else None
  system_name = str(manifest.get("systemName") if manifest else path.stem)
  owner = str(manifest.get("owner") if manifest else "unassigned")
  risk_tier = str(manifest.get("riskTier") if manifest else "undeclared")
  eu_market = bool(manifest.get("euMarket")) if manifest and "euMarket" in manifest else None
  disclosure = _disclosure_from_manifest(manifest, findings)
  ext_ev = latest.get("externalEvidence") if isinstance(latest.get("externalEvidence"), dict) else {}
  aibom = ext_ev.get("aibom") if isinstance(ext_ev.get("aibom"), dict) else None
  ev = ext_ev.get("evaluation") if isinstance(ext_ev.get("evaluation"), dict) else None
  w_act, w_sup, w_exp_soon, w_exp = _extract_waiver_counts(latest.get("waivers"))
  rec_frameworks = tuple(
      dict.fromkeys(
          list(frameworks)
          + [str(fw).lower() for fw in (latest.get("frameworks") or [])]
      )
  )

  score, status = _compute_readiness_score(
      error_count=err_c,
      warning_count=warn_c,
      manifest_present=manifest is not None,
      disclosure_status=disclosure,
      aibom_present=aibom is not None,
      eval_present=ev is not None,
      ledger_present=True,
      ledger_verified=verified,
      findings=findings,
  )
  return RepoRollupRecord(
      repo_id=system_name,
      system_name=system_name,
      source_type="ledger-jsonl",
      source_file=path.name,
      owner=owner,
      risk_tier=risk_tier,
      eu_market=eu_market,
      manifest_present=manifest is not None,
      disclosure_status=disclosure,
      files_scanned=int(latest.get("filesScanned", 0)),
      detected_sdks=tuple(sorted(set(str(s) for s in (latest.get("detectedSdks") or [])))),
      error_count=err_c,
      warning_count=warn_c,
      note_count=note_c,
      highest_severity=str(summary.get("highestSeverity") or _highest_sev(err_c, warn_c, note_c)),
      findings=tuple(findings),
      aibom_present=aibom is not None,
      aibom_components=int(aibom.get("componentCount", 0)) if aibom else 0,
      aibom_models=tuple(str(m) for m in (aibom.get("modelComponents") or [])) if aibom else (),
      eval_present=ev is not None,
      eval_framework=str(ev.get("framework")) if ev and ev.get("framework") else None,
      eval_pass_rate=float(ev["passRate"]) if ev and ev.get("passRate") is not None else None,
      eval_passed=int(ev.get("passed", 0)) if ev else 0,
      eval_total=int(ev.get("total", 0)) if ev else 0,
      ledger_present=True,
      ledger_verified=verified,
      ledger_entries=len(lines),
      evidence_hash=str(latest.get("entryHash")),
      timestamp=str(latest.get("timestamp")) if latest.get("timestamp") else None,
      readiness_score=score,
      status=status,
      waivers_active=w_act,
      waivers_suppressed=w_sup,
      waivers_expiring_soon=w_exp_soon,
      waivers_expired=w_exp,
      frameworks=rec_frameworks,
  )


def load_rollup_record(
    path: Path,
    signing_key: str | None = None,
    frameworks: tuple[str, ...] = (),
) -> RepoRollupRecord:
  """Auto-detect and parse a scan JSON, Annex IV JSON, or evidence JSONL ledger."""
  if not path.is_file():
    raise ValueError(f"Rollup input file not found: {path}")

  if path.suffix.lower() == ".jsonl":
    return _parse_ledger_jsonl(path, signing_key=signing_key, frameworks=frameworks)

  text = path.read_text(encoding="utf-8").strip()
  if not text:
    raise ValueError(f"Rollup input file is empty: {path}")

  try:
    raw = json.loads(text)
  except json.JSONDecodeError:
    # Fallback for JSONL ledgers without a .jsonl suffix.
    return _parse_ledger_jsonl(path, signing_key=signing_key, frameworks=frameworks)

  if not isinstance(raw, dict):
    raise ValueError(f"Rollup input must be a JSON object or JSONL ledger: {path}")

  if "entryHash" in raw and "prevHash" in raw:
    return _parse_ledger_jsonl(path, signing_key=signing_key, frameworks=frameworks)
  if isinstance(raw.get("sections"), dict) and "4_riskManagementAndValidation" in raw["sections"]:
    return _parse_annex_iv_json(raw, path, frameworks=frameworks)
  if "filesScanned" in raw or "findings" in raw:
    return _parse_scan_json(raw, path, frameworks=frameworks)

  raise ValueError(f"Unrecognized ai-act-gate input schema in {path}")


def _expand_inputs(paths: list[Path]) -> list[tuple[Path, bool]]:
  """Return (file_path, explicit) pairs, expanding directories to *.json/*.jsonl."""
  out: list[tuple[Path, bool]] = []
  for p in paths:
    if p.is_dir():
      for child in sorted(list(p.glob("*.json")) + list(p.glob("*.jsonl"))):
        if child.is_file():
          out.append((child, False))
    else:
      out.append((p, True))
  return out


def _repo_key_map(repos: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
  id_counts = Counter(str(r.get("repoId") or r.get("systemName") or "") for r in repos)
  mapped: dict[str, dict[str, Any]] = {}
  for r in repos:
    rid = str(r.get("repoId") or r.get("systemName") or "unknown")
    if id_counts[rid] > 1:
      key = f"{rid}::{r.get('sourceType', '')}::{r.get('sourceFile', '')}"
    else:
      key = rid
    mapped[key] = r
  return mapped


def compute_rollup_diff(
    current_doc: dict[str, Any],
    baseline_doc: dict[str, Any],
) -> dict[str, Any]:
  """Compare current portfolio rollup against a prior baseline rollup snapshot."""
  if (
      not isinstance(baseline_doc, dict)
      or not isinstance(baseline_doc.get("repositories"), list)
      or not isinstance(baseline_doc.get("summary"), dict)
  ):
    raise ValueError("Baseline rollup JSON must contain 'summary' object and 'repositories' list.")

  cs = current_doc["summary"]
  bs = baseline_doc["summary"]
  cf = cs.get("findingCounts") or {}
  bf = bs.get("findingCounts") or {}
  csc = cs.get("statusCounts") or {}
  bsc = bs.get("statusCounts") or {}

  curr_map = _repo_key_map(current_doc["repositories"])
  base_map = _repo_key_map(baseline_doc["repositories"])

  curr_sdks = {str(s) for r in current_doc["repositories"] for s in (r.get("detectedSdks") or [])}
  base_sdks = {str(s) for r in baseline_doc["repositories"] for s in (r.get("detectedSdks") or [])}

  curr_models = {
      str(m)
      for r in current_doc["repositories"]
      for m in ((r.get("aibom") or {}).get("modelComponents") or [])
  }
  base_models = {
      str(m)
      for r in baseline_doc["repositories"]
      for m in ((r.get("aibom") or {}).get("modelComponents") or [])
  }

  repo_changes: list[dict[str, Any]] = []
  ledger_regressions: list[str] = []
  regressed_count = 0
  improved_count = 0
  added_count = 0
  removed_count = 0

  for key in sorted(set(curr_map) | set(base_map)):
    c_rep = curr_map.get(key)
    b_rep = base_map.get(key)
    if c_rep is not None and b_rep is None:
      added_count += 1
      c_cnt = c_rep.get("counts") or {}
      c_led = c_rep.get("ledger") or {}
      led_reg = c_led.get("verified") is False
      if led_reg:
        ledger_regressions.append(str(c_rep.get("systemName") or key))
      repo_changes.append({
          "key": key,
          "systemName": str(c_rep.get("systemName") or key),
          "changeType": "added",
          "baselineStatus": None,
          "currentStatus": c_rep.get("status"),
          "baselineScore": None,
          "currentScore": int(c_rep.get("readinessScore", 0)),
          "scoreDelta": None,
          "errorDelta": int(c_cnt.get("error", 0)),
          "warningDelta": int(c_cnt.get("warning", 0)),
          "noteDelta": int(c_cnt.get("note", 0)),
          "addedSdks": sorted(set(str(s) for s in (c_rep.get("detectedSdks") or []))),
          "removedSdks": [],
          "addedModels": sorted(set(str(m) for m in ((c_rep.get("aibom") or {}).get("modelComponents") or []))),
          "removedModels": [],
          "ledgerRegression": led_reg,
      })
      continue
    if b_rep is not None and c_rep is None:
      removed_count += 1
      b_cnt = b_rep.get("counts") or {}
      repo_changes.append({
          "key": key,
          "systemName": str(b_rep.get("systemName") or key),
          "changeType": "removed",
          "baselineStatus": b_rep.get("status"),
          "currentStatus": None,
          "baselineScore": int(b_rep.get("readinessScore", 0)),
          "currentScore": None,
          "scoreDelta": None,
          "errorDelta": -int(b_cnt.get("error", 0)),
          "warningDelta": -int(b_cnt.get("warning", 0)),
          "noteDelta": -int(b_cnt.get("note", 0)),
          "addedSdks": [],
          "removedSdks": sorted(set(str(s) for s in (b_rep.get("detectedSdks") or []))),
          "addedModels": [],
          "removedModels": sorted(set(str(m) for m in ((b_rep.get("aibom") or {}).get("modelComponents") or []))),
          "ledgerRegression": False,
      })
      continue

    assert c_rep is not None and b_rep is not None
    c_cnt = c_rep.get("counts") or {}
    b_cnt = b_rep.get("counts") or {}
    c_score = int(c_rep.get("readinessScore", 0))
    b_score = int(b_rep.get("readinessScore", 0))
    score_delta = c_score - b_score
    err_delta = int(c_cnt.get("error", 0)) - int(b_cnt.get("error", 0))
    warn_delta = int(c_cnt.get("warning", 0)) - int(b_cnt.get("warning", 0))
    note_delta = int(c_cnt.get("note", 0)) - int(b_cnt.get("note", 0))

    c_r_sdks = {str(s) for s in (c_rep.get("detectedSdks") or [])}
    b_r_sdks = {str(s) for s in (b_rep.get("detectedSdks") or [])}
    c_r_models = {str(m) for m in ((c_rep.get("aibom") or {}).get("modelComponents") or [])}
    b_r_models = {str(m) for m in ((b_rep.get("aibom") or {}).get("modelComponents") or [])}

    c_led = c_rep.get("ledger") or {}
    b_led = b_rep.get("ledger") or {}
    led_reg = (
        (b_led.get("verified") is True and c_led.get("verified") is False)
        or (bool(b_led.get("present")) and not bool(c_led.get("present")))
        or (b_led.get("verified") is not False and c_led.get("verified") is False)
    )
    if led_reg:
      ledger_regressions.append(str(c_rep.get("systemName") or key))

    if led_reg or err_delta > 0 or score_delta < 0 or warn_delta > 0:
      ctype = "regressed"
      regressed_count += 1
    elif score_delta > 0 or err_delta < 0 or warn_delta < 0:
      ctype = "improved"
      improved_count += 1
    else:
      ctype = "unchanged"

    repo_changes.append({
        "key": key,
        "systemName": str(c_rep.get("systemName") or key),
        "changeType": ctype,
        "baselineStatus": b_rep.get("status"),
        "currentStatus": c_rep.get("status"),
        "baselineScore": b_score,
        "currentScore": c_score,
        "scoreDelta": score_delta,
        "errorDelta": err_delta,
        "warningDelta": warn_delta,
        "noteDelta": note_delta,
        "addedSdks": sorted(c_r_sdks - b_r_sdks),
        "removedSdks": sorted(b_r_sdks - c_r_sdks),
        "addedModels": sorted(c_r_models - b_r_models),
        "removedModels": sorted(b_r_models - c_r_models),
        "ledgerRegression": led_reg,
    })

  change_rank = {"regressed": 0, "added": 1, "removed": 2, "improved": 3, "unchanged": 4}
  repo_changes.sort(key=lambda r: (change_rank.get(r["changeType"], 5), r["systemName"].lower()))

  c_total_f = int(cf.get("error", 0)) + int(cf.get("warning", 0)) + int(cf.get("note", 0))
  b_total_f = int(bf.get("error", 0)) + int(bf.get("warning", 0)) + int(bf.get("note", 0))

  return {
      "baselineGeneratedAt": baseline_doc.get("generatedAt"),
      "repoCountDelta": int(cs.get("repoCount", 0)) - int(bs.get("repoCount", 0)),
      "readinessScoreDelta": int(cs.get("portfolioReadinessScore", 0)) - int(bs.get("portfolioReadinessScore", 0)),
      "findingDeltas": {
          "error": int(cf.get("error", 0)) - int(bf.get("error", 0)),
          "warning": int(cf.get("warning", 0)) - int(bf.get("warning", 0)),
          "note": int(cf.get("note", 0)) - int(bf.get("note", 0)),
          "total": c_total_f - b_total_f,
      },
      "statusCountsDelta": {
          "actionRequired": int(csc.get("actionRequired", 0)) - int(bsc.get("actionRequired", 0)),
          "review": int(csc.get("review", 0)) - int(bsc.get("review", 0)),
          "ready": int(csc.get("ready", 0)) - int(bsc.get("ready", 0)),
      },
      "brokenLedgerDelta": int(cs.get("ledgersBroken", 0)) - int(bs.get("ledgersBroken", 0)),
      "ledgerRegressions": sorted(set(ledger_regressions)),
      "sdkChanges": {
          "added": sorted(curr_sdks - base_sdks),
          "removed": sorted(base_sdks - curr_sdks),
      },
      "modelChanges": {
          "added": sorted(curr_models - base_models),
          "removed": sorted(base_models - curr_models),
      },
      "changeCounts": {
          "regressed": regressed_count,
          "improved": improved_count,
          "added": added_count,
          "removed": removed_count,
      },
      "repoChanges": repo_changes,
  }


def build_rollup_dict(
    input_paths: list[Path],
    *,
    title: str = "EU AI Act Portfolio Readiness Dashboard",
    org: str = "",
    signing_key: str | None = None,
    timestamp: str | None = None,
    frameworks: tuple[str, ...] = (),
    baseline_path: Path | None = None,
) -> dict[str, Any]:
  """Aggregate multiple repo evidence artifacts into one portfolio rollup dictionary."""
  records: list[RepoRollupRecord] = []
  for path, explicit in _expand_inputs(input_paths):
    try:
      records.append(load_rollup_record(path, signing_key=signing_key, frameworks=frameworks))
    except ValueError:
      if explicit:
        raise

  if not records:
    raise ValueError("No valid scan JSON, Annex IV JSON, or JSONL ledger inputs found.")

  status_rank = {"action-required": 0, "review": 1, "ready": 2}
  records.sort(key=lambda r: (status_rank.get(r.status, 3), r.readiness_score, r.system_name.lower()))

  ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
  total = len(records)
  total_errors = sum(r.error_count for r in records)
  total_warnings = sum(r.warning_count for r in records)
  total_notes = sum(r.note_count for r in records)
  avg_score = round(sum(r.readiness_score for r in records) / total)

  eval_rates = [r.eval_pass_rate for r in records if r.eval_pass_rate is not None]
  avg_eval = round(sum(eval_rates) / len(eval_rates), 4) if eval_rates else None

  sdk_counts: Counter[str] = Counter()
  rule_counts: Counter[tuple[str, str, str]] = Counter()
  control_counts: Counter[tuple[str, str]] = Counter()
  all_frameworks: set[str] = set(frameworks)
  for r in records:
    all_frameworks.update(r.frameworks)
    for sdk in r.detected_sdks:
      sdk_counts[sdk] += 1
    for f in r.findings:
      rule_counts[(f["ruleId"], f["article"], f["severity"])] += 1
      for fw, cids in (f.get("controls") or {}).items():
        all_frameworks.add(fw)
        for cid in cids:
          control_counts[(fw, cid)] += 1

  ledgers_with_file = [r for r in records if r.ledger_verified is not None]
  ledgers_verified = sum(1 for r in ledgers_with_file if r.ledger_verified is True)
  ledgers_broken = sum(1 for r in ledgers_with_file if r.ledger_verified is False)

  highest = _highest_sev(total_errors, total_warnings, total_notes)
  if ledgers_broken > 0:
    highest = "error"

  doc: dict[str, Any] = {
      "schemaVersion": "1.1",
      "title": title,
      "organization": org,
      "generatedAt": ts,
      "generator": {"name": "ai-act-gate", "version": __version__},
      "disclaimer": DISCLAIMER,
      "frameworks": sorted(all_frameworks),
      "controlsDisclaimer": CONTROLS_DISCLAIMER if all_frameworks else None,
      "rubric": {
          "zeroErrors": 30,
          "zeroWarnings": 10,
          "manifestDeclared": 15,
          "article50Disclosure": 15,
          "aibomAttached": 10,
          "evalAttached": 10,
          "verifiedLedger": 10,
      },
      "summary": {
          "repoCount": total,
          "portfolioReadinessScore": avg_score,
          "highestSeverity": highest,
          "statusCounts": {
              "actionRequired": sum(1 for r in records if r.status == "action-required"),
              "review": sum(1 for r in records if r.status == "review"),
              "ready": sum(1 for r in records if r.status == "ready"),
          },
          "findingCounts": {
              "error": total_errors,
              "warning": total_warnings,
              "note": total_notes,
          },
          "disclosureConfirmed": sum(1 for r in records if r.disclosure_status == "confirmed"),
          "disclosureUnconfirmed": sum(1 for r in records if r.disclosure_status == "unconfirmed"),
          "aibomCoverage": sum(1 for r in records if r.aibom_present),
          "evalCoverage": sum(1 for r in records if r.eval_present),
          "averageEvalPassRate": avg_eval,
          "ledgersPresent": sum(1 for r in records if r.ledger_present),
          "ledgersVerified": ledgers_verified,
          "ledgersBroken": ledgers_broken,
          "ledgersCheckable": len(ledgers_with_file),
          "waiversActive": sum(r.waivers_active for r in records),
          "waiversSuppressed": sum(r.waivers_suppressed for r in records),
          "waiversExpiringSoon": sum(r.waivers_expiring_soon for r in records),
          "waiversExpired": sum(r.waivers_expired for r in records),
      },
      "sdkInventory": [
          {"sdk": sdk, "repos": count}
          for sdk, count in sorted(sdk_counts.items(), key=lambda kv: (-kv[1], kv[0]))
      ],
      "ruleHotspots": [
          {"ruleId": rid, "article": art, "severity": sev, "count": cnt}
          for (rid, art, sev), cnt in sorted(rule_counts.items(), key=lambda kv: (-kv[1], kv[0][0]))[:10]
      ],
      "controlHotspots": [
          {"framework": fw, "controlId": cid, "count": cnt}
          for (fw, cid), cnt in sorted(control_counts.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))[:15]
      ],
      "repositories": [r.to_dict() for r in records],
  }

  if baseline_path is not None:
    if not baseline_path.is_file():
      raise ValueError(f"Baseline rollup file not found: {baseline_path}")
    baseline_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
    doc["trend"] = compute_rollup_diff(doc, baseline_doc)

  return doc


def _fmt_delta(val: int | None) -> str:
  if val is None:
    return "n/a"
  return f"+{val}" if val > 0 else str(val)


def render_rollup_markdown(doc: dict[str, Any]) -> str:
  """Render a multi-repo readiness rollup as concise Markdown."""
  s = doc["summary"]
  sc = s["statusCounts"]
  fc = s["findingCounts"]
  org_line = f" · Organization: **{doc['organization']}**" if doc.get("organization") else ""
  avg_eval_str = f"{s['averageEvalPassRate'] * 100:.1f}%" if s["averageEvalPassRate"] is not None else "n/a"
  ledger_str = (
      f"{s['ledgersVerified']}/{s['ledgersCheckable']} verified"
      if s["ledgersCheckable"]
      else f"{s['ledgersPresent']}/{s['repoCount']} linked"
  )

  lines = [
      f"# {doc['title']}",
      "",
      f"> **{doc['disclaimer']}**",
      "",
      f"- **Generated:** `{doc['generatedAt']}` by `ai-act-gate {doc['generator']['version']}`{org_line}",
      f"- **Portfolio Evidence Readiness Index:** `{s['portfolioReadinessScore']}/100` (engineering signals only)",
  ]
  if doc.get("frameworks"):
    lines.append(
        f"- **Frameworks (indicative):** `{', '.join(doc['frameworks'])}`"
    )

  lines.extend([
      "",
      "## Executive Summary",
      "",
      "| Metric | Value |",
      "| :--- | :--- |",
      f"| Repositories / systems | `{s['repoCount']}` (`{sc['actionRequired']}` action required · `{sc['review']}` review · `{sc['ready']}` ready) |",
      f"| Open findings | `{fc['error']}` error · `{fc['warning']}` warning · `{fc['note']}` note |",
      f"| Article 50 disclosure | `{s['disclosureConfirmed']}` confirmed · `{s['disclosureUnconfirmed']}` unconfirmed |",
      f"| Waivers | `{s.get('waiversActive', 0)}` active · `{s.get('waiversSuppressed', 0)}` suppressed · `{s.get('waiversExpiringSoon', 0)}` expiring ≤30d · `{s.get('waiversExpired', 0)}` expired |",
      f"| AI-BOM coverage | `{s['aibomCoverage']}/{s['repoCount']}` |",
      f"| Eval coverage | `{s['evalCoverage']}/{s['repoCount']}` (avg pass rate: `{avg_eval_str}`) |",
      f"| Evidence ledgers | `{ledger_str}` (`{s['ledgersBroken']}` broken) |",
  ])

  trend = doc.get("trend")
  if isinstance(trend, dict):
    fd = trend["findingDeltas"]
    cc = trend["changeCounts"]
    lines.extend([
        "",
        f"## Trend vs. Baseline (`{trend.get('baselineGeneratedAt') or 'unspecified'}`)",
        "",
        "| Metric | Delta |",
        "| :--- | :--- |",
        f"| Readiness score | `{_fmt_delta(trend['readinessScoreDelta'])}` |",
        f"| Findings (E / W / N) | `{_fmt_delta(fd['error'])}` / `{_fmt_delta(fd['warning'])}` / `{_fmt_delta(fd['note'])}` |",
        f"| Systems | `{_fmt_delta(trend['repoCountDelta'])}` (`{cc['regressed']}` regressed · `{cc['improved']}` improved · `{cc['added']}` added · `{cc['removed']}` removed) |",
        f"| Broken ledgers | `{_fmt_delta(trend['brokenLedgerDelta'])}` |",
        f"| SDKs added / removed | `{', '.join(trend['sdkChanges']['added']) or 'none'}` / `{', '.join(trend['sdkChanges']['removed']) or 'none'}` |",
        f"| Models added / removed | `{', '.join(trend['modelChanges']['added']) or 'none'}` / `{', '.join(trend['modelChanges']['removed']) or 'none'}` |",
    ])
    if trend["ledgerRegressions"]:
      lines.append("")
      lines.append(
          f"> **Ledger regressions detected:** {', '.join(f'`{x}`' for x in trend['ledgerRegressions'])}"
      )
    lines.extend([
        "",
        "| System | Change | Score | E / W / N Δ | Ledger Reg. |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ])
    for rc in trend["repoChanges"]:
      lines.append(
          f"| **{rc['systemName']}** | `{rc['changeType']}` | `{_fmt_delta(rc['scoreDelta'])}` | "
          f"`{_fmt_delta(rc['errorDelta'])}/{_fmt_delta(rc['warningDelta'])}/{_fmt_delta(rc['noteDelta'])}` | "
          f"`{'YES' if rc['ledgerRegression'] else 'no'}` |"
      )

  lines.extend([
      "",
      "## System Readiness",
      "",
      "| System | Owner | Risk Tier | Status | Score | E / W / N | Art. 50 | AI-BOM | Evals | Ledger |",
      "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
  ])

  for r in doc["repositories"]:
    c = r["counts"]
    eval_cell = f"{r['evaluation']['passRate'] * 100:.0f}%" if r["evaluation"]["passRate"] is not None else "missing"
    bom_cell = f"{r['aibom']['componentCount']} comp" if r["aibom"]["present"] else "missing"
    led = r["ledger"]
    if led["verified"] is True:
      led_cell = f"verified ({led['entries']})"
    elif led["verified"] is False:
      led_cell = "TAMPERED"
    elif led["present"]:
      led_cell = "linked"
    else:
      led_cell = "missing"
    lines.append(
        f"| **{r['systemName']}** | `{r['owner']}` | `{r['riskTier']}` | `{r['status']}` | "
        f"`{r['readinessScore']}` | `{c['error']}/{c['warning']}/{c['note']}` | "
        f"`{r['disclosureStatus']}` | `{bom_cell}` | `{eval_cell}` | `{led_cell}` |"
    )

  if doc["ruleHotspots"]:
    lines.extend([
        "",
        "## Rule Hotspots",
        "",
        "| Rule | Article | Severity | Occurrences |",
        "| :--- | :--- | :--- | :--- |",
    ])
    for h in doc["ruleHotspots"]:
      lines.append(
          f"| `{h['ruleId']}` | {h['article']} | `{h['severity']}` | `{h['count']}` |"
      )

  if doc.get("controlHotspots"):
    lines.extend([
        "",
        "## Cross-Framework Control Signals *(indicative)*",
        "",
        f"> *{doc.get('controlsDisclaimer') or CONTROLS_DISCLAIMER}*",
        "",
        "| Framework | Control | Occurrences |",
        "| :--- | :--- | :--- |",
    ])
    for ch in doc["controlHotspots"]:
      lines.append(f"| `{ch['framework']}` | `{ch['controlId']}` | `{ch['count']}` |")

  if doc["sdkInventory"]:
    lines.extend([
        "",
        "## AI SDK Inventory",
        "",
        "| SDK | Systems |",
        "| :--- | :--- |",
    ])
    for item in doc["sdkInventory"]:
      lines.append(f"| `{item['sdk']}` | `{item['repos']}` |")

  lines.extend([
      "",
      "---",
      "",
      "*Scoring rubric (100 pts max): 30 zero errors · 10 zero warnings · 15 manifest declared · "
      "15 Article 50 disclosure · 10 AI-BOM attached · 10 eval report attached · 10 verified/linked ledger.*",
      "",
  ])
  return "\n".join(lines)


def _esc(val: Any) -> str:
  return html.escape(str(val), quote=True)


def render_rollup_html(doc: dict[str, Any]) -> str:
  """Render a standalone HTML executive/DPO dashboard with zero external assets."""
  s = doc["summary"]
  sc = s["statusCounts"]
  fc = s["findingCounts"]
  total = max(1, s["repoCount"])
  avg_eval_str = f"{s['averageEvalPassRate'] * 100:.1f}%" if s["averageEvalPassRate"] is not None else "n/a"
  org_badge = (
      f'<span class="badge org">{_esc(doc["organization"])}</span>'
      if doc.get("organization")
      else ""
  )

  def status_pill(status: str) -> str:
    label = {
        "action-required": "ACTION REQUIRED",
        "review": "REVIEW",
        "ready": "READY",
    }.get(status, status.upper())
    return f'<span class="pill pill-{_esc(status)}">{_esc(label)}</span>'

  def ledger_badge(led: dict[str, Any]) -> str:
    if led["verified"] is True:
      h = _esc(str(led["latestHash"] or "")[:10])
      return f'<span class="pill pill-ready">VERIFIED</span> <code class="mini">{h}… ({int(led["entries"])})</code>'
    if led["verified"] is False:
      return '<span class="pill pill-action-required">INVALID CHAIN</span>'
    if led["present"]:
      h = _esc(str(led["latestHash"] or "")[:10])
      return f'<span class="pill pill-review">LINKED</span> <code class="mini">{h}…</code>'
    return '<span class="muted">missing</span>'

  max_sdk = max((item["repos"] for item in doc["sdkInventory"]), default=1)
  sdk_bars = "\n".join(
      f'<div class="bar-row"><span class="bar-label"><code>{_esc(item["sdk"])}</code></span>'
      f'<div class="bar-track"><div class="bar-fill accent" style="width:{max(8, round(item["repos"] * 100 / max_sdk))}%"></div></div>'
      f'<span class="bar-val">{int(item["repos"])}</span></div>'
      for item in doc["sdkInventory"]
  ) or '<p class="muted">No AI SDKs reported across ingested artifacts.</p>'

  max_rule = max((item["count"] for item in doc["ruleHotspots"]), default=1)
  rule_bars = "\n".join(
      f'<div class="bar-row"><span class="bar-label"><code>{_esc(item["ruleId"])}</code> <span class="muted small">{_esc(item["article"])}</span></span>'
      f'<div class="bar-track"><div class="bar-fill sev-{_esc(item["severity"])}" style="width:{max(8, round(item["count"] * 100 / max_rule))}%"></div></div>'
      f'<span class="bar-val">{int(item["count"])}</span></div>'
      for item in doc["ruleHotspots"]
  ) or '<p class="muted">No open rule findings reported.</p>'

  repo_rows: list[str] = []
  for r in doc["repositories"]:
    c = r["counts"]
    eval_html = (
        f'{_esc(r["evaluation"]["framework"] or "eval")} · <strong>{r["evaluation"]["passRate"] * 100:.1f}%</strong>'
        if r["evaluation"]["passRate"] is not None
        else '<span class="muted">missing</span>'
    )
    bom_html = (
        f'{int(r["aibom"]["componentCount"])} comp'
        + (f' <span class="muted small">({len(r["aibom"]["modelComponents"])} models)</span>' if r["aibom"]["modelComponents"] else "")
        if r["aibom"]["present"]
        else '<span class="muted">missing</span>'
    )
    sdks_html = ", ".join(f"<code>{_esc(sdk)}</code>" for sdk in r["detectedSdks"]) or '<span class="muted">none</span>'
    if r["findings"]:
      finding_items = "".join(
          f'<tr><td><span class="pill pill-sev-{_esc(f["severity"])}">{_esc(f["severity"])}</span></td>'
          f'<td><code>{_esc(f["ruleId"])}</code></td><td>{_esc(f["article"])}</td>'
          f'<td>{_esc(format_controls_inline(f.get("controls") or {}))}</td>'
          f'<td><code>{_esc(f["location"])}</code></td><td>{_esc(f["deadline"])}</td></tr>'
          for f in r["findings"]
      )
      detail_inner = (
          '<table class="sub-table"><thead><tr><th>Severity</th><th>Rule</th>'
          '<th>Article</th><th>Controls (indicative)</th><th>Location</th><th>Deadline</th></tr></thead>'
          f'<tbody>{finding_items}</tbody></table>'
      )
    else:
      detail_inner = '<p class="muted small">No open findings recorded in this artifact.</p>'

    w_info = r.get("waivers") or {}
    waiver_note = (
        f'<span><strong>Waivers:</strong> {int(w_info.get("active", 0))} active · '
        f'{int(w_info.get("suppressedCount", 0))} suppressed · '
        f'{int(w_info.get("expired", 0))} expired</span>'
    )
    models_list = ", ".join(f"<code>{_esc(m)}</code>" for m in r["aibom"]["modelComponents"]) or "none"
    ts_html = _esc(r["timestamp"] or "unspecified")
    score = int(r["readinessScore"])
    score_cls = "good" if score >= 80 else ("mid" if score >= 55 else "bad")

    repo_rows.append(
        f'<tr>'
        f'<td><strong>{_esc(r["systemName"])}</strong><div class="muted small"><code>{_esc(r["sourceFile"])}</code> · {_esc(r["sourceType"])}</div></td>'
        f'<td><code>{_esc(r["owner"])}</code></td>'
        f'<td><code>{_esc(r["riskTier"])}</code></td>'
        f'<td>{status_pill(r["status"])}</td>'
        f'<td><div class="score-wrap"><span class="score {score_cls}">{score}</span><div class="mini-track"><div class="mini-fill {score_cls}" style="width:{score}%"></div></div></div></td>'
        f'<td class="nowrap"><span class="c-err">{int(c["error"])}</span> / <span class="c-warn">{int(c["warning"])}</span> / <span class="c-note">{int(c["note"])}</span></td>'
        f'<td><span class="disc-{_esc(r["disclosureStatus"])}">{_esc(r["disclosureStatus"])}</span></td>'
        f'<td>{bom_html}</td>'
        f'<td>{eval_html}</td>'
        f'<td>{ledger_badge(r["ledger"])}</td>'
        f'</tr>'
        f'<tr class="detail-row"><td colspan="10">'
        f'<details><summary>Inspect details ({len(r["findings"])} findings · SDKs: {len(r["detectedSdks"])} · timestamp: {ts_html})</summary>'
        f'<div class="detail-box">'
        f'<div class="meta-strip"><span><strong>Detected SDKs:</strong> {sdks_html}</span>'
        f'<span><strong>AI-BOM models:</strong> {models_list}</span>'
        f'<span><strong>Files scanned:</strong> {int(r["filesScanned"])}</span>'
        f'{waiver_note}</div>'
        f'{detail_inner}'
        f'</div></details></td></tr>'
    )

  control_section_html = ""
  if doc.get("controlHotspots"):
    max_ctrl = max((item["count"] for item in doc["controlHotspots"]), default=1)
    ctrl_bars = "\n".join(
        f'<div class="bar-row"><span class="bar-label"><code>{_esc(item["framework"])}</code> · <code>{_esc(item["controlId"])}</code></span>'
        f'<div class="bar-track"><div class="bar-fill accent" style="width:{max(8, round(item["count"] * 100 / max_ctrl))}%"></div></div>'
        f'<span class="bar-val">{int(item["count"])}</span></div>'
        for item in doc["controlHotspots"]
    )
    control_section_html = (
        '<div class="card" style="margin-bottom:20px">'
        '<h2>Cross-Framework Control Signals <span class="muted small">(indicative)</span></h2>'
        f'<p class="muted small" style="margin-top:-6px">{_esc(doc.get("controlsDisclaimer") or CONTROLS_DISCLAIMER)}</p>'
        f'{ctrl_bars}'
        '</div>'
    )

  trend_section_html = ""
  trend = doc.get("trend")
  if isinstance(trend, dict):
    fd = trend["findingDeltas"]
    cc = trend["changeCounts"]
    sdk_add = ", ".join(f"<code>+{_esc(x)}</code>" for x in trend["sdkChanges"]["added"]) or '<span class="muted">none</span>'
    sdk_rem = ", ".join(f"<code>-{_esc(x)}</code>" for x in trend["sdkChanges"]["removed"]) or '<span class="muted">none</span>'
    mod_add = ", ".join(f"<code>+{_esc(x)}</code>" for x in trend["modelChanges"]["added"]) or '<span class="muted">none</span>'
    mod_rem = ", ".join(f"<code>-{_esc(x)}</code>" for x in trend["modelChanges"]["removed"]) or '<span class="muted">none</span>'
    led_reg_html = ""
    if trend["ledgerRegressions"]:
      reg_names = ", ".join(f"<code>{_esc(x)}</code>" for x in trend["ledgerRegressions"])
      led_reg_html = f'<div class="disclaimer" style="margin:10px 0"><strong>Ledger regressions detected:</strong> {reg_names}</div>'

    t_rows = "".join(
        f'<tr><td><strong>{_esc(rc["systemName"])}</strong></td>'
        f'<td><span class="pill pill-trend-{_esc(rc["changeType"])}">{_esc(rc["changeType"].upper())}</span></td>'
        f'<td class="nowrap">{_esc(_fmt_delta(rc["scoreDelta"]))}</td>'
        f'<td class="nowrap">{_esc(_fmt_delta(rc["errorDelta"]))} / {_esc(_fmt_delta(rc["warningDelta"]))} / {_esc(_fmt_delta(rc["noteDelta"]))}</td>'
        f'<td>{", ".join(f"<code>+{_esc(s)}</code>" for s in rc["addedSdks"]) or "<span class=muted>—</span>"} / '
        f'{", ".join(f"<code>-{_esc(s)}</code>" for s in rc["removedSdks"]) or "<span class=muted>—</span>"}</td>'
        f'<td>{", ".join(f"<code>+{_esc(m)}</code>" for m in rc["addedModels"]) or "<span class=muted>—</span>"} / '
        f'{", ".join(f"<code>-{_esc(m)}</code>" for m in rc["removedModels"]) or "<span class=muted>—</span>"}</td>'
        f'<td>{"<span class=c-err>YES</span>" if rc["ledgerRegression"] else "<span class=muted>no</span>"}</td></tr>'
        for rc in trend["repoChanges"]
    )
    trend_section_html = (
        '<div class="card" style="margin-bottom:20px">'
        f'<h2>Trend vs. Baseline <span class="muted small">({_esc(trend.get("baselineGeneratedAt") or "unspecified")})</span></h2>'
        '<div class="meta-strip">'
        f'<span><strong>Score Δ:</strong> <code>{_esc(_fmt_delta(trend["readinessScoreDelta"]))}</code></span>'
        f'<span><strong>Findings Δ (E/W/N):</strong> <code>{_esc(_fmt_delta(fd["error"]))} / {_esc(_fmt_delta(fd["warning"]))} / {_esc(_fmt_delta(fd["note"]))}</code></span>'
        f'<span><strong>Changes:</strong> {int(cc["regressed"])} regressed · {int(cc["improved"])} improved · {int(cc["added"])} added · {int(cc["removed"])} removed</span>'
        f'<span><strong>Broken ledgers Δ:</strong> <code>{_esc(_fmt_delta(trend["brokenLedgerDelta"]))}</code></span>'
        '</div>'
        '<div class="meta-strip">'
        f'<span><strong>SDKs (+ / -):</strong> {sdk_add} / {sdk_rem}</span>'
        f'<span><strong>Models (+ / -):</strong> {mod_add} / {mod_rem}</span>'
        '</div>'
        f'{led_reg_html}'
        '<div class="table-wrap"><table><thead><tr>'
        '<th>System</th><th>Change</th><th>Score Δ</th><th>E / W / N Δ</th><th>SDKs (+/-)</th><th>Models (+/-)</th><th>Ledger Reg.</th>'
        f'</tr></thead><tbody>{t_rows}</tbody></table></div>'
        '</div>'
    )

  ledger_kpi = (
      f'{int(s["ledgersVerified"])}/{int(s["ledgersCheckable"])}'
      if s["ledgersCheckable"]
      else f'{int(s["ledgersPresent"])}/{int(s["repoCount"])}'
  )
  ledger_sub = (
      f'{int(s["ledgersBroken"])} tampered · {int(s["ledgersPresent"])} linked'
      if s["ledgersCheckable"]
      else 'linked hashes (pass .jsonl to verify)'
  )

  return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_esc(doc["title"])}</title>
  <style>
    :root {{
      --bg: #0b1020;
      --surface: #121a30;
      --surface-2: #182340;
      --border: #263457;
      --text: #e8eefc;
      --muted: #9eb0d4;
      --accent: #5ea1ff;
      --ok: #34d399;
      --warn: #fbbf24;
      --err: #f87171;
      --note: #93c5fd;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
      background: radial-gradient(circle at top right, #162447 0%, var(--bg) 52%);
      color: var(--text);
      line-height: 1.5;
    }}
    .wrap {{ max-width: 1240px; margin: 0 auto; padding: 28px 24px 48px; }}
    header {{
      display: flex; justify-content: space-between; align-items: flex-start; gap: 16px;
      flex-wrap: wrap; border-bottom: 1px solid var(--border); padding-bottom: 18px;
    }}
    h1 {{ margin: 6px 0 4px; font-size: clamp(1.5rem, 2.8vw, 2.1rem); letter-spacing: -0.02em; }}
    h2 {{ margin: 0 0 12px; font-size: 1.08rem; letter-spacing: -0.01em; }}
    .eyebrow {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
    .badge {{
      display: inline-block; font-size: 0.72rem; font-weight: 700; padding: 3px 9px;
      border-radius: 999px; background: rgba(94,161,255,0.14); color: var(--accent);
      border: 1px solid rgba(94,161,255,0.35);
    }}
    .badge.org {{ background: rgba(52,211,153,0.14); color: var(--ok); border-color: rgba(52,211,153,0.35); }}
    .meta {{ color: var(--muted); font-size: 0.85rem; }}
    .disclaimer {{
      margin: 16px 0 22px; padding: 12px 14px; border-radius: 10px;
      background: rgba(251,191,36,0.08); border: 1px solid rgba(251,191,36,0.35);
      color: #fde68a; font-size: 0.85rem;
    }}
    .kpis {{
      display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px; margin-bottom: 20px;
    }}
    .card {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 12px; padding: 16px;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.04em; font-weight: 600; }}
    .kpi-val {{ font-size: 1.65rem; font-weight: 700; margin: 6px 0 2px; letter-spacing: -0.02em; }}
    .kpi-sub {{ color: var(--muted); font-size: 0.78rem; }}
    .panels {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 20px; }}
    .bar-row {{ display: grid; grid-template-columns: minmax(140px, 1.2fr) 2fr 36px; gap: 10px; align-items: center; margin: 9px 0; font-size: 0.84rem; }}
    .bar-label {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .bar-track {{ height: 9px; background: rgba(255,255,255,0.08); border-radius: 999px; overflow: hidden; }}
    .bar-fill {{ height: 100%; border-radius: 999px; }}
    .bar-fill.accent {{ background: var(--accent); }}
    .bar-fill.sev-error {{ background: var(--err); }}
    .bar-fill.sev-warning {{ background: var(--warn); }}
    .bar-fill.sev-note {{ background: var(--note); }}
    .bar-val {{ text-align: right; color: var(--muted); font-variant-numeric: tabular-nums; }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.84rem; }}
    th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid rgba(38,52,87,0.7); vertical-align: top; }}
    th {{ color: var(--muted); font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.04em; font-weight: 600; }}
    .detail-row td {{ padding: 0 8px 8px; border-bottom: 1px solid var(--border); background: rgba(11,16,32,0.35); }}
    details summary {{ cursor: pointer; color: var(--accent); font-size: 0.78rem; padding: 6px 0; }}
    .detail-box {{ padding: 10px 12px 12px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 6px; }}
    .meta-strip {{ display: flex; flex-wrap: wrap; gap: 16px; font-size: 0.78rem; margin-bottom: 10px; }}
    .sub-table th, .sub-table td {{ padding: 6px 6px; font-size: 0.78rem; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.88em; background: rgba(255,255,255,0.06); padding: 1px 5px; border-radius: 4px; }}
    code.mini {{ font-size: 0.74rem; }}
    .muted {{ color: var(--muted); }}
    .small {{ font-size: 0.75rem; }}
    .nowrap {{ white-space: nowrap; font-variant-numeric: tabular-nums; }}
    .pill {{ display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 0.7rem; font-weight: 700; letter-spacing: 0.02em; }}
    .pill-action-required, .pill-sev-error {{ background: rgba(248,113,113,0.16); color: var(--err); }}
    .pill-review, .pill-sev-warning {{ background: rgba(251,191,36,0.16); color: var(--warn); }}
    .pill-ready {{ background: rgba(52,211,153,0.16); color: var(--ok); }}
    .pill-sev-note, .pill-trend-added {{ background: rgba(147,197,253,0.16); color: var(--note); }}
    .pill-trend-regressed {{ background: rgba(248,113,113,0.16); color: var(--err); }}
    .pill-trend-improved {{ background: rgba(52,211,153,0.16); color: var(--ok); }}
    .pill-trend-removed, .pill-trend-unchanged {{ background: rgba(158,176,212,0.16); color: var(--muted); }}
    .c-err {{ color: var(--err); font-weight: 700; }}
    .c-warn {{ color: var(--warn); font-weight: 700; }}
    .c-note {{ color: var(--note); font-weight: 700; }}
    .disc-confirmed {{ color: var(--ok); font-weight: 600; }}
    .disc-unconfirmed {{ color: var(--warn); font-weight: 600; }}
    .disc-unknown {{ color: var(--muted); }}
    .score-wrap {{ display: flex; align-items: center; gap: 8px; }}
    .score {{ font-weight: 700; width: 26px; font-variant-numeric: tabular-nums; }}
    .score.good {{ color: var(--ok); }} .score.mid {{ color: var(--warn); }} .score.bad {{ color: var(--err); }}
    .mini-track {{ width: 54px; height: 6px; background: rgba(255,255,255,0.1); border-radius: 999px; overflow: hidden; }}
    .mini-fill {{ height: 100%; }}
    .mini-fill.good {{ background: var(--ok); }} .mini-fill.mid {{ background: var(--warn); }} .mini-fill.bad {{ background: var(--err); }}
    footer {{
      margin-top: 22px; padding-top: 14px; border-top: 1px solid var(--border);
      color: var(--muted); font-size: 0.79rem; display: flex; justify-content: space-between;
      flex-wrap: wrap; gap: 10px;
    }}
    @media (max-width: 1020px) {{ .kpis {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }} .panels {{ grid-template-columns: 1fr; }} }}
    @media (max-width: 600px) {{ .kpis {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
    @media print {{
      body {{ background: #ffffff; color: #0f172a; }}
      .card, .detail-box {{ background: #ffffff; border-color: #cbd5e1; }}
      .disclaimer {{ background: #fef9c3; color: #713f12; border-color: #eab308; }}
      code {{ background: #f1f5f9; }}
      .detail-row td {{ background: #f8fafc; }}
      .muted, .meta, .kpi-label, .kpi-sub, th, footer {{ color: #475569; }}
      .bar-track, .mini-track {{ background: #e2e8f0; }}
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="eyebrow">
          <span class="badge">ai-act-gate · v{_esc(doc["generator"]["version"])}</span>
          <span class="badge">Portfolio Rollup</span>
          {org_badge}
        </div>
        <h1>{_esc(doc["title"])}</h1>
        <div class="meta">Regulation (EU) 2024/1689 &amp; (EU) 2026/1744 · Zero external CDNs · Standalone HTML export</div>
      </div>
      <div class="meta" style="text-align:right">
        <div>Generated: <code>{_esc(doc["generatedAt"])}</code></div>
        <div>{int(sc["ready"])} ready · {int(sc["review"])} review · {int(sc["actionRequired"])} action required</div>
      </div>
    </header>

    <div class="disclaimer"><strong>Notice:</strong> {_esc(doc["disclaimer"])}</div>

    <div class="kpis">
      <div class="card">
        <div class="kpi-label">Evidence Readiness</div>
        <div class="kpi-val">{int(s["portfolioReadinessScore"])}<span class="muted small">/100</span></div>
        <div class="kpi-sub">avg across {int(s["repoCount"])} systems</div>
      </div>
      <div class="card">
        <div class="kpi-label">Action Required</div>
        <div class="kpi-val" style="color:var({'--err' if sc['actionRequired'] else '--ok'})">{int(sc["actionRequired"])}</div>
        <div class="kpi-sub">{int(sc["review"])} review · {int(sc["ready"])} ready</div>
      </div>
      <div class="card">
        <div class="kpi-label">Open Findings</div>
        <div class="kpi-val">{int(fc["error"] + fc["warning"] + fc["note"])}</div>
        <div class="kpi-sub">{int(fc["error"])}E · {int(fc["warning"])}W · {int(fc["note"])}N</div>
      </div>
      <div class="card">
        <div class="kpi-label">Art. 50 Disclosure</div>
        <div class="kpi-val">{int(s["disclosureConfirmed"])}<span class="muted small">/{int(s["repoCount"])}</span></div>
        <div class="kpi-sub">{int(s["disclosureUnconfirmed"])} unconfirmed</div>
      </div>
      <div class="card">
        <div class="kpi-label">AI-BOM &amp; Evals</div>
        <div class="kpi-val">{round(s["aibomCoverage"] * 100 / total)}%<span class="muted small"> BOM</span></div>
        <div class="kpi-sub">{int(s["evalCoverage"])}/{int(s["repoCount"])} evals · avg {_esc(avg_eval_str)}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Evidence Ledgers</div>
        <div class="kpi-val" style="color:var({'--err' if s['ledgersBroken'] else '--ok'})">{_esc(ledger_kpi)}</div>
        <div class="kpi-sub">{_esc(ledger_sub)}</div>
      </div>
    </div>

    <div class="panels">
      <div class="card">
        <h2>Rule &amp; Article Hotspots</h2>
        {rule_bars}
      </div>
      <div class="card">
        <h2>Detected AI SDK Inventory</h2>
        {sdk_bars}
      </div>
    </div>

    {trend_section_html}
    {control_section_html}

    <div class="card">
      <h2>Repository &amp; System Readiness</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>System / Source</th>
              <th>Owner</th>
              <th>Risk Tier</th>
              <th>Status</th>
              <th>Score</th>
              <th>E / W / N</th>
              <th>Art. 50</th>
              <th>AI-BOM</th>
              <th>Evals</th>
              <th>Ledger</th>
            </tr>
          </thead>
          <tbody>
            {''.join(repo_rows)}
          </tbody>
        </table>
      </div>
    </div>

    <footer>
      <span>Scoring rubric (100 pts): 30 zero errors · 10 zero warnings · 15 manifest · 15 Art. 50 disclosure · 10 AI-BOM · 10 evals · 10 verified/linked ledger.</span>
      <span>Generated offline by <code>ai-act-gate {_esc(doc["generator"]["version"])}</code></span>
    </footer>
  </div>
</body>
</html>
"""
