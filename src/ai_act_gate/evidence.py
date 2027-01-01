"""Tamper-evident hash-chained evidence bundles and PR markdown reports."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
from typing import Any

from . import __version__
from .frameworks import CONTROLS_DISCLAIMER, format_controls_inline
from .ingest import AibomSummary, EvalSummary
from .scanner import ScanResult

GENESIS_HASH = "0" * 64


def _canonical_json(obj: Any) -> bytes:
  return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
  return hashlib.sha256(data).hexdigest()


def _git_sha(root: str) -> str:
  proc = subprocess.run(
      ["git", "rev-parse", "HEAD"],
      cwd=root,
      capture_output=True,
      text=True,
      check=False,
  )
  return proc.stdout.strip() if proc.returncode == 0 else "uncommitted"


def build_evidence_entry(
    result: ScanResult,
    prev_hash: str = GENESIS_HASH,
    signing_key: str | None = None,
    timestamp: str | None = None,
    aibom: AibomSummary | None = None,
    eval_summary: EvalSummary | None = None,
) -> dict[str, Any]:
  """Build a single hash-chained evidence ledger entry."""
  ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
  counts = result.counts()
  payload: dict[str, Any] = {
      "schemaVersion": "1.3",
      "tool": {"name": "ai-act-gate", "version": __version__},
      "timestamp": ts,
      "commit": _git_sha(result.root),
      "filesScanned": result.files_scanned,
      "detectedSdks": list(result.detected_sdks),
      "customRuleIds": [r.rule_id for r in result.custom_rules],
      "presets": list(result.presets),
      "frameworks": list(result.frameworks),
      "waivers": result.waiver_summary_dict(),
      "summary": {
          "error": counts["error"],
          "warning": counts["warning"],
          "note": counts["note"],
          "highestSeverity": result.highest_severity,
      },
      "manifest": (
          {
              "systemName": result.manifest.system_name,
              "owner": result.manifest.owner,
              "role": result.manifest.role,
              "euMarket": result.manifest.eu_market,
              "riskTier": result.manifest.risk_tier,
              "annexIIICategories": list(result.manifest.annex_iii_categories),
              "approvedCategories": list(result.manifest.approved_categories),
              "disclosureConfirmed": result.manifest.disclosure_confirmed,
              "modelCount": len(result.manifest.models),
          }
          if result.manifest
          else None
      ),
      "externalEvidence": {
          "aibom": aibom.to_dict() if aibom else None,
          "evaluation": eval_summary.to_dict() if eval_summary else None,
      },
      "findings": [
          {
              "ruleId": f.rule_id,
              "article": f.article,
              "severity": f.severity,
              "category": f.category,
              "path": f.path,
              "line": f.line,
              "deadline": f.deadline,
              **({"controls": f.controls} if f.controls else {}),
          }
          for f in result.findings
      ],
      "prevHash": prev_hash,
  }
  entry_hash = _sha256_hex(_canonical_json(payload))
  entry: dict[str, Any] = dict(payload)
  entry["entryHash"] = entry_hash
  if signing_key:
    entry["hmacSha256"] = hmac.new(
        signing_key.encode("utf-8"),
        entry_hash.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
  return entry


def append_ledger(
    ledger_path: Path,
    result: ScanResult,
    signing_key: str | None = None,
    aibom: AibomSummary | None = None,
    eval_summary: EvalSummary | None = None,
) -> dict[str, Any]:
  """Append a hash-chained evidence record to a JSONL ledger file."""
  prev_hash = GENESIS_HASH
  if ledger_path.exists():
    lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if lines:
      last = json.loads(lines[-1])
      prev_hash = str(last.get("entryHash", GENESIS_HASH))

  entry = build_evidence_entry(
      result,
      prev_hash=prev_hash,
      signing_key=signing_key,
      aibom=aibom,
      eval_summary=eval_summary,
  )
  ledger_path.parent.mkdir(parents=True, exist_ok=True)
  with ledger_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(entry, sort_keys=True) + "\n")
  return entry


def latest_ledger_hash(ledger_path: Path | None) -> str | None:
  if ledger_path is None or not ledger_path.exists():
    return None
  lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
  if not lines:
    return None
  return str(json.loads(lines[-1]).get("entryHash")) or None


def verify_ledger(
    ledger_path: Path,
    signing_key: str | None = None,
) -> tuple[bool, list[str]]:
  """Verify hash chain (and optional HMAC signatures) across a JSONL ledger."""
  if not ledger_path.exists():
    return False, [f"Ledger file not found: {ledger_path}"]

  errors: list[str] = []
  expected_prev = GENESIS_HASH
  lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
  if not lines:
    return False, ["Ledger is empty."]

  for idx, line in enumerate(lines, start=1):
    try:
      record = json.loads(line)
    except json.JSONDecodeError as exc:
      errors.append(f"Line {idx}: invalid JSON ({exc.msg})")
      continue

    recorded_prev = record.get("prevHash")
    recorded_hash = record.get("entryHash")
    recorded_sig = record.get("hmacSha256")
    if recorded_prev != expected_prev:
      errors.append(
          f"Line {idx}: prevHash mismatch (expected {expected_prev[:12]}..., "
          f"got {str(recorded_prev)[:12]}...)"
      )

    payload = {k: v for k, v in record.items() if k not in ("entryHash", "hmacSha256")}
    computed_hash = _sha256_hex(_canonical_json(payload))
    if recorded_hash != computed_hash:
      errors.append(f"Line {idx}: entryHash mismatch (record tampered).")

    if signing_key:
      expected_sig = hmac.new(
          signing_key.encode("utf-8"),
          str(recorded_hash).encode("utf-8"),
          hashlib.sha256,
      ).hexdigest()
      if not recorded_sig or not hmac.compare_digest(str(recorded_sig), expected_sig):
        errors.append(f"Line {idx}: HMAC-SHA256 signature invalid or missing.")

    expected_prev = str(recorded_hash)

  return len(errors) == 0, errors


def render_markdown_report(
    result: ScanResult,
    entry: dict[str, Any] | None = None,
    aibom: AibomSummary | None = None,
    eval_summary: EvalSummary | None = None,
) -> str:
  """Render a concise, scannable Markdown PR summary."""
  counts = result.counts()
  status = "PASS" if counts["error"] == 0 else "ACTION REQUIRED"
  lines = [
      f"## EU AI Act Evidence Gate — **{status}**",
      "",
      "| Metric | Value |",
      "| :--- | :--- |",
      f"| Files scanned | `{result.files_scanned}` |",
      f"| Detected AI SDKs | `{', '.join(result.detected_sdks) or 'none'}` |",
      f"| Findings | `{counts['error']}` error · `{counts['warning']}` warning · `{counts['note']}` note |",
  ]
  if result.manifest:
    lines.append(
        f"| Declared system | **{result.manifest.system_name}** (`{result.manifest.risk_tier}`, owner `{result.manifest.owner}`) |"
    )
  if result.custom_rules:
    lines.append(
        f"| Custom rules | `{len(result.custom_rules)}` loaded |"
    )
  if result.presets:
    lines.append(
        f"| Presets | `{', '.join(result.presets)}` |"
    )
  if result.frameworks:
    lines.append(
        f"| Frameworks | `{', '.join(result.frameworks)}` *(indicative mappings)* |"
    )
  if (
      result.waivers_active
      or result.waivers_expired
      or result.suppressed_findings
  ):
    lines.append(
        f"| Waivers | `{result.waivers_active}` active · `{len(result.suppressed_findings)}` suppressed · "
        f"`{result.waivers_expiring_soon}` expiring ≤30d · `{result.waivers_expired}` expired |"
    )
  if aibom:
    lines.append(
        f"| AI-BOM | `{aibom.format_name} {aibom.spec_version}` (`{aibom.component_count}` components, `{len(aibom.model_components)}` models) |"
    )
  if eval_summary:
    lines.append(
        f"| Eval evidence | `{eval_summary.framework}`: `{eval_summary.passed}/{eval_summary.total}` passed (`{eval_summary.pass_rate * 100:.1f}%`) |"
    )
  if entry:
    lines.append(f"| Evidence hash | `{entry['entryHash'][:16]}...` |")

  lines.append("")
  if not result.findings:
    lines.append("No EU AI Act risk-drift or Article 50 gaps detected.")
  else:
    if result.frameworks:
      lines.extend([
          "### Findings",
          "",
          "| Severity | Rule | Article | Controls *(indicative)* | Location | Deadline |",
          "| :--- | :--- | :--- | :--- | :--- | :--- |",
      ])
      for f in result.findings:
        lines.append(
            f"| `{f.severity}` | `{f.rule_id}` | {f.article} | "
            f"{format_controls_inline(f.controls)} | `{f.path}:{f.line}` | {f.deadline} |"
        )
    else:
      lines.extend([
          "### Findings",
          "",
          "| Severity | Rule | Article | Location | Deadline |",
          "| :--- | :--- | :--- | :--- | :--- |",
      ])
      for f in result.findings:
        lines.append(
            f"| `{f.severity}` | `{f.rule_id}` | {f.article} | `{f.path}:{f.line}` | {f.deadline} |"
        )
    lines.append("")
    if result.frameworks:
      lines.append(f"> *{CONTROLS_DISCLAIMER}*")
    lines.append(
        "> *Automated engineering evidence only — not legal advice. "
        "Review findings with counsel before formal conformity assessment.*"
    )

  if result.suppressed_findings:
    lines.extend([
        "",
        "### Suppressed Findings (Active Waivers)",
        "",
        "| Rule | Location | Approver | Expires | Reason |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ])
    for s in result.suppressed_findings:
      lines.append(
          f"| `{s.rule_id}` | `{s.path}:{s.line}` | `{s.waiver_approver}` | "
          f"`{s.waiver_expires_at}` | {s.waiver_reason} |"
      )
  return "\n".join(lines) + "\n"
