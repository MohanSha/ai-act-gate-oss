"""Command-line interface for ai-act-gate."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

from . import __version__
from .annex_iv import build_annex_iv_dict, render_annex_iv_markdown
from .badge import DEFAULT_LABEL, compute_badge_status, render_badge_svg
from .evidence import (
    append_ledger,
    latest_ledger_hash,
    render_markdown_report,
    verify_ledger,
)
from .frameworks import CONTROLS_DISCLAIMER, parse_frameworks
from .github_comment import upsert_pr_comment
from .ingest import load_cyclonedx_aibom, load_eval_report
from .manifest import DEFAULT_MANIFEST_NAME, default_manifest_dict, load_manifest, parse_iso_date
from .rollup import build_rollup_dict, render_rollup_html, render_rollup_markdown
from .rules import PRESET_NAMES, load_custom_rules, load_preset_rules, parse_presets
from .sarif import to_sarif
from .scanner import scan_repository

SEVERITY_ORDER = {"none": 0, "note": 1, "warning": 2, "error": 3}


def _should_fail(highest: str, fail_on: str) -> bool:
  if fail_on == "never":
    return False
  return SEVERITY_ORDER.get(highest, 0) >= SEVERITY_ORDER.get(fail_on, 3)


def _cmd_init(args: argparse.Namespace) -> int:
  target = Path(args.output)
  if target.exists() and not args.force:
    print(f"Refusing to overwrite existing file: {target} (use --force)", file=sys.stderr)
    return 2
  target.write_text(
      json.dumps(default_manifest_dict(args.name), indent=2) + "\n",
      encoding="utf-8",
  )
  print(f"Created {target}")
  return 0


def _load_optional_evidence(args: argparse.Namespace):
  aibom = load_cyclonedx_aibom(Path(args.aibom)) if getattr(args, "aibom", None) else None
  ev = load_eval_report(Path(args.eval_report)) if getattr(args, "eval_report", None) else None
  return aibom, ev


def _load_optional_rules(args: argparse.Namespace):
  seen_ids: set[str] = set()
  preset_names = parse_presets(getattr(args, "preset", None))
  loaded = list(load_preset_rules(preset_names, seen_ids=seen_ids)) if preset_names else []
  rules_file = getattr(args, "rules_file", None)
  if rules_file:
    loaded.extend(load_custom_rules(Path(rules_file), seen_ids=seen_ids))
  return preset_names, tuple(loaded)


def _parse_optional_as_of(args: argparse.Namespace):
  raw = getattr(args, "as_of", None)
  if not raw:
    return None
  return parse_iso_date(raw, context="--as-of")


def _cmd_scan(args: argparse.Namespace) -> int:
  root = Path(args.path)
  manifest_path = Path(args.config) if args.config else root / DEFAULT_MANIFEST_NAME
  manifest = load_manifest(manifest_path if manifest_path.exists() else None)
  excludes = tuple(p.strip() for p in (args.exclude or "").split(",") if p.strip())
  aibom, eval_summary = _load_optional_evidence(args)
  preset_names, custom_rules = _load_optional_rules(args)
  frameworks = parse_frameworks(getattr(args, "framework", None))
  as_of = _parse_optional_as_of(args)
  exclude_files = (Path(args.rules_file).resolve(),) if args.rules_file else ()

  result = scan_repository(
      root=root,
      manifest=manifest,
      diff_base=args.diff_base,
      exclude_paths=excludes,
      extra_rules=custom_rules,
      exclude_files=exclude_files,
      frameworks=frameworks,
      presets=preset_names,
      as_of=as_of,
  )

  entry = None
  signing_key = os.environ.get(args.signing_key_env) if args.signing_key_env else None
  if args.evidence_ledger:
    entry = append_ledger(
        Path(args.evidence_ledger),
        result,
        signing_key=signing_key,
        aibom=aibom,
        eval_summary=eval_summary,
    )

  if args.sarif_output:
    sarif_path = Path(args.sarif_output)
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.write_text(json.dumps(to_sarif(result), indent=2) + "\n", encoding="utf-8")

  markdown = render_markdown_report(
      result,
      entry=entry,
      aibom=aibom,
      eval_summary=eval_summary,
  )
  if args.markdown_output:
    md_path = Path(args.markdown_output)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(markdown, encoding="utf-8")

  json_payload: str | None = None
  if args.format == "json" or args.json_output:
    ts = entry["timestamp"] if entry else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    json_payload = json.dumps({
        "repository": Path(result.root).name,
        "timestamp": ts,
        "filesScanned": result.files_scanned,
        "detectedSdks": list(result.detected_sdks),
        "customRuleIds": [r.rule_id for r in result.custom_rules],
        "presets": list(result.presets),
        "frameworks": list(result.frameworks),
        "controlsDisclaimer": CONTROLS_DISCLAIMER if result.frameworks else None,
        "counts": result.counts(),
        "highestSeverity": result.highest_severity,
        "manifest": (
            {
                "systemName": result.manifest.system_name,
                "owner": result.manifest.owner,
                "role": result.manifest.role,
                "euMarket": result.manifest.eu_market,
                "riskTier": result.manifest.risk_tier,
                "annexIIICategories": list(result.manifest.annex_iii_categories),
                "approvedCategories": list(result.manifest.approved_categories),
                "userFacingChatbot": result.manifest.user_facing_chatbot,
                "generatesSyntheticMedia": result.manifest.generates_synthetic_media,
                "disclosureConfirmed": result.manifest.disclosure_confirmed,
            }
            if result.manifest
            else None
        ),
        "waivers": result.waiver_summary_dict(),
        "findings": [f.to_dict() for f in result.findings],
        "aibom": aibom.to_dict() if aibom else None,
        "evalSummary": eval_summary.to_dict() if eval_summary else None,
        "evidenceHash": entry["entryHash"] if entry else None,
    }, indent=2)
  if args.json_output and json_payload is not None:
    json_path = Path(args.json_output)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json_payload + "\n", encoding="utf-8")

  if args.format == "json" and json_payload is not None:
    print(json_payload)
  elif args.format == "sarif":
    print(json.dumps(to_sarif(result), indent=2))
  else:
    print(markdown, end="")

  return 1 if _should_fail(result.highest_severity, args.fail_on) else 0


def _cmd_annex_iv(args: argparse.Namespace) -> int:
  root = Path(args.path)
  manifest_path = Path(args.config) if args.config else root / DEFAULT_MANIFEST_NAME
  manifest = load_manifest(manifest_path if manifest_path.exists() else None)
  excludes = tuple(p.strip() for p in (args.exclude or "").split(",") if p.strip())
  aibom, eval_summary = _load_optional_evidence(args)
  preset_names, custom_rules = _load_optional_rules(args)
  frameworks = parse_frameworks(getattr(args, "framework", None))
  as_of = _parse_optional_as_of(args)
  exclude_files = (Path(args.rules_file).resolve(),) if args.rules_file else ()
  result = scan_repository(
      root=root,
      manifest=manifest,
      exclude_paths=excludes,
      extra_rules=custom_rules,
      exclude_files=exclude_files,
      frameworks=frameworks,
      presets=preset_names,
      as_of=as_of,
  )
  ledger_hash = latest_ledger_hash(Path(args.evidence_ledger)) if args.evidence_ledger else None

  doc = build_annex_iv_dict(
      result=result,
      aibom=aibom,
      eval_summary=eval_summary,
      ledger_hash=ledger_hash,
  )
  rendered = (
      json.dumps(doc, indent=2) + "\n"
      if args.format == "json"
      else render_annex_iv_markdown(doc)
  )
  if args.output:
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
    print(f"Wrote Annex IV draft to {out_path}")
  else:
    print(rendered, end="")
  return 0


def _cmd_pr_comment(args: argparse.Namespace) -> int:
  token = os.environ.get(args.token_env, "")
  if not token:
    print(f"Missing GitHub token in env var {args.token_env}", file=sys.stderr)
    return 2
  body = Path(args.body_file).read_text(encoding="utf-8")
  action, cid = upsert_pr_comment(
      repo=args.repo,
      pr_number=args.pr,
      token=token,
      markdown_body=body,
  )
  print(f"PR comment {action} (id={cid})")
  return 0


def _cmd_rollup(args: argparse.Namespace) -> int:
  signing_key = os.environ.get(args.signing_key_env) if args.signing_key_env else None
  frameworks = parse_frameworks(getattr(args, "framework", None))
  baseline_path = Path(args.baseline) if args.baseline else None
  doc = build_rollup_dict(
      [Path(p) for p in args.inputs],
      title=args.title,
      org=args.org,
      signing_key=signing_key,
      frameworks=frameworks,
      baseline_path=baseline_path,
  )
  md = render_rollup_markdown(doc)
  html_doc = render_rollup_html(doc)

  if args.markdown_output:
    md_path = Path(args.markdown_output)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(md, encoding="utf-8")
  if args.html_output:
    html_path = Path(args.html_output)
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(html_doc, encoding="utf-8")
  if args.json_output:
    json_path = Path(args.json_output)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

  if args.format == "html":
    print(html_doc, end="")
  elif args.format == "json":
    print(json.dumps(doc, indent=2))
  else:
    print(md, end="")

  return 1 if _should_fail(doc["summary"]["highestSeverity"], args.fail_on) else 0


def _cmd_badge(args: argparse.Namespace) -> int:
  signing_key = os.environ.get(args.signing_key_env) if args.signing_key_env else None
  scan_path = Path(args.scan_json) if args.scan_json else None
  ledger_path = Path(args.ledger) if args.ledger else None
  message, color = compute_badge_status(
      scan_json=scan_path,
      ledger=ledger_path,
      signing_key=signing_key,
  )
  svg = render_badge_svg(
      label=args.label,
      message=message,
      color=color,
      style=args.style,
  )
  if args.output == "-":
    print(svg, end="")
    return 0
  out_path = Path(args.output)
  out_path.parent.mkdir(parents=True, exist_ok=True)
  out_path.write_text(svg, encoding="utf-8")
  print(f"Wrote SVG badge to {out_path}")
  return 0


def _cmd_verify(args: argparse.Namespace) -> int:
  signing_key = os.environ.get(args.signing_key_env) if args.signing_key_env else None
  ok, errors = verify_ledger(Path(args.ledger), signing_key=signing_key)
  if ok:
    print(f"OK: {args.ledger} verified.")
    return 0
  for err in errors:
    print(f"ERROR: {err}", file=sys.stderr)
  return 1


def build_parser() -> argparse.ArgumentParser:
  parser = argparse.ArgumentParser(
      prog="ai-act-gate",
      description="EU AI Act evidence-as-code scanner, Annex IV draft generator, and ledger CLI.",
  )
  parser.add_argument("--version", action="version", version=f"ai-act-gate {__version__}")
  sub = parser.add_subparsers(dest="command", required=True)

  p_init = sub.add_parser("init", help="Create a starter ai-act.config.json manifest.")
  p_init.add_argument("--name", default="My AI System", help="System display name.")
  p_init.add_argument("--output", default=DEFAULT_MANIFEST_NAME, help="Output file path.")
  p_init.add_argument("--force", action="store_true", help="Overwrite existing manifest.")
  p_init.set_defaults(func=_cmd_init)

  p_scan = sub.add_parser("scan", help="Scan a repository or git diff for EU AI Act signals.")
  p_scan.add_argument("path", nargs="?", default=".", help="Repository path to scan.")
  p_scan.add_argument("--config", help="Path to ai-act.config.json.")
  p_scan.add_argument("--rules-file", help="Path to optional custom JSON rule pack.")
  p_scan.add_argument(
      "--preset",
      action="append",
      help=f"Industry rule preset(s), repeatable or comma-separated ({', '.join(PRESET_NAMES)}).",
  )
  p_scan.add_argument(
      "--framework",
      action="append",
      help="Indicative control mapping framework(s): iso42001, nist-ai-rmf, or all.",
  )
  p_scan.add_argument(
      "--as-of",
      help="Reference date (YYYY-MM-DD) for deterministic waiver expiry checks.",
  )
  p_scan.add_argument("--diff-base", help="Only scan files changed since git ref (e.g. origin/main).")
  p_scan.add_argument("--exclude", help="Comma-separated relative path prefixes to skip.")
  p_scan.add_argument("--aibom", help="Optional CycloneDX AI-BOM JSON file to ingest.")
  p_scan.add_argument("--eval-report", help="Optional Promptfoo or DeepEval JSON report to ingest.")
  p_scan.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
  p_scan.add_argument("--sarif-output", help="Write SARIF 2.1.0 report to file.")
  p_scan.add_argument("--markdown-output", help="Write Markdown PR report to file.")
  p_scan.add_argument("--json-output", help="Write JSON scan report to file.")
  p_scan.add_argument("--evidence-ledger", help="Append hash-chained entry to JSONL ledger.")
  p_scan.add_argument(
      "--signing-key-env",
      default="AI_ACT_SIGNING_KEY",
      help="Env var holding optional HMAC-SHA256 signing key (default: AI_ACT_SIGNING_KEY).",
  )
  p_scan.add_argument(
      "--fail-on",
      choices=("never", "note", "warning", "error"),
      default="error",
      help="Exit non-zero when findings meet or exceed this severity (default: error).",
  )
  p_scan.set_defaults(func=_cmd_scan)

  p_annex = sub.add_parser("annex-iv", help="Generate a draft Annex IV technical documentation bundle.")
  p_annex.add_argument("path", nargs="?", default=".", help="Repository path to scan.")
  p_annex.add_argument("--config", help="Path to ai-act.config.json.")
  p_annex.add_argument("--rules-file", help="Path to optional custom JSON rule pack.")
  p_annex.add_argument(
      "--preset",
      action="append",
      help=f"Industry rule preset(s), repeatable or comma-separated ({', '.join(PRESET_NAMES)}).",
  )
  p_annex.add_argument(
      "--framework",
      action="append",
      help="Indicative control mapping framework(s): iso42001, nist-ai-rmf, or all.",
  )
  p_annex.add_argument(
      "--as-of",
      help="Reference date (YYYY-MM-DD) for deterministic waiver expiry checks.",
  )
  p_annex.add_argument("--exclude", help="Comma-separated relative path prefixes to skip.")
  p_annex.add_argument("--aibom", help="Optional CycloneDX AI-BOM JSON file.")
  p_annex.add_argument("--eval-report", help="Optional Promptfoo or DeepEval JSON report.")
  p_annex.add_argument("--evidence-ledger", help="Optional JSONL evidence ledger to link latest hash.")
  p_annex.add_argument("--format", choices=("markdown", "json"), default="markdown")
  p_annex.add_argument("--output", help="Write Annex IV draft to file instead of stdout.")
  p_annex.set_defaults(func=_cmd_annex_iv)

  p_pr = sub.add_parser("pr-comment", help="Create or update the marked ai-act-gate comment on a GitHub PR.")
  p_pr.add_argument("--repo", required=True, help="GitHub repository in owner/name format.")
  p_pr.add_argument("--pr", required=True, type=int, help="Pull request number.")
  p_pr.add_argument("--body-file", required=True, help="Markdown file to post.")
  p_pr.add_argument("--token-env", default="GITHUB_TOKEN", help="Env var holding GitHub token.")
  p_pr.set_defaults(func=_cmd_pr_comment)

  p_rollup = sub.add_parser(
      "rollup",
      help="Aggregate multiple scan JSONs, Annex IV JSONs, or JSONL ledgers into an executive dashboard.",
  )
  p_rollup.add_argument(
      "inputs",
      nargs="+",
      help="Files or directories containing scan JSON, Annex IV JSON, or JSONL ledgers.",
  )
  p_rollup.add_argument(
      "--title",
      default="EU AI Act Portfolio Readiness Dashboard",
      help="Dashboard heading (supports white-label titles for DPO/partner packs).",
  )
  p_rollup.add_argument(
      "--org",
      default="",
      help="Optional organization or consultancy name shown in the dashboard header.",
  )
  p_rollup.add_argument("--baseline", help="Optional prior rollup JSON snapshot to compute trend diffs.")
  p_rollup.add_argument(
      "--framework",
      action="append",
      help="Optional indicative control framework(s) to enrich rollup findings (iso42001, nist-ai-rmf, all).",
  )
  p_rollup.add_argument("--html-output", help="Write standalone HTML dashboard to file.")
  p_rollup.add_argument("--markdown-output", help="Write Markdown readiness report to file.")
  p_rollup.add_argument("--json-output", help="Write aggregated JSON summary to file.")
  p_rollup.add_argument("--format", choices=("markdown", "html", "json"), default="markdown")
  p_rollup.add_argument(
      "--signing-key-env",
      default="AI_ACT_SIGNING_KEY",
      help="Env var holding optional HMAC-SHA256 signing key when verifying JSONL ledgers.",
  )
  p_rollup.add_argument(
      "--fail-on",
      choices=("never", "note", "warning", "error"),
      default="never",
      help="Exit non-zero when portfolio findings meet or exceed this severity (default: never).",
  )
  p_rollup.set_defaults(func=_cmd_rollup)

  p_badge = sub.add_parser(
      "badge",
      help="Generate a self-contained shields-style SVG evidence badge.",
  )
  p_badge.add_argument("--scan-json", help="Optional scan JSON output file.")
  p_badge.add_argument("--ledger", help="Optional JSONL evidence ledger to verify.")
  p_badge.add_argument("--label", default=DEFAULT_LABEL, help=f"Left-hand badge label (default: '{DEFAULT_LABEL}').")
  p_badge.add_argument("--style", choices=("flat", "flat-square"), default="flat", help="SVG badge style.")
  p_badge.add_argument("--output", required=True, help="Output SVG file path (or '-' for stdout).")
  p_badge.add_argument(
      "--signing-key-env",
      default="AI_ACT_SIGNING_KEY",
      help="Env var holding optional HMAC-SHA256 signing key when verifying ledger.",
  )
  p_badge.set_defaults(func=_cmd_badge)

  p_verify = sub.add_parser("verify", help="Verify a hash-chained evidence JSONL ledger.")
  p_verify.add_argument("ledger", help="Path to JSONL evidence ledger.")
  p_verify.add_argument(
      "--signing-key-env",
      default="AI_ACT_SIGNING_KEY",
      help="Env var holding optional HMAC-SHA256 signing key.",
  )
  p_verify.set_defaults(func=_cmd_verify)

  return parser


def main(argv: list[str] | None = None) -> int:
  parser = build_parser()
  args = parser.parse_args(argv)
  try:
    return args.func(args)
  except (ValueError, OSError, json.JSONDecodeError) as exc:
    print(f"ERROR: {exc}", file=sys.stderr)
    return 2
