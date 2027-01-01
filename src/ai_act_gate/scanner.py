"""Static repository scanner for EU AI Act indicators and manifest drift."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
import subprocess
from typing import Any

from .frameworks import resolve_controls
from .manifest import Manifest, Waiver
from .rules import (
    AI_SDK_PATTERNS,
    RULES,
    Rule,
    UI_AI_WIDGET_PATTERN,
    UI_DISCLOSURE_PATTERN,
    UI_DISCLOSURE_WINDOW,
    UI_EXTENSIONS,
)

WAIVER_EXPIRING_SOON_DAYS = 30

SKIP_DIRS = frozenset({
    ".git",
    ".hg",
    ".jj",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    ".mypy_cache",
    ".pytest_cache",
    ".ai-act-evidence",
})

SCANNABLE_EXTENSIONS = frozenset({
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".html",
    ".vue",
    ".svelte",
    ".go",
    ".java",
    ".kt",
    ".rs",
    ".rb",
    ".php",
    ".cs",
    ".swift",
    ".sql",
    ".yaml",
    ".yml",
    ".toml",
    ".json",
    ".md",
    ".txt",
})

MAX_FILE_BYTES = 512 * 1024

RULE_TO_CATEGORY = {
    "EUAI-A3-001": "employment",
    "EUAI-A3-002": "credit-scoring",
    "EUAI-A3-003": "biometrics",
    "EUAI-A3-004": "education",
    "EUAI-A3-005": "healthcare",
}


@dataclass(frozen=True)
class Finding:
  rule_id: str
  title: str
  article: str
  severity: str
  category: str
  path: str
  line: int
  snippet: str
  description: str
  remediation: str
  deadline: str
  controls: dict[str, list[str]] = field(default_factory=dict)

  def to_dict(self) -> dict[str, Any]:
    out = dict(self.__dict__)
    if not self.controls:
      out.pop("controls", None)
    return out


@dataclass(frozen=True)
class SuppressedFinding:
  rule_id: str
  article: str
  severity: str
  category: str
  path: str
  line: int
  waiver_approver: str
  waiver_reason: str
  waiver_expires_at: str
  controls: dict[str, list[str]] = field(default_factory=dict)

  def to_dict(self) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ruleId": self.rule_id,
        "article": self.article,
        "severity": self.severity,
        "category": self.category,
        "path": self.path,
        "line": self.line,
        "approver": self.waiver_approver,
        "reason": self.waiver_reason,
        "expiresAt": self.waiver_expires_at,
    }
    if self.controls:
      out["controls"] = self.controls
    return out


@dataclass(frozen=True)
class ScanResult:
  root: str
  files_scanned: int
  detected_sdks: tuple[str, ...]
  findings: tuple[Finding, ...]
  manifest: Manifest | None
  custom_rules: tuple[Rule, ...] = ()
  presets: tuple[str, ...] = ()
  frameworks: tuple[str, ...] = ()
  as_of: str = ""
  suppressed_findings: tuple[SuppressedFinding, ...] = ()
  waivers_active: int = 0
  waivers_expiring_soon: int = 0
  waivers_expired: int = 0

  @property
  def highest_severity(self) -> str:
    levels = {f.severity for f in self.findings}
    if "error" in levels:
      return "error"
    if "warning" in levels:
      return "warning"
    if "note" in levels:
      return "note"
    return "none"

  def counts(self) -> dict[str, int]:
    out = {"error": 0, "warning": 0, "note": 0}
    for f in self.findings:
      out[f.severity] = out.get(f.severity, 0) + 1
    return out

  def waiver_summary_dict(self) -> dict[str, Any]:
    return {
        "asOf": self.as_of or None,
        "active": self.waivers_active,
        "expiringSoon": self.waivers_expiring_soon,
        "expired": self.waivers_expired,
        "suppressedCount": len(self.suppressed_findings),
        "suppressed": [s.to_dict() for s in self.suppressed_findings],
    }


def _iter_files(root: Path, diff_base: str | None) -> list[Path]:
  if diff_base:
    proc = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{diff_base}...HEAD"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
      files: list[Path] = []
      for rel in proc.stdout.splitlines():
        candidate = (root / rel.strip()).resolve()
        if candidate.is_file() and candidate.suffix.lower() in SCANNABLE_EXTENSIONS:
          files.append(candidate)
      return sorted(files)

  results: list[Path] = []
  for path in sorted(root.rglob("*")):
    if not path.is_file():
      continue
    rel_parts = set(path.relative_to(root).parts)
    if rel_parts & SKIP_DIRS:
      continue
    if path.suffix.lower() not in SCANNABLE_EXTENSIONS:
      continue
    if path.name == "ai-act.config.json":
      continue
    results.append(path)
  return results


def _is_binary(sample: bytes) -> bool:
  return b"\x00" in sample


def _check_ui_disclosure(
    rel_path: str,
    lines: list[str],
    frameworks: tuple[str, ...],
) -> Finding | None:
  """Check UI source files for AI/chatbot widgets lacking nearby disclosure copy."""
  for idx, line in enumerate(lines):
    if not UI_AI_WIDGET_PATTERN.search(line):
      continue
    start = max(0, idx - UI_DISCLOSURE_WINDOW)
    end = min(len(lines), idx + UI_DISCLOSURE_WINDOW + 1)
    window = "\n".join(lines[start:end])
    if UI_DISCLOSURE_PATTERN.search(window):
      continue
    return Finding(
        rule_id="EUAI-A50-UI",
        title="Article 50 UI check: AI/chatbot widget missing nearby disclosure",
        article="Article 50 (1)",
        severity="warning",
        category="article-50",
        path=rel_path,
        line=idx + 1,
        snippet=line.strip()[:160],
        description=(
            "UI file references a chatbot or AI widget without nearby user-facing "
            "disclosure copy (e.g., 'AI-generated', 'powered by AI', or "
            "'automated assistant')."
        ),
        remediation=(
            "Add clear, visible disclosure text near the widget so EU users know "
            "they are interacting with an AI system. Confirm with counsel if "
            "disclosure is rendered in a parent layout."
        ),
        deadline="2026-08-02",
        controls=resolve_controls("EUAI-A50-UI", frameworks),
    )
  return None


def _waiver_matches(waiver: Waiver, finding: Finding) -> bool:
  if finding.rule_id != waiver.rule_id:
    return False
  if waiver.path is None:
    return True
  if waiver.path.endswith("/"):
    return finding.path.startswith(waiver.path)
  return finding.path == waiver.path


def scan_repository(
    root: Path,
    manifest: Manifest | None = None,
    diff_base: str | None = None,
    exclude_paths: tuple[str, ...] = (),
    extra_rules: tuple[Rule, ...] = (),
    exclude_files: tuple[Path, ...] = (),
    frameworks: tuple[str, ...] = (),
    presets: tuple[str, ...] = (),
    as_of: date | None = None,
) -> ScanResult:
  """Scan repository files and compare findings against the declared manifest."""
  resolved_root = root.resolve()
  ref_date = as_of or datetime.now(timezone.utc).date()
  findings: list[Finding] = []
  detected_sdks: set[str] = set()
  files_scanned = 0
  all_rules = RULES + tuple(extra_rules)
  excluded_file_set = frozenset(p.resolve() for p in exclude_files)

  approved = set(manifest.approved_categories) if manifest else set()
  declared_annex = set(manifest.annex_iii_categories) if manifest else set()

  for file_path in _iter_files(resolved_root, diff_base):
    if file_path.resolve() in excluded_file_set:
      continue
    rel_path = file_path.relative_to(resolved_root).as_posix()
    if any(rel_path.startswith(prefix) for prefix in exclude_paths if prefix):
      continue
    try:
      raw = file_path.read_bytes()
    except OSError:
      continue
    if len(raw) > MAX_FILE_BYTES or _is_binary(raw[:4096]):
      continue

    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    ext = file_path.suffix.lower()
    files_scanned += 1

    for sdk_name, sdk_re in AI_SDK_PATTERNS:
      if sdk_re.search(text):
        detected_sdks.add(sdk_name)

    applicable_rules = [
        r for r in all_rules
        if r.extensions is None or ext in r.extensions
    ]

    for line_no, line in enumerate(lines, start=1):
      snippet = line.strip()[:160]
      for rule in applicable_rules:
        if not rule.pattern.search(line):
          continue
        mapped_cat = rule.approved_category or RULE_TO_CATEGORY.get(rule.rule_id)
        if mapped_cat and (mapped_cat in approved or mapped_cat in declared_annex):
          continue
        if (
            rule.rule_id == "EUAI-A50-001"
            and manifest is not None
            and manifest.disclosure_confirmed
        ):
          continue
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                article=rule.article,
                severity=rule.severity,
                category=rule.category,
                path=rel_path,
                line=line_no,
                snippet=snippet,
                description=rule.description,
                remediation=rule.remediation,
                deadline=rule.deadline,
                controls=resolve_controls(rule.rule_id, frameworks, rule.controls),
            )
        )

    if ext in UI_EXTENSIONS:
      ui_finding = _check_ui_disclosure(rel_path, lines, frameworks)
      if ui_finding is not None:
        findings.append(ui_finding)

  manifest_filename = (
      Path(manifest.source_path).name if manifest and manifest.source_path else "ai-act.config.json"
  )

  # Manifest-level Article 50 consistency check.
  if manifest is not None and manifest.eu_market:
    if (
        manifest.user_facing_chatbot
        and not manifest.disclosure_confirmed
    ):
      findings.append(
          Finding(
              rule_id="EUAI-A50-CFG",
              title="Article 50 disclosure not confirmed in manifest",
              article="Article 50 (1)",
              severity="error",
              category="article-50",
              path=manifest_filename,
              line=1,
              snippet='"disclosureConfirmed": false',
              description=(
                  "Manifest declares a user-facing chatbot in the EU market "
                  "without confirming Article 50 disclosure."
              ),
              remediation=(
                  "Add clear user-facing AI disclosure copy/UX and set "
                  "system.article50.disclosureConfirmed to true."
              ),
              deadline="2026-08-02",
              controls=resolve_controls("EUAI-A50-CFG", frameworks),
          )
      )

  # Evaluate time-boxed waivers (active vs expiring soon vs expired).
  active_waivers: list[Waiver] = []
  waiver_findings: list[Finding] = []
  waivers_expiring_soon = 0
  waivers_expired = 0

  if manifest is not None and manifest.waivers:
    for w in manifest.waivers:
      exp_date = date.fromisoformat(w.expires_at)
      days_remaining = (exp_date - ref_date).days
      scope = w.path or "repo-wide"
      if days_remaining < 0:
        waivers_expired += 1
        waiver_findings.append(
            Finding(
                rule_id="EUAI-WAIVER-EXP",
                title=f"Expired waiver for {w.rule_id} ({scope})",
                article="Governance / Article 9",
                severity="error",
                category="governance",
                path=manifest_filename,
                line=1,
                snippet=f"ruleId={w.rule_id}, expiresAt={w.expires_at}, approver={w.approver}",
                description=(
                    f"Waiver approved by {w.approver} expired on {w.expires_at} "
                    f"({abs(days_remaining)} day(s) ago) and no longer suppresses "
                    f"findings. Reason: {w.reason}"
                ),
                remediation=(
                    "Remediate the underlying finding, remove the stale waiver, or "
                    "record a renewed time-boxed waiver with updated approver sign-off."
                ),
                deadline=w.expires_at,
                controls=resolve_controls("EUAI-WAIVER-EXP", frameworks),
            )
        )
      else:
        active_waivers.append(w)
        if days_remaining <= WAIVER_EXPIRING_SOON_DAYS:
          waivers_expiring_soon += 1
          waiver_findings.append(
              Finding(
                  rule_id="EUAI-WAIVER-EXP",
                  title=f"Waiver for {w.rule_id} ({scope}) expires in {days_remaining} day(s)",
                  article="Governance / Article 9",
                  severity="warning",
                  category="governance",
                  path=manifest_filename,
                  line=1,
                  snippet=f"ruleId={w.rule_id}, expiresAt={w.expires_at}, approver={w.approver}",
                  description=(
                      f"Active waiver approved by {w.approver} expires on {w.expires_at}. "
                      f"Reason: {w.reason}"
                  ),
                  remediation=(
                      "Plan remediation or renew approval before expiry to avoid a "
                      "blocking EUAI-WAIVER-EXP failure."
                  ),
                  deadline=w.expires_at,
                  controls=resolve_controls("EUAI-WAIVER-EXP", frameworks),
              )
          )

  kept_findings: list[Finding] = []
  suppressed: list[SuppressedFinding] = []
  for f in findings:
    matched_waiver = next((w for w in active_waivers if _waiver_matches(w, f)), None)
    if matched_waiver is not None:
      suppressed.append(
          SuppressedFinding(
              rule_id=f.rule_id,
              article=f.article,
              severity=f.severity,
              category=f.category,
              path=f.path,
              line=f.line,
              waiver_approver=matched_waiver.approver,
              waiver_reason=matched_waiver.reason,
              waiver_expires_at=matched_waiver.expires_at,
              controls=f.controls,
          )
      )
    else:
      kept_findings.append(f)

  kept_findings.extend(waiver_findings)
  kept_findings.sort(
      key=lambda f: ({"error": 0, "warning": 1, "note": 2}.get(f.severity, 3), f.path, f.line, f.rule_id)
  )
  suppressed.sort(key=lambda s: (s.path, s.line, s.rule_id))

  return ScanResult(
      root=str(resolved_root),
      files_scanned=files_scanned,
      detected_sdks=tuple(sorted(detected_sdks)),
      findings=tuple(kept_findings),
      manifest=manifest,
      custom_rules=tuple(extra_rules),
      presets=tuple(presets),
      frameworks=tuple(frameworks),
      as_of=ref_date.isoformat(),
      suppressed_findings=tuple(suppressed),
      waivers_active=len(active_waivers),
      waivers_expiring_soon=waivers_expiring_soon,
      waivers_expired=waivers_expired,
  )
