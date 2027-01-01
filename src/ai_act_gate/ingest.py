"""Ingest external CycloneDX AI-BOM and Promptfoo/DeepEval JSON evidence."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AibomSummary:
  format_name: str
  spec_version: str
  component_count: int
  model_components: tuple[str, ...]
  source_path: str

  def to_dict(self) -> dict[str, Any]:
    return {
        "format": self.format_name,
        "specVersion": self.spec_version,
        "componentCount": self.component_count,
        "modelComponents": list(self.model_components),
        "sourcePath": self.source_path,
    }


@dataclass(frozen=True)
class EvalSummary:
  framework: str
  total: int
  passed: int
  failed: int
  pass_rate: float
  source_path: str

  def to_dict(self) -> dict[str, Any]:
    return {
        "framework": self.framework,
        "total": self.total,
        "passed": self.passed,
        "failed": self.failed,
        "passRate": round(self.pass_rate, 4),
        "sourcePath": self.source_path,
    }


def load_cyclonedx_aibom(path: Path) -> AibomSummary:
  """Parse a CycloneDX JSON BOM (including ML/AI-BOM component types)."""
  raw = json.loads(path.read_text(encoding="utf-8"))
  if not isinstance(raw, dict):
    raise ValueError(f"AI-BOM must be a JSON object: {path}")

  components = raw.get("components") or []
  if not isinstance(components, list):
    raise ValueError(f"AI-BOM 'components' must be a list: {path}")

  model_names: list[str] = []
  for comp in components:
    if not isinstance(comp, dict):
      continue
    ctype = str(comp.get("type", "")).lower()
    name = str(comp.get("name", "")).strip()
    version = str(comp.get("version", "")).strip()
    if ctype in ("machine-learning-model", "model", "data") or "model" in ctype:
      if name:
        model_names.append(f"{name}@{version}" if version else name)

  return AibomSummary(
      format_name=str(raw.get("bomFormat", "CycloneDX")),
      spec_version=str(raw.get("specVersion", "unknown")),
      component_count=len(components),
      model_components=tuple(sorted(set(model_names))),
      source_path=path.name,
  )


def load_eval_report(path: Path) -> EvalSummary:
  """Parse Promptfoo or DeepEval JSON evaluation summaries."""
  raw = json.loads(path.read_text(encoding="utf-8"))
  if not isinstance(raw, dict):
    raise ValueError(f"Eval report must be a JSON object: {path}")

  # Promptfoo format: {"results": {"stats": {"successes": N, "failures": M}}}
  # or {"results": {"results": [{"success": true}, ...]}}
  results_node = raw.get("results")
  if isinstance(results_node, dict):
    stats = results_node.get("stats")
    if isinstance(stats, dict) and (
        "successes" in stats or "failures" in stats or "errors" in stats
    ):
      passed = int(stats.get("successes", 0))
      failed = int(stats.get("failures", 0)) + int(stats.get("errors", 0))
      total = passed + failed
      rate = (passed / total) if total else 0.0
      return EvalSummary("promptfoo", total, passed, failed, rate, path.name)

    items = results_node.get("results")
    if isinstance(items, list):
      passed = sum(1 for r in items if isinstance(r, dict) and bool(r.get("success")))
      total = sum(1 for r in items if isinstance(r, dict))
      failed = max(0, total - passed)
      rate = (passed / total) if total else 0.0
      return EvalSummary("promptfoo", total, passed, failed, rate, path.name)

  # DeepEval format: {"test_results": [{"success": true}, ...]}
  # or {"testResults": [{"success": true}, ...]}
  test_results = raw.get("test_results")
  if test_results is None:
    test_results = raw.get("testResults")
  if isinstance(test_results, list):
    passed = sum(1 for r in test_results if isinstance(r, dict) and bool(r.get("success")))
    total = sum(1 for r in test_results if isinstance(r, dict))
    failed = max(0, total - passed)
    rate = (passed / total) if total else 0.0
    return EvalSummary("deepeval", total, passed, failed, rate, path.name)

  # Generic fallback: {"total": N, "passed": M, "failed": K}
  if "passed" in raw and ("failed" in raw or "total" in raw):
    passed = int(raw.get("passed", 0))
    total = int(raw.get("total", passed + int(raw.get("failed", 0))))
    failed = int(raw.get("failed", max(0, total - passed)))
    rate = (passed / total) if total else 0.0
    return EvalSummary(str(raw.get("framework", "custom")), total, passed, failed, rate, path.name)

  raise ValueError(f"Unrecognized eval report schema in {path}")
