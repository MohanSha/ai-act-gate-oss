"""Indicative cross-framework control mappings (ISO/IEC 42001 & NIST AI RMF)."""

from __future__ import annotations

from typing import Iterable, Mapping

CONTROLS_DISCLAIMER = (
    "Indicative engineering mappings only — not formal certification, audit "
    "attestation, or legal advice."
)

SUPPORTED_FRAMEWORKS: dict[str, str] = {
    "iso42001": "ISO/IEC 42001:2023",
    "nist-ai-rmf": "NIST AI RMF 1.0",
}

BUILTIN_CONTROLS: dict[str, dict[str, tuple[str, ...]]] = {
    "EUAI-A5-001": {
        "iso42001": ("A.5.4", "A.5.5", "A.9.2"),
        "nist-ai-rmf": ("GOVERN 1.2", "MAP 5.1", "MANAGE 1.3"),
    },
    "EUAI-A3-001": {
        "iso42001": ("A.5.4", "A.6.2.4", "A.9.3"),
        "nist-ai-rmf": ("MAP 1.1", "MAP 5.1", "MEASURE 2.11"),
    },
    "EUAI-A3-002": {
        "iso42001": ("A.5.4", "A.6.2.4", "A.9.3"),
        "nist-ai-rmf": ("MAP 1.1", "MAP 5.1", "MEASURE 2.11"),
    },
    "EUAI-A3-003": {
        "iso42001": ("A.5.4", "A.6.2.4", "A.6.2.6"),
        "nist-ai-rmf": ("MAP 1.1", "MAP 5.1", "MEASURE 2.5"),
    },
    "EUAI-A3-004": {
        "iso42001": ("A.5.4", "A.6.2.4", "A.9.3"),
        "nist-ai-rmf": ("MAP 1.1", "MAP 5.1", "MEASURE 2.11"),
    },
    "EUAI-A3-005": {
        "iso42001": ("A.5.4", "A.6.2.4", "A.6.2.6"),
        "nist-ai-rmf": ("MAP 1.1", "MEASURE 2.5", "MEASURE 2.6"),
    },
    "EUAI-A50-001": {
        "iso42001": ("A.8.2", "A.6.2.7"),
        "nist-ai-rmf": ("GOVERN 1.4", "MAP 3.4", "MEASURE 2.8"),
    },
    "EUAI-A50-002": {
        "iso42001": ("A.8.2", "A.6.2.7"),
        "nist-ai-rmf": ("GOVERN 1.4", "MEASURE 2.8", "MANAGE 4.1"),
    },
    "EUAI-A50-CFG": {
        "iso42001": ("A.8.2", "A.6.2.7"),
        "nist-ai-rmf": ("GOVERN 1.4", "MEASURE 2.8"),
    },
    "EUAI-A50-UI": {
        "iso42001": ("A.8.2",),
        "nist-ai-rmf": ("GOVERN 1.4", "MAP 3.4", "MEASURE 2.8"),
    },
    "EUAI-WAIVER-EXP": {
        "iso42001": ("A.3.2", "A.6.2.6"),
        "nist-ai-rmf": ("GOVERN 1.5", "GOVERN 2.1", "MANAGE 1.3"),
    },
}


def parse_frameworks(raw_values: Iterable[str] | None) -> tuple[str, ...]:
  """Parse comma-separated or repeated --framework flags."""
  if not raw_values:
    return ()
  selected: list[str] = []
  seen: set[str] = set()
  for raw in raw_values:
    for token in raw.split(","):
      name = token.strip().lower()
      if not name:
        continue
      if name == "all":
        for fw in SUPPORTED_FRAMEWORKS:
          if fw not in seen:
            seen.add(fw)
            selected.append(fw)
        continue
      if name not in SUPPORTED_FRAMEWORKS:
        valid = ", ".join(sorted(SUPPORTED_FRAMEWORKS))
        raise ValueError(
            f"Unsupported framework '{name}' (expected one of: {valid}, all)."
        )
      if name not in seen:
        seen.add(name)
        selected.append(name)
  return tuple(selected)


def normalize_controls(raw_controls: object, context: str) -> dict[str, tuple[str, ...]]:
  """Validate and normalize optional per-rule controls metadata."""
  if raw_controls is None:
    return {}
  if not isinstance(raw_controls, dict):
    raise ValueError(f"{context} 'controls' must be an object mapping framework to control ID list.")
  out: dict[str, tuple[str, ...]] = {}
  for fw_key, vals in raw_controls.items():
    fw = str(fw_key).strip().lower()
    if not fw:
      raise ValueError(f"{context} 'controls' contains an empty framework key.")
    if not isinstance(vals, list) or not all(isinstance(v, str) and v.strip() for v in vals):
      raise ValueError(f"{context} 'controls.{fw}' must be a list of non-empty strings.")
    cleaned = tuple(dict.fromkeys(v.strip() for v in vals))
    if cleaned:
      out[fw] = cleaned
  return out


def resolve_controls(
    rule_id: str,
    selected_frameworks: tuple[str, ...],
    custom_controls: Mapping[str, Iterable[str]] | None = None,
) -> dict[str, list[str]]:
  """Return selected framework -> control IDs for a given rule."""
  if not selected_frameworks:
    return {}
  source = custom_controls if custom_controls else BUILTIN_CONTROLS.get(rule_id, {})
  out: dict[str, list[str]] = {}
  for fw in selected_frameworks:
    ids = source.get(fw)
    if ids:
      out[fw] = list(ids)
  return out


def format_controls_inline(controls: Mapping[str, Iterable[str]]) -> str:
  """Compact Markdown/text representation of control mappings."""
  if not controls:
    return "—"
  parts = []
  for fw in sorted(controls):
    vals = list(controls[fw])
    if vals:
      parts.append(f"{fw}: {', '.join(vals)}")
  return "; ".join(parts) if parts else "—"
