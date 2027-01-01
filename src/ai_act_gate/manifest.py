"""Load and validate ai-act.config.json system manifests."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
import json
from pathlib import Path
import re
from typing import Any

DEFAULT_MANIFEST_NAME = "ai-act.config.json"
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def parse_iso_date(value: str, context: str = "date") -> date:
  """Parse a strict YYYY-MM-DD calendar date."""
  text = str(value).strip()
  if not _ISO_DATE_RE.fullmatch(text):
    raise ValueError(f"Invalid {context} '{value}' (expected strict YYYY-MM-DD).")
  try:
    return date.fromisoformat(text)
  except ValueError as exc:
    raise ValueError(f"Invalid {context} '{value}': {exc}") from exc


@dataclass(frozen=True)
class Waiver:
  rule_id: str
  reason: str
  approver: str
  expires_at: str  # YYYY-MM-DD
  path: str | None = None


@dataclass(frozen=True)
class Manifest:
  system_name: str
  owner: str
  role: str
  eu_market: bool
  risk_tier: str
  annex_iii_categories: tuple[str, ...]
  approved_categories: tuple[str, ...]
  user_facing_chatbot: bool
  generates_synthetic_media: bool
  disclosure_confirmed: bool
  models: tuple[dict[str, Any], ...] = field(default_factory=tuple)
  waivers: tuple[Waiver, ...] = field(default_factory=tuple)
  source_path: str | None = None


def _parse_waivers(raw_waivers: Any, path: Path) -> tuple[Waiver, ...]:
  if raw_waivers is None:
    return ()
  if not isinstance(raw_waivers, list):
    raise ValueError(f"Manifest 'waivers' must be a list: {path}")
  waivers: list[Waiver] = []
  for idx, item in enumerate(raw_waivers, start=1):
    if not isinstance(item, dict):
      raise ValueError(f"Waiver #{idx} in {path} must be an object.")
    rule_id = str(item.get("ruleId", "")).strip()
    if not rule_id:
      raise ValueError(f"Waiver #{idx} in {path} missing non-empty 'ruleId'.")
    if rule_id == "EUAI-WAIVER-EXP":
      raise ValueError(f"Waiver #{idx} in {path} cannot waive 'EUAI-WAIVER-EXP'.")
    reason = str(item.get("reason", "")).strip()
    if not reason:
      raise ValueError(f"Waiver #{idx} ('{rule_id}') in {path} missing non-empty 'reason'.")
    approver = str(item.get("approver", "")).strip()
    if not approver:
      raise ValueError(f"Waiver #{idx} ('{rule_id}') in {path} missing non-empty 'approver'.")
    raw_exp = item.get("expiresAt")
    if not isinstance(raw_exp, str) or not raw_exp.strip():
      raise ValueError(f"Waiver #{idx} ('{rule_id}') in {path} missing 'expiresAt' (YYYY-MM-DD).")
    expires_date = parse_iso_date(raw_exp, context=f"waiver '{rule_id}' expiresAt")

    raw_path = item.get("path")
    waiver_path: str | None = None
    if raw_path is not None:
      if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError(f"Waiver #{idx} ('{rule_id}') 'path' must be a non-empty string.")
      cleaned = raw_path.strip().replace("\\", "/")
      while cleaned.startswith("./"):
        cleaned = cleaned[2:]
      waiver_path = cleaned or None

    waivers.append(
        Waiver(
            rule_id=rule_id,
            reason=reason,
            approver=approver,
            expires_at=expires_date.isoformat(),
            path=waiver_path,
        )
    )
  return tuple(waivers)


def load_manifest(path: Path | None) -> Manifest | None:
  """Load manifest JSON if present; returns None when path is omitted or missing."""
  if path is None or not path.exists():
    return None
  raw = json.loads(path.read_text(encoding="utf-8"))
  if not isinstance(raw, dict):
    raise ValueError(f"Manifest must be a JSON object: {path}")

  system = raw.get("system")
  if not isinstance(system, dict):
    raise ValueError(f"Manifest missing 'system' object: {path}")

  art50 = system.get("article50") or {}
  if not isinstance(art50, dict):
    raise ValueError(f"Manifest 'system.article50' must be an object: {path}")

  models = raw.get("models") or []
  if not isinstance(models, list):
    raise ValueError(f"Manifest 'models' must be a list: {path}")

  approved = raw.get("approvedCategories") or []
  if not isinstance(approved, list):
    raise ValueError(f"Manifest 'approvedCategories' must be a list: {path}")

  categories = system.get("annexIIICategories") or []
  if not isinstance(categories, list):
    raise ValueError(f"Manifest 'system.annexIIICategories' must be a list: {path}")

  waivers = _parse_waivers(raw.get("waivers"), path)

  return Manifest(
      system_name=str(system.get("name", "Unnamed AI System")),
      owner=str(system.get("owner", "unassigned")),
      role=str(system.get("role", "provider")),
      eu_market=bool(system.get("euMarket", True)),
      risk_tier=str(system.get("riskTier", "limited")),
      annex_iii_categories=tuple(str(c) for c in categories),
      approved_categories=tuple(str(c) for c in approved),
      user_facing_chatbot=bool(art50.get("userFacingChatbot", False)),
      generates_synthetic_media=bool(art50.get("generatesSyntheticMedia", False)),
      disclosure_confirmed=bool(art50.get("disclosureConfirmed", False)),
      models=tuple(m for m in models if isinstance(m, dict)),
      waivers=waivers,
      source_path=str(path),
  )


def default_manifest_dict(system_name: str = "My AI System") -> dict[str, Any]:
  return {
      "schemaVersion": "1.0",
      "system": {
          "name": system_name,
          "owner": "platform-team",
          "role": "provider",
          "euMarket": True,
          "riskTier": "limited",
          "annexIIICategories": [],
          "article50": {
              "userFacingChatbot": False,
              "generatesSyntheticMedia": False,
              "disclosureConfirmed": False,
          },
      },
      "models": [],
      "approvedCategories": [],
      "waivers": [],
  }
