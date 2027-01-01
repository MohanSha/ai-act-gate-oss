"""Declarative EU AI Act rule catalog aligned with Regulation (EU) 2024/1689 and (EU) 2026/1744."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import resources
import json
from pathlib import Path
import re
from typing import Iterable

from .frameworks import normalize_controls


VALID_SEVERITIES = frozenset({"error", "warning", "note"})
PRESET_NAMES: tuple[str, ...] = ("hr", "fintech-credit", "healthcare")


@dataclass(frozen=True)
class Rule:
  rule_id: str
  title: str
  article: str
  severity: str  # "error" | "warning" | "note"
  category: str  # "annex-iii" | "article-5" | "article-50" | "inventory" | "custom"
  description: str
  remediation: str
  pattern: re.Pattern[str]
  deadline: str
  approved_category: str | None = None
  extensions: tuple[str, ...] | None = None
  controls: dict[str, tuple[str, ...]] = field(default_factory=dict)


# Note: Regulation (EU) 2026/1744 (Digital Omnibus on AI) moved Annex III
# standalone high-risk enforcement to 2027-12-02 while keeping Article 50
# transparency active since 2026-08-02 (legacy gen-AI marking buffer ended
# 2026-12-02) and adding targeted Article 5 prohibitions effective 2026-12-02.
RULES: tuple[Rule, ...] = (
    Rule(
        rule_id="EUAI-A5-001",
        title="Potential prohibited social scoring or manipulative profiling",
        article="Article 5",
        severity="error",
        category="article-5",
        description=(
            "Code references social scoring or subliminal manipulation terms "
            "that may fall under prohibited AI practices."
        ),
        remediation=(
            "Verify the system does not perform prohibited social scoring or "
            "deceptive manipulation, and document legal sign-off before release."
        ),
        pattern=re.compile(
            r"(?<![A-Za-z0-9])(social[_\s-]?scor(?:e|ing)|subliminal[_\s-]?manipulat|"
            r"emotion[_\s-]?recognition[_\s-]?(?:workplace|school))",
            re.IGNORECASE,
        ),
        deadline="active",
    ),
    Rule(
        rule_id="EUAI-A3-001",
        title="Annex III candidate: employment, recruitment, or HR scoring",
        article="Annex III (4)",
        severity="warning",
        category="annex-iii",
        description=(
            "Detected recruitment, resume screening, or employee evaluation "
            "signals that may classify the system as standalone high-risk."
        ),
        remediation=(
            "Declare 'employment' in ai-act.config.json approvedCategories if "
            "in scope, and attach Annex IV technical documentation and human "
            "oversight evidence."
        ),
        pattern=re.compile(
            r"(?<![A-Za-z0-9])(resume[_\s-]?screen|candidate[_\s-]?(?:rank|score|screen|resume)|"
            r"job[_\s-]?applicant|hiring[_\s-]?decision|automated[_\s-]?hiring)",
            re.IGNORECASE,
        ),
        deadline="2027-12-02",
    ),
    Rule(
        rule_id="EUAI-A3-002",
        title="Annex III candidate: creditworthiness or lending decisioning",
        article="Annex III (5b)",
        severity="warning",
        category="annex-iii",
        description=(
            "Detected credit scoring, loan underwriting, or risk-pricing "
            "indicators associated with Annex III high-risk systems."
        ),
        remediation=(
            "Declare 'credit-scoring' in approvedCategories, record bias/fairness "
            "evaluation results, and maintain human-in-the-loop review logs."
        ),
        pattern=re.compile(
            r"(?<![A-Za-z0-9])(credit[_\s-]?scor(?:e|ing)|loan[_\s-]?underwrit|"
            r"creditworthiness|insurance[_\s-]?pricing[_\s-]?model)",
            re.IGNORECASE,
        ),
        deadline="2027-12-02",
    ),
    Rule(
        rule_id="EUAI-A3-003",
        title="Annex III candidate: biometric identification or categorization",
        article="Annex III (1)",
        severity="warning",
        category="annex-iii",
        description=(
            "Detected biometric identification, facial recognition, or voiceprint "
            "indicators."
        ),
        remediation=(
            "Confirm whether the use case is prohibited under Article 5 or "
            "classified high-risk under Annex III (1), and document legal basis."
        ),
        pattern=re.compile(
            r"(?<![A-Za-z0-9])(facial[_\s-]?recognition|biometric[_\s-]?identif|"
            r"voiceprint[_\s-]?match|face[_\s-]?embedding)",
            re.IGNORECASE,
        ),
        deadline="2027-12-02",
    ),
    Rule(
        rule_id="EUAI-A3-004",
        title="Annex III candidate: education admissions or grading",
        article="Annex III (3)",
        severity="warning",
        category="annex-iii",
        description=(
            "Detected automated grading, proctoring, or admissions scoring signals."
        ),
        remediation=(
            "Declare 'education' in approvedCategories and document human review "
            "and appeal procedures."
        ),
        pattern=re.compile(
            r"(?<![A-Za-z0-9])(automated[_\s-]?grad(?:e|ing)|exam[_\s-]?proctor|"
            r"admission[s]?[_\s-]?scor(?:e|ing)|student[_\s-]?assessment[_\s-]?ai)",
            re.IGNORECASE,
        ),
        deadline="2027-12-02",
    ),
    Rule(
        rule_id="EUAI-A3-005",
        title="Annex III candidate: medical triage or safety-critical decisioning",
        article="Annex III / Annex I",
        severity="warning",
        category="annex-iii",
        description=(
            "Detected healthcare triage, diagnosis, or clinical decision support "
            "signals that may trigger Annex III or Annex I product obligations."
        ),
        remediation=(
            "Assess Annex I embedded safety legislation (deadline 2028-08-02) and "
            "Annex III obligations, and attach clinical validation evidence."
        ),
        pattern=re.compile(
            r"(?<![A-Za-z0-9])(medical[_\s-]?triage|clinical[_\s-]?decision[_\s-]?support|"
            r"diagnostic[_\s-]?score|emergency[_\s-]?dispatch[_\s-]?ai)",
            re.IGNORECASE,
        ),
        deadline="2027-12-02",
    ),
    Rule(
        rule_id="EUAI-A50-001",
        title="Article 50 disclosure check: user-facing AI interaction",
        article="Article 50 (1)",
        severity="note",
        category="article-50",
        description=(
            "Found chatbot or conversational AI integration. Article 50 requires "
            "clear disclosure when users interact with an AI system."
        ),
        remediation=(
            "Ensure the UI discloses AI interaction clearly and set "
            "system.article50.disclosureConfirmed=true in ai-act.config.json."
        ),
        pattern=re.compile(
            r"\b(chat\.completions|responses\.create|messages\.create|"
            r"streamGenerateContent|generate_content)\b",
            re.IGNORECASE,
        ),
        deadline="2026-08-02",
    ),
    Rule(
        rule_id="EUAI-A50-002",
        title="Article 50 marking check: synthetic media generation",
        article="Article 50 (2)",
        severity="warning",
        category="article-50",
        description=(
            "Found image, audio, or video generation call. Article 50 requires "
            "machine-readable marking or provenance metadata for synthetic outputs."
        ),
        remediation=(
            "Attach C2PA / watermarking metadata on generated assets and confirm "
            "in ai-act.config.json."
        ),
        pattern=re.compile(
            r"\b(images\.generate|audio\.speech|text_to_speech|"
            r"video_generation|deepfake|voice_clone)\b",
            re.IGNORECASE,
        ),
        deadline="2026-08-02",
    ),
)

AI_SDK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai", re.compile(r"\b(?:from\s+openai\s+import|import\s+openai|\"openai\"|'openai')")),
    ("anthropic", re.compile(r"\b(?:from\s+anthropic\s+import|import\s+anthropic|\"@anthropic-ai/sdk\"|'@anthropic-ai/sdk')")),
    ("google-genai", re.compile(r"\b(?:google\.genai|google\.generativeai|@google/genai)\b")),
    ("huggingface", re.compile(r"\b(?:transformers|huggingface_hub)\b")),
    ("langchain", re.compile(r"\b(?:langchain|langgraph)\b")),
    ("mcp", re.compile(r"\b(?:modelcontextprotocol|mcpServers|FastMCP)\b")),
)

UI_EXTENSIONS = frozenset({".html", ".jsx", ".tsx", ".vue", ".svelte"})

UI_DISCLOSURE_WINDOW = 25

UI_AI_WIDGET_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])("
    r"chat[_\s-]?bot|chat[_\s-]?widget|chat[_\s-]?bubble|"
    r"ai[_\s-]?(?:chat|assistant|copilot|widget|bot|helper|composer)|"
    r"assistant[_\s-]?(?:widget|chat|panel|drawer|modal|bubble)|"
    r"copilot[_\s-]?(?:widget|chat|panel|drawer|modal|sidebar)|"
    r"virtual[_\s-]?assistant|ask[_\s-]?ai|talk[_\s-]?to[_\s-]?ai|"
    r"generate[_\s-]?with[_\s-]?ai"
    r")",
    re.IGNORECASE,
)

UI_DISCLOSURE_PATTERN = re.compile(
    r"("
    r"ai[_\s-]+generated|"
    r"generated\s+by\s+(?:an?\s+)?ai|"
    r"powered\s+by\s+(?:an?\s+)?ai|"
    r"automated\s+(?:ai\s+)?assistant|"
    r"virtual\s+ai\s+assistant|"
    r"artificial\s+intelligence|"
    r"you\s+are\s+(?:chatting|interacting|speaking|talking)\s+with\s+(?:an?\s+)?ai|"
    r"talking\s+to\s+(?:an?\s+)?(?:ai|bot|automated)|"
    r"interacting\s+with\s+(?:an?\s+)?(?:ai|automated)|"
    r"created\s+(?:by|with)\s+(?:an?\s+)?ai|"
    r"built\s+with\s+ai|"
    r"ai\s+disclosure|"
    r"not\s+a\s+human|"
    r"automated\s+response|"
    r"synthetic\s+(?:content|media|voice|image)"
    r")",
    re.IGNORECASE,
)

BUILTIN_RULE_IDS = frozenset(r.rule_id for r in RULES) | frozenset({
    "EUAI-A50-CFG",
    "EUAI-A50-UI",
    "EUAI-WAIVER-EXP",
})


def parse_presets(raw_values: Iterable[str] | None) -> tuple[str, ...]:
  """Parse comma-separated or repeated --preset flags."""
  if not raw_values:
    return ()
  selected: list[str] = []
  seen: set[str] = set()
  for raw in raw_values:
    for token in raw.split(","):
      name = token.strip().lower()
      if not name:
        continue
      if name not in PRESET_NAMES:
        valid = ", ".join(PRESET_NAMES)
        raise ValueError(f"Unknown preset '{name}' (expected one of: {valid}).")
      if name not in seen:
        seen.add(name)
        selected.append(name)
  return tuple(selected)


def _parse_rule_pack(
    raw: object,
    source_label: str,
    seen_ids: set[str] | None = None,
) -> tuple[Rule, ...]:
  if not isinstance(raw, dict):
    raise ValueError(f"Rule pack must be a JSON object: {source_label}")

  items = raw.get("rules")
  if not isinstance(items, list):
    raise ValueError(f"Rule pack missing 'rules' list: {source_label}")

  ids_seen = seen_ids if seen_ids is not None else set()
  loaded: list[Rule] = []
  for idx, item in enumerate(items, start=1):
    if not isinstance(item, dict):
      raise ValueError(f"Rule #{idx} in {source_label} must be an object.")

    rule_id = str(item.get("id", "")).strip()
    if not rule_id:
      raise ValueError(f"Rule #{idx} in {source_label} missing non-empty 'id'.")
    if rule_id in BUILTIN_RULE_IDS:
      raise ValueError(f"Custom rule '{rule_id}' collides with a built-in rule ID.")
    if rule_id in ids_seen:
      raise ValueError(f"Duplicate custom rule ID '{rule_id}' in {source_label}.")
    ids_seen.add(rule_id)

    title = str(item.get("title", "")).strip()
    if not title:
      raise ValueError(f"Rule '{rule_id}' missing non-empty 'title'.")

    pattern_text = item.get("pattern")
    if not isinstance(pattern_text, str) or not pattern_text.strip():
      raise ValueError(f"Rule '{rule_id}' missing non-empty regex 'pattern'.")

    severity = str(item.get("severity", "warning")).strip().lower()
    if severity not in VALID_SEVERITIES:
      raise ValueError(
          f"Rule '{rule_id}' has invalid severity '{severity}' "
          f"(expected one of: {', '.join(sorted(VALID_SEVERITIES))})."
      )

    case_insensitive = bool(item.get("caseInsensitive", True))
    flags = re.IGNORECASE if case_insensitive else 0
    try:
      compiled = re.compile(pattern_text, flags)
    except re.error as exc:
      raise ValueError(f"Rule '{rule_id}' has invalid regex '{pattern_text}': {exc}") from exc

    raw_exts = item.get("extensions")
    extensions: tuple[str, ...] | None = None
    if raw_exts is not None:
      if not isinstance(raw_exts, list) or not all(isinstance(e, str) for e in raw_exts):
        raise ValueError(f"Rule '{rule_id}' 'extensions' must be a list of strings.")
      normalized = []
      for ext in raw_exts:
        cleaned = ext.strip().lower()
        if not cleaned:
          continue
        normalized.append(cleaned if cleaned.startswith(".") else f".{cleaned}")
      extensions = tuple(sorted(set(normalized))) if normalized else None

    approved_cat_raw = item.get("approvedCategory")
    approved_cat = (
        str(approved_cat_raw).strip()
        if isinstance(approved_cat_raw, str) and approved_cat_raw.strip()
        else None
    )
    controls = normalize_controls(item.get("controls"), f"Rule '{rule_id}'")

    loaded.append(
        Rule(
            rule_id=rule_id,
            title=title,
            article=str(item.get("article", "Custom Policy")).strip() or "Custom Policy",
            severity=severity,
            category=str(item.get("category", "custom")).strip() or "custom",
            description=str(item.get("description", title)).strip() or title,
            remediation=str(
                item.get(
                    "remediation",
                    "Review finding against your organization's AI governance policy.",
                )
            ).strip(),
            pattern=compiled,
            deadline=str(item.get("deadline", "active")).strip() or "active",
            approved_category=approved_cat,
            extensions=extensions,
            controls=controls,
        )
    )

  return tuple(loaded)


def load_custom_rules(
    path: Path,
    *,
    seen_ids: set[str] | None = None,
) -> tuple[Rule, ...]:
  """Load and validate an org/industry JSON rule pack."""
  raw = json.loads(path.read_text(encoding="utf-8"))
  return _parse_rule_pack(raw, str(path), seen_ids=seen_ids)


def load_preset_rules(
    names: Iterable[str],
    *,
    seen_ids: set[str] | None = None,
) -> tuple[Rule, ...]:
  """Load one or more packaged industry rule-pack presets."""
  parsed = parse_presets(names)
  ids_seen = seen_ids if seen_ids is not None else set()
  loaded: list[Rule] = []
  preset_dir = resources.files("ai_act_gate").joinpath("presets")
  for name in parsed:
    text = preset_dir.joinpath(f"{name}.json").read_text(encoding="utf-8")
    loaded.extend(_parse_rule_pack(json.loads(text), f"preset:{name}", seen_ids=ids_seen))
  return tuple(loaded)
