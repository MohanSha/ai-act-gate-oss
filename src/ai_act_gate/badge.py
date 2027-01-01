"""Self-contained shields-style SVG evidence badge generator (stdlib only)."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .evidence import verify_ledger

DEFAULT_LABEL = "EU AI Act Evidence"
MAX_LABEL_LEN = 64
VALID_STYLES = frozenset({"flat", "flat-square"})

_COLOR_GREEN = "#2ea043"
_COLOR_AMBER = "#dfb317"
_COLOR_RED = "#e05d44"
_COLOR_LABEL = "#555555"


def _estimate_text_width(text: str) -> int:
  """Deterministic pixel-width heuristic for 11px sans-serif badge text."""
  total = 0.0
  for ch in text:
    if ch in "iIl1.,:;'|!":
      total += 3.6
    elif ch in "·()-/ ":
      total += 4.6
    elif ch in "MWmw":
      total += 8.4
    elif ch.isupper():
      total += 7.0
    else:
      total += 6.1
  return max(44, int(round(total)) + 16)


def _derive_scan_counts(scan_path: Path) -> tuple[int, int]:
  raw = json.loads(scan_path.read_text(encoding="utf-8"))
  if not isinstance(raw, dict):
    raise ValueError(f"Scan JSON must be an object: {scan_path}")
  counts = raw.get("counts")
  if isinstance(counts, dict):
    return int(counts.get("error", 0)), int(counts.get("warning", 0))
  findings = raw.get("findings")
  if isinstance(findings, list):
    err_c = sum(1 for f in findings if isinstance(f, dict) and f.get("severity") == "error")
    warn_c = sum(1 for f in findings if isinstance(f, dict) and f.get("severity") == "warning")
    return err_c, warn_c
  raise ValueError(f"Unrecognized scan JSON schema (missing 'counts' or 'findings'): {scan_path}")


def _count_ledger_entries(ledger_path: Path) -> int:
  return sum(1 for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip())


def compute_badge_status(
    *,
    scan_json: Path | None = None,
    ledger: Path | None = None,
    signing_key: str | None = None,
) -> tuple[str, str]:
  """Return (message, hex_color) describing engineering evidence status only.

  Never emits legal-claim words such as 'compliant', 'certified', or 'approved'.
  """
  if scan_json is None and ledger is None:
    raise ValueError("Provide at least one of --scan-json or --ledger.")

  ledger_ok = False
  ledger_entries = 0
  if ledger is not None:
    ok, _ = verify_ledger(ledger, signing_key=signing_key)
    if not ok:
      return "ledger tampered", _COLOR_RED
    ledger_ok = True
    ledger_entries = _count_ledger_entries(ledger)

  if scan_json is not None:
    if not scan_json.is_file():
      raise ValueError(f"Scan JSON file not found: {scan_json}")
    err_c, warn_c = _derive_scan_counts(scan_json)
    if err_c < 0 or warn_c < 0:
      raise ValueError("Scan JSON finding counts cannot be negative.")
    if err_c > 0:
      return f"action required · {err_c} err", _COLOR_RED
    if warn_c > 0:
      return ("review · ledger verified" if ledger_ok else "review"), _COLOR_AMBER
    return ("0 errors · ledger verified" if ledger_ok else "0 errors · ready"), _COLOR_GREEN

  return f"ledger verified ({ledger_entries})", _COLOR_GREEN


def render_badge_svg(
    *,
    label: str = DEFAULT_LABEL,
    message: str,
    color: str,
    style: str = "flat",
) -> str:
  """Render a self-contained, accessible shields-style SVG badge (zero external assets)."""
  clean_label = label.strip()
  if not clean_label:
    raise ValueError("Badge label must be non-empty.")
  if len(clean_label) > MAX_LABEL_LEN:
    clean_label = clean_label[:MAX_LABEL_LEN]

  clean_style = style.strip().lower()
  if clean_style not in VALID_STYLES:
    raise ValueError(f"Unsupported badge style '{style}' (expected: flat, flat-square).")

  clean_msg = message.strip()
  if not clean_msg:
    raise ValueError("Badge message must be non-empty.")

  left_w = _estimate_text_width(clean_label)
  right_w = _estimate_text_width(clean_msg)
  total_w = left_w + right_w
  left_cx = left_w / 2.0
  right_cx = left_w + right_w / 2.0

  esc_label = html.escape(clean_label, quote=True)
  esc_msg = html.escape(clean_msg, quote=True)
  aria = f"{esc_label}: {esc_msg}"

  msg_fill = "#24292f" if color.lower() == _COLOR_AMBER else "#ffffff"
  shadow_fill = "#ffffff" if color.lower() == _COLOR_AMBER else "#010101"
  shadow_opacity = "0.35" if color.lower() == _COLOR_AMBER else "0.3"
  esc_color = html.escape(color, quote=True)

  if clean_style == "flat-square":
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" '
        f'role="img" aria-label="{aria}">'
        f'<title>{aria}</title>'
        f'<g shape-rendering="crispEdges">'
        f'<rect width="{left_w}" height="20" fill="{_COLOR_LABEL}"/>'
        f'<rect x="{left_w}" width="{right_w}" height="20" fill="{esc_color}"/>'
        f'</g>'
        f'<g fill="#fff" text-anchor="middle" '
        f'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{left_cx:.1f}" y="14" fill="#ffffff">{esc_label}</text>'
        f'<text x="{right_cx:.1f}" y="14" fill="{msg_fill}">{esc_msg}</text>'
        f'</g>'
        f'</svg>\n'
    )

  return (
      f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" '
      f'role="img" aria-label="{aria}">'
      f'<title>{aria}</title>'
      f'<linearGradient id="s" x2="0" y2="100%">'
      f'<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
      f'<stop offset="1" stop-opacity=".1"/>'
      f'</linearGradient>'
      f'<clipPath id="r">'
      f'<rect width="{total_w}" height="20" rx="3" fill="#fff"/>'
      f'</clipPath>'
      f'<g clip-path="url(#r)">'
      f'<rect width="{left_w}" height="20" fill="{_COLOR_LABEL}"/>'
      f'<rect x="{left_w}" width="{right_w}" height="20" fill="{esc_color}"/>'
      f'<rect width="{total_w}" height="20" fill="url(#s)"/>'
      f'</g>'
      f'<g fill="#fff" text-anchor="middle" '
      f'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
      f'<text x="{left_cx:.1f}" y="15" fill="#010101" fill-opacity=".3">{esc_label}</text>'
      f'<text x="{left_cx:.1f}" y="14" fill="#ffffff">{esc_label}</text>'
      f'<text x="{right_cx:.1f}" y="15" fill="{shadow_fill}" fill-opacity="{shadow_opacity}">{esc_msg}</text>'
      f'<text x="{right_cx:.1f}" y="14" fill="{msg_fill}">{esc_msg}</text>'
      f'</g>'
      f'</svg>\n'
  )
