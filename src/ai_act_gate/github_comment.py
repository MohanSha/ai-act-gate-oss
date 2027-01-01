"""Idempotent GitHub Pull Request comment publisher (stdlib urllib only)."""

from __future__ import annotations

import json
from typing import Any, Callable
import urllib.request

COMMENT_MARKER = "<!-- ai-act-gate-report -->"


def with_marker(body: str) -> str:
  stripped = body.strip()
  if stripped.startswith(COMMENT_MARKER):
    return stripped + "\n"
  return f"{COMMENT_MARKER}\n{stripped}\n"


def _default_http(
    method: str,
    url: str,
    token: str,
    payload: dict[str, Any] | None = None,
) -> Any:
  data = json.dumps(payload).encode("utf-8") if payload is not None else None
  req = urllib.request.Request(
      url,
      data=data,
      method=method,
      headers={
          "Authorization": f"Bearer {token}",
          "Accept": "application/vnd.github+json",
          "Content-Type": "application/json",
          "X-GitHub-Api-Version": "2022-11-28",
      },
  )
  with urllib.request.urlopen(req, timeout=15) as resp:
    raw = resp.read().decode("utf-8")
    return json.loads(raw) if raw else None


def find_existing_comment_id(
    comments: list[dict[str, Any]],
    marker: str = COMMENT_MARKER,
) -> int | None:
  for item in comments:
    if isinstance(item, dict) and marker in str(item.get("body", "")):
      cid = item.get("id")
      if isinstance(cid, int):
        return cid
  return None


def upsert_pr_comment(
    repo: str,
    pr_number: int,
    token: str,
    markdown_body: str,
    api_base: str = "https://api.github.com",
    http_fn: Callable[[str, str, str, dict[str, Any] | None], Any] = _default_http,
) -> tuple[str, int | None]:
  """Create or update the single marked ai-act-gate comment on a GitHub PR."""
  base = api_base.rstrip("/")
  list_url = f"{base}/repos/{repo}/issues/{pr_number}/comments?per_page=100"
  existing = http_fn("GET", list_url, token, None)
  comment_id = find_existing_comment_id(existing if isinstance(existing, list) else [])
  body = with_marker(markdown_body)

  if comment_id is not None:
    patch_url = f"{base}/repos/{repo}/issues/comments/{comment_id}"
    http_fn("PATCH", patch_url, token, {"body": body})
    return "updated", comment_id

  create_url = f"{base}/repos/{repo}/issues/{pr_number}/comments"
  created = http_fn("POST", create_url, token, {"body": body})
  new_id = created.get("id") if isinstance(created, dict) else None
  return "created", new_id if isinstance(new_id, int) else None
