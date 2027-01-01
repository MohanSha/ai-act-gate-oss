"""Unit tests for ai-act-gate."""

from __future__ import annotations

from contextlib import redirect_stdout
from datetime import date
import io
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from ai_act_gate.annex_iv import build_annex_iv_dict, render_annex_iv_markdown
from ai_act_gate.badge import compute_badge_status, render_badge_svg
from ai_act_gate.cli import main
from ai_act_gate.evidence import GENESIS_HASH, _canonical_json, _sha256_hex, append_ledger, render_markdown_report, verify_ledger
from ai_act_gate.frameworks import CONTROLS_DISCLAIMER, parse_frameworks
from ai_act_gate.github_comment import COMMENT_MARKER, upsert_pr_comment
from ai_act_gate.ingest import load_cyclonedx_aibom, load_eval_report
from ai_act_gate.manifest import default_manifest_dict, load_manifest
from ai_act_gate.rollup import build_rollup_dict, compute_rollup_diff, render_rollup_html, render_rollup_markdown
from ai_act_gate.rules import PRESET_NAMES, load_custom_rules, load_preset_rules
from ai_act_gate.sarif import to_sarif
from ai_act_gate.scanner import scan_repository


class AiActGateTests(unittest.TestCase):

  def _write_repo(self, tmp: Path) -> Path:
    app = tmp / "app.py"
    app.write_text(
        "from openai import OpenAI\n"
        "def score_job_applicant(txt):\n"
        "    return OpenAI().responses.create(model='gpt-4.1', input=txt)\n",
        encoding="utf-8",
    )
    cfg = tmp / "ai-act.config.json"
    data = default_manifest_dict("Hiring Copilot")
    data["system"]["article50"]["userFacingChatbot"] = True
    data["system"]["article50"]["disclosureConfirmed"] = False
    cfg.write_text(json.dumps(data), encoding="utf-8")
    return tmp

  def test_detects_annex_iii_sdk_and_manifest_gap(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      root = self._write_repo(Path(td))
      manifest = load_manifest(root / "ai-act.config.json")
      res = scan_repository(root, manifest=manifest)
      self.assertIn("openai", res.detected_sdks)
      rule_ids = {f.rule_id for f in res.findings}
      self.assertIn("EUAI-A3-001", rule_ids)
      self.assertIn("EUAI-A50-001", rule_ids)
      self.assertIn("EUAI-A50-CFG", rule_ids)
      self.assertEqual(res.highest_severity, "error")

  def test_approved_category_and_confirmed_disclosure_clear_findings(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      root = self._write_repo(Path(td))
      cfg_path = root / "ai-act.config.json"
      data = json.loads(cfg_path.read_text(encoding="utf-8"))
      data["approvedCategories"] = ["employment"]
      data["system"]["article50"]["disclosureConfirmed"] = True
      cfg_path.write_text(json.dumps(data), encoding="utf-8")

      res = scan_repository(root, manifest=load_manifest(cfg_path))
      self.assertEqual(res.findings, ())
      self.assertEqual(res.highest_severity, "none")

  def test_sarif_schema_shape(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      root = self._write_repo(Path(td))
      res = scan_repository(root, manifest=load_manifest(root / "ai-act.config.json"))
      sarif = to_sarif(res)
      self.assertEqual(sarif["version"], "2.1.0")
      self.assertEqual(len(sarif["runs"]), 1)
      self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 2)

  def test_ingest_cyclonedx_promptfoo_and_deepeval(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      tmp = Path(td)
      bom_path = tmp / "bom.json"
      bom_path.write_text(json.dumps({
          "bomFormat": "CycloneDX",
          "specVersion": "1.6",
          "components": [
              {"type": "machine-learning-model", "name": "gpt-4.1", "version": "1"},
              {"type": "library", "name": "openai", "version": "1.58.0"},
          ],
      }), encoding="utf-8")
      bom = load_cyclonedx_aibom(bom_path)
      self.assertEqual(bom.component_count, 2)
      self.assertEqual(bom.model_components, ("gpt-4.1@1",))

      pf_path = tmp / "promptfoo.json"
      pf_path.write_text(json.dumps({
          "results": {"stats": {"successes": 9, "failures": 1, "errors": 0}}
      }), encoding="utf-8")
      pf = load_eval_report(pf_path)
      self.assertEqual(pf.framework, "promptfoo")
      self.assertAlmostEqual(pf.pass_rate, 0.9)

      de_path = tmp / "deepeval.json"
      de_path.write_text(json.dumps({
          "test_results": [{"success": True}, {"success": True}, {"success": False}]
      }), encoding="utf-8")
      de = load_eval_report(de_path)
      self.assertEqual(de.framework, "deepeval")
      self.assertEqual(de.passed, 2)
      self.assertEqual(de.failed, 1)

  def test_annex_iv_draft_generation(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      root = self._write_repo(Path(td))
      res = scan_repository(root, manifest=load_manifest(root / "ai-act.config.json"))
      doc = build_annex_iv_dict(res, ledger_hash="abc123", timestamp="2026-12-31T00:00:00Z")
      md = render_annex_iv_markdown(doc)
      self.assertIn("Hiring Copilot", md)
      self.assertIn("TO BE COMPLETED BY OWNER / COUNSEL", md)
      self.assertIn("abc123", md)

  def test_upsert_pr_comment_creates_then_updates(self) -> None:
    calls: list[tuple[str, str, dict | None]] = []

    def fake_create(method, url, token, payload):
      calls.append((method, url, payload))
      if method == "GET":
        return []
      return {"id": 42}

    action, cid = upsert_pr_comment("org/repo", 7, "tok", "## Report", http_fn=fake_create)
    self.assertEqual((action, cid), ("created", 42))
    self.assertTrue(calls[1][2]["body"].startswith(COMMENT_MARKER))

    calls.clear()

    def fake_update(method, url, token, payload):
      calls.append((method, url, payload))
      if method == "GET":
        return [{"id": 42, "body": f"{COMMENT_MARKER}\nold"}]
      return {"id": 42}

    action2, cid2 = upsert_pr_comment("org/repo", 7, "tok", "## Updated", http_fn=fake_update)
    self.assertEqual((action2, cid2), ("updated", 42))
    self.assertEqual(calls[1][0], "PATCH")
    self.assertTrue(calls[1][1].endswith("/comments/42"))

  def test_hash_chained_ledger_and_tamper_detection(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      root = self._write_repo(Path(td))
      ledger = root / "ledger.jsonl"
      res = scan_repository(root, manifest=load_manifest(root / "ai-act.config.json"))
      append_ledger(ledger, res, signing_key="test-secret")
      append_ledger(ledger, res, signing_key="test-secret")

      ok, errors = verify_ledger(ledger, signing_key="test-secret")
      self.assertTrue(ok, errors)

      ok_bad_key, _ = verify_ledger(ledger, signing_key="wrong-secret")
      self.assertFalse(ok_bad_key)

      tampered = ledger.read_text(encoding="utf-8").replace("Hiring Copilot", "Tampered")
      ledger.write_text(tampered, encoding="utf-8")
      ok_tampered, _ = verify_ledger(ledger, signing_key="test-secret")
      self.assertFalse(ok_tampered)

  def test_cli_exit_codes_and_annex_iv(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      root = self._write_repo(Path(td))
      sarif_out = root / "out.sarif"
      ledger = root / "ev.jsonl"
      annex_out = root / "annex.md"
      code_fail = main([
          "scan",
          str(root),
          "--fail-on",
          "error",
          "--sarif-output",
          str(sarif_out),
          "--evidence-ledger",
          str(ledger),
      ])
      self.assertEqual(code_fail, 1)
      self.assertTrue(sarif_out.exists())
      self.assertEqual(main(["verify", str(ledger)]), 0)
      self.assertEqual(main([
          "annex-iv",
          str(root),
          "--evidence-ledger",
          str(ledger),
          "--output",
          str(annex_out),
      ]), 0)
      self.assertTrue(annex_out.exists())
      self.assertIn("Annex IV Technical Documentation", annex_out.read_text(encoding="utf-8"))

  def test_custom_rule_pack_scan_approval_sarif_and_ledger(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      tmp = Path(td)
      (tmp / "lending.py").write_text(
          "def decide(x):\n    return auto_reject_loan(x)\n",
          encoding="utf-8",
      )
      (tmp / "notes.md").write_text("mention auto_reject_loan here\n", encoding="utf-8")
      rules_path = tmp / "org-rules.json"
      rules_path.write_text(json.dumps({
          "schemaVersion": "1.0",
          "rules": [
              {
                  "id": "ORG-FIN-001",
                  "title": "Auto rejection helper",
                  "article": "Annex III (5b)",
                  "severity": "warning",
                  "category": "annex-iii",
                  "pattern": r"\bauto_reject_loan\b",
                  "extensions": [".py"],
                  "approvedCategory": "credit-scoring",
              },
              {
                  "id": "ORG-CASE-002",
                  "title": "Exact case marker",
                  "severity": "note",
                  "pattern": "AUTO_REJECT_LOAN",
                  "caseInsensitive": False,
              },
          ],
      }), encoding="utf-8")

      custom_rules = load_custom_rules(rules_path)
      res = scan_repository(tmp, extra_rules=custom_rules, exclude_files=(rules_path,))
      self.assertEqual([f.rule_id for f in res.findings], ["ORG-FIN-001"])
      self.assertEqual(res.findings[0].path, "lending.py")

      sarif = to_sarif(res)
      sarif_rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
      self.assertIn("ORG-FIN-001", sarif_rule_ids)
      self.assertIn("ORG-CASE-002", sarif_rule_ids)

      ledger = tmp / "ledger.jsonl"
      entry = append_ledger(ledger, res)
      self.assertEqual(entry["customRuleIds"], ["ORG-FIN-001", "ORG-CASE-002"])
      ok, errs = verify_ledger(ledger)
      self.assertTrue(ok, errs)

      # approvedCategory on custom rule clears it when declared in manifest.
      cfg_path = tmp / "ai-act.config.json"
      cfg = default_manifest_dict("Lending Engine")
      cfg["approvedCategories"] = ["credit-scoring"]
      cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
      res_approved = scan_repository(
          tmp,
          manifest=load_manifest(cfg_path),
          extra_rules=custom_rules,
          exclude_files=(rules_path,),
      )
      self.assertEqual(res_approved.findings, ())

  def test_custom_rule_pack_validation_and_cli_error(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      tmp = Path(td)
      bad_cases = [
          {"rules": [{"id": "EUAI-A3-001", "title": "Collision", "pattern": "foo"}]},
          {"rules": [
              {"id": "DUP-1", "title": "A", "pattern": "foo"},
              {"id": "DUP-1", "title": "B", "pattern": "bar"},
          ]},
          {"rules": [{"id": "BAD-RE", "title": "Bad", "pattern": "[unclosed"}]},
          {"rules": [{"id": "BAD-SEV", "title": "Bad", "pattern": "x", "severity": "critical"}]},
          {"rules": [{"id": "", "title": "Empty ID", "pattern": "x"}]},
      ]
      for idx, payload in enumerate(bad_cases):
        p = tmp / f"bad-{idx}.json"
        p.write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaises(ValueError):
          load_custom_rules(p)

      self.assertEqual(main(["scan", str(tmp), "--rules-file", str(tmp / "missing.json")]), 2)

  def test_article50_ui_disclosure_check(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      tmp = Path(td)
      # Missing disclosure across .html, .jsx, .tsx, .vue, .svelte
      (tmp / "bad.html").write_text('<div id="chat-widget"><input /></div>\n', encoding="utf-8")
      (tmp / "bad.jsx").write_text('export const A = () => <ChatWidget />;\n', encoding="utf-8")
      (tmp / "bad.tsx").write_text('export const B = () => <section className="ai-assistant" />;\n', encoding="utf-8")
      (tmp / "bad.vue").write_text('<template><div class="copilot-panel"></div></template>\n', encoding="utf-8")
      (tmp / "bad.svelte").write_text('<button>Ask AI</button>\n', encoding="utf-8")
      # Nearby disclosure clears warning
      (tmp / "good.tsx").write_text(
          '<div className="chat-widget">\n'
          '  <p>Powered by AI — responses are automated.</p>\n'
          '</div>\n',
          encoding="utf-8",
      )
      # Disclosure too far away (>25 lines) still triggers warning
      filler = "\n".join(f"<p>row {i}</p>" for i in range(40))
      (tmp / "far.html").write_text(
          f'<div class="chatbot"></div>\n{filler}\n<footer>AI-generated</footer>\n',
          encoding="utf-8",
      )
      # Second undisclosed widget later in file still triggers
      (tmp / "mixed.html").write_text(
          '<div class="chatbot">Automated assistant</div>\n'
          f'{filler}\n'
          '<div class="ai-assistant"></div>\n',
          encoding="utf-8",
      )
      # Non-UI extension and non-AI labels stay quiet
      (tmp / "backend.py").write_text("class ChatWidget:\n    pass\n", encoding="utf-8")
      (tmp / "plain.html").write_text(
          '<div class="main-chat-list">Email assistant notes</div>\n',
          encoding="utf-8",
      )

      res = scan_repository(tmp)
      ui_findings = {f.path: f for f in res.findings if f.rule_id == "EUAI-A50-UI"}
      self.assertEqual(
          set(ui_findings),
          {"bad.html", "bad.jsx", "bad.tsx", "bad.vue", "bad.svelte", "far.html", "mixed.html"},
      )
      self.assertTrue(all(f.severity == "warning" for f in ui_findings.values()))
      self.assertGreater(ui_findings["mixed.html"].line, 30)

      sarif = to_sarif(res)
      sarif_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
      self.assertIn("EUAI-A50-UI", sarif_ids)

      # Non-blocking at default --fail-on error; blocking at --fail-on warning.
      self.assertEqual(main(["scan", str(tmp), "--fail-on", "error"]), 0)
      self.assertEqual(main(["scan", str(tmp), "--fail-on", "warning"]), 1)

  def test_rollup_multi_repo_html_markdown_and_xss_escape(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      tmp = Path(td)
      # Repo A: scan JSON (clean, ready, XSS payload in system name)
      repo_a = tmp / "repo-a"
      repo_a.mkdir()
      (repo_a / "clean.py").write_text("print('ok')\n", encoding="utf-8")
      cfg_a = default_manifest_dict('Safe <script>alert(1)</script> App')
      cfg_a["system"]["article50"]["disclosureConfirmed"] = True
      (repo_a / "ai-act.config.json").write_text(json.dumps(cfg_a), encoding="utf-8")
      scan_a_buf = io.StringIO()
      with redirect_stdout(scan_a_buf):
        self.assertEqual(main(["scan", str(repo_a), "--format", "json"]), 0)
      scan_a_path = tmp / "repo-a-scan.json"
      scan_a_path.write_text(scan_a_buf.getvalue(), encoding="utf-8")

      # Repo B: Annex IV JSON (warning via EUAI-A50-UI)
      repo_b = tmp / "repo-b"
      repo_b.mkdir()
      (repo_b / "Widget.tsx").write_text('export const W = () => <ChatWidget />;\n', encoding="utf-8")
      cfg_b = default_manifest_dict("Support Widget")
      cfg_b["system"]["article50"]["disclosureConfirmed"] = True
      (repo_b / "ai-act.config.json").write_text(json.dumps(cfg_b), encoding="utf-8")
      annex_b_path = tmp / "repo-b-annex-iv.json"
      self.assertEqual(main([
          "annex-iv", str(repo_b), "--format", "json", "--output", str(annex_b_path),
      ]), 0)

      # Repo C: JSONL ledger (verified)
      repo_c = tmp / "repo-c"
      repo_c.mkdir()
      self._write_repo(repo_c)
      ledger_c_path = tmp / "repo-c-ledger.jsonl"
      res_c = scan_repository(repo_c, manifest=load_manifest(repo_c / "ai-act.config.json"))
      append_ledger(ledger_c_path, res_c)

      # Repo D: tampered JSONL ledger
      ledger_d_path = tmp / "repo-d-ledger.jsonl"
      append_ledger(ledger_d_path, res_c)
      ledger_d_path.write_text(
          ledger_d_path.read_text(encoding="utf-8").replace("Hiring Copilot", "Tampered Copilot"),
          encoding="utf-8",
      )

      # Unrelated JSON in same dir should be skipped during directory expansion.
      (tmp / "package.json").write_text('{"name": "unrelated"}', encoding="utf-8")

      doc = build_rollup_dict(
          [tmp],
          title="Partner Portfolio <Q1>",
          org="Nordic DPO Advisory",
          timestamp="2026-12-31T23:00:00Z",
      )
      self.assertEqual(doc["summary"]["repoCount"], 4)
      self.assertEqual(doc["summary"]["ledgersCheckable"], 2)
      self.assertEqual(doc["summary"]["ledgersVerified"], 1)
      self.assertEqual(doc["summary"]["ledgersBroken"], 1)
      # Worst-first ordering puts action-required entries first.
      self.assertEqual(doc["repositories"][0]["status"], "action-required")

      md = render_rollup_markdown(doc)
      self.assertIn("Partner Portfolio <Q1>", md)
      self.assertIn("Nordic DPO Advisory", md)
      self.assertIn("TAMPERED", md)

      html_out = render_rollup_html(doc)
      self.assertNotIn("<script>alert(1)</script>", html_out)
      self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
      self.assertNotIn("http://", html_out)
      self.assertNotIn("https://", html_out)
      self.assertIn("@media print", html_out)
      self.assertIn("Nordic DPO Advisory", html_out)

      out_html = tmp / "out" / "dash.html"
      out_md = tmp / "out" / "dash.md"
      out_json = tmp / "out" / "dash.json"
      code = main([
          "rollup",
          str(scan_a_path),
          str(annex_b_path),
          str(ledger_c_path),
          "--html-output", str(out_html),
          "--markdown-output", str(out_md),
          "--json-output", str(out_json),
          "--fail-on", "error",
      ])
      self.assertEqual(code, 1)
      self.assertTrue(out_html.exists())
      self.assertTrue(out_md.exists())
      self.assertTrue(out_json.exists())

      # Explicit unrecognized JSON returns exit code 2.
      self.assertEqual(main(["rollup", str(tmp / "package.json")]), 2)

  def test_rollup_supports_legacy_v02_scan_json(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      tmp = Path(td)
      legacy = tmp / "legacy-svc.json"
      legacy.write_text(json.dumps({
          "filesScanned": 12,
          "detectedSdks": ["openai"],
          "counts": {"error": 0, "warning": 1, "note": 0},
          "highestSeverity": "warning",
          "findings": [{
              "rule_id": "EUAI-A3-001",
              "article": "Annex III (4)",
              "severity": "warning",
              "category": "annex-iii",
              "path": "hr.py",
              "line": 7,
              "deadline": "2027-12-02",
          }],
      }), encoding="utf-8")
      doc = build_rollup_dict([legacy], timestamp="2026-12-31T23:00:00Z")
      self.assertEqual(doc["summary"]["repoCount"], 1)
      rec = doc["repositories"][0]
      self.assertEqual(rec["systemName"], "legacy-svc")
      self.assertEqual(rec["status"], "review")
      self.assertEqual(rec["findings"][0]["location"], "hr.py:7")

  def test_version_is_050(self) -> None:
    buf = io.StringIO()
    with self.assertRaises(SystemExit) as ctx:
      with redirect_stdout(buf):
        main(["--version"])
    self.assertEqual(ctx.exception.code, 0)
    self.assertIn("0.5.0", buf.getvalue())

  def test_cross_framework_mappings_and_filtering(self) -> None:
    self.assertEqual(parse_frameworks(["iso42001,nist-ai-rmf"]), ("iso42001", "nist-ai-rmf"))
    self.assertEqual(parse_frameworks(["all"]), ("iso42001", "nist-ai-rmf"))
    with self.assertRaises(ValueError):
      parse_frameworks(["soc2-madeup"])

    with tempfile.TemporaryDirectory() as td:
      root = self._write_repo(Path(td))
      rules_path = Path(td) / "custom-ext.json"
      rules_path.write_text(json.dumps({
          "rules": [{
              "id": "ORG-CTRL-001",
              "title": "Custom rule with controls",
              "severity": "note",
              "pattern": "score_job_applicant",
              "controls": {
                  "iso42001": ["A.6.2.4"],
                  "nist-ai-rmf": ["MEASURE 2.11"],
              },
          }]
      }), encoding="utf-8")
      custom_rules = load_custom_rules(rules_path)
      manifest = load_manifest(root / "ai-act.config.json")

      # Filter to iso42001 only.
      res_iso = scan_repository(
          root,
          manifest=manifest,
          extra_rules=custom_rules,
          exclude_files=(rules_path,),
          frameworks=("iso42001",),
      )
      for f in res_iso.findings:
        self.assertIn("iso42001", f.controls)
        self.assertNotIn("nist-ai-rmf", f.controls)

      # Both frameworks across Markdown, SARIF, Annex IV, and ledger.
      res_both = scan_repository(
          root,
          manifest=manifest,
          extra_rules=custom_rules,
          exclude_files=(rules_path,),
          frameworks=("iso42001", "nist-ai-rmf"),
      )
      md = render_markdown_report(res_both)
      self.assertIn("iso42001, nist-ai-rmf", md)
      self.assertIn("Controls *(indicative)*", md)
      self.assertIn(CONTROLS_DISCLAIMER, md)

      sarif = to_sarif(res_both)
      self.assertEqual(sarif["runs"][0]["properties"]["frameworks"], ["iso42001", "nist-ai-rmf"])
      self.assertTrue(all("controls" in r["properties"] for r in sarif["runs"][0]["results"]))

      annex_doc = build_annex_iv_dict(res_both, timestamp="2026-12-31T00:00:00Z")
      self.assertIn("A.5.4", annex_doc["sections"]["4_riskManagementAndValidation"]["controlCoverage"]["iso42001"])
      annex_md = render_annex_iv_markdown(annex_doc)
      self.assertIn("Cross-Framework Control References", annex_md)
      self.assertIn("MEASURE 2.11", annex_md)

      ledger = Path(td) / "ledger.jsonl"
      entry = append_ledger(ledger, res_both)
      self.assertEqual(entry["schemaVersion"], "1.3")
      self.assertEqual(entry["frameworks"], ["iso42001", "nist-ai-rmf"])
      self.assertTrue(verify_ledger(ledger)[0])

      # Rollup aggregates control hotspots.
      rollup_doc = build_rollup_dict([ledger], timestamp="2026-12-31T00:00:00Z")
      self.assertIn("iso42001", rollup_doc["frameworks"])
      self.assertTrue(rollup_doc["controlHotspots"])
      self.assertIn("Cross-Framework Control Signals", render_rollup_html(rollup_doc))
      self.assertIn("Cross-Framework Control Signals", render_rollup_markdown(rollup_doc))

      # Bad controls metadata in custom rule rejected.
      bad_rules = Path(td) / "bad-ctrl.json"
      bad_rules.write_text(json.dumps({
          "rules": [{"id": "BAD-CTRL", "title": "Bad", "pattern": "x", "controls": {"iso42001": "A.5.4"}}]
      }), encoding="utf-8")
      with self.assertRaises(ValueError):
        load_custom_rules(bad_rules)

      # CLI unknown framework exits 2.
      self.assertEqual(main(["scan", str(root), "--framework", "unknown-fw"]), 2)

  def test_industry_presets_and_custom_collision(self) -> None:
    all_rules = load_preset_rules(PRESET_NAMES)
    self.assertEqual(len(all_rules), 9)
    with self.assertRaises(ValueError):
      load_preset_rules(["nonexistent-preset"])

    with tempfile.TemporaryDirectory() as td:
      tmp = Path(td)
      (tmp / "hr.py").write_text(
          "score = interview_emotion_scoring(clip)\n"
          "plan = auto_layoff_employee(emp)\n",
          encoding="utf-8",
      )
      (tmp / "fin.py").write_text(
          "auto_reject_loan(app)\n"
          "w = zip_code_risk_weight(z)\n",
          encoding="utf-8",
      )
      (tmp / "hc.py").write_text(
          "s = symptom_triage_score(vitals)\n"
          "r = readmission_risk_model(patient)\n",
          encoding="utf-8",
      )
      res = scan_repository(tmp, extra_rules=all_rules, presets=PRESET_NAMES, frameworks=("iso42001",))
      ids = {f.rule_id for f in res.findings}
      self.assertTrue({
          "PRESET-HR-001",
          "PRESET-HR-003",
          "PRESET-FIN-001",
          "PRESET-FIN-002",
          "PRESET-HC-001",
          "PRESET-HC-003",
      }.issubset(ids))
      hr_hit = next(f for f in res.findings if f.rule_id == "PRESET-HR-001")
      self.assertIn("iso42001", hr_hit.controls)

      # Preset + custom rule ID collision fails with exit code 2.
      colliding = tmp / "collide.json"
      colliding.write_text(json.dumps({
          "rules": [{"id": "PRESET-HR-001", "title": "Collision", "pattern": "foo"}]
      }), encoding="utf-8")
      self.assertEqual(
          main(["scan", str(tmp), "--preset", "hr", "--rules-file", str(colliding)]),
          2,
      )
      self.assertEqual(main(["scan", str(tmp), "--preset", "bad-preset"]), 2)

  def test_time_boxed_waivers_active_expiring_expired_and_validation(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      tmp = Path(td)
      (tmp / "src").mkdir()
      (tmp / "src" / "a.py").write_text("score = credit_score(x)\n", encoding="utf-8")
      (tmp / "other.py").write_text("score = credit_score(y)\n", encoding="utf-8")
      (tmp / "hr.py").write_text("screen = resume_screen(doc)\n", encoding="utf-8")
      (tmp / "bio.py").write_text("id_val = facial_recognition(img)\n", encoding="utf-8")

      cfg_path = tmp / "ai-act.config.json"
      cfg = default_manifest_dict("Waiver Test System")
      cfg["waivers"] = [
          {
              "ruleId": "EUAI-A3-002",
              "path": "src/",
              "reason": "Legacy path slated for refactor.",
              "approver": "dpo@example.com",
              "expiresAt": "2027-06-30",
          },
          {
              "ruleId": "EUAI-A3-001",
              "path": "hr.py",
              "reason": "Expiring soon waiver.",
              "approver": "legal@example.com",
              "expiresAt": "2027-01-15",
          },
          {
              "ruleId": "EUAI-A3-003",
              "path": "bio.py",
              "reason": "Stale expired waiver.",
              "approver": "sec@example.com",
              "expiresAt": "2026-12-01",
          },
      ]
      cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
      manifest = load_manifest(cfg_path)

      res = scan_repository(
          tmp,
          manifest=manifest,
          frameworks=("iso42001",),
          as_of=date(2026, 12, 31),
      )
      self.assertEqual(res.waivers_active, 2)
      self.assertEqual(res.waivers_expiring_soon, 1)
      self.assertEqual(res.waivers_expired, 1)

      # Active prefix waiver suppressed src/a.py only; other.py stays open.
      suppressed_pairs = {(s.rule_id, s.path) for s in res.suppressed_findings}
      self.assertEqual(suppressed_pairs, {("EUAI-A3-002", "src/a.py"), ("EUAI-A3-001", "hr.py")})

      open_pairs = {(f.rule_id, f.path, f.severity) for f in res.findings}
      self.assertIn(("EUAI-A3-002", "other.py", "warning"), open_pairs)
      # Expired waiver does NOT suppress bio.py and emits error EUAI-WAIVER-EXP.
      self.assertIn(("EUAI-A3-003", "bio.py", "warning"), open_pairs)
      self.assertIn(("EUAI-WAIVER-EXP", "ai-act.config.json", "error"), open_pairs)
      # Expiring-soon waiver emits warning EUAI-WAIVER-EXP.
      self.assertIn(("EUAI-WAIVER-EXP", "ai-act.config.json", "warning"), open_pairs)

      md = render_markdown_report(res)
      self.assertIn("Suppressed Findings (Active Waivers)", md)
      self.assertIn("dpo@example.com", md)

      sarif = to_sarif(res)
      self.assertIn("EUAI-WAIVER-EXP", {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]})

      annex_doc = build_annex_iv_dict(res, timestamp="2026-12-31T00:00:00Z")
      self.assertEqual(annex_doc["sections"]["4_riskManagementAndValidation"]["waivers"]["suppressedCount"], 2)
      self.assertIn("Time-Boxed Waivers & Suppressed Findings", render_annex_iv_markdown(annex_doc))

      ledger = tmp / "ev.jsonl"
      entry = append_ledger(ledger, res)
      self.assertEqual(entry["waivers"]["suppressedCount"], 2)
      self.assertTrue(verify_ledger(ledger)[0])

      # Validation failures: bad date, missing approver, missing reason, invalid --as-of
      bad_waivers = [
          [{"ruleId": "EUAI-A3-001", "reason": "r", "approver": "a", "expiresAt": "2026-02-30"}],
          [{"ruleId": "EUAI-A3-001", "reason": "r", "approver": "a", "expiresAt": "2027-1-5"}],
          [{"ruleId": "EUAI-A3-001", "reason": "r", "approver": "a", "expiresAt": "2027-01-05T00:00:00Z"}],
          [{"ruleId": "EUAI-A3-001", "reason": "", "approver": "a", "expiresAt": "2027-01-05"}],
          [{"ruleId": "EUAI-A3-001", "reason": "r", "approver": "", "expiresAt": "2027-01-05"}],
          [{"ruleId": "EUAI-WAIVER-EXP", "reason": "r", "approver": "a", "expiresAt": "2027-01-05"}],
      ]
      for idx, wlist in enumerate(bad_waivers):
        bad_cfg = default_manifest_dict("Bad")
        bad_cfg["waivers"] = wlist
        bp = tmp / f"bad-{idx}.json"
        bp.write_text(json.dumps(bad_cfg), encoding="utf-8")
        with self.assertRaises(ValueError):
          load_manifest(bp)

      self.assertEqual(main(["scan", str(tmp), "--as-of", "2026/12/31"]), 2)

  def test_rollup_baseline_trend_diff_and_xss_escape(self) -> None:
    baseline = {
        "generatedAt": '2026-11-30T00:00:00Z<img src=x onerror=alert(1)>',
        "summary": {
            "repoCount": 2,
            "portfolioReadinessScore": 75,
            "findingCounts": {"error": 0, "warning": 1, "note": 0},
            "statusCounts": {"actionRequired": 0, "review": 1, "ready": 1},
            "ledgersBroken": 0,
        },
        "repositories": [
            {
                "repoId": "repo-alpha",
                "systemName": "Alpha",
                "sourceType": "ledger-jsonl",
                "sourceFile": "alpha.jsonl",
                "status": "ready",
                "readinessScore": 100,
                "counts": {"error": 0, "warning": 0, "note": 0},
                "detectedSdks": ["openai"],
                "aibom": {"present": True, "componentCount": 2, "modelComponents": ["gpt-4.1@1"]},
                "ledger": {"present": True, "verified": True, "entries": 2, "latestHash": "aaa"},
            },
            {
                "repoId": "repo-beta",
                "systemName": "Beta",
                "sourceType": "scan-json",
                "sourceFile": "beta.json",
                "status": "review",
                "readinessScore": 50,
                "counts": {"error": 0, "warning": 1, "note": 0},
                "detectedSdks": ["anthropic"],
                "aibom": {"present": False, "componentCount": 0, "modelComponents": []},
                "ledger": {"present": False, "verified": None, "entries": 0, "latestHash": None},
            },
        ],
    }
    current = {
        "schemaVersion": "1.1",
        "title": "December Portfolio",
        "organization": "Example Advisory",
        "generatedAt": "2026-12-31T00:00:00Z",
        "generator": {"name": "ai-act-gate", "version": "0.4.0"},
        "disclaimer": "Engineering summary only.",
        "frameworks": [],
        "controlsDisclaimer": None,
        "summary": {
            "repoCount": 2,
            "portfolioReadinessScore": 50,
            "highestSeverity": "error",
            "findingCounts": {"error": 1, "warning": 0, "note": 0},
            "statusCounts": {"actionRequired": 1, "review": 0, "ready": 1},
            "disclosureConfirmed": 2,
            "disclosureUnconfirmed": 0,
            "aibomCoverage": 1,
            "evalCoverage": 1,
            "averageEvalPassRate": 0.9,
            "ledgersPresent": 1,
            "ledgersVerified": 0,
            "ledgersBroken": 1,
            "ledgersCheckable": 1,
            "waiversActive": 0,
            "waiversSuppressed": 0,
            "waiversExpiringSoon": 0,
            "waiversExpired": 0,
        },
        "sdkInventory": [{"sdk": "openai", "repos": 1}, {"sdk": "<script>x</script>", "repos": 1}],
        "ruleHotspots": [],
        "controlHotspots": [],
        "repositories": [
            {
                "repoId": "repo-alpha",
                "systemName": "Alpha",
                "sourceType": "ledger-jsonl",
                "sourceFile": "alpha.jsonl",
                "owner": "team-a",
                "riskTier": "limited",
                "status": "action-required",
                "readinessScore": 30,
                "counts": {"error": 1, "warning": 0, "note": 0},
                "disclosureStatus": "confirmed",
                "filesScanned": 5,
                "detectedSdks": ["openai", "<script>x</script>"],
                "findings": [],
                "waivers": {"active": 0, "suppressedCount": 0, "expiringSoon": 0, "expired": 0},
                "aibom": {"present": True, "componentCount": 2, "modelComponents": ["gpt-5@<b>1</b>"]},
                "evaluation": {"present": True, "framework": "promptfoo", "passRate": 0.9, "passed": 9, "total": 10},
                "ledger": {"present": True, "verified": False, "entries": 3, "latestHash": "bbb"},
                "timestamp": "2026-12-31T00:00:00Z",
            },
            {
                "repoId": "repo-gamma",
                "systemName": "Gamma",
                "sourceType": "scan-json",
                "sourceFile": "gamma.json",
                "owner": "team-g",
                "riskTier": "minimal",
                "status": "ready",
                "readinessScore": 70,
                "counts": {"error": 0, "warning": 0, "note": 0},
                "disclosureStatus": "confirmed",
                "filesScanned": 2,
                "detectedSdks": [],
                "findings": [],
                "waivers": {"active": 0, "suppressedCount": 0, "expiringSoon": 0, "expired": 0},
                "aibom": {"present": False, "componentCount": 0, "modelComponents": []},
                "evaluation": {"present": False, "framework": None, "passRate": None, "passed": 0, "total": 0},
                "ledger": {"present": False, "verified": None, "entries": 0, "latestHash": None},
                "timestamp": "2026-12-31T00:00:00Z",
            },
        ],
    }
    diff = compute_rollup_diff(current, baseline)
    self.assertEqual(diff["readinessScoreDelta"], -25)
    self.assertEqual(diff["findingDeltas"]["error"], 1)
    self.assertEqual(diff["findingDeltas"]["warning"], -1)
    self.assertEqual(diff["brokenLedgerDelta"], 1)
    self.assertEqual(diff["ledgerRegressions"], ["Alpha"])
    self.assertEqual(diff["sdkChanges"]["added"], ["<script>x</script>"])
    self.assertEqual(diff["sdkChanges"]["removed"], ["anthropic"])
    self.assertEqual(diff["modelChanges"]["added"], ["gpt-5@<b>1</b>"])
    self.assertEqual(diff["modelChanges"]["removed"], ["gpt-4.1@1"])
    self.assertEqual(diff["changeCounts"], {"regressed": 1, "improved": 0, "added": 1, "removed": 1})

    current["trend"] = diff
    md = render_rollup_markdown(current)
    self.assertIn("Trend vs. Baseline", md)
    self.assertIn("Ledger regressions detected:", md)

    html_out = render_rollup_html(current)
    self.assertNotIn("<img src=x onerror=alert(1)>", html_out)
    self.assertNotIn("<script>x</script>", html_out)
    self.assertNotIn("gpt-5@<b>1</b>", html_out)
    self.assertIn("&lt;script&gt;x&lt;/script&gt;", html_out)
    self.assertNotIn("http://", html_out)
    self.assertNotIn("https://", html_out)

    with tempfile.TemporaryDirectory() as td:
      tmp = Path(td)
      bad_base = tmp / "bad-baseline.json"
      bad_base.write_text('{"wrong": true}', encoding="utf-8")
      scan_p = tmp / "s.json"
      scan_p.write_text(json.dumps({"filesScanned": 1, "findings": []}), encoding="utf-8")
      self.assertEqual(main(["rollup", str(scan_p), "--baseline", str(bad_base)]), 2)

  def test_verify_legacy_v11_ledger_still_passes(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      ledger = Path(td) / "legacy-v11.jsonl"
      payload = {
          "schemaVersion": "1.1",
          "tool": {"name": "ai-act-gate", "version": "0.2.0"},
          "timestamp": "2026-12-30T00:00:00Z",
          "commit": "deadbeef",
          "filesScanned": 3,
          "detectedSdks": ["openai"],
          "summary": {"error": 0, "warning": 0, "note": 0, "highestSeverity": "none"},
          "manifest": None,
          "externalEvidence": {"aibom": None, "evaluation": None},
          "findings": [],
          "prevHash": GENESIS_HASH,
      }
      entry = dict(payload)
      entry["entryHash"] = _sha256_hex(_canonical_json(payload))
      ledger.write_text(json.dumps(entry, sort_keys=True) + "\n", encoding="utf-8")
      ok, errs = verify_ledger(ledger)
      self.assertTrue(ok, errs)

  def test_badge_svg_statuses_xml_xss_and_cli(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      tmp = Path(td)
      clean_scan = tmp / "clean.json"
      clean_scan.write_text(json.dumps({"counts": {"error": 0, "warning": 0, "note": 0}, "findings": []}), encoding="utf-8")
      warn_scan = tmp / "warn.json"
      warn_scan.write_text(json.dumps({"counts": {"error": 0, "warning": 2, "note": 0}, "findings": []}), encoding="utf-8")
      err_scan = tmp / "err.json"
      err_scan.write_text(json.dumps({"counts": {"error": 3, "warning": 1, "note": 0}, "findings": []}), encoding="utf-8")

      repo_dir = tmp / "repo"
      repo_dir.mkdir()
      root = self._write_repo(repo_dir)
      ledger = tmp / "ledger.jsonl"
      res = scan_repository(root, manifest=load_manifest(root / "ai-act.config.json"))
      append_ledger(ledger, res)
      append_ledger(ledger, res)

      tampered = tmp / "tampered.jsonl"
      tampered.write_text(
          ledger.read_text(encoding="utf-8").replace("Hiring Copilot", "Tampered"),
          encoding="utf-8",
      )

      self.assertEqual(compute_badge_status(ledger=ledger), ("ledger verified (2)", "#2ea043"))
      self.assertEqual(compute_badge_status(ledger=tampered), ("ledger tampered", "#e05d44"))
      self.assertEqual(compute_badge_status(scan_json=clean_scan, ledger=tampered), ("ledger tampered", "#e05d44"))
      self.assertEqual(compute_badge_status(scan_json=clean_scan), ("0 errors · ready", "#2ea043"))
      self.assertEqual(compute_badge_status(scan_json=clean_scan, ledger=ledger), ("0 errors · ledger verified", "#2ea043"))
      self.assertEqual(compute_badge_status(scan_json=warn_scan), ("review", "#dfb317"))
      self.assertEqual(compute_badge_status(scan_json=warn_scan, ledger=ledger), ("review · ledger verified", "#dfb317"))
      self.assertEqual(compute_badge_status(scan_json=err_scan, ledger=ledger), ("action required · 3 err", "#e05d44"))

      with self.assertRaises(ValueError):
        compute_badge_status()
      self.assertEqual(main(["badge", "--output", str(tmp / "none.svg")]), 2)

      for style in ("flat", "flat-square"):
        msg, color = compute_badge_status(scan_json=warn_scan, ledger=ledger)
        svg = render_badge_svg(
            label='EU AI <script>"x"</script>',
            message=msg,
            color=color,
            style=style,
        )
        parsed = ET.fromstring(svg)
        self.assertEqual(parsed.attrib.get("role"), "img")
        self.assertNotIn("<script>", svg)
        self.assertIn("&lt;script&gt;", svg)
        self.assertNotIn("href=", svg.lower())
        self.assertNotIn("src=", svg.lower())
        self.assertNotIn("https://", svg.lower())
        for forbidden in ("compliant", "certified", "approved"):
          self.assertNotIn(forbidden, svg.lower())

      scan_json_out = tmp / "out" / "scan.json"
      self.assertEqual(main(["scan", str(root), "--fail-on", "never", "--json-output", str(scan_json_out)]), 0)
      self.assertTrue(scan_json_out.exists())

      badge_out = tmp / "out" / "badge.svg"
      self.assertEqual(main([
          "badge",
          "--scan-json", str(scan_json_out),
          "--ledger", str(ledger),
          "--style", "flat-square",
          "--output", str(badge_out),
      ]), 0)
      badge_svg = badge_out.read_text(encoding="utf-8")
      ET.fromstring(badge_svg)
      self.assertIn("action required", badge_svg)

      buf = io.StringIO()
      with redirect_stdout(buf):
        self.assertEqual(main(["badge", "--ledger", str(ledger), "--output", "-"]), 0)
      ET.fromstring(buf.getvalue())
      self.assertIn("ledger verified (2)", buf.getvalue())


if __name__ == "__main__":
  unittest.main()
