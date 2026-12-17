"""Tests for audit.py CLI, baseline diffing, and CI gating."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import audit


class AuditCLITest(unittest.TestCase):
    def _run_audit(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = audit.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_fail_on_high_and_min_test_pct_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "app"
            (repo / "src").mkdir(parents=True)
            app_js = repo / "src" / "app.js"
            filler = "\n".join(f"export function f{i}() {{ return {i}; }}" for i in range(60))
            app_js.write_text(f"export function run(x) {{ return eval(x); }}\n{filler}\n")

            code, out, _ = self._run_audit([str(repo), "--no-tools", "--fail-on", "high"])
            self.assertEqual(code, 2)
            self.assertIn("GATE: FAIL", out)
            self.assertIn("REMEDIATION", out)

            code, out, _ = self._run_audit(
                [str(Path(__file__).resolve().parent.parent), "--no-tools", "--min-test-pct", "80"]
            )
            self.assertEqual(code, 2)
            self.assertIn("test coverage", out)

            app_js.write_text("export function run(x) { return x + 1; }\n")
            code, out, _ = self._run_audit([str(repo), "--no-tools", "--fail-on", "high", "--min-test-pct", "0"])
            self.assertEqual(code, 0)
            self.assertIn("GATE: PASS", out)

    def test_baseline_save_diff_and_regression_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "app"
            repo.mkdir()
            baseline = Path(tmp) / "baseline.json"
            (repo / "a.js").write_text("export function a() { return 1; }\n")

            code, _, _ = self._run_audit([str(repo), "--no-tools", "--save-baseline", str(baseline)])
            self.assertEqual(code, 0)
            self.assertTrue(baseline.is_file())

            # Unchanged repo -> no regression
            code, out, _ = self._run_audit(
                [str(repo), "--no-tools", "--diff", str(baseline), "--fail-on-regression"]
            )
            self.assertEqual(code, 0)
            self.assertIn("GATE: PASS", out)

            # Introduce a new high-severity finding -> regression fails
            (repo / "b.js").write_text("export function b(x) { return eval(x); }\n")
            code, out, _ = self._run_audit(
                [str(repo), "--no-tools", "--diff", str(baseline), "--fail-on-regression"]
            )
            self.assertEqual(code, 2)
            self.assertIn("new high/med finding(s)", out)

    def test_json_output_structure(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "app"
            repo.mkdir()
            (repo / "a.js").write_text("export function a(x) { return eval(x); }\n")
            code, out, _ = self._run_audit([str(repo), "--no-tools", "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertIn("facts", payload)
            self.assertIn("diff", payload)
            self.assertIn("gate", payload)
            self.assertIn("remediations", payload)
            self.assertEqual(payload["remediations"][0]["rule"], "code-eval")

    def test_missing_path_and_corrupt_json_have_no_traceback(self) -> None:
        scripts_dir = Path(__file__).resolve().parent
        missing = "/tmp/code-audit-does-not-exist-xyz"
        for script in ("scan.py", "render.py", "audit.py"):
            proc = subprocess.run(
                [sys.executable, str(scripts_dir / script), missing],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            bad_json = Path(tmp) / "bad.json"
            bad_json.write_text("{not-valid-json")
            proc = subprocess.run(
                [sys.executable, str(scripts_dir / "render.py"), str(bad_json)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)

    def test_security_facts_skips_fixtures_and_comments(self) -> None:
        import scan as scan_mod

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fixtures").mkdir()
            (root / "fixtures" / "sample.py").write_text(
                "eval(x)\nAPI_KEY = 'supersecretvalue12345'\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                "# eval(commented_out)\nprint('ok')\n",
                encoding="utf-8",
            )
            sec = scan_mod.security_facts(root, root, [], use_tools=False, history=False)
            rules = [(f["rule"], f["sev"], f["file"]) for f in sec["findings"]]
            self.assertIn(("hardcoded-secret", "low", "fixtures/sample.py"), rules)
            self.assertFalse(any(r[0] == "code-eval" for r in rules))

    def test_diff_facts_and_overview_grade_fallback(self) -> None:
        prev = {
            "tests": {"modules_total": 4, "modules_tested": 3, "cases": 5, "untested_largest": [{"path": "a.py", "code": 10}]},
            "shape": {"files": {"over_big": 1}, "duplication": {"pct": 0.0}},
            "security": {"findings": []},
        }
        curr = {
            "tests": {"modules_total": 4, "modules_tested": 2, "cases": 5, "untested_largest": [{"path": "a.py", "code": 10}, {"path": "b.py", "code": 20}]},
            "shape": {"files": {"over_big": 3}, "duplication": {"pct": 2.5}},
            "security": {"findings": []},
        }
        diff = audit.diff_facts(prev, curr)
        self.assertEqual(diff["newly_untested_modules"], ["b.py"])
        self.assertEqual(diff["files_over_600_delta"], 2)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "app"
            repo.mkdir()
            (repo / "a.js").write_text("export function a() { return 1; }\n")
            code, out, _ = self._run_audit([str(repo), "--no-tools", "--page", "overview"])
            self.assertEqual(code, 0)
            self.assertNotIn("STRUCTURE ?", out)
            self.assertRegex(out, r"STRUCTURE [A-F]\b")


if __name__ == "__main__":
    unittest.main()
