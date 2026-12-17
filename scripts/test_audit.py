"""Tests for audit.py CLI, baseline diffing, and CI gating."""
import contextlib
import io
import json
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


if __name__ == "__main__":
    unittest.main()
