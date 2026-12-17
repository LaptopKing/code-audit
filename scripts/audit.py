#!/usr/bin/env python3
"""Standalone 1-command code-audit CLI with baseline diffing, remediation hints, and CI gating."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

import render
import scan

SEV_RANK = {"low": 1, "med": 2, "high": 3}

REMEDIATION = {
    "cmd-injection": "Pass argument arrays (shell=False / execFile) instead of interpolating shell strings.",
    "code-eval": "Remove eval/new Function; use JSON.parse, ast.literal_eval, or an explicit dispatch table.",
    "path-traversal": "Resolve against an allowed base directory and verify relative_to(base) before file I/O.",
    "open-redirect": "Validate redirect targets against an allowlist of relative paths or trusted hosts.",
    "nosql-injection": "Pick explicit fields and coerce types instead of passing req.body/req.query directly.",
    "regex-dos": "Escape user input with re.escape/escapeRegExp or use fixed patterns.",
    "xss": "Render text safely or sanitize HTML with DOMPurify before v-html/innerHTML.",
    "tls-off": "Enable TLS certificate verification in production; never disable rejectUnauthorized/verify.",
    "cors-any": "Restrict CORS origin to explicit trusted domains instead of '*'.",
    "hardcoded-secret": "Move secrets to environment variables or a secret manager and rotate exposed keys.",
    "unsafe-deserialize": "Use json.loads or yaml.safe_load instead of pickle.loads / unsafe yaml.load.",
    "weak-hash": "Use sha256+ for integrity or bcrypt/argon2/scrypt for passwords.",
    "vulnerable-dependency": "Upgrade the affected package to a patched version and regenerate the lockfile.",
}


def _test_pct(facts: dict) -> float:
    t = facts.get("tests", {})
    total = t.get("modules_total", 0)
    if not total:
        return 100.0
    return round(100.0 * t.get("modules_tested", 0) / total, 1)


def _untested_paths(facts: dict) -> set[str]:
    tests = facts.get("tests", {})
    if "untested_largest" in tests:
        return {u["path"] for u in tests.get("untested_largest", []) if isinstance(u, dict) and u.get("path")}
    return set(tests.get("untested", []))


def _finding_key(f: dict) -> tuple[str, str, str]:
    return (str(f.get("rule", "")), str(f.get("file", "")), str(f.get("text", "")))


def diff_facts(prev: dict, curr: dict) -> dict:
    """Compare two facts dicts, ignoring line shifts on identical findings."""
    prev_findings = prev.get("security", {}).get("findings", [])
    curr_findings = curr.get("security", {}).get("findings", [])

    prev_counts = Counter(_finding_key(f) for f in prev_findings)
    curr_counts = Counter(_finding_key(f) for f in curr_findings)

    new_findings = []
    seen_new = Counter()
    for f in curr_findings:
        k = _finding_key(f)
        if seen_new[k] < curr_counts[k] - prev_counts[k]:
            new_findings.append(f)
            seen_new[k] += 1

    resolved_findings = []
    seen_res = Counter()
    for f in prev_findings:
        k = _finding_key(f)
        if seen_res[k] < prev_counts[k] - curr_counts[k]:
            resolved_findings.append(f)
            seen_res[k] += 1

    prev_untested = _untested_paths(prev)
    curr_untested = _untested_paths(curr)
    newly_untested = sorted(curr_untested - prev_untested)

    prev_pct = _test_pct(prev)
    curr_pct = _test_pct(curr)

    return {
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "test_pct_delta": round(curr_pct - prev_pct, 1),
        "test_cases_delta": curr.get("tests", {}).get("cases", 0) - prev.get("tests", {}).get("cases", 0),
        "newly_untested_modules": newly_untested,
        "files_over_600_delta": (
            curr.get("shape", {}).get("files", {}).get("over_big", curr.get("structure", {}).get("over_600", 0))
            - prev.get("shape", {}).get("files", {}).get("over_big", prev.get("structure", {}).get("over_600", 0))
        ),
        "dup_pct_delta": round(
            curr.get("shape", {}).get("duplication", {}).get("pct", 0.0)
            - prev.get("shape", {}).get("duplication", {}).get("pct", 0.0),
            1,
        ),
    }


def evaluate_gate(
    facts: dict,
    notes: dict,
    diff: dict | None,
    fail_on: str | None,
    min_test_pct: float | None,
    fail_on_regression: bool,
) -> dict:
    reasons: list[str] = []
    _, live, _ = render.sev_counts(facts, notes)

    if fail_on:
        thresh = SEV_RANK[fail_on]
        hits = [f for f in live if SEV_RANK.get(f.get("sev", "low"), 1) >= thresh]
        if hits:
            reasons.append(f"{len(hits)} live finding(s) >= {fail_on}")

    if min_test_pct is not None:
        pct = _test_pct(facts)
        if pct < min_test_pct:
            reasons.append(f"test coverage {pct}% < {min_test_pct}%")

    if fail_on_regression and diff is not None:
        new_hm = [f for f in diff["new_findings"] if f.get("sev") in ("high", "med")]
        if new_hm:
            reasons.append(f"{len(new_hm)} new high/med finding(s) vs baseline")
        if diff["test_pct_delta"] < 0:
            reasons.append(f"test coverage dropped by {abs(diff['test_pct_delta'])}%")

    return {"passed": not reasons, "reasons": reasons}


def _remediations_for(facts: dict, notes: dict) -> list[dict]:
    _, live, _ = render.sev_counts(facts, notes)
    seen = set()
    out = []
    for f in sorted(live, key=lambda x: -SEV_RANK.get(x.get("sev", "low"), 1)):
        rule = f.get("rule", "")
        if rule in seen:
            continue
        seen.add(rule)
        hint = REMEDIATION.get(rule)
        if hint:
            out.append({"rule": rule, "sev": f.get("sev", "low"), "hint": hint})
    return out


def _render_dashboard(facts: dict, notes: dict, page: str, n: int, flt: str, rows: int | None, cols: int | None) -> str:
    r, c = render.term_size()
    p = render.Page(rows or r, cols or c)
    if page == "all":
        blocks = []
        for name, fn in render.PAGES.items():
            pg = render.Page(rows or r, cols or c)
            fn(pg, facts, notes, max(1, n), flt)
            txt = pg.render()
            lines = txt.splitlines()
            if len(lines) >= 2 and lines[0].startswith("```") and lines[-1].startswith("```"):
                txt = "\n".join(lines[1:-1])
            blocks.append(txt)
        return "\n\n".join(blocks)
    render.PAGES[page](p, facts, notes, max(1, n), flt)
    txt = p.render()
    lines = txt.splitlines()
    if len(lines) >= 2 and lines[0].startswith("```") and lines[-1].startswith("```"):
        return "\n".join(lines[1:-1])
    return txt


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="code-audit", description="Run code-audit scan + dashboard + diff + CI gate.")
    ap.add_argument("scope", nargs="?", default=".", help="Repo or folder to audit (default: .)")
    ap.add_argument("--page", default="overview", choices=[*render.PAGES, "all"])
    ap.add_argument("--n", type=int, default=1)
    ap.add_argument("--filter", default="")
    ap.add_argument("--rows", type=int)
    ap.add_argument("--cols", type=int)
    ap.add_argument("--callers", nargs="*", default=[])
    ap.add_argument("--history", action="store_true")
    ap.add_argument("--no-tools", action="store_true")
    ap.add_argument("--diff", type=Path, default=None, help="Compare against baseline facts.json")
    ap.add_argument("--diff-prev", action="store_true", help="Compare against previous cached scan")
    ap.add_argument("--save-baseline", type=Path, default=None, help="Save current facts.json to PATH")
    ap.add_argument("--fail-on", choices=("high", "med", "low"), default=None)
    ap.add_argument("--min-test-pct", type=float, default=None)
    ap.add_argument("--fail-on-regression", action="store_true")
    ap.add_argument("--json", action="store_true", help="Output structured JSON")
    a = ap.parse_args(argv)

    scope_resolved = Path(a.scope).resolve()
    slug = hashlib.sha1(str(scope_resolved).encode()).hexdigest()[:10]
    cache_path = Path.home() / ".cache" / "code-audit" / f"{scope_resolved.name}-{slug}" / "facts.json"

    prev_facts = None
    if a.diff is not None:
        if not a.diff.is_file():
            sys.exit(f"Baseline file not found: {a.diff}")
        try:
            prev_facts = json.loads(a.diff.read_text())
        except (OSError, ValueError) as exc:
            sys.exit(f"Failed to read baseline file {a.diff}: {exc}")
    elif a.diff_prev and cache_path.is_file():
        try:
            prev_facts = json.loads(cache_path.read_text())
        except (OSError, ValueError) as exc:
            sys.exit(f"Failed to read cached baseline {cache_path}: {exc}")

    try:
        facts, out_path = scan.scan_scope(
            a.scope, callers=a.callers, no_tools=a.no_tools, history=a.history, write_cache=True
        )
    except RuntimeError as exc:
        sys.exit(str(exc))

    if a.save_baseline is not None:
        a.save_baseline.parent.mkdir(parents=True, exist_ok=True)
        a.save_baseline.write_text(json.dumps(facts, indent=1))

    notes_path = out_path.with_name("notes.json")
    try:
        notes = json.loads(notes_path.read_text()) if notes_path.exists() else {}
    except (OSError, ValueError) as exc:
        sys.exit(f"Failed to read notes file {notes_path}: {exc}")
    diff = diff_facts(prev_facts, facts) if prev_facts is not None else None
    gate_requested = bool(a.fail_on or a.min_test_pct is not None or a.fail_on_regression)
    gate = evaluate_gate(facts, notes, diff, a.fail_on, a.min_test_pct, a.fail_on_regression)
    remediations = _remediations_for(facts, notes)

    if a.json:
        print(json.dumps({"facts": facts, "diff": diff, "gate": gate, "remediations": remediations}, indent=2))
        return 2 if (gate_requested and not gate["passed"]) else 0

    print(_render_dashboard(facts, notes, a.page, a.n, a.filter, a.rows, a.cols))

    if diff is not None:
        print("\nDIFF VS BASELINE")
        print(
            f"  findings: +{len(diff['new_findings'])} new / -{len(diff['resolved_findings'])} resolved · "
            f"tests: {diff['test_pct_delta']:+.1f}% ({diff['test_cases_delta']:+d} cases) · "
            f"files >600: {diff['files_over_600_delta']:+d}"
        )
        for f in diff["new_findings"][:5]:
            print(f"  + {render.SEV_ICON.get(f['sev'], '•')} {f['rule']} ({f['file']}:{f['line']})")

    if remediations:
        print("\nREMEDIATION")
        for r in remediations[:5]:
            print(f"  {render.SEV_ICON.get(r['sev'], '•')} {r['rule']}: {r['hint']}")

    if gate_requested:
        status = "PASS" if gate["passed"] else f"FAIL — {'; '.join(gate['reasons'])}"
        print(f"\nGATE: {status}")
        if not gate["passed"]:
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
