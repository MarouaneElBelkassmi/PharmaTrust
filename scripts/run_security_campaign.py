"""Run the security campaign and write docs/security_campaign_results.md from REAL outputs.

    python scripts/run_security_campaign.py

Runs `pytest -m security`, bandit, pip-audit, and (when available) gitleaks and semgrep.
Tools that are not installed are reported as not run, never as passed.
Optional environment: GITLEAKS_BIN, SEMGREP_BIN, SEMGREP_RULES (a local rules directory).
"""

import os
import re
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import xml.etree.ElementTree as ET  # noqa: S405  # nosec B405
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "security_campaign_results.md"
REQUIRED = {
    "01": "Replay an accepted approval request: refused, logged",
    "02": "Expired challenge: refused",
    "03": "Sign with a revoked certificate: refused",
    "04": "Right certificate with another person's face or fingerprint: refused",
    "05": "Approve own change: refused",
    "06": "Call a route with insufficient role: 403",
    "07": "Read the template DB without keys: unreadable",
    "08": "Modify a log line: chain break detected",
    "09": "Authenticate a revoked person: refused, template undecryptable",
    "10": "Static analysis (bandit) with no open issue",
}


def run(cmd, **kw):
    return subprocess.run(  # noqa: S603  # nosec B603
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT, **kw
    )


def campaign() -> tuple[list[dict], str]:
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "junit.xml"
        proc = run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-m",
                "security",
                f"--junitxml={report}",
                "-p",
                "no:cacheprovider",
            ]
        )
        cases = []
        tree = ET.parse(report)  # noqa: S314  # nosec B314
        for case in tree.getroot().iter("testcase"):
            failed = case.find("failure") is not None or case.find("error") is not None
            cases.append(
                {"name": case.get("name"), "seconds": float(case.get("time")), "passed": not failed}
            )
    return cases, proc.stdout.strip().splitlines()[-1] if proc.stdout else ""


def tool(name, cmd, ok_codes=(0,)) -> str:
    if not cmd:
        return f"{name}: not run here (tool not available)"
    proc = run(cmd)
    tail = (proc.stdout + proc.stderr).strip().splitlines()[-3:]
    verdict = "PASS" if proc.returncode in ok_codes else f"FAIL (exit {proc.returncode})"
    return f"{name}: {verdict}\n    " + "\n    ".join(tail)


def main() -> None:
    cases, summary = campaign()
    lines = [
        "# Security campaign results",
        "",
        f"Generated {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')} by `scripts/run_security_campaign.py`.",  # noqa: E501
        "Every line below comes from a real run; nothing is typed by hand except the findings section.",  # noqa: E501
        "",
        f"pytest -m security: {summary}",
        "",
        "## Required tests",
        "",
        "| # | Requirement | Test(s) | Result |",
        "|---|---|---|---|",
    ]
    for number, text in REQUIRED.items():
        matching = [c for c in cases if re.match(rf"test_{number}_", c["name"])]
        result = "PASS" if matching and all(c["passed"] for c in matching) else "FAIL"
        names = "<br>".join(c["name"] for c in matching)
        lines.append(f"| {number} | {text} | {names} | {result} |")
    extras = [c for c in cases if c["name"].startswith("test_extra_")]
    lines += ["", "## Extra tests", "", "| Test | Result |", "|---|---|"]
    lines += [f"| {c['name']} | {'PASS' if c['passed'] else 'FAIL'} |" for c in extras]
    deps = Path(tempfile.mkdtemp()) / "requirements.txt"
    import tomllib

    deps.write_text(
        "\n".join(
            tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"][
                "dependencies"
            ]
        ),
        encoding="utf-8",
    )
    gitleaks = os.environ.get("GITLEAKS_BIN") or shutil.which("gitleaks")
    semgrep = os.environ.get("SEMGREP_BIN") or shutil.which("semgrep")
    rules = os.environ.get("SEMGREP_RULES", "p/python")
    lines += [
        "",
        "## Tools",
        "",
        "```",
        tool(
            "bandit",
            [
                sys.executable,
                "-m",
                "bandit",
                "-q",
                "-c",
                "pyproject.toml",
                "-r",
                "app",
                "evaluation",
            ],
        ),
        tool("pip-audit", [sys.executable, "-m", "pip_audit", "-r", str(deps)]),
        tool(
            "gitleaks",
            [gitleaks, "detect", "--no-git", "--source", ".", "--redact"] if gitleaks else None,
        ),
        tool(
            "semgrep",
            [
                semgrep,
                "scan",
                "--config",
                rules,
                "--error",
                "--metrics=off",
                "--disable-version-check",
                "app",
            ]
            if semgrep
            else None,
        ),
        "```",
        "",
        "## Findings made by the campaign (fixed, with a regression test each)",
        "",
        "1. **A replayed approval was refused but not logged.** The second approval of an already approved change"  # noqa: E501
        " returned 409 silently. Now logged as `approval_refused` (`approve` and fallback).",
        "2. **A strong face plus a chance fingerprint could reach the N3 threshold.** With clipped z-scores the"  # noqa: E501
        " placeholder threshold (8) only required a fingerprint z of 2, and one unrelated fingerprint scored"  # noqa: E501
        " exactly z = 2.0 (S = 8.0 >= 8). Fixed with a per-modality floor (`z_floor`, placeholder 3.0); regression:"  # noqa: E501
        " `test_the_placeholder_policy_refuses_a_chance_fingerprint_with_a_perfect_face`.",
        "",
        "## Limits",
        "",
        "- Test 10 here is bandit only; CI also runs semgrep, pip-audit and gitleaks.",
        "- Presentation attacks are tested with synthetic patterns (screen replay, no head movement), not with real"  # noqa: E501
        " spoof artefacts: APCER/BPCER on real attack datasets are not measured.",
        "- No penetration test of the deployed TLS endpoint (no Docker here); mTLS 1.3 with the internal CA is tested"  # noqa: E501
        " in `tests/test_mtls.py`.",
    ]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
