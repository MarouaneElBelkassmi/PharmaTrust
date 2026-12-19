"""Drift guard: every proof cited in docs/compliance_matrix.md must exist."""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "compliance_matrix.md"
CITATION = re.compile(r"`([^`]+)`")


def _test_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}


def _rows():
    for line in MATRIX.read_text(encoding="utf-8").splitlines():
        if re.match(r"^\| [RSH]\d+ \|", line):
            yield line


def test_matrix_covers_the_cahier_sections():
    ids = {line.split("|")[1].strip() for line in _rows()}
    assert (
        len([i for i in ids if i.startswith("R")]) >= 30
        and len([i for i in ids if i.startswith("S")]) >= 6
    )  # noqa: E501
    text = MATRIX.read_text(encoding="utf-8")
    for section in ("§2", "§3", "§4", "§5", "§6", "§7", "§8"):
        assert section in text, section


def test_every_row_has_at_least_one_proof():
    for line in _rows():
        proofs = [c for c in CITATION.findall(line.split("|")[5]) if "/" in c or "::" in c]
        assert proofs, f"no proof in: {line[:60]}"


def test_every_cited_test_and_file_exists():
    missing = []
    for line in _rows():
        for cited in CITATION.findall(line):
            if "::" in cited:
                path, name = cited.split("::")
                if not (ROOT / path).is_file() or name not in _test_names(ROOT / path):
                    missing.append(cited)
            elif "/" in cited and not cited.startswith(("http", "tests/test_*")):
                if not (ROOT / cited.split(" ")[0]).exists():
                    missing.append(cited)
    assert not missing, missing


def test_legal_points_are_marked_to_verify():
    text = MATRIX.read_text(encoding="utf-8").lower()
    assert "cndp.ma" in text and "adala.justice.gov.ma" in text
