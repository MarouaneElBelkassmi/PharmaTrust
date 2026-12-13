"""Drift guard: docs/contracts.md must describe every contract class in app/contracts.

A new schema added without documentation fails this test, so the written contract used by the
report cannot silently fall behind the code.
"""

import importlib
import inspect
import pkgutil
from pathlib import Path

import app.contracts
from app.contracts.common import StrictModel

DOC = Path(__file__).resolve().parent.parent / "docs" / "contracts.md"


def _contract_classes() -> set[str]:
    names = set()
    for module_info in pkgutil.iter_modules(app.contracts.__path__):
        module = importlib.import_module(f"app.contracts.{module_info.name}")
        for name, cls in inspect.getmembers(module, inspect.isclass):
            if cls.__module__ == module.__name__ and issubclass(cls, StrictModel):
                names.add(name)
    return names


def test_contracts_doc_exists():
    assert DOC.is_file(), "docs/contracts.md is missing"


def test_every_contract_class_is_documented():
    text = DOC.read_text(encoding="utf-8")
    missing = sorted(name for name in _contract_classes() if f"`{name}`" not in text)
    assert not missing, f"undocumented contract classes: {missing}"


def test_doc_states_the_hard_rules_that_the_contracts_enforce():
    text = DOC.read_text(encoding="utf-8").lower()
    for phrase in ("no score", "memory only", "one-time challenge", "pseudonymous"):
        assert phrase in text, f"docs/contracts.md does not state: {phrase}"
