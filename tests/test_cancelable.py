"""A18: cancelable face templates - PROTOTYPE, not used by the decision path, not measured on
real data. Properties checked here are mathematical, on synthetic vectors."""

import numpy as np
import pytest

from app.biometric.cancelable import CancelableTransform, new_seed


def _unit(rng, dim=512):
    v = rng.normal(size=dim)
    return v / np.linalg.norm(v)


def _cos(a, b):
    return float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b)))


def test_the_transform_preserves_the_comparison_exactly():
    rng = np.random.default_rng(1)
    t = CancelableTransform(new_seed())
    for _ in range(20):
        a, b = _unit(rng), _unit(rng)
        assert _cos(t.apply(a), t.apply(b)) == pytest.approx(_cos(a, b), abs=1e-9)


def test_the_same_seed_gives_the_same_template():
    seed, v = new_seed(), _unit(np.random.default_rng(2))
    assert np.allclose(CancelableTransform(seed).apply(v), CancelableTransform(seed).apply(v))


def test_a_reissued_template_is_unlinkable_to_the_cancelled_one():
    rng = np.random.default_rng(3)
    v = _unit(rng)
    old, new = CancelableTransform(new_seed()).apply(v), CancelableTransform(new_seed()).apply(v)
    assert abs(_cos(old, new)) < 0.2  # random 512-d directions: |cos| ~ 0.04
    probe = v + 0.05 * _unit(rng)  # the same person later
    assert _cos(CancelableTransform(new_seed()).apply(probe), old) < 0.2  # old one useless


def test_the_transformed_template_does_not_reveal_the_embedding():
    rng = np.random.default_rng(4)
    v = _unit(rng)
    assert abs(_cos(CancelableTransform(new_seed()).apply(v), v)) < 0.2


@pytest.mark.parametrize("bad", [b"", b"short"])
def test_a_weak_seed_is_refused(bad):
    with pytest.raises(ValueError):
        CancelableTransform(bad)


def test_the_prototype_is_not_wired_into_the_decision_path():
    from pathlib import Path

    app = Path(__file__).resolve().parent.parent / "app"
    users = [
        p
        for p in app.rglob("*.py")
        if "cancelable" in p.read_text(encoding="utf-8") and p.name != "cancelable.py"
    ]
    assert users == []
