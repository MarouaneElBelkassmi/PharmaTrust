"""A17: the master key is split among custodians (Shamir, 3 of 5) so losing one copy is not
losing every template, and fewer than 3 custodians learn nothing."""

import itertools
import secrets
import subprocess
import sys
from pathlib import Path

import pytest
from Crypto.Protocol.SecretSharing import Shamir, _Element

from app.portable import private_file_problem
from app.vault.escrow import EscrowError, combine_shares, parse_share, split_key
from app.vault.service import generate_master_key_file

ROOT = Path(__file__).resolve().parent.parent
KEY = secrets.token_bytes(32)


def test_any_three_of_five_shares_rebuild_the_key():
    shares = split_key(KEY, threshold=3, count=5)
    assert len(shares) == 5
    for trio in itertools.combinations(shares, 3):
        assert combine_shares(list(trio)) == KEY


def test_two_shares_are_refused():
    shares = split_key(KEY, threshold=3, count=5)
    with pytest.raises(EscrowError):
        combine_shares(shares[:2])


def _forge_third_share(x1, y1, x2, y2, x3, wanted: bytes) -> bytes:
    """Lagrange interpolation in GF(2^128) through (0, wanted), (x1, y1), (x2, y2), at x3."""
    points = [
        (_Element(0), _Element(wanted)),
        (_Element(x1), _Element(y1)),
        (_Element(x2), _Element(y2)),
    ]
    x = _Element(x3)
    total = _Element(0)
    for j, (xj, yj) in enumerate(points):
        term = yj
        for m, (xm, _) in enumerate(points):
            if m != j:  # in GF(2^n) subtraction is addition
                term = term * (x + xm) * (xj + xm).inverse()
        total = total + term
    return total.encode()


def test_two_shares_are_consistent_with_every_possible_key():
    """Information-theoretic secrecy: for ANY candidate key, a third share exists that makes the
    two real shares rebuild it. Two custodians together therefore learn nothing about the key."""
    half = KEY[:16]
    (x1, y1), (x2, y2), _ = Shamir.split(3, 3, half)
    for _ in range(5):
        candidate = secrets.token_bytes(16)
        forged = _forge_third_share(x1, y1, x2, y2, 3, candidate)
        assert Shamir.combine([(x1, y1), (x2, y2), (3, forged)]) == candidate


def test_a_wrong_or_mixed_share_is_detected():
    shares = split_key(KEY, threshold=3, count=5)
    other = split_key(secrets.token_bytes(32), threshold=3, count=5)
    with pytest.raises(EscrowError):
        combine_shares([shares[0], shares[1], other[2]])  # from another key
    index, payload = shares[2].rsplit(":", 1)
    corrupted = f"{index}:{'0' * len(payload)}"
    with pytest.raises(EscrowError):
        combine_shares([shares[0], shares[1], corrupted])


def test_a_share_line_is_self_describing():
    share = parse_share(split_key(KEY, threshold=3, count=5)[0])
    assert share.threshold == 3 and share.index == 1 and len(share.payload) == 32
    assert share.key_id == "mk-1"


@pytest.mark.parametrize(("threshold", "count"), [(1, 5), (4, 3), (2, 300)])
def test_impossible_parameters_are_refused(threshold, count):
    with pytest.raises(EscrowError):
        split_key(KEY, threshold=threshold, count=count)


def _script(name, *args, cwd):
    return subprocess.run(  # noqa: S603 - fixed command
        [sys.executable, str(ROOT / "scripts" / name), *map(str, args)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=cwd,
        timeout=120,
    )


def test_split_then_restore_scripts_round_trip_the_master_key_file(tmp_path):
    master = tmp_path / "secrets" / "master.key"
    generate_master_key_file(master)
    split = _script(
        "split_master_key.py", "--key", master, "--out", tmp_path / "shares", cwd=tmp_path
    )
    assert split.returncode == 0, split.stderr
    files = sorted((tmp_path / "shares").glob("share-*.txt"))
    assert len(files) == 5 and all(private_file_problem(f) is None for f in files)
    restored = tmp_path / "restored" / "master.key"
    run = _script("restore_master_key.py", "--out", restored, *files[1:4], cwd=tmp_path)
    assert run.returncode == 0, run.stderr
    assert restored.read_bytes() == master.read_bytes()
    assert private_file_problem(restored) is None
    again = _script("restore_master_key.py", "--out", restored, *files[:3], cwd=tmp_path)
    assert again.returncode != 0  # never overwrites an existing key


def test_restore_with_two_shares_fails_and_writes_nothing(tmp_path):
    master = tmp_path / "master.key"
    generate_master_key_file(master)
    _script("split_master_key.py", "--key", master, "--out", tmp_path / "shares", cwd=tmp_path)
    files = sorted((tmp_path / "shares").glob("share-*.txt"))[:2]
    run = _script("restore_master_key.py", "--out", tmp_path / "r.key", *files, cwd=tmp_path)
    assert run.returncode != 0 and not (tmp_path / "r.key").exists()
