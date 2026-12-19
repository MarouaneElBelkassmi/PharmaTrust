"""Master key escrow with Shamir secret sharing (A17).

The 32-byte master key is split into `count` shares, any `threshold` of which rebuild it; fewer
reveal nothing about it (information-theoretic, not computational). The arithmetic is
pycryptodome's reviewed implementation (Crypto.Protocol.SecretSharing.Shamir, GF(2^128)); it
shares 16-byte secrets, so the key is shared as two halves with the same share indices, as its
documentation recommends for longer secrets.

Share line:  pharmatrust-mk-share-v2:<key id>:<threshold>:<kcv>:<index>:<hex of 2 x 16 bytes>
The master key id (A6) is not secret; it lets a restore rebuild the exact key file.
`kcv` (key check value) = first 8 bytes of SHA-256(key): it detects a wrong combination (a share
of another key, a typo) without revealing the 256-bit key.
"""

import hashlib
from dataclasses import dataclass

import Crypto  # nosec B413

# pycryptodome (maintained) and the abandoned PyCrypto share the `Crypto` namespace, which is
# why bandit B413 flags this import. PyCrypto stopped at 2.6.1: refuse it explicitly.
if int(Crypto.__version__.split(".")[0]) < 3:
    raise ImportError("pycryptodome >= 3.20 is required, not the abandoned PyCrypto")

from Crypto.Protocol.SecretSharing import Shamir  # noqa: E402  # nosec B413

PREFIX = "pharmatrust-mk-share-v2"


class EscrowError(Exception):
    pass


@dataclass(frozen=True)
class Share:
    key_id: str
    threshold: int
    kcv: str
    index: int
    payload: bytes  # two 16-byte Shamir shares


def key_check_value(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:16]


def split_key(key: bytes, *, threshold: int = 3, count: int = 5, key_id: str = "mk-1") -> list[str]:
    if len(key) != 32:
        raise EscrowError("the master key must be 32 bytes")
    if not 2 <= threshold <= count <= 255:
        raise EscrowError("need 2 <= threshold <= count <= 255")
    halves = [Shamir.split(threshold, count, key[i : i + 16]) for i in (0, 16)]
    kcv = key_check_value(key)
    return [
        f"{PREFIX}:{key_id}:{threshold}:{kcv}:{first[0]}:{(first[1] + second[1]).hex()}"
        for first, second in zip(*halves, strict=True)
    ]


def parse_share(line: str) -> Share:
    try:
        prefix, key_id, threshold, kcv, index, payload = line.strip().split(":")
        share = Share(key_id, int(threshold), kcv, int(index), bytes.fromhex(payload))
    except ValueError as exc:
        raise EscrowError("unreadable share") from exc
    if prefix != PREFIX or len(share.payload) != 32:
        raise EscrowError("not a PharmaTrust master key share")
    return share


def combine_shares(lines: list[str]) -> bytes:
    shares = [parse_share(line) for line in lines]
    first = shares[0]
    threshold, kcv = first.threshold, first.kcv
    if any((s.key_id, s.threshold, s.kcv) != (first.key_id, threshold, kcv) for s in shares):
        raise EscrowError("the shares come from different keys")
    if len({s.index for s in shares}) < threshold:
        raise EscrowError(f"{threshold} different shares are needed")
    chosen = sorted(shares, key=lambda s: s.index)[:threshold]
    key = b"".join(
        Shamir.combine([(s.index, s.payload[i : i + 16]) for s in chosen]) for i in (0, 16)
    )
    if key_check_value(key) != kcv:
        raise EscrowError("the shares do not rebuild the key (corrupted or wrong share)")
    return key
