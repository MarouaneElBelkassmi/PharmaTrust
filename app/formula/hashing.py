"""Request hashes signed by the user. A client must compute exactly the same value.

Proposal: SHA-256 of the canonical JSON (sorted keys, no spaces, UTF-8) of
  {formula_id, base_version, parameter, new_value, unit, reason, change_reference}.
Approval: SHA-256 of canonical JSON of {action: "approve", change_request_id, proposal_hash}.
"""

from app.crypto.ecdsa import canonical_json, sha256_hex

PROPOSAL_FIELDS = ("base_version", "parameter", "new_value", "unit", "reason", "change_reference")


def _get(body, key):
    return body[key] if isinstance(body, dict) else getattr(body, key)


def proposal_request_hash(formula_id: str, body) -> str:
    payload = {"formula_id": formula_id, **{k: _get(body, k) for k in PROPOSAL_FIELDS}}
    return sha256_hex(canonical_json(payload))


def approval_request_hash(change_request_id: str, proposal_hash: str) -> str:
    return sha256_hex(
        canonical_json(
            {
                "action": "approve",
                "change_request_id": str(change_request_id),
                "proposal_hash": proposal_hash,
            }
        )
    )
