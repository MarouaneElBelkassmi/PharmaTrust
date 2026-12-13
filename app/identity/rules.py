"""Separation of duties (rules 1 to 3 of the spec). Pure functions, easy to test."""

from collections.abc import Iterable
from uuid import UUID

from app.contracts.common import Role

ADMIN_ROLES = frozenset({Role.SEC_ADMIN, Role.SYS_ADMIN})
APPROVAL_ROLES = frozenset({Role.QA_APPROVER, Role.QP_APPROVER})


class SeparationOfDutiesError(Exception):
    """A separation-of-duties rule would be broken. Mapped to a uniform 403."""


def check_role_combination(roles: Iterable[Role]) -> None:
    """Rule 3: nobody holds both an admin role and an approval role."""
    held = set(roles)
    if held & ADMIN_ROLES and held & APPROVAL_ROLES:
        raise SeparationOfDutiesError("admin and approval roles cannot be combined")


def check_enroller_not_validator(enroller_id: UUID | None, validator_id: UUID) -> None:
    """Rule 2: the enroller cannot validate the same enrolment."""
    if enroller_id is not None and enroller_id == validator_id:
        raise SeparationOfDutiesError("the enroller cannot validate their own enrolment")


def check_approver_not_author(author_id: UUID, approver_id: UUID) -> None:
    """Rule 1: the approver of a change cannot be its author (authenticated identities)."""
    if author_id == approver_id:
        raise SeparationOfDutiesError("the approver cannot be the author")
