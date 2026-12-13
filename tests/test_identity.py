"""Identity module: pseudonyms, mapping table, roles, lifecycle, separation of duties."""

from datetime import date, timedelta
from itertools import product
from uuid import UUID, uuid4

import pytest

from app.contracts.common import LifecycleState as S
from app.contracts.common import Role
from app.identity.pin import hash_pin, verify_pin
from app.identity.rules import (
    SeparationOfDutiesError,
    check_approver_not_author,
    check_enroller_not_validator,
    check_role_combination,
)
from app.identity.service import ALLOWED_TRANSITIONS, IllegalTransition
from tests.helpers import make_subject

LEGAL = {
    (S.PENDING_ENROLMENT, S.ACTIVE),
    (S.PENDING_ENROLMENT, S.DELETED),
    (S.ACTIVE, S.SUSPENDED),
    (S.SUSPENDED, S.ACTIVE),
    (S.ACTIVE, S.REVOKED),
    (S.SUSPENDED, S.REVOKED),
    (S.REVOKED, S.DELETED),
}


def _pending(services, roles=(Role.AUTHOR,)):
    return services.identity.create_subject(
        employee_number=f"E{uuid4().hex[:6]}",
        display_name="Test User",
        function="formulator",
        roles=list(roles),
        authorisation_end=date.today() + timedelta(days=30),
        enroller_id=None,
    )


def _drive_to(services, subject_id, target):
    paths = {
        S.PENDING_ENROLMENT: [],
        S.ACTIVE: [S.ACTIVE],
        S.SUSPENDED: [S.ACTIVE, S.SUSPENDED],
        S.REVOKED: [S.ACTIVE, S.REVOKED],
        S.DELETED: [S.ACTIVE, S.REVOKED, S.DELETED],
    }
    for step in paths[target]:
        services.identity.transition(subject_id, step, actor="t", reason="setup")


def test_transition_table_has_exactly_the_seven_legal_edges():
    edges = {(a, b) for a, targets in ALLOWED_TRANSITIONS.items() for b in targets}
    assert edges == LEGAL


@pytest.mark.parametrize(("source", "target"), list(product(S, S)))
def test_every_state_pair_is_legal_or_refused(services, source, target):
    record = _pending(services)
    _drive_to(services, record.subject_id, source)
    if (source, target) in LEGAL:
        assert (
            services.identity.transition(
                record.subject_id, target, actor="t", reason="legal move"
            ).state
            == target
        )
    else:
        with pytest.raises(IllegalTransition):
            services.identity.transition(record.subject_id, target, actor="t", reason="x")
        assert services.identity.get(record.subject_id).state == source


def test_new_subject_is_pending_and_pseudonymous(services):
    record = _pending(services)
    assert isinstance(record.subject_id, UUID)
    assert record.state == S.PENDING_ENROLMENT


def test_employee_number_is_only_in_the_mapping_table(services):
    record = _pending(services)
    from app.identity import models

    assert "employee_number" not in models.SubjectRow.__table__.columns
    assert "display_name" not in models.SubjectRow.__table__.columns
    assert services.identity.mapping(record.subject_id).employee_number.startswith("E")


def test_transition_hooks_receive_author_and_reason(services):
    seen = []
    services.identity.hooks.append(seen.append)
    record = _pending(services)
    services.identity.transition(record.subject_id, S.ACTIVE, actor="validator-1", reason="ok")
    assert len(seen) == 1
    event = seen[0]
    assert (event.from_state, event.to_state) == (S.PENDING_ENROLMENT, S.ACTIVE)
    assert (event.actor, event.reason) == ("validator-1", "ok")


def test_refused_transition_does_not_fire_hooks(services):
    seen = []
    services.identity.hooks.append(seen.append)
    record = _pending(services)
    with pytest.raises(IllegalTransition):
        services.identity.transition(record.subject_id, S.SUSPENDED, actor="t", reason="x")
    assert seen == []


@pytest.mark.parametrize(
    "roles",
    [
        {Role.SEC_ADMIN, Role.QA_APPROVER},
        {Role.SYS_ADMIN, Role.QP_APPROVER},
        {Role.SEC_ADMIN, Role.QP_APPROVER, Role.READER},
    ],
)
def test_rule3_admin_and_approver_roles_cannot_be_combined(services, roles):
    with pytest.raises(SeparationOfDutiesError):
        check_role_combination(roles)
    with pytest.raises(SeparationOfDutiesError):
        _pending(services, roles=tuple(roles))


def test_rule3_allows_admin_alone_and_approver_alone():
    check_role_combination({Role.SEC_ADMIN})
    check_role_combination({Role.QA_APPROVER, Role.READER})


def test_rule2_enroller_cannot_validate_own_enrolment():
    me = uuid4()
    with pytest.raises(SeparationOfDutiesError):
        check_enroller_not_validator(me, me)
    check_enroller_not_validator(me, uuid4())


def test_rule1_approver_cannot_be_the_author():
    me = uuid4()
    with pytest.raises(SeparationOfDutiesError):
        check_approver_not_author(me, me)
    check_approver_not_author(me, uuid4())


def test_duplicate_employee_number_is_refused(services):
    _pending_kwargs = dict(
        display_name="A",
        function="f",
        roles=[Role.READER],
        authorisation_end=date.today() + timedelta(days=5),
        enroller_id=None,
    )
    services.identity.create_subject(employee_number="E-DUP", **_pending_kwargs)
    with pytest.raises(ValueError):
        services.identity.create_subject(employee_number="E-DUP", **_pending_kwargs)


def test_pin_is_stored_hashed_and_verified():
    stored = hash_pin("493027")
    assert "493027" not in stored
    assert verify_pin(stored, "493027")
    assert not verify_pin(stored, "493028")
    assert hash_pin("493027") != stored  # salted


def test_make_subject_helper_can_activate(app):
    subject_id = make_subject(app, [Role.READER])
    assert app.state.services.identity.get(subject_id).state == S.ACTIVE
