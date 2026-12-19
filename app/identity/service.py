"""Identity service: pseudonymous subjects, mapping table, roles, lifecycle, PIN.

Lifecycle (5 states, 7 transitions). The user can authenticate and sign only when ACTIVE.
Every transition runs the registered hooks after commit: audit logging, certificate state and
template key destruction subscribe to them, so the certificate follows the state of the
biometric references.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.contracts.common import LifecycleState as S
from app.contracts.common import Role
from app.crypto.clock import Clock
from app.db import Database
from app.identity.models import Base, EmployeeMappingRow, SubjectRow
from app.identity.pin import hash_pin, verify_pin
from app.identity.rules import check_role_combination

ALLOWED_TRANSITIONS: dict[S, frozenset[S]] = {
    S.PENDING_ENROLMENT: frozenset({S.ACTIVE, S.DELETED}),  # validated / refused
    S.ACTIVE: frozenset({S.SUSPENDED, S.REVOKED}),
    S.SUSPENDED: frozenset({S.ACTIVE, S.REVOKED}),
    S.REVOKED: frozenset({S.DELETED}),
    S.DELETED: frozenset(),
}


class SubjectNotFound(LookupError):
    pass


class IllegalTransition(Exception):
    pass


@dataclass(frozen=True)
class SubjectRecord:
    subject_id: UUID
    state: S
    roles: tuple[Role, ...]
    authorisation_end: date
    enroller_id: UUID | None
    kind: str
    update_pending: bool = False


@dataclass(frozen=True)
class EmployeeMapping:
    employee_number: str
    display_name: str
    function: str


@dataclass(frozen=True)
class TransitionEvent:
    subject_id: UUID
    from_state: S
    to_state: S
    actor: str
    reason: str
    ts: datetime


class IdentityService:
    def __init__(self, db: Database, clock: Clock):
        self.db = db
        self.clock = clock
        self.hooks: list[Callable[[TransitionEvent], None]] = []
        Base.metadata.create_all(db.engine)

    @staticmethod
    def _record(row: SubjectRow) -> SubjectRecord:
        return SubjectRecord(
            subject_id=UUID(row.id),
            state=S(row.state),
            roles=tuple(Role(r) for r in row.roles.split(",") if r),
            authorisation_end=row.authorisation_end,
            enroller_id=UUID(row.enroller_id) if row.enroller_id else None,
            kind=row.kind,
            update_pending=bool(row.update_pending),
        )

    def demo_account_count(self) -> int:
        """Accounts created by scripts/seed_demo.py (employee number DEMO-...)."""
        with self.db.session() as s:
            return s.scalar(
                select(func.count()).where(EmployeeMappingRow.employee_number.like("DEMO-%"))
            )

    def create_subject(
        self,
        *,
        employee_number: str,
        display_name: str,
        function: str,
        roles: list[Role],
        authorisation_end: date,
        enroller_id: UUID | None,
        pin: str | None = None,
        kind: str = "person",
    ) -> SubjectRecord:
        check_role_combination(roles)  # rule 3
        subject_id = uuid4()
        row = SubjectRow(
            id=str(subject_id),
            kind=kind,
            state=S.PENDING_ENROLMENT.value,
            roles=",".join(sorted(r.value for r in roles)),
            authorisation_end=authorisation_end,
            enroller_id=str(enroller_id) if enroller_id else None,
            pin_hash=hash_pin(pin) if pin else None,
            created_at=self.clock.now(),
        )
        try:
            with self.db.session() as s:
                s.add(row)
                s.add(
                    EmployeeMappingRow(
                        subject_id=row.id,
                        employee_number=employee_number,
                        display_name=display_name,
                        function=function,
                    )
                )
        except IntegrityError as exc:
            raise ValueError("employee number already registered") from exc
        return self._record(row)

    def get(self, subject_id: UUID | str) -> SubjectRecord:
        with self.db.session() as s:
            row = s.get(SubjectRow, str(subject_id))
            if row is None:
                raise SubjectNotFound(str(subject_id))
            return self._record(row)

    def list_ids(self) -> list[UUID]:
        with self.db.session() as s:
            return [UUID(i) for i in s.scalars(select(SubjectRow.id))]

    def mapping(self, subject_id: UUID | str) -> EmployeeMapping:
        with self.db.session() as s:
            row = s.get(EmployeeMappingRow, str(subject_id))
            if row is None:
                raise SubjectNotFound(str(subject_id))
            return EmployeeMapping(row.employee_number, row.display_name, row.function)

    def transition(self, subject_id: UUID | str, to_state: S, *, actor: str, reason: str):
        with self.db.session() as s:
            row = s.get(SubjectRow, str(subject_id))
            if row is None:
                raise SubjectNotFound(str(subject_id))
            from_state = S(row.state)
            if to_state not in ALLOWED_TRANSITIONS[from_state]:
                raise IllegalTransition(f"{from_state.value} -> {to_state.value}")
            row.state = to_state.value
            record = self._record(row)
        event = TransitionEvent(
            record.subject_id, from_state, to_state, actor, reason, self.clock.now()
        )
        for hook in self.hooks:
            hook(event)
        return record

    def expired(self, today: date) -> list[UUID]:
        """People still ACTIVE or SUSPENDED whose authorisation ended before `today`."""
        with self.db.session() as s:
            rows = s.scalars(
                select(SubjectRow.id).where(
                    SubjectRow.authorisation_end < today,
                    SubjectRow.state.in_([S.ACTIVE.value, S.SUSPENDED.value]),
                )
            )
            return [UUID(i) for i in rows]

    def mark_update_pending(self, subject_id: UUID | str, enroller_id: UUID) -> None:
        """A reference was replaced: another validator must approve (four eyes)."""
        with self.db.session() as s:
            row = s.get(SubjectRow, str(subject_id))
            row.update_pending, row.enroller_id = True, str(enroller_id)

    def clear_update_pending(self, subject_id: UUID | str) -> None:
        with self.db.session() as s:
            s.get(SubjectRow, str(subject_id)).update_pending = False

    def verify_pin(self, subject_id: UUID | str, pin: str) -> bool:
        with self.db.session() as s:
            row = s.get(SubjectRow, str(subject_id))
            stored = row.pin_hash if row else None
        return bool(stored) and verify_pin(stored, pin)
