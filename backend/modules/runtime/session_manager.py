"""Offline state machine for already-observed API responses.
Does not execute operations or grant sandbox access. Not a cross-process lock.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4
from .mobsf_client import MobSFError, validate_hash, validate_response, validate_report_identity


class State(str, Enum):
    NEW = 'NEW'
    START_ACCEPTED = 'START_ACCEPTED'
    ACTIVITY_ACCEPTED = 'ACTIVITY_ACCEPTED'
    STOP_ACCEPTED = 'STOP_ACCEPTED'
    REPORT_RETRIEVED = 'REPORT_RETRIEVED'
    UNCERTAIN = 'UNCERTAIN'


TRANSITIONS = {
    'start': ({State.NEW}, State.START_ACCEPTED),
    'activity': ({State.START_ACCEPTED, State.ACTIVITY_ACCEPTED}, State.ACTIVITY_ACCEPTED),
    'stop': ({State.START_ACCEPTED, State.ACTIVITY_ACCEPTED}, State.STOP_ACCEPTED),
    'report': ({State.STOP_ACCEPTED}, State.REPORT_RETRIEVED),
}


@dataclass
class AnalysisSession:
    scan_hash: str
    package: str
    session_id: str = field(default_factory=lambda: uuid4().hex, init=False)
    state: State = field(default=State.NEW, init=False)
    history: list[dict] = field(default_factory=list, init=False)

    def __post_init__(self):
        self.scan_hash = validate_hash(self.scan_hash)
        if not isinstance(self.package, str) or not self.package.strip():
            raise ValueError('Expected package name')

    def check_allowed(self, operation: str):
        if operation not in TRANSITIONS or self.state not in TRANSITIONS[operation][0]:
            raise MobSFError(f'Invalid transition: {operation} from {self.state.value}')

    def _record(self, operation: str, previous: State, outcome: str, http_status=None):
        self.history.append({'recorded_at_utc': datetime.now(timezone.utc).isoformat(),
                             'operation': operation, 'previous': previous.value,
                             'state': self.state.value, 'outcome': outcome,
                             'http_status': http_status})

    def record_response(self, operation: str, http_status: int, body: object):
        self.check_allowed(operation)
        previous = self.state
        try:
            data = validate_response(operation, http_status, body)
            if operation == 'report':
                validate_report_identity(data, self.scan_hash, self.package)
        except MobSFError:
            # Mutating operations can have side effects even if their response failed.
            if operation != 'report':
                self.state = State.UNCERTAIN
            self._record(operation, previous, 'rejected_response', http_status)
            raise
        self.state = TRANSITIONS[operation][1]
        self._record(operation, previous, 'api_acknowledged', http_status)

    def record_transport_failure(self, operation: str):
        self.check_allowed(operation)
        previous = self.state
        if operation != 'report':
            self.state = State.UNCERTAIN
        self._record(operation, previous, 'transport_failure')

    def snapshot(self) -> dict:
        return {'session_id': self.session_id, 'hash': self.scan_hash,
                'package': self.package, 'state': self.state.value,
                'execution_verified': False, 'isolation_verified': False,
                'report_freshness': 'unverified', 'history': [dict(e) for e in self.history]}
