"""
Incident status state machine.

Why this is a pure function, not just "accept whatever status the client
sends": a real incident workflow shouldn't allow jumping straight from
OPEN to CLOSED without ever being investigated or resolved - that's how
real incidents get silently dropped without anyone actually looking at
them. Encoding the valid transitions explicitly (and testing them
thoroughly) prevents that, the same way Module 1's RBAC prevents a viewer
from doing admin actions - a business rule enforced in code, not just
suggested by a UI.
"""

from app.models.incident import IncidentStatus

_S = IncidentStatus
# Active work can move to any later stage (small incidents skip some) or back.
# Closing always goes through RESOLVED, and NEW is only ever the starting point.
_WORKING = {_S.OPEN, _S.INVESTIGATING, _S.CONTAINED, _S.ERADICATION, _S.RECOVERY}

_ALLOWED_TRANSITIONS: dict[IncidentStatus, set[IncidentStatus]] = {
    _S.NEW: _WORKING | {_S.RESOLVED},
    **{stage: (_WORKING - {stage}) | {_S.RESOLVED} for stage in _WORKING},
    _S.RESOLVED: _WORKING | {_S.CLOSED},
    _S.CLOSED: {_S.OPEN},
}


def is_valid_transition(from_status: IncidentStatus, to_status: IncidentStatus) -> bool:
    if from_status == to_status:
        return True
    return to_status in _ALLOWED_TRANSITIONS.get(from_status, set())
