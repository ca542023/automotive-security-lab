"""NRC-feedback Finite State Machine (FSM) learner for UDS Red Teaming."""

from __future__ import annotations

from dataclasses import dataclass, field

from .constants import SESSION_DEFAULT, SESSION_NAMES
from .target_ecu import EcuResponse


@dataclass(frozen=True)
class UdsState:
    session: int = SESSION_DEFAULT
    unlocked: bool = False
    locked: bool = False

    def label(self) -> str:
        sess = SESSION_NAMES.get(self.session, f"0x{self.session:02x}")
        auth = "UNLOCKED" if self.unlocked else ("LOCKED" if self.locked else "SEC_LOCKED")
        return f"({sess}, {auth})"


@dataclass
class UdsFsmLearner:
    """Dynamically infers UDS protocol states and SID×State coverage from ECU responses."""

    discovered_states: set[UdsState] = field(default_factory=lambda: {UdsState()})
    transitions: list[tuple[UdsState, bytes, UdsState]] = field(default_factory=list)
    covered_pairs: set[tuple[UdsState, int]] = field(default_factory=set)
    nrc_histogram: dict[int, int] = field(default_factory=dict)
    supported_sids: set[int] = field(default_factory=set)

    def observe(self, prev_state: UdsState, request: bytes, resp: EcuResponse) -> UdsState:
        sid = request[0] if request else 0x00
        self.covered_pairs.add((prev_state, sid))

        next_state = UdsState(
            session=resp.session_after,
            unlocked=resp.unlocked_after,
            locked=resp.locked_after,
        )
        self.discovered_states.add(next_state)

        if next_state != prev_state:
            self.transitions.append((prev_state, request, next_state))

        if resp.is_negative and resp.nrc is not None:
            self.nrc_histogram[resp.nrc] = self.nrc_histogram.get(resp.nrc, 0) + 1
            if resp.nrc != 0x11:  # serviceNotSupported
                self.supported_sids.add(sid)
        elif not resp.crashed and resp.raw_response:
            self.supported_sids.add(sid)

        return next_state

    @property
    def state_count(self) -> int:
        return len(self.discovered_states)

    @property
    def coverage_count(self) -> int:
        return len(self.covered_pairs)
