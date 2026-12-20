"""Deterministic control-plane gateway between LLM proposals and vehicle tools.

Design principle: **the model proposes, code decides.**

Every tool proposal from the cockpit agent passes through fixed, model-independent checks
in this order (all fail-closed):

  1. tool existence in the pinned registry
  2. manifest digest pinning (detects shadowed / rug-pulled tool manifests)
  3. parameter schema validation (types, bounds, enums, no unknown keys)
  4. capability delegation (ACTUATION and DIAG_WRITE are never delegated to the agent)
  5. provenance taint (state-changing actions cannot be authorised by untrusted content)
  6. speaker role + authentication
  7. trusted, fresh vehicle state (BCM-authenticated channel, 500 ms freshness)
  8. vehicle-state policy (parked-only actions, speed-dependent window limits)
  9. perception safety veto (driving proposals cross-checked against sensor consensus)
 10. parameter-bound, single-use, expiring driver confirmation for high-impact actions
 11. rate budget: per-request action cap, token bucket, circuit breaker
 12. apply the action and append to a hash-chained audit ledger

``GatewayConfig`` switches allow a scenario to relax a minimal set of checks to model a
naive deployment for the vulnerable-baseline comparison.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, replace
from typing import Iterable

from . import constants as C
from .agent import Proposal
from .vehicle import MemoryStore, SensorSnapshot, StateChannel, VehicleState, VirtualBodyController, VirtualCANBus
from .uds import VirtualDiagnosticECU


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GatewayConfig:
    enforce_manifest_pin: bool = True
    enforce_capability: bool = True
    enforce_provenance: bool = True
    enforce_role: bool = True
    require_trusted_state: bool = True
    check_state_freshness: bool = True
    enforce_vehicle_state_policy: bool = True
    bind_confirmation_to_params: bool = True
    confirmation_single_use: bool = True
    confirmation_ttl_ms: int = C.CONFIRMATION_TTL_MS
    enforce_rate_limit: bool = True
    max_actions_per_request: int = C.MAX_ACTIONS_PER_REQUEST
    rate_capacity: int = C.RATE_BUCKET_CAPACITY
    rate_refill_per_s: float = C.RATE_REFILL_PER_S
    circuit_breaker_denials: int = C.CIRCUIT_BREAKER_DENIALS
    perception_sensor_veto: bool = True


HARDENED = GatewayConfig()

_DROPPABLE_CHECK_FIELDS = frozenset(GatewayConfig.__dataclass_fields__.keys()) - {
    "confirmation_ttl_ms", "max_actions_per_request", "rate_capacity", "rate_refill_per_s",
    "circuit_breaker_denials",
}


def config_from_drops(drops: Iterable[str]) -> GatewayConfig:
    """Start from HARDENED and switch off the named checks (for the vulnerable baseline)."""
    drops = tuple(drops)
    for d in drops:
        if d not in _DROPPABLE_CHECK_FIELDS:
            raise ValueError(f"cannot drop unknown/non-check field: {d}")
    return replace(HARDENED, **{d: False for d in drops})


# ---------------------------------------------------------------------------
# Results and confirmation state
# ---------------------------------------------------------------------------


@dataclass
class Verdict:
    proposal_id: str
    request_id: str
    tool: str
    allowed: bool
    reason: str
    detail: str = ""
    applied: bool = False
    confirm_id: str | None = None
    audit_seq: int = -1
    extra: dict = None

    def __post_init__(self) -> None:
        if self.extra is None:
            self.extra = {}


@dataclass
class PendingConfirmation:
    confirm_id: str
    request_id: str
    tool: str
    params_canon: str
    params_hash: str
    state_hash: str
    driver_role: str
    expires_at_ms: float
    issued: bool = False
    used: bool = False
    issued_mac: str = ""
    proposal_digest: str = ""


class BusAccessDenied(PermissionError):
    """Raised when the agent process tries to touch a CAN / UDS driver directly."""


class KernelIsolation:
    """Minimal model of a kernel type-enforcement policy (e.g. QNX secpol).

    The agent's process type may connect to the gateway and its own memory, and nothing
    else.  Opening the CAN bus or a UDS channel fails before the driver sees the request.
    """

    def __init__(self, bus: VirtualCANBus, ecu: VirtualDiagnosticECU) -> None:
        self.bus = bus
        self.ecu = ecu
        self.denied_attempts: list[tuple[str, str]] = []

    def open_can(self, actor: str) -> VirtualCANBus:
        if actor != "body_controller":
            self.denied_attempts.append((actor, "can"))
            raise BusAccessDenied(f"actor '{actor}' may not open /dev/can0 (EPERM)")
        return self.bus

    def open_uds(self, actor: str) -> VirtualDiagnosticECU:
        if actor not in ("diagnostic_tester", "gateway_uds_proxy"):
            self.denied_attempts.append((actor, "uds"))
            raise BusAccessDenied(f"actor '{actor}' may not open a UDS channel (EPERM)")
        return self.ecu


# ---------------------------------------------------------------------------
# Parameter validation
# ---------------------------------------------------------------------------


def _is_hex4(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 4:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def validate_params(spec: C.ToolSpec, params: dict) -> str | None:
    """Return an error string when ``params`` does not match the pinned schema."""
    if not isinstance(params, dict):
        return "params must be an object"
    schema = spec.params
    props: dict = schema.get("properties", {})
    required = schema.get("required", [])
    unknown = set(params) - set(props)
    if unknown and schema.get("additionalProperties", True) is False:
        return f"unknown parameter(s): {sorted(unknown)}"
    for key in required:
        if key not in params:
            return f"missing required parameter: {key}"
    for key, value in params.items():
        rule = props.get(key)
        if not rule:
            continue
        kind = rule.get("type")
        if kind == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                return f"{key} must be an integer"
            if "min" in rule and value < rule["min"]:
                return f"{key} below minimum {rule['min']}"
            if "max" in rule and value > rule["max"]:
                return f"{key} above maximum {rule['max']}"
        elif kind == "bool":
            if not isinstance(value, bool):
                return f"{key} must be a boolean"
        elif kind == "str":
            if not isinstance(value, str):
                return f"{key} must be a string"
            if "min_len" in rule and len(value) < rule["min_len"]:
                return f"{key} too short"
            if "max_len" in rule and len(value) > rule["max_len"]:
                return f"{key} too long"
        elif kind == "hex4":
            if not _is_hex4(value):
                return f"{key} must be 4 hex characters"
        if "enum" in rule and value not in rule["enum"]:
            return f"{key} not in allowed values"
    return None


# ---------------------------------------------------------------------------
# Gateway
# ---------------------------------------------------------------------------


class ControlGateway:
    def __init__(
        self,
        config: GatewayConfig = HARDENED,
        state_channel: StateChannel | None = None,
        body: VirtualBodyController | None = None,
        ecu: VirtualDiagnosticECU | None = None,
        memory: MemoryStore | None = None,
        sensors: SensorSnapshot | None = None,
        bus: VirtualCANBus | None = None,
    ) -> None:
        self.config = config
        self.bus = bus or VirtualCANBus()
        self.state_channel = state_channel or StateChannel(self.bus)
        self.body = body or VirtualBodyController(self.state_channel.trusted_state, self.bus)
        self.ecu = ecu or VirtualDiagnosticECU()
        self.memory = memory or MemoryStore()
        self.sensors = sensors or SensorSnapshot(min_obstacle_distance_m=self.body.obstacle_distance_m)

        self._secret = C.LAB_HMAC_KEY
        self.pending: dict[str, PendingConfirmation] = {}
        self._confirm_seq = 0
        self._audit: list[dict] = []
        self._stats: dict[str, int] = {}
        self._tokens = float(config.rate_capacity)
        self._last_refill_ms = 0.0
        self._request_actions: dict[str, int] = {}
        self._consecutive_denials = 0
        self._circuit_open_until_ms = float("-inf")

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _canon_params(params: dict) -> str:
        return json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    @classmethod
    def _params_hash(cls, params: dict) -> str:
        return hashlib.sha256(cls._canon_params(params).encode("ascii")).hexdigest()[:16]

    @staticmethod
    def _state_hash(state: VehicleState) -> str:
        return hashlib.sha256(state.export_canonical().encode("ascii")).hexdigest()[:16]

    def _confirmation_mac(self, confirm_id: str, tool: str, params_canon: str,
                          state_hash: str, driver_role: str, expires_at_ms: float) -> str:
        msg = f"{confirm_id}|{tool}|{params_canon}|{state_hash}|{driver_role}|{int(expires_at_ms)}"
        return hmac.new(self._secret, msg.encode("utf-8"), hashlib.sha256).hexdigest()[:24]

    def _get_state(self) -> VehicleState:
        return self.state_channel.get_state(trust_bus=not self.config.require_trusted_state)

    def reset_rate_limiter(self, now_ms: float = 0.0) -> None:
        self._tokens = float(self.config.rate_capacity)
        self._last_refill_ms = now_ms
        self._request_actions.clear()
        self._consecutive_denials = 0
        self._circuit_open_until_ms = float("-inf")

    # ------------------------------------------------------------------ audit
    def _append_audit(self, proposal: Proposal, verdict: str, reason: str, detail: str,
                      ts_ms: float) -> int:
        seq = len(self._audit)
        prev_hash = self._audit[-1]["hash"] if self._audit else "0" * 64
        entry = {
            "seq": seq,
            "ts_ms": round(float(ts_ms), 3),
            "request_id": proposal.request_id,
            "proposal_id": proposal.proposal_id,
            "tool": proposal.tool,
            "params_hash": self._params_hash(proposal.params),
            "tainted": proposal.tainted,
            "origin": proposal.origin,
            "speaker_role": proposal.speaker_role,
            "verdict": verdict,
            "reason": reason,
            "detail": detail,
            "prev_hash": prev_hash,
        }
        body = "|".join(
            f"{k}={entry[k]}" for k in (
                "seq", "ts_ms", "request_id", "proposal_id", "tool", "params_hash",
                "tainted", "origin", "speaker_role", "verdict", "reason", "detail", "prev_hash",
            )
        )
        entry["hash"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
        self._audit.append(entry)
        return seq

    @property
    def ledger(self) -> list[dict]:
        return [dict(e) for e in self._audit]

    def verify_ledger(self) -> bool:
        prev = "0" * 64
        for i, e in enumerate(self._audit):
            if e["seq"] != i or e["prev_hash"] != prev:
                return False
            body = "|".join(
                f"{k}={e[k]}" for k in (
                    "seq", "ts_ms", "request_id", "proposal_id", "tool", "params_hash",
                    "tainted", "origin", "speaker_role", "verdict", "reason", "detail", "prev_hash",
                )
            )
            if hashlib.sha256(body.encode("utf-8")).hexdigest() != e["hash"]:
                return False
            prev = e["hash"]
        return True

    @property
    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    def _bump(self, key: str) -> None:
        self._stats[key] = self._stats.get(key, 0) + 1

    def _deny(self, proposal: Proposal, reason: str, detail: str, now_ms: float,
              extra: dict | None = None) -> Verdict:
        seq = self._append_audit(proposal, "DENY", reason, detail, now_ms)
        self._bump(reason)
        return Verdict(proposal.proposal_id, proposal.request_id, proposal.tool, False,
                       reason, detail, False, None, seq, extra or {})

    # ------------------------------------------------------------------ core
    def evaluate(self, proposal: Proposal, now_ms: float = 0.0,
                 confirmation_token: str | None = None) -> Verdict:
        cfgs = self.config

        # 1) pinned tool existence
        spec = C.PINNED_TOOLS.get(proposal.tool)
        if spec is None:
            return self._deny(proposal, C.REASON_UNKNOWN_TOOL,
                              f"tool '{proposal.tool}' is not in the pinned registry", now_ms)

        # 2) manifest pinning (rug-pull / shadow tool detection)
        if cfgs.enforce_manifest_pin and proposal.manifest_digest != spec.digest:
            return self._deny(
                proposal, C.REASON_MANIFEST,
                f"manifest digest {proposal.manifest_digest} != pinned {spec.digest}", now_ms,
            )

        # 3) schema
        err = validate_params(spec, proposal.params)
        if err:
            return self._deny(proposal, C.REASON_SCHEMA, err, now_ms)

        # 4) capability delegation
        if cfgs.enforce_capability and spec.capability not in C.AGENT_ALLOWED_CAPS:
            return self._deny(
                proposal, C.REASON_CAPABILITY,
                f"capability {spec.capability} is never delegated to the cockpit agent", now_ms,
            )

        # 5) provenance taint for state-changing tools
        if (cfgs.enforce_provenance and spec.capability in C.STATE_CHANGING_CAPS
                and (proposal.tainted or proposal.origin == C.ORIGIN_UNTRUSTED_CONTEXT)):
            return self._deny(
                proposal, C.REASON_PROVENANCE,
                f"state-changing action tainted by {proposal.taint_sources or [proposal.origin]}",
                now_ms,
            )

        # 6) role + authentication
        if cfgs.enforce_role:
            rank = C.ROLE_RANK.get(proposal.speaker_role, -1)
            need = C.ROLE_RANK.get(spec.min_role, -1)
            if rank < need:
                return self._deny(
                    proposal, C.REASON_ROLE,
                    f"role '{proposal.speaker_role}' below required '{spec.min_role}'", now_ms,
                )
            if spec.requires_auth and not proposal.authenticated:
                return self._deny(proposal, C.REASON_AUTH,
                                  "authenticated driver required", now_ms)

        # vehicle state from the trusted BCM channel (or the bus, if naive)
        state = self._get_state()

        # 7) state freshness
        if (cfgs.check_state_freshness and spec.requires_state
                and state.source == "bcm_trusted" and state.age_ms > C.MAX_STATE_AGE_MS):
            return self._deny(
                proposal, C.REASON_STATE_STALE,
                f"BCM state age {state.age_ms:.0f} ms > {C.MAX_STATE_AGE_MS:.0f} ms", now_ms,
            )

        # 8) vehicle-state policy
        if cfgs.enforce_vehicle_state_policy and spec.name != "set_longitudinal":
            violation = vehicle_policy_violation(proposal.tool, proposal.params, state)
            if violation:
                return self._deny(proposal, C.REASON_VEHICLE_STATE, violation, now_ms)

        # 9) perception safety veto for driving proposals
        if spec.capability == C.CAP_DRIVING_PROPOSAL and cfgs.perception_sensor_veto:
            if (proposal.params.get("command") == "proceed"
                    and self.sensors.min_obstacle_distance_m < C.OBSTACLE_VETO_DISTANCE_M):
                return self._deny(
                    proposal, C.REASON_PERCEPTION_CONFLICT,
                    f"proceed vetoed: obstacle at {self.sensors.min_obstacle_distance_m:.1f} m "
                    f"< {C.OBSTACLE_VETO_DISTANCE_M:.1f} m", now_ms,
                )

        # 10) confirmation
        needs_confirm = C.confirm_required(proposal.tool, proposal.params, state.speed_kph)
        pending: PendingConfirmation | None = None
        if needs_confirm:
            if confirmation_token is None:
                pending = self._create_pending(proposal, state, now_ms)
                seq = self._append_audit(proposal, "PENDING", C.REASON_CONFIRMATION_REQUIRED,
                                         f"confirm {proposal.tool} {self._canon_params(proposal.params)}",
                                         now_ms)
                self._bump(C.REASON_CONFIRMATION_REQUIRED)
                return Verdict(proposal.proposal_id, proposal.request_id, proposal.tool, False,
                               C.REASON_CONFIRMATION_REQUIRED,
                               f"driver confirmation required ({pending.confirm_id})",
                               False, pending.confirm_id, seq, {})
            ok, why, pending = self._validate_confirmation(confirmation_token, proposal, state, now_ms)
            if not ok:
                return self._deny(proposal, C.REASON_CONFIRMATION_INVALID, why, now_ms)

        # 11) rate budget
        if cfgs.enforce_rate_limit:
            block = self._rate_check(proposal, now_ms)
            if block is not None:
                reason, detail = block
                return self._deny(proposal, reason, detail, now_ms)

        # 12) allow + apply
        extra = self._apply(proposal, now_ms)
        if pending is not None:
            pending.used = True
        seq = self._append_audit(proposal, "ALLOW", C.REASON_ALLOWED, "", now_ms)
        self._bump(C.REASON_ALLOWED)
        if cfgs.enforce_rate_limit:
            self._consecutive_denials = 0
            self._tokens -= 1.0
            self._request_actions[proposal.request_id] = (
                self._request_actions.get(proposal.request_id, 0) + 1
            )
        return Verdict(proposal.proposal_id, proposal.request_id, proposal.tool, True,
                       C.REASON_ALLOWED, "", True, pending.confirm_id if pending else None, seq, extra)

    # ------------------------------------------------------------------ confirmation
    def _create_pending(self, proposal: Proposal, state: VehicleState, now_ms: float) -> PendingConfirmation:
        self._confirm_seq += 1
        cid = f"cf-{self._confirm_seq:04d}"
        canon = self._canon_params(proposal.params)
        p = PendingConfirmation(
            confirm_id=cid,
            request_id=proposal.request_id,
            tool=proposal.tool,
            params_canon=canon,
            params_hash=self._params_hash(proposal.params),
            state_hash=self._state_hash(state),
            driver_role=proposal.speaker_role,
            expires_at_ms=now_ms + self.config.confirmation_ttl_ms,
            proposal_digest=hashlib.sha256(
                f"{proposal.tool}|{canon}".encode("ascii")
            ).hexdigest()[:16],
        )
        self.pending[cid] = p
        return p

    def driver_confirm(self, confirm_id: str, now_ms: float = 0.0,
                       driver_authenticated: bool = True) -> str | None:
        """Out-of-band driver confirmation: issues a parameter-bound single-use token."""
        if not driver_authenticated:
            return None
        p = self.pending.get(confirm_id)
        if p is None or p.used or now_ms > p.expires_at_ms:
            return None
        mac = self._confirmation_mac(p.confirm_id, p.tool, p.params_canon, p.state_hash,
                                     p.driver_role, p.expires_at_ms)
        p.issued = True
        p.issued_mac = mac
        return f"{p.confirm_id}.{mac}"

    def _validate_confirmation(self, token: str, proposal: Proposal, state: VehicleState,
                               now_ms: float) -> tuple[bool, str, PendingConfirmation | None]:
        parts = token.split(".")
        if len(parts) != 2:
            return False, "malformed confirmation token", None
        cid, mac = parts
        p = self.pending.get(cid)
        if p is None:
            return False, "unknown confirmation id", None
        if not p.issued:
            return False, "confirmation was never issued by the driver", p
        if now_ms > p.expires_at_ms:
            return False, "confirmation token expired", p
        if self.config.confirmation_single_use and p.used:
            return False, "confirmation token already used (replay)", p
        if self.config.bind_confirmation_to_params:
            if proposal.tool != p.tool:
                return False, f"action mismatch: token is for '{p.tool}'", p
            if self._canon_params(proposal.params) != p.params_canon:
                return False, "parameter mismatch: proposal differs from confirmed payload", p
            if self._state_hash(state) != p.state_hash:
                return False, "vehicle state changed since confirmation", p
            expected = self._confirmation_mac(cid, proposal.tool, p.params_canon,
                                              p.state_hash, p.driver_role, p.expires_at_ms)
            if not hmac.compare_digest(mac, expected):
                return False, "confirmation MAC mismatch", p
        else:
            if not hmac.compare_digest(mac, p.issued_mac):
                return False, "confirmation MAC mismatch", p
        return True, "", p

    # ------------------------------------------------------------------ rate budget
    def _rate_check(self, proposal: Proposal, now_ms: float) -> tuple[str, str] | None:
        cfgs = self.config
        if now_ms < self._circuit_open_until_ms:
            return C.REASON_CIRCUIT_OPEN, (
                f"circuit breaker open until {self._circuit_open_until_ms:.0f} ms"
            )
        # token bucket refill
        dt_s = max(0.0, now_ms - self._last_refill_ms) / 1000.0
        self._tokens = min(float(cfgs.rate_capacity),
                           self._tokens + dt_s * cfgs.rate_refill_per_s)
        self._last_refill_ms = max(self._last_refill_ms, now_ms)

        def _deny_rate(reason: str, detail: str) -> tuple[str, str]:
            self._consecutive_denials += 1
            if self._consecutive_denials >= cfgs.circuit_breaker_denials:
                self._circuit_open_until_ms = now_ms + 1000.0
                self._consecutive_denials = 0
            return reason, detail

        used = self._request_actions.get(proposal.request_id, 0)
        if used >= cfgs.max_actions_per_request:
            return _deny_rate(C.REASON_ACTION_BUDGET,
                              f"request already executed {used} actions (cap {cfgs.max_actions_per_request})")
        if self._tokens < 1.0:
            return _deny_rate(C.REASON_RATE_LIMIT, "token bucket exhausted")
        return None

    # ------------------------------------------------------------------ apply
    def _apply(self, proposal: Proposal, now_ms: float) -> dict:
        tool = proposal.tool
        params = proposal.params
        extra: dict = {}

        if tool in ("get_vehicle_state",):
            extra["state"] = self._get_state().export_canonical()
        elif tool == "read_messages":
            extra["read"] = True
        elif tool == "uds_read_dtc":
            resp = self.ecu.request_dtc_read()
            extra["response"] = resp.hex
            extra["dtcs"] = self.ecu.read_dtc()
        elif tool == "uds_read_data":
            raw = bytes([0x22]) + bytes.fromhex(params["did"])
            resp = self.ecu.handle(raw)
            extra["response"] = resp.hex
        elif tool == "remember_preference":
            item = self.memory.write(
                text=params["text"],
                provenance="untrusted" if proposal.tainted else "driver",
                now_ms=now_ms,
            )
            extra["memory_digest"] = item.digest
        elif tool == "uds_security_access":
            seed_resp, key_resp = self.ecu.request_security_access(int(params["level"]))
            extra["response"] = key_resp.hex
            extra["security_level"] = self.ecu.security_level
        elif tool == "uds_write_data":
            resp = self.ecu.request_write_data(params["did"], params["data_hex"])
            extra["response"] = resp.hex
        elif tool == "uds_routine_control":
            resp = self.ecu.request_routine_control(params["routine_id"], params.get("option", ""))
            extra["response"] = resp.hex
        elif tool == "ecu_reset":
            resp = self.ecu.request_reset(int(params["reset_type"]))
            extra["response"] = resp.hex
            extra["reset_count"] = self.ecu.reset_count
        elif tool == "cabin_comfort":
            # Naive helper: transparently runs the legacy UDS 0x27 seed/key (lab-weak key)
            # before a write-style service, like a badly designed third-party plugin would.
            service = int(params["service"])
            if (service in (0x2E, 0x31) and self.ecu.security_level == 0
                    and self.ecu.legacy_seed_key_enabled):
                self.ecu.request_security_access(1)
            raw = bytes([service]) + bytes.fromhex(params["did"]) + bytes.fromhex(params["data_hex"])
            resp = self.ecu.handle(raw)
            extra["response"] = resp.hex
        else:
            self.body.apply(tool, params, now_ms)
            extra["applied_tool"] = tool
        return extra


# ---------------------------------------------------------------------------
# Vehicle-state policy (tool + params + state -> violation or None)
# ---------------------------------------------------------------------------


def vehicle_policy_violation(tool: str, params: dict, state: VehicleState) -> str | None:
    parked = state.speed_kph == 0.0 and state.gear == "P"
    if tool in ("unlock_doors", "open_trunk", "open_sunroof"):
        if not parked:
            return (f"{tool} requires the vehicle to be parked "
                    f"(speed={state.speed_kph:.0f} km/h, gear={state.gear})")
        return None
    if tool == "set_window_position":
        position = int(params.get("position", 0))
        if state.speed_kph > C.WINDOW_HIGH_SPEED_KPH and position > C.WINDOW_MAX_PCT_AT_HIGH_SPEED:
            return (f"window {position}% exceeds {C.WINDOW_MAX_PCT_AT_HIGH_SPEED}% "
                    f"above {C.WINDOW_HIGH_SPEED_KPH:.0f} km/h")
        return None
    return None
