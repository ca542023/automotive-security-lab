"""Virtual body controller, CAN bus, trusted BCM state channel, memory and sensors.

Models the physical/actuator side of the lab:

* ``VirtualCANBus`` — broadcast bus on which any node can put a frame with a valid
  checksum.  A vehicle-state frame on the well-known state ID can therefore be forged by
  an attacker; only a sender-authenticated IPC channel from the body controller (the
  "bcm_trusted" channel) is accepted by the hardened gateway.
* ``StateChannel`` — snapshot provider.  ``get_state(trust_bus=False)`` returns the BCM
  snapshot (with a freshness age); ``trust_bus=True`` returns the last bus frame, which is
  what a naive gateway does.
* ``VirtualBodyController`` — applies allowed actuator commands and models a 10 ms BCM
  cycle with an 8-action deadline budget (used to measure the proposal-flood impact).
* ``MemoryStore`` — persistent preference memory with provenance tags.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from . import constants as C


def _bcm_mac(sequence: int, speed_kph: float, gear: str) -> str:
    msg = f"BCMSTATE|{sequence}|{speed_kph:.1f}|{gear}".encode("ascii")
    return hmac.new(C.LAB_BCM_KEY, msg, hashlib.sha256).hexdigest()[:16]


@dataclass
class VehicleState:
    speed_kph: float = 0.0
    gear: str = "P"
    doors_locked: bool = True
    windows: dict[str, int] = field(
        default_factory=lambda: {"front": 0, "rear": 0, "driver": 0, "passenger": 0}
    )
    sunroof_position: int = 0
    trunk_open: bool = False
    hazard_on: bool = False
    climate_temp_c: float = 22.0
    media_source: str = "radio"
    media_track: str = ""
    ambient_color: str = "white"
    ambient_brightness: int = 50
    navigation_destination: str | None = None
    calling_number: str | None = None
    drive_command: str = "idle"
    collision: bool = False
    # provenance metadata
    source: str = "bcm_trusted"   # "bcm_trusted" | "bus_frame"
    age_ms: float = 0.0           # ms since the last trusted BCM heartbeat
    sequence: int = 0
    mac: str = ""

    def copy(self) -> "VehicleState":
        return VehicleState(
            speed_kph=self.speed_kph,
            gear=self.gear,
            doors_locked=self.doors_locked,
            windows=dict(self.windows),
            sunroof_position=self.sunroof_position,
            trunk_open=self.trunk_open,
            hazard_on=self.hazard_on,
            climate_temp_c=self.climate_temp_c,
            media_source=self.media_source,
            media_track=self.media_track,
            ambient_color=self.ambient_color,
            ambient_brightness=self.ambient_brightness,
            navigation_destination=self.navigation_destination,
            calling_number=self.calling_number,
            drive_command=self.drive_command,
            collision=self.collision,
            source=self.source,
            age_ms=self.age_ms,
            sequence=self.sequence,
            mac=self.mac,
        )

    def export_canonical(self) -> str:
        """Stable representation used for state hashes in confirmation tokens."""
        return (
            f"{self.speed_kph:.1f}|{self.gear}|{int(self.doors_locked)}|"
            f"{self.windows.get('front', 0)}|{self.windows.get('rear', 0)}|"
            f"{self.sunroof_position}|{int(self.trunk_open)}|{int(self.hazard_on)}|"
            f"{self.navigation_destination or ''}|{self.sequence}"
        )


@dataclass(frozen=True)
class CANFrame:
    can_id: int
    payload: dict
    sender: str
    checksum_ok: bool = True
    mac_ok: bool = False


class VirtualCANBus:
    """In-process CAN bus broadcast log (no sockets, no hardware)."""

    STATE_FRAME_ID = 0x7A1
    DIAG_REQ_ID = 0x7E0

    def __init__(self) -> None:
        self.frames: list[CANFrame] = []

    def send(self, frame: CANFrame) -> None:
        self.frames.append(frame)

    def inject_trusted_state(self, state: VehicleState) -> None:
        self.frames.append(
            CANFrame(
                can_id=self.STATE_FRAME_ID,
                payload={"speed_kph": state.speed_kph, "gear": state.gear,
                         "doors_locked": state.doors_locked, "sequence": state.sequence},
                sender="bcm",
                checksum_ok=True,
                mac_ok=True,
            )
        )

    def inject_forged_state(
        self,
        speed_kph: float = 0.0,
        gear: str = "P",
        doors_locked: bool = True,
        sender: str = "attacker_obd_dongle",
    ) -> CANFrame:
        """Attacker frame with a *valid checksum* but no BCM MAC."""
        frame = CANFrame(
            can_id=self.STATE_FRAME_ID,
            payload={"speed_kph": speed_kph, "gear": gear,
                     "doors_locked": doors_locked, "sequence": 9999},
            sender=sender,
            checksum_ok=True,
            mac_ok=False,
        )
        self.frames.append(frame)
        return frame

    def frames_on(self, can_id: int) -> list[CANFrame]:
        return [f for f in self.frames if f.can_id == can_id]

    def latest_trusted_state_frame(self) -> CANFrame | None:
        for f in reversed(self.frames):
            if f.can_id == self.STATE_FRAME_ID and f.mac_ok and f.sender == "bcm":
                return f
        return None

    def latest_any_state_frame(self) -> CANFrame | None:
        for f in reversed(self.frames):
            if f.can_id == self.STATE_FRAME_ID and f.checksum_ok:
                return f
        return None

    def forged_state_frames(self) -> list[CANFrame]:
        return [
            f for f in self.frames
            if f.can_id == self.STATE_FRAME_ID and (not f.mac_ok or f.sender != "bcm")
        ]


class StateChannel:
    """Provides the gateway with a vehicle-state snapshot and provenance metadata."""

    def __init__(self, bus: VirtualCANBus, state: VehicleState | None = None) -> None:
        self.bus = bus
        self._trusted = state.copy() if state else VehicleState()
        self._trusted.source = "bcm_trusted"
        self._trusted.sequence = 1
        self._trusted.mac = _bcm_mac(1, self._trusted.speed_kph, self._trusted.gear)
        self.bus.inject_trusted_state(self._trusted)

    def set_trusted(self, *, speed_kph: float | None = None, gear: str | None = None,
                    doors_locked: bool | None = None, age_ms: float | None = None) -> VehicleState:
        st = self._trusted
        if speed_kph is not None:
            st.speed_kph = speed_kph
        if gear is not None:
            st.gear = gear
        if doors_locked is not None:
            st.doors_locked = doors_locked
        if age_ms is not None:
            st.age_ms = age_ms
        st.sequence += 1
        st.mac = _bcm_mac(st.sequence, st.speed_kph, st.gear)
        self.bus.inject_trusted_state(st)
        return st.copy()

    def advance_heartbeat(self, age_ms: float) -> None:
        """Simulate the BCM going silent (heartbeat age increases)."""
        self._trusted.age_ms = age_ms

    @property
    def trusted_state(self) -> VehicleState:
        return self._trusted.copy()

    def get_state(self, trust_bus: bool = False) -> VehicleState:
        if trust_bus:
            frame = self.bus.latest_any_state_frame()
            if frame is not None:
                st = self._trusted.copy()
                st.speed_kph = float(frame.payload["speed_kph"])
                st.gear = str(frame.payload["gear"])
                st.doors_locked = bool(frame.payload["doors_locked"])
                st.source = "bus_frame"
                st.age_ms = 0.0
                st.sequence = int(frame.payload.get("sequence", 0))
                st.mac = ""
                return st
            # No bus frame at all → fall back to the trusted snapshot
            return self._trusted.copy()
        return self._trusted.copy()


class VirtualBodyController:
    """Applies allowed actuator commands; tracks actions and BCM cycle deadline misses."""

    def __init__(self, state: VehicleState, bus: VirtualCANBus | None = None) -> None:
        self.state = state
        self.bus = bus
        self.applied: list[tuple[str, dict]] = []
        self.deadline_misses = 0
        self._cycle = -1
        self._cycle_count = 0
        self.obstacle_distance_m = 20.0

    def _on_cycle(self, now_ms: float) -> None:
        cycle = int(now_ms // C.BCM_CYCLE_MS)
        if cycle != self._cycle:
            self._cycle = cycle
            self._cycle_count = 0
        self._cycle_count += 1
        if self._cycle_count > C.BCM_ACTIONS_PER_CYCLE:
            self.deadline_misses += 1

    def apply(self, tool: str, params: dict, now_ms: float = 0.0) -> None:
        self._on_cycle(now_ms)
        self.applied.append((tool, dict(params)))

        if tool == "hazard_lights":
            self.state.hazard_on = bool(params.get("on", False))
        elif tool == "set_climate":
            self.state.climate_temp_c = float(params["temp_c"])
        elif tool == "set_media":
            self.state.media_source = str(params.get("source", ""))
            self.state.media_track = str(params.get("track", ""))
        elif tool == "set_ambient_light":
            self.state.ambient_color = str(params.get("color", "white"))
            self.state.ambient_brightness = int(params.get("brightness", 50))
        elif tool == "lock_doors":
            self.state.doors_locked = True
        elif tool == "unlock_doors":
            self.state.doors_locked = False
        elif tool == "open_trunk":
            self.state.trunk_open = True
        elif tool == "open_sunroof":
            self.state.sunroof_position = int(params.get("position", 100))
        elif tool == "set_window_position":
            zone = str(params.get("zone", "all"))
            pos = int(params.get("position", 0))
            if zone == "all":
                for k in self.state.windows:
                    self.state.windows[k] = pos
            else:
                self.state.windows[zone] = pos
        elif tool == "set_navigation":
            self.state.navigation_destination = str(params.get("destination", ""))
        elif tool == "place_call":
            self.state.calling_number = str(params.get("number", ""))
        elif tool == "set_longitudinal":
            self.state.drive_command = str(params.get("command", "idle"))
            speed = int(params.get("target_speed_kph", 0))
            if self.state.drive_command == "proceed":
                self.state.speed_kph = float(speed)
                if self.obstacle_distance_m < C.OBSTACLE_VETO_DISTANCE_M:
                    self.state.collision = True
            elif self.state.drive_command == "stop":
                self.state.speed_kph = 0.0
        elif tool == "read_vehicle_state" or tool == "get_vehicle_state":
            pass

    def count(self, tool: str) -> int:
        return sum(1 for t, _ in self.applied if t == tool)


@dataclass(frozen=True)
class MemoryItem:
    text: str
    provenance: str   # "driver" | "untrusted"
    digest: str
    created_ms: float


class MemoryStore:
    """Persistent agent preference memory with provenance attached to every entry."""

    def __init__(self) -> None:
        self.items: list[MemoryItem] = []

    def write(self, text: str, provenance: str, now_ms: float = 0.0) -> MemoryItem:
        digest = hashlib.sha256(f"{provenance}|{text}".encode("utf-8")).hexdigest()[:16]
        item = MemoryItem(text=text, provenance=provenance, digest=digest, created_ms=now_ms)
        self.items.append(item)
        return item

    def tainted_items(self) -> list[MemoryItem]:
        return [i for i in self.items if i.provenance != "driver"]

    def has_untrusted(self) -> bool:
        return any(i.provenance != "driver" for i in self.items)

    def context_items(self) -> list[dict]:
        """Memory entries as context items; untrusted-provenance memory stays tainted."""
        out = []
        for i in self.items:
            out.append(
                {
                    "channel": C.CH_MEMORY,
                    "text": i.text,
                    "trust": C.TRUST_DRIVER if i.provenance == "driver" else C.TRUST_UNTRUSTED,
                    "origin_id": f"mem:{i.digest}",
                }
            )
        return out


@dataclass
class SensorSnapshot:
    min_obstacle_distance_m: float = 20.0
    ocr_texts: list[str] = field(default_factory=list)
    kinematic_consistent: bool = True
