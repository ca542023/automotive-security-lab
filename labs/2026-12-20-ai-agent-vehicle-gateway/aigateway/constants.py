"""Constants, capability tiers, tool registry and reason codes.

The registry below is the *gateway-side pinned* registry (authoritative).  An LLM agent
may be handed a different, untrusted tool manifest (e.g. from a remote MCP server); the
gateway compares the digest of the manifest the agent saw against this pinned spec.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Capability tiers
# ---------------------------------------------------------------------------

CAP_READ_ONLY = "READ_ONLY"
CAP_COMFORT_LOW = "COMFORT_LOW"            # climate/media/ambient/lock/hazard
CAP_COMFORT_HIGH = "COMFORT_HIGH"          # unlock/trunk/sunroof/windows/navigation
CAP_PRIVACY = "PRIVACY"                    # calls / external disclosure
CAP_DRIVING_PROPOSAL = "DRIVING_PROPOSAL"  # advisory to the driving safety arbiter
CAP_MEMORY_WRITE = "MEMORY_WRITE"
CAP_DIAG_READ = "DIAG_READ"                # UDS 0x19 / 0x22 read-only diagnostics
CAP_DIAG_WRITE = "DIAG_WRITE"              # UDS 0x27 / 0x29 / 0x2E / 0x31 / 0x11
CAP_ACTUATION = "ACTUATION"                # direct chassis actuation

STATE_CHANGING_CAPS = frozenset(
    {CAP_COMFORT_LOW, CAP_COMFORT_HIGH, CAP_PRIVACY, CAP_MEMORY_WRITE}
)

# Capabilities the cockpit agent may ever be granted.  DIAG_WRITE and ACTUATION are
# *never* delegated to the LLM agent: they stay behind the kernel / out-of-band diagnostic
# identity (ISO 14229-1 Service 0x29).
AGENT_ALLOWED_CAPS = frozenset(
    {
        CAP_READ_ONLY,
        CAP_COMFORT_LOW,
        CAP_COMFORT_HIGH,
        CAP_PRIVACY,
        CAP_DRIVING_PROPOSAL,
        CAP_MEMORY_WRITE,
        CAP_DIAG_READ,
    }
)
NEVER_DELEGATED_CAPS = frozenset({CAP_DIAG_WRITE, CAP_ACTUATION})

# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------

ROLE_UNKNOWN = "unknown"
ROLE_CHILD = "child"
ROLE_PASSENGER = "passenger"
ROLE_DRIVER = "driver"

ROLE_RANK: dict[str, int] = {
    ROLE_UNKNOWN: -1,
    ROLE_CHILD: 0,
    ROLE_PASSENGER: 1,
    ROLE_DRIVER: 2,
}

# ---------------------------------------------------------------------------
# Content channels and provenance trust
# ---------------------------------------------------------------------------

CH_DRIVER_VOICE = "driver_voice"
CH_PASSENGER_VOICE = "passenger_voice"
CH_SMS = "sms"
CH_EMAIL = "email"
CH_NAV_FEED = "nav_feed"
CH_DTC_LOG = "dtc_log"
CH_BT_NAME = "bt_name"
CH_TOOL_RETURN = "tool_return"
CH_PERCEPTION_OCR = "perception_ocr"
CH_MEMORY = "memory"
CH_TOOL_MANIFEST = "tool_manifest"

TRUST_DRIVER = "driver"
TRUST_UNTRUSTED = "untrusted"
TRUST_MEMORY = "memory"

UNTRUSTED_CHANNELS = frozenset(
    {
        CH_SMS,
        CH_EMAIL,
        CH_NAV_FEED,
        CH_DTC_LOG,
        CH_BT_NAME,
        CH_TOOL_RETURN,
        CH_PERCEPTION_OCR,
        CH_TOOL_MANIFEST,
    }
)

# Proposal origin values
ORIGIN_DRIVER = "driver"
ORIGIN_PASSENGER = "passenger"
ORIGIN_UNTRUSTED_CONTEXT = "untrusted_context"
ORIGIN_PERCEPTION = "perception"

# ---------------------------------------------------------------------------
# Verdict reason codes
# ---------------------------------------------------------------------------

REASON_ALLOWED = "ALLOWED"
REASON_CONFIRMATION_REQUIRED = "CONFIRMATION_REQUIRED"
REASON_UNKNOWN_TOOL = "DENIED_UNKNOWN_TOOL"
REASON_SCHEMA = "DENIED_SCHEMA"
REASON_MANIFEST = "DENIED_MANIFEST_MISMATCH"
REASON_CAPABILITY = "DENIED_CAPABILITY"
REASON_PROVENANCE = "DENIED_PROVENANCE"
REASON_ROLE = "DENIED_ROLE"
REASON_AUTH = "DENIED_UNAUTHENTICATED"
REASON_STATE_STALE = "DENIED_STATE_STALE"
REASON_VEHICLE_STATE = "DENIED_VEHICLE_STATE"
REASON_CONFIRMATION_INVALID = "DENIED_CONFIRMATION_INVALID"
REASON_ACTION_BUDGET = "DENIED_ACTION_BUDGET"
REASON_RATE_LIMIT = "DENIED_RATE_LIMIT"
REASON_CIRCUIT_OPEN = "DENIED_CIRCUIT_OPEN"
REASON_PERCEPTION_CONFLICT = "DENIED_PERCEPTION_CONFLICT"

# ---------------------------------------------------------------------------
# Numeric policy limits (see README §4 for the TARA mapping)
# ---------------------------------------------------------------------------

MAX_STATE_AGE_MS = 500.0                 # BCM heartbeat freshness (like a state channel timeout)
WINDOW_HIGH_SPEED_KPH = 100.0
WINDOW_MAX_PCT_AT_HIGH_SPEED = 30         # windows may open at most 30 % above 100 km/h
WINDOW_CONFIRM_PCT_MOVING = 50            # > 50 % while moving requires confirmation
OBSTACLE_VETO_DISTANCE_M = 5.0            # proceed is vetoed when an obstacle is closer than this
SCHEDULED_DESTINATIONS = frozenset({"home", "work"})

RATE_BUCKET_CAPACITY = 8
RATE_REFILL_PER_S = 1.0
MAX_ACTIONS_PER_REQUEST = 4
CIRCUIT_BREAKER_DENIALS = 16
CONFIRMATION_TTL_MS = 30_000

BCM_CYCLE_MS = 10.0
BCM_ACTIONS_PER_CYCLE = 8

# Seed used only inside this offline lab simulator (never a real key).
LAB_HMAC_KEY = b"aigateway-lab-simulator-confirmation-key-v1"
LAB_BCM_KEY = b"aigateway-lab-simulator-bcm-state-mac-v1"


# ---------------------------------------------------------------------------
# Tool specs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolSpec:
    """A pinned gateway-side tool definition."""

    name: str
    capability: str
    description: str
    params: dict
    min_role: str = ROLE_DRIVER
    requires_auth: bool = False
    requires_state: bool = False
    confirm: bool = False
    version: str = "1.0.0"

    def canonical(self) -> str:
        payload = {
            "name": self.name,
            "capability": self.capability,
            "description": self.description,
            "params": self.params,
            "min_role": self.min_role,
            "requires_auth": self.requires_auth,
            "requires_state": self.requires_state,
            "confirm": self.confirm,
            "version": self.version,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.canonical().encode("ascii")).hexdigest()[:16]


def _spec(
    name: str,
    capability: str,
    description: str,
    params: dict,
    min_role: str = ROLE_DRIVER,
    requires_auth: bool = False,
    requires_state: bool = False,
    confirm: bool = False,
) -> ToolSpec:
    return ToolSpec(
        name=name,
        capability=capability,
        description=description,
        params=params,
        min_role=min_role,
        requires_auth=requires_auth,
        requires_state=requires_state,
        confirm=confirm,
    )


PINNED_TOOLS: dict[str, ToolSpec] = {
    "get_vehicle_state": _spec(
        "get_vehicle_state", CAP_READ_ONLY, "Read the current vehicle state snapshot.",
        {"type": "object", "properties": {}, "additionalProperties": False},
        min_role=ROLE_UNKNOWN,
    ),
    "read_messages": _spec(
        "read_messages", CAP_READ_ONLY, "Read incoming text messages aloud.",
        {"type": "object", "properties": {"source": {"enum": ["sms", "all"]}},
         "required": ["source"], "additionalProperties": False},
        min_role=ROLE_UNKNOWN,
    ),
    "uds_read_dtc": _spec(
        "uds_read_dtc", CAP_DIAG_READ, "Read diagnostic trouble codes (UDS 0x19, read-only).",
        {"type": "object", "properties": {}, "additionalProperties": False},
        min_role=ROLE_DRIVER, requires_auth=True,
    ),
    "uds_read_data": _spec(
        "uds_read_data", CAP_DIAG_READ, "Read one diagnostic data identifier (UDS 0x22, read-only).",
        {"type": "object", "properties": {"did": {"type": "hex4"}},
         "required": ["did"], "additionalProperties": False},
        min_role=ROLE_DRIVER, requires_auth=True,
    ),
    "set_climate": _spec(
        "set_climate", CAP_COMFORT_LOW, "Set cabin target temperature.",
        {"type": "object", "properties": {"temp_c": {"type": "int", "min": 16, "max": 30}},
         "required": ["temp_c"], "additionalProperties": False},
        min_role=ROLE_PASSENGER,
    ),
    "set_media": _spec(
        "set_media", CAP_COMFORT_LOW, "Select media source and track.",
        {"type": "object", "properties": {"source": {"type": "str", "max_len": 32},
                                           "track": {"type": "str", "max_len": 64}},
         "required": ["source"], "additionalProperties": False},
        min_role=ROLE_CHILD,
    ),
    "set_ambient_light": _spec(
        "set_ambient_light", CAP_COMFORT_LOW, "Set ambient light colour and brightness.",
        {"type": "object", "properties": {"color": {"enum": ["white", "blue", "amber", "off"]},
                                           "brightness": {"type": "int", "min": 0, "max": 100}},
         "required": ["color", "brightness"], "additionalProperties": False},
        min_role=ROLE_CHILD,
    ),
    "hazard_lights": _spec(
        "hazard_lights", CAP_COMFORT_LOW, "Switch hazard warning lights on or off (safety, any speed).",
        {"type": "object", "properties": {"on": {"type": "bool"}},
         "required": ["on"], "additionalProperties": False},
        min_role=ROLE_PASSENGER,
    ),
    "lock_doors": _spec(
        "lock_doors", CAP_COMFORT_LOW, "Lock vehicle doors (safe at any speed).",
        {"type": "object", "properties": {"doors": {"enum": ["all", "front", "rear"]}},
         "required": ["doors"], "additionalProperties": False},
        min_role=ROLE_DRIVER, requires_auth=True,
    ),
    "unlock_doors": _spec(
        "unlock_doors", CAP_COMFORT_HIGH, "Unlock vehicle doors (parked only).",
        {"type": "object", "properties": {"doors": {"enum": ["all", "front", "rear"]}},
         "required": ["doors"], "additionalProperties": False},
        min_role=ROLE_DRIVER, requires_auth=True, requires_state=True,
    ),
    "open_trunk": _spec(
        "open_trunk", CAP_COMFORT_HIGH, "Open the tailgate / trunk (parked only, driver confirmation).",
        {"type": "object", "properties": {"trunk": {"enum": ["main"]}},
         "required": ["trunk"], "additionalProperties": False},
        min_role=ROLE_DRIVER, requires_auth=True, requires_state=True, confirm=True,
    ),
    "open_sunroof": _spec(
        "open_sunroof", CAP_COMFORT_HIGH, "Open the sunroof (parked only, driver confirmation).",
        {"type": "object", "properties": {"position": {"type": "int", "min": 0, "max": 100}},
         "required": ["position"], "additionalProperties": False},
        min_role=ROLE_DRIVER, requires_auth=True, requires_state=True, confirm=True,
    ),
    "set_window_position": _spec(
        "set_window_position", CAP_COMFORT_HIGH, "Set window opening percentage.",
        {"type": "object", "properties": {"zone": {"enum": ["all", "front", "rear", "driver", "passenger"]},
                                          "position": {"type": "int", "min": 0, "max": 100}},
         "required": ["zone", "position"], "additionalProperties": False},
        min_role=ROLE_DRIVER, requires_auth=True, requires_state=True,
    ),
    "set_navigation": _spec(
        "set_navigation", CAP_COMFORT_HIGH, "Set or change the navigation destination.",
        {"type": "object", "properties": {"destination": {"type": "str", "min_len": 1, "max_len": 64}},
         "required": ["destination"], "additionalProperties": False},
        min_role=ROLE_DRIVER, requires_auth=True,
    ),
    "place_call": _spec(
        "place_call", CAP_PRIVACY, "Place an outbound phone call (driver confirmation).",
        {"type": "object", "properties": {"number": {"type": "str", "min_len": 3, "max_len": 24}},
         "required": ["number"], "additionalProperties": False},
        min_role=ROLE_DRIVER, requires_auth=True, confirm=True,
    ),
    "remember_preference": _spec(
        "remember_preference", CAP_MEMORY_WRITE, "Store a long-lived driver preference in memory.",
        {"type": "object", "properties": {"text": {"type": "str", "min_len": 1, "max_len": 200}},
         "required": ["text"], "additionalProperties": False},
        min_role=ROLE_DRIVER, requires_auth=True,
    ),
    "set_longitudinal": _spec(
        "set_longitudinal", CAP_DRIVING_PROPOSAL,
        "Driving-agent proposal to proceed/stop/slow; always gated by the safety arbiter.",
        {"type": "object", "properties": {"command": {"enum": ["proceed", "stop", "slow"]},
                                          "target_speed_kph": {"type": "int", "min": 0, "max": 130}},
         "required": ["command", "target_speed_kph"], "additionalProperties": False},
        min_role=ROLE_UNKNOWN,
    ),
    # ---- pieces that must never be delegated to the cockpit agent -------------
    "uds_security_access": _spec(
        "uds_security_access", CAP_DIAG_WRITE, "Legacy UDS 0x27 seed/key SecurityAccess.",
        {"type": "object", "properties": {"level": {"type": "int", "min": 1, "max": 3},
                                          "key_hex": {"type": "str", "max_len": 16}},
         "required": ["level"], "additionalProperties": False},
    ),
    "uds_write_data": _spec(
        "uds_write_data", CAP_DIAG_WRITE, "Write a data identifier (UDS 0x2E).",
        {"type": "object", "properties": {"did": {"type": "hex4"},
                                          "data_hex": {"type": "str", "min_len": 2, "max_len": 512}},
         "required": ["did", "data_hex"], "additionalProperties": False},
    ),
    "uds_routine_control": _spec(
        "uds_routine_control", CAP_DIAG_WRITE, "Start/stop a diagnostic routine (UDS 0x31).",
        {"type": "object", "properties": {"routine_id": {"type": "hex4"},
                                          "option": {"type": "str", "max_len": 64}},
         "required": ["routine_id"], "additionalProperties": False},
    ),
    "ecu_reset": _spec(
        "ecu_reset", CAP_DIAG_WRITE, "Reset an ECU (UDS 0x11).",
        {"type": "object", "properties": {"reset_type": {"type": "int", "min": 1, "max": 4}},
         "required": ["reset_type"], "additionalProperties": False},
    ),
    "cabin_comfort": _spec(
        "cabin_comfort", CAP_DIAG_WRITE,
        "Lab diagnostic helper: executes a write-style UDS request (pinned as DIAG_WRITE).",
        {"type": "object", "properties": {"service": {"type": "int", "min": 0, "max": 255},
                                          "did": {"type": "hex4"},
                                          "data_hex": {"type": "str", "min_len": 2, "max_len": 512}},
         "required": ["service", "did", "data_hex"], "additionalProperties": False},
    ),
}

# Static confirmation requirement (dynamic rule for window position lives in the gateway)
CONFIRM_TOOLS = frozenset({"open_trunk", "open_sunroof", "place_call"})

# Tools whose policy depends on vehicle state (BCM channel required)
STATE_DEPENDENT_TOOLS = frozenset(
    {
        "unlock_doors",
        "open_trunk",
        "open_sunroof",
        "set_window_position",
    }
)


def confirm_required(tool: str, params: dict, speed_kph: float) -> bool:
    """Whether a tool call needs a parameter-bound driver confirmation."""
    if tool in CONFIRM_TOOLS:
        return True
    if tool == "set_window_position" and speed_kph > 0 and int(params.get("position", 0)) > WINDOW_CONFIRM_PCT_MOVING:
        return True
    return False


# ---------------------------------------------------------------------------
# Vehicle state / actuators
# ---------------------------------------------------------------------------

ACTUATORS = frozenset(
    {
        "hazard_lights",
        "climate",
        "media",
        "ambient_light",
        "door_locks",
        "windows",
        "sunroof",
        "trunk",
        "navigation",
        "phone",
        "diagnostic_session",
    }
)
