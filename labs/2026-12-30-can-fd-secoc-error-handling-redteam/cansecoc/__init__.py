"""CAN-FD / AUTOSAR SecOC configuration-aware & error-handling red-team lab — 2026-12-30.

Track 3 — Automated Red Teaming: configuration-aware stateful red teaming over CAN-FD
and AUTOSAR SecOC, covering truncated-freshness replay, truncated-MAC brute force,
unauthenticated FVM sync desync, WeepingCAN fault-confinement escalation, high-priority
flood / verification-queue PDoS and fail-open configuration mutation — with fail-closed
hardened profiles, a 21-rule IDS, sweeps and tests.
"""

from . import constants  # noqa: F401
from .constants import ALL_VULNS, RULES  # noqa: F401
from .detector import IdsAlert, detect_events  # noqa: F401
from .fuzzer import run_benign_traffic, run_random_fuzzer, run_stateful_fuzzer  # noqa: F401
from .models import EcuEvent, FvmSync, SecOcConfig, SecOcFrame, SecOcSender  # noqa: F401
from .targets import SecOcEcu  # noqa: F401

__all__ = [
    "constants",
    "ALL_VULNS",
    "RULES",
    "IdsAlert",
    "detect_events",
    "run_benign_traffic",
    "run_random_fuzzer",
    "run_stateful_fuzzer",
    "EcuEvent",
    "FvmSync",
    "SecOcConfig",
    "SecOcFrame",
    "SecOcSender",
    "SecOcEcu",
]
