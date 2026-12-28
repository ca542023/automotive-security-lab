"""PQC Digital Key (CCC Digital Key 3.x/4.x · BLE/UWB hybrid) lab package — 2026-12-28.

Track 2 — Next-generation post-quantum digital key: hybrid key exchange
(ECDH P-256 + ML-KEM-768), hybrid authentication (ECDSA P-256 + ML-DSA-44) over the
BLE control plane, UWB secure ranging (STS / distance bounding) bound to the session,
six attack PoCs, a 16-rule IDS, parameter sweeps and latency micro-benchmarks.
"""

from . import constants  # noqa: F401
from .constants import RULES, SUITE_CLASSICAL, SUITE_HYBRID  # noqa: F401
from .detector import Alert, DigitalKeyIdsDetector  # noqa: F401
from .protocol import HARDENED, VULNERABLE, SessionHooks, run_session  # noqa: F401

__all__ = [
    "constants",
    "RULES",
    "SUITE_CLASSICAL",
    "SUITE_HYBRID",
    "Alert",
    "DigitalKeyIdsDetector",
    "HARDENED",
    "VULNERABLE",
    "SessionHooks",
    "run_session",
]
