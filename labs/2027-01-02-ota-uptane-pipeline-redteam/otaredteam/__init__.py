"""Stateful Red Teaming of Automotive OTA Update Pipelines (Uptane 2.1.0) — Track 3, 2027-01-02.

Offline, standard-library-only simulation of a Uptane-style OTA pipeline:
Primary ECU full verification, Secondary ECU partial verification, Director and
Image repositories (Root / Timestamp / Snapshot / Targets), signed monotonic
timeserver, six attack surfaces (arbitrary software, mix-and-match, rollback,
freeze, endless data, Secondary hardware confusion), HARDENED vs VULNERABLE
profiles, stateful vs blind random fuzzers, 22-rule IDS, sweeps and benchmarks.
"""

from . import constants  # noqa: F401
from .constants import ALL_VULNS, RULES  # noqa: F401
from .detector import IdsAlert, detect_events  # noqa: F401
from .ecu import OtaEcu, SecondaryEcu, attempt_update, make_primary, make_secondary, run_secondary_update  # noqa: F401
from .fuzzer import run_random_fuzzer, run_stateful_fuzzer  # noqa: F401
from .models import ByteStream, TargetFile, UpdateBundle, UpdateResult  # noqa: F401
from .repos import World, default_world  # noqa: F401

__all__ = [
    "constants", "ALL_VULNS", "RULES", "IdsAlert", "detect_events",
    "OtaEcu", "SecondaryEcu", "attempt_update", "make_primary", "make_secondary",
    "run_secondary_update", "run_random_fuzzer", "run_stateful_fuzzer",
    "ByteStream", "TargetFile", "UpdateBundle", "UpdateResult",
    "World", "default_world",
]
