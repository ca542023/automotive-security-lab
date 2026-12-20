"""Offline simulator for an in-vehicle LLM agent <-> vehicle control tool boundary.

Everything in this package is a pure-Python, offline, in-process educational model.
No real vehicle, ECU, diagnostic adapter or LLM is contacted.
"""

__all__ = [
    "constants",
    "sanitizer",
    "agent",
    "vehicle",
    "uds",
    "gateway",
    "attacks",
    "detector",
    "sim",
]