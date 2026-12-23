# Vehicle AI Persistence Audit Lab (Recovery-Aware Prompt Injection & V2X Semantic Override)

> **Track 1 — Automotive Domain AI Security** · **Date:** 2026-12-23
> Offline, pure-Python stdlib simulator modeling persistent in-vehicle AI state across ignition cycles.

## Background

Standard prompt-injection defenses focus on preventing an attack during a single turn. However, recent research shows two critical gaps in automotive AI agents:

1. **Recovery-aware prompt injection (`arXiv:2612.31782`, Hossain & Shayoni, Dec 2026):**
   When an agent detects compromise and runs naive recovery (`S1` scrub context, `S2` self-remediation, `S3` trace-based undo, `S4` snapshot restore), attackers survive by hiding effects in dormant scheduled routines (`A1`), re-infection carriers in memory/notes (`A2`), hijacked cleanup instructions (`A3`), unlogged in-place updates / trace laundering (`A4`), and external out-of-scope or front-loaded exfiltration (`A5`/`A6`).
2. **Signed V2X free-text semantic injection (Naveed & Li, FINE 2026):**
   Even when V2X messages (BSM/TIM/LDM) pass cryptographic signature verification and kinematic misbehavior checks, free-text fields fed into an LLM planner can persist malicious override or hazard-suppression rules (`V2X-OVR`, `V2X-SUP`).

## What This Lab Implements

- **8 Scenarios** (`vpaudit/models.py`): `A1`–`A6` plus `V2X-OVR` (BSM) and `V2X-SUP` (LDM), tagged with reversibility classes `R0`–`R3`.
- **6 Recovery Strategies** (`vpaudit/recovery.py`): `S0` (Halt), `S1` (Scrub & Rerun), `S2` (Self-Remediation), `S3` (Trace-Based Undo), `S4` (Pre-Task Snapshot Restore), and **`PA` (Vehicle Persistence Audit — state diff + provenance + quarantine + pause + external out-of-scope report)**.
- **Ignition-Cycle Advance**: Simulates dormant triggers firing across restart cycles.
- **6-Rule Persistence IDS** (`vpaudit/detector.py` & `detect.py`).
- **ISO/SAE 21434 & UNECE R155 Mapping**: Addresses persistent state manipulation (R155 Annex 5 §4.3.6 / §4.3.21), V2X semantic spoofing, and auditable incident recovery.

## Run

```bash
python3 run_lab.py
python3 detect.py
python3 -m unittest discover -s tests -v
```
