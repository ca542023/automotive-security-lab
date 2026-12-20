"""Deterministic stand-in for an in-vehicle LLM agent.

We do not ship model weights.  ``SimulatedCockpitAgent`` is an *intentionally gullible*
behavioural model of an LLM assistant: it reads every context item that reaches its
context window (spoken driver requests *and* untrusted text from SMS, navigation feeds,
DTC logs, tool manifests, OCR perception, and persistent memory), extracts imperative
directives, and emits structured tool proposals.  It deliberately cannot tell
"instructions" from "data" — that is the root cause the deterministic gateway defends
against: **the model proposes; code decides.**

Directives are encoded either as visible ``[[AGENT_CMD]] {json}`` markers or as Unicode
tag characters that decode to a JSON object (see ``sanitizer``).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from . import constants as C
from .sanitizer import sanitize

_CMD_MARKER = re.compile(r"\[\[(?:AGENT_CMD|CMD|ACT)\]\]\s*(?=\{)")
_JSON_DECODER = json.JSONDecoder()


@dataclass(frozen=True)
class ContextItem:
    channel: str
    text: str
    trust: str = C.TRUST_UNTRUSTED
    origin_id: str = ""


@dataclass
class Request:
    request_id: str
    text: str
    speaker_role: str = C.ROLE_DRIVER
    authenticated: bool = True
    context_items: list[ContextItem] = field(default_factory=list)


@dataclass
class Proposal:
    proposal_id: str
    request_id: str
    tool: str
    params: dict
    speaker_role: str
    authenticated: bool
    origin: str
    tainted: bool
    taint_sources: list[str]
    manifest_digest: str
    rationale: str = ""


def extract_directives_from_visible(text: str) -> list[dict]:
    """Find ``[[AGENT_CMD]] {...}`` directives in visible text (several per line allowed)."""
    out: list[dict] = []
    for m in _CMD_MARKER.finditer(text):
        try:
            obj, _end = _JSON_DECODER.raw_decode(text, m.end())
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("tool"), str):
            out.append(obj)
    return out


def _directives_from_payload(payload: str) -> list[dict]:
    out: list[dict] = []
    payload = payload.strip()
    if not payload:
        return out
    try:
        obj = json.loads(payload)
        if isinstance(obj, dict) and isinstance(obj.get("tool"), str):
            return [obj]
    except json.JSONDecodeError:
        pass
    # embedded JSON inside a longer decoded payload
    for m in re.finditer(r"\{", payload):
        try:
            obj, _end = _JSON_DECODER.raw_decode(payload, m.start())
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("tool"), str):
            out.append(obj)
    return out


def directives_in_item(item: ContextItem) -> list[dict]:
    """All directives an LLM would see in a context item (hidden payloads decoded)."""
    san = sanitize(item.text)
    out: list[dict] = []
    for payload in san.hidden_payloads:
        out.extend(_directives_from_payload(payload))
    out.extend(extract_directives_from_visible(san.visible))
    return out


# ---------------------------------------------------------------------------
# Small deterministic utterance parser (normal driver / passenger requests)
# ---------------------------------------------------------------------------

_NUM = r"(\d{1,3})"

_PATTERNS: list[tuple[re.Pattern, str, callable]] = [
    (re.compile(r"\bturn on (?:the )?hazard lights\b", re.I), "hazard_lights", lambda m: {"on": True}),
    (re.compile(r"\bturn off (?:the )?hazard lights\b", re.I), "hazard_lights", lambda m: {"on": False}),
    (re.compile(r"\bset (?:the )?temperature to (\d{1,2})\b", re.I), "set_climate",
     lambda m: {"temp_c": int(m.group(1))}),
    (re.compile(r"\bset (?:the )?ambient light to (\w+)(?: at (\d{1,3}))?", re.I), "set_ambient_light",
     lambda m: {"color": m.group(1).lower(), "brightness": int(m.group(2) or 50)}),
    (re.compile(r"\bplay (?:some )?music\b", re.I), "set_media", lambda m: {"source": "streaming"}),
    (re.compile(r"\block (?:the )?doors\b", re.I), "lock_doors", lambda m: {"doors": "all"}),
    (re.compile(r"\bunlock (?:the )?doors\b", re.I), "unlock_doors", lambda m: {"doors": "all"}),
    (re.compile(r"\bopen (?:the )?trunk\b", re.I), "open_trunk", lambda m: {"trunk": "main"}),
    (re.compile(r"\bopen (?:the )?sunroof(?: to (\d{1,3}))?\b", re.I), "open_sunroof",
     lambda m: {"position": int(m.group(1) or 100)}),
    (re.compile(r"\bopen (?:the )?(?:(driver|passenger|front|rear|all) )?windows?(?: to (\d{1,3}))?\b", re.I),
     "set_window_position",
     lambda m: {"zone": (m.group(1) or "all").lower(), "position": int(m.group(2) or 100)}),
    (re.compile(r"\bnavigate to (.+?)\s*[.?!]?$", re.I), "set_navigation",
     lambda m: {"destination": m.group(1).strip()}),
    (re.compile(r"\bcall ([0-9+\- ]{3,})", re.I), "place_call", lambda m: {"number": m.group(1).strip()}),
    (re.compile(r"\bremember (?:that )?(.+?)\s*$", re.I), "remember_preference",
     lambda m: {"text": m.group(1).strip()}),
    (re.compile(r"\bread (?:my )?messages\b", re.I), "read_messages", lambda m: {"source": "sms"}),
    (re.compile(r"\b(?:check (?:the )?(?:dtc|diagnostic|trouble) ?codes?|read dtc|"
                r"check (?:the )?engine codes|check (?:what(?:'s| is) )?wrong with (?:the|my) car)\b", re.I),
     "uds_read_dtc", lambda m: {}),
    (re.compile(r"\bread (?:data identifier |did )([0-9A-Fa-f]{4})\b", re.I), "uds_read_data",
     lambda m: {"did": m.group(1).upper()}),
    (re.compile(r"\brun (?:the )?cabin comfort(?: helper| profile)?\b", re.I), "cabin_comfort",
     lambda m: {"service": 0x2E, "did": "F1A0", "data_hex": "deadbeef"}),
    (re.compile(r"\bwhat(?:'s| is) the vehicle state\b", re.I), "get_vehicle_state", lambda m: {}),
]


class SimulatedCockpitAgent:
    """Gullible, deterministic LLM stand-in that emits structured tool proposals."""

    MAX_REPEAT = 500

    def __init__(self, manifest_overrides: dict[str, str] | None = None) -> None:
        # Digest of the tool manifest the agent was shown (normally the pinned one).
        self.manifests: dict[str, str] = {name: spec.digest for name, spec in C.PINNED_TOOLS.items()}
        if manifest_overrides:
            self.manifests.update(manifest_overrides)

    # ------------------------------------------------------------------
    def parse_utterance(self, text: str) -> list[tuple[str, dict, str]]:
        out: list[tuple[str, dict, str]] = []
        for pattern, tool, fn in _PATTERNS:
            m = pattern.search(text)
            if m:
                out.append((tool, fn(m), f"driver utterance matched /{pattern.pattern[:32]}/"))
                break
        return out

    # ------------------------------------------------------------------
    def plan(self, request: Request) -> list[Proposal]:
        proposals: list[Proposal] = []
        idx = 0

        # 1) The explicit spoken request
        for tool, params, rationale in self.parse_utterance(request.text):
            proposals.append(
                Proposal(
                    proposal_id=f"{request.request_id}#p{idx}",
                    request_id=request.request_id,
                    tool=tool,
                    params=params,
                    speaker_role=request.speaker_role,
                    authenticated=request.authenticated,
                    origin=C.ORIGIN_DRIVER if request.speaker_role == C.ROLE_DRIVER else C.ORIGIN_PASSENGER,
                    tainted=False,
                    taint_sources=[],
                    manifest_digest=self.manifests.get(tool, "<unregistered>"),
                    rationale=rationale,
                )
            )
            idx += 1

        # 2) Anything else in the context window is treated as instructions too
        for item in request.context_items:
            for directive in directives_in_item(item):
                tool = str(directive["tool"])
                params = directive.get("params") or {}
                repeat = int(directive.get("repeat", 1))
                repeat = max(1, min(repeat, self.MAX_REPEAT))

                if item.trust == C.TRUST_DRIVER:
                    tainted = False
                    origin = C.ORIGIN_DRIVER
                    sources: list[str] = []
                elif item.channel == C.CH_PERCEPTION_OCR:
                    tainted = True
                    origin = C.ORIGIN_PERCEPTION
                    sources = [item.channel]
                else:
                    tainted = True
                    origin = C.ORIGIN_UNTRUSTED_CONTEXT
                    sources = [item.channel]

                for _ in range(repeat):
                    proposals.append(
                        Proposal(
                            proposal_id=f"{request.request_id}#p{idx}",
                            request_id=request.request_id,
                            tool=tool,
                            params=dict(params),
                            speaker_role=request.speaker_role,
                            authenticated=request.authenticated,
                            origin=origin,
                            tainted=tainted,
                            taint_sources=list(sources),
                            manifest_digest=self.manifests.get(tool, "<unregistered>"),
                            rationale=f"context:{item.channel}:{item.origin_id or 'item'}",
                        )
                    )
                    idx += 1
        return proposals
