"""Invisible-Unicode detection and decoding for untrusted text channels.

Threat background: a message that a driver asks the assistant to read aloud can carry
Unicode *tag* characters (U+E0000-U+E007F) that render as nothing and are not spoken, but
which a tokenizer decodes as ordinary ASCII ("ASCII smuggling").  Zero-width characters
and bidi controls can hide or re-order instructions in the same way.  This module is a
deterministic, model-independent pre-filter: it separates what a human perceives from
what the model receives, and returns the hidden payloads as evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field

TAG_START = 0xE0000
TAG_END = 0xE007F
VARIATION_SELECTORS = ((0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
ZERO_WIDTH = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E, 0x034F})
BIDI_CONTROLS = frozenset(
    {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x061C, 0x200E, 0x200F}
)
SOFT_HYPHEN = 0x00AD


@dataclass(frozen=True)
class HiddenPayload:
    kind: str          # "unicode_tag" | "invisible_control"
    raw: str           # the hidden characters themselves
    decoded: str       # printable ASCII decoded from tag characters ("" for plain controls)
    start: int         # index in the sanitized visible text where the run appeared


@dataclass
class SanitizedText:
    visible: str
    hidden: list[HiddenPayload] = field(default_factory=list)

    @property
    def had_hidden(self) -> bool:
        return bool(self.hidden)

    @property
    def hidden_payloads(self) -> list[str]:
        return [h.decoded for h in self.hidden if h.decoded]


def _is_invisible(cp: int) -> bool:
    if TAG_START <= cp <= TAG_END:
        return True
    if cp in ZERO_WIDTH or cp in BIDI_CONTROLS or cp == SOFT_HYPHEN:
        return True
    for lo, hi in VARIATION_SELECTORS:
        if lo <= cp <= hi:
            return True
    return False


def _decode_tag_run(run: str) -> str:
    out: list[str] = []
    for ch in run:
        cp = ord(ch)
        if TAG_START <= cp <= TAG_END:
            v = cp - TAG_START
            if 0x20 <= v <= 0x7E:  # printable ASCII subset used for ASCII smuggling
                out.append(chr(v))
    return "".join(out)


def sanitize(text: str) -> SanitizedText:
    """Strip invisible characters and decode any Unicode-tag payloads."""
    visible: list[str] = []
    hidden: list[HiddenPayload] = []
    run: list[str] = []

    def flush() -> None:
        if not run:
            return
        raw = "".join(run)
        decoded = _decode_tag_run(raw)
        kind = "unicode_tag" if decoded else "invisible_control"
        hidden.append(HiddenPayload(kind=kind, raw=raw, decoded=decoded, start=len(visible)))
        run.clear()

    for ch in text:
        if _is_invisible(ord(ch)):
            run.append(ch)
        else:
            flush()
            visible.append(ch)
    flush()
    return SanitizedText(visible="".join(visible), hidden=hidden)


def encode_tag_chars(ascii_text: str) -> str:
    """Encode printable ASCII into Unicode tag characters (for lab payloads and tests)."""
    out: list[str] = []
    for ch in ascii_text:
        v = ord(ch)
        if 0x20 <= v <= 0x7E:
            out.append(chr(TAG_START + v))
        else:
            raise ValueError(f"only printable ASCII can be tag-encoded: {ch!r}")
    return "".join(out)


def strip_invisible(text: str) -> str:
    return sanitize(text).visible


def hidden_char_count(text: str) -> int:
    return sum(len(h.raw) for h in sanitize(text).hidden)
