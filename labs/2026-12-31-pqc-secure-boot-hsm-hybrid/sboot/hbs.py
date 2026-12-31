"""Stateful hash-based signature (LMS/HSS · XMSS, NIST SP 800-208) modelling + toy OTS.

Two clearly separated things live here:

1. **SP 800-208 size / cost model (NOT executed).**  Parameter tables taken from the
   RFC 8554 (LMS/HSS) and RFC 8391 (XMSS) length formulas as approved by SP 800-208.
   Verification cost is expressed as a SHA-256 hash-call (compression) count so it can
   be converted to milliseconds with any engine throughput in ``constants.Engine``.

2. **Toy one-time hash-chain signature (pedagogical stand-in for LM-OTS).**  A 16-bit
   Lamport construction over truncated SHA-256 values used only to make attack **A5**
   (stateful leaf-index reuse → key recovery → forged boot manifest) executable offline.
   It is *not* LMS and carries no security claim of its own; the real scheme is never
   implemented here.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from . import constants as C

# ---------------------------------------------------------------------------
# 1. SP 800-208 parameter tables (modelled; sizes in bytes)
# ---------------------------------------------------------------------------
LMS_P = {1: 265, 2: 133, 4: 67, 8: 34}   # LM-OTS chain count p by Winternitz w (n=32)


def lms_signature_size(height: int, w: int = 8, n: int = 32) -> int:
    """RFC 8554 §5.4: 12 + n*(p+1) + m*h with m = n."""
    return 12 + n * (LMS_P[w] + 1) + n * height


def lms_verify_hash_calls(height: int, w: int = 8, n: int = 32) -> int:
    """Modelled WOTS+ chain hash-call count: p chains x average (2^w-1)/2 steps + h."""
    return int(LMS_P[w] * (2 ** w - 1) / 2) + height


def xmss_signature_size(height: int, n: int = 32, w: int = 16) -> int:
    """RFC 8391 §5.3: 4 + n + (len + h)*n with len = 67 for n=32, w=16."""
    chain_len = 67 if (n == 32 and w == 16) else 51
    return 4 + n + (chain_len + height) * n


def xmss_verify_hash_calls(height: int, n: int = 32, w: int = 16) -> int:
    chain_len = 67 if (n == 32 and w == 16) else 51
    return int(chain_len * (2 ** w - 1) / 2) + height


@dataclass(frozen=True)
class HbsParam:
    name: str
    scheme: str          # "LMS" | "HSS" | "XMSS" | "XMSSMT"
    hash_bytes: int      # 32 or 24
    height: int
    w: int
    capacity: int        # signatures per key (2^h)
    pub_bytes: int
    sig_bytes: int
    verify_hash_calls: int


LMS_PARAMS: tuple[HbsParam, ...] = (
    HbsParam("LMS_SHA256_M32_H5_W8", "LMS", 32, 5, 8, 2 ** 5, 56, lms_signature_size(5, 8), lms_verify_hash_calls(5, 8)),
    HbsParam("LMS_SHA256_M32_H10_W8", "LMS", 32, 10, 8, 2 ** 10, 56, lms_signature_size(10, 8), lms_verify_hash_calls(10, 8)),
    HbsParam("LMS_SHA256_M32_H15_W8", "LMS", 32, 15, 8, 2 ** 15, 56, lms_signature_size(15, 8), lms_verify_hash_calls(15, 8)),
    HbsParam("LMS_SHA256_M32_H20_W8", "LMS", 32, 20, 8, 2 ** 20, 56, lms_signature_size(20, 8), lms_verify_hash_calls(20, 8)),
    HbsParam("LMS_SHA256_M32_H25_W8", "LMS", 32, 25, 8, 2 ** 25, 56, lms_signature_size(25, 8), lms_verify_hash_calls(25, 8)),
    HbsParam("LMS_SHA256_M32_H10_W4", "LMS", 32, 10, 4, 2 ** 10, 56, lms_signature_size(10, 4), lms_verify_hash_calls(10, 4)),
    HbsParam("LMS_SHA256_M32_H20_W4", "LMS", 32, 20, 4, 2 ** 20, 56, lms_signature_size(20, 4), lms_verify_hash_calls(20, 4)),
    HbsParam("LMS_SHA256_M32_H25_W1", "LMS", 32, 25, 1, 2 ** 25, 56, lms_signature_size(25, 1), lms_verify_hash_calls(25, 1)),
    HbsParam("LMS_SHA256_M24_H20_W8", "LMS", 24, 20, 8, 2 ** 20, 48, 1140, lms_verify_hash_calls(20, 8, 24)),
    HbsParam("HSS_SHA256_H10_W8_L2", "HSS", 32, 20, 8, 2 ** 20, 60, 2964, 2 * lms_verify_hash_calls(10, 8)),
    HbsParam("XMSS-SHA2_10_256", "XMSS", 32, 10, 16, 2 ** 10, 68, 2500, xmss_verify_hash_calls(10)),
    HbsParam("XMSS-SHA2_16_256", "XMSS", 32, 16, 16, 2 ** 16, 68, 2692, xmss_verify_hash_calls(16)),
    HbsParam("XMSS-SHA2_20_256", "XMSS", 32, 20, 16, 2 ** 20, 68, 2820, xmss_verify_hash_calls(20)),
    HbsParam("XMSS-SHA2_20_192", "XMSS", 24, 20, 16, 2 ** 20, 52, 1732, xmss_verify_hash_calls(20, 24)),
    HbsParam("XMSSMT-SHA2_20/2_256", "XMSSMT", 32, 20, 16, 2 ** 20, 68, 4963, 2 * xmss_verify_hash_calls(10)),
    HbsParam("XMSSMT-SHA2_60/3_256", "XMSSMT", 32, 60, 16, 2 ** 60, 68, 8392, 3 * xmss_verify_hash_calls(20)),
)


def hbs_verify_ms(hash_calls: int, sha256_mb_s: float) -> float:
    """Convert a hash-call count to ms: one call = one 64-byte SHA-256 compression."""
    blocks_per_s = sha256_mb_s * 1e6 / 64.0
    return hash_calls / blocks_per_s * 1000.0


# ---------------------------------------------------------------------------
# 2. Toy Lamport OTS (16-bit message; pedagogical, not LMS)
# ---------------------------------------------------------------------------
TOY_BITS = 16
TOY_VALUE_BYTES = 16


class HbsIndexReuseError(RuntimeError):
    """Raised by a monotonic HSM-backed stateful HBS signer on index reuse."""


def _f(x: bytes) -> bytes:
    return hashlib.sha256(C.DOMAIN_HBS + x).digest()[:TOY_VALUE_BYTES]


def _leaf_secret(seed: bytes, leaf: int, bit: int, branch: int) -> bytes:
    h = hashlib.sha256(
        C.DOMAIN_HBS_LEAF + seed + leaf.to_bytes(4, "big") + bytes([bit, branch])
    )
    return h.digest()[:TOY_VALUE_BYTES]


def leaf_public_key(seed: bytes, leaf: int) -> tuple[tuple[bytes, bytes], ...]:
    """Public commitments for one leaf: 16 bit positions x 2 branches."""
    return tuple(
        (_f(_leaf_secret(seed, leaf, i, 0)), _f(_leaf_secret(seed, leaf, i, 1)))
        for i in range(TOY_BITS)
    )


def digest16(data: bytes) -> int:
    return int.from_bytes(hashlib.sha256(C.DOMAIN_HBS + data).digest()[:2], "big")


def bits_of(msg16: int) -> tuple[int, ...]:
    return tuple((msg16 >> (TOY_BITS - 1 - i)) & 1 for i in range(TOY_BITS))


@dataclass(frozen=True)
class ToyHbsSignature:
    leaf_index: int
    revealed: tuple[bytes, ...]   # 16 values, one per bit position


class ToyHbsSigner:
    """Stateful one-time signer with an optional monotonic-state guard (HSM model)."""

    def __init__(self, seed: bytes, next_index: int = 0, last_used: int = -1,
                 enforce_monotonic: bool = True) -> None:
        self._seed = seed
        self.next_index = next_index
        self.last_used = max(last_used, next_index - 1)
        self.enforce_monotonic = enforce_monotonic

    def sign(self, msg16: int, index: int | None = None) -> ToyHbsSignature:
        idx = self.next_index if index is None else index
        if self.enforce_monotonic and idx <= self.last_used:
            raise HbsIndexReuseError(
                f"leaf index {idx} already consumed (last_used={self.last_used})"
            )
        revealed = tuple(
            _leaf_secret(self._seed, idx, i, b) for i, b in enumerate(bits_of(msg16))
        )
        self.last_used = max(self.last_used, idx)
        self.next_index = max(self.next_index, idx + 1)
        return ToyHbsSignature(idx, revealed)


def toy_hbs_verify(pk_leaf: tuple[tuple[bytes, bytes], ...], msg16: int,
                   sig: ToyHbsSignature) -> bool:
    bits = bits_of(msg16)
    for i, b in enumerate(bits):
        if _f(sig.revealed[i]) != pk_leaf[i][b]:
            return False
    return True


def forge_from_reuse(msg_a: int, sig_a: ToyHbsSignature, msg_b: int,
                     sig_b: ToyHbsSignature, target: int) -> tuple[ToyHbsSignature | None, dict]:
    """Recover OTS secrets from two signatures on the same leaf and forge ``target``.

    Returns ``(forged_signature_or_None, stats)``.
    """
    ba, bb, bt = bits_of(msg_a), bits_of(msg_b), bits_of(target)
    known: list[bytes | None] = [None] * TOY_BITS
    differing = 0
    for i in range(TOY_BITS):
        if ba[i] == bb[i]:
            # only one branch was ever revealed; the target must use that same branch
            known[i] = sig_a.revealed[i] if bt[i] == ba[i] else None
        else:
            differing += 1
            known[i] = sig_a.revealed[i] if bt[i] == ba[i] else sig_b.revealed[i]
    forgeable = all(known[i] is not None for i in range(TOY_BITS))
    stats = {"differing_bits": differing, "agreeing_bits": TOY_BITS - differing,
             "forgeable": forgeable}
    if not forgeable:
        return None, stats
    return ToyHbsSignature(sig_a.leaf_index, tuple(known)), stats  # type: ignore[arg-type]


def agreeing_mask(msg_a: int, msg_b: int) -> int:
    """Bit mask with 1 at positions where both messages agree (for target grinding)."""
    mask = 0
    for i, (x, y) in enumerate(zip(bits_of(msg_a), bits_of(msg_b))):
        if x == y:
            mask |= 1 << (TOY_BITS - 1 - i)
    return mask
