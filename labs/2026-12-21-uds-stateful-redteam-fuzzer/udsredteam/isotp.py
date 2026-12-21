"""ISO-TP (ISO 15765-2) framing helpers and length-desync modeling."""

from __future__ import annotations

from dataclasses import dataclass

from .constants import ISOTP_CF, ISOTP_FF, ISOTP_SF


@dataclass(frozen=True)
class IsoTpFrame:
    """Represents a raw ISO-TP PDU (SingleFrame or FirstFrame+CFs) for fuzzing."""

    declared_length: int
    payload: bytes
    pci_type: int = ISOTP_SF

    @property
    def is_desynced(self) -> bool:
        """True when header-declared length does not match actual payload length."""
        return self.declared_length != len(self.payload)


def encode_isotp_single_frame(payload: bytes) -> bytes:
    """Encode a valid ISO-TP Single Frame (<= 7 bytes on Classic CAN)."""
    if len(payload) > 7:
        raise ValueError("Classic CAN Single Frame supports at most 7 bytes")
    pci = (ISOTP_SF << 4) | len(payload)
    return bytes([pci]) + payload


def encode_isotp_first_frame(total_length: int, chunk: bytes) -> bytes:
    """Encode an ISO-TP First Frame (12-bit length + up to 6 bytes)."""
    if not (0 <= total_length <= 4095):
        raise ValueError("12-bit ISO-TP length must be 0..4095")
    if len(chunk) > 6:
        raise ValueError("First Frame carries at most 6 payload bytes")
    b0 = (ISOTP_FF << 4) | ((total_length >> 8) & 0x0F)
    b1 = total_length & 0xFF
    return bytes([b0, b1]) + chunk


def parse_isotp_header(raw: bytes) -> tuple[int, int, bytes]:
    """Parse ISO-TP PCI header into (pci_type, declared_length, data_slice)."""
    if not raw:
        raise ValueError("empty ISO-TP frame")
    pci_type = (raw[0] >> 4) & 0x0F
    if pci_type == ISOTP_SF:
        length = raw[0] & 0x0F
        return pci_type, length, raw[1:]
    if pci_type == ISOTP_FF:
        if len(raw) < 2:
            raise ValueError("truncated First Frame")
        length = ((raw[0] & 0x0F) << 8) | raw[1]
        return pci_type, length, raw[2:]
    if pci_type == ISOTP_CF:
        return pci_type, len(raw) - 1, raw[1:]
    raise ValueError(f"unsupported PCI type: {pci_type:#x}")
