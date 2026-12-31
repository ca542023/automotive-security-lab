"""Canonical boot manifest: fixed 60-byte header + signature blob.

Layout (little-endian, ``<BBHBB4sIHIII32s``, 60 bytes):

    offset  size  field
    0       1     fmt_ver (1)
    1       1     suite (0x01 classical | 0x02 hybrid-44 | 0x03 hybrid-65 | 0x04 HBS)
    2       2     key_id
    4       1     slot (0=A, 1=B)
    5       1     flags (bit0 = FLAG_FIELDS_BOUND)
    6       4     target_tag (4 ASCII bytes, e.g. b"ECU1")
    10      4     svn (monotonic security version / rollback counter)
    14      2     hw_rev
    16      4     image_size
    20      4     leaf_index (stateful HBS only)
    24      4     nonce
    28      32    image_sha256

The **bound** signing view is the full 60-byte header.  The **legacy** signing view is
the header with the binding fields (target_tag, svn-independent hw_rev, image_size and
slot) zeroed — the original in-vehicle format that left those as plain metadata beside
the signature.  A manifest declares which view was signed via ``FLAG_FIELDS_BOUND``:

  * HARDENED bootloader: refuses a manifest whose bound flag is not set
    (``MANIFEST_UNBOUND``) and also compares the runtime identity fields.
  * VULNERABLE (legacy) bootloader: reconstructs the signing view *from the manifest's
    own flag* (verifier-trusted coverage), the classic unbound-verification flaw.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, replace

from . import constants as C


@dataclass(frozen=True)
class BootManifest:
    fmt_ver: int = 1
    suite: int = C.SUITE_HYBRID_D44
    key_id: int = 0x0001
    slot: int = 0
    flags: int = C.FLAG_FIELDS_BOUND
    target_tag: bytes = b"ECU1"
    svn: int = 1
    hw_rev: int = 1
    image_size: int = 0
    leaf_index: int = 0
    nonce: int = 0
    image_sha256: bytes = b"\x00" * 32

    # -- serialisation -------------------------------------------------------
    def header_bytes(self) -> bytes:
        if len(self.target_tag) != 4:
            raise ValueError("target_tag must be 4 bytes")
        if len(self.image_sha256) != 32:
            raise ValueError("image_sha256 must be 32 bytes")
        return struct.pack(
            C.MANIFEST_HEADER_FMT,
            self.fmt_ver,
            self.suite,
            self.key_id,
            self.slot,
            self.flags,
            self.target_tag,
            self.svn,
            self.hw_rev,
            self.image_size,
            self.leaf_index,
            self.nonce,
            self.image_sha256,
        )

    @classmethod
    def parse_header(cls, data: bytes) -> "BootManifest":
        if len(data) != C.MANIFEST_HEADER_SIZE:
            raise ValueError(f"manifest header must be {C.MANIFEST_HEADER_SIZE} bytes")
        (
            fmt_ver, suite, key_id, slot, flags, target_tag, svn, hw_rev,
            image_size, leaf_index, nonce, digest,
        ) = struct.unpack(C.MANIFEST_HEADER_FMT, data)
        return cls(
            fmt_ver, suite, key_id, slot, flags, target_tag, svn, hw_rev,
            image_size, leaf_index, nonce, digest,
        )

    # -- signing views -------------------------------------------------------
    @property
    def fields_bound(self) -> bool:
        return bool(self.flags & C.FLAG_FIELDS_BOUND)

    def signing_view(self, bound: bool | None = None) -> bytes:
        """Bytes actually covered by the signature.

        ``bound=None`` follows the manifest's own flag (what the legacy verifier does).
        """
        use_bound = self.fields_bound if bound is None else bound
        if use_bound:
            return self.header_bytes()
        legacy = replace(self, target_tag=b"\x00" * 4, hw_rev=0, image_size=0, slot=0)
        return legacy.header_bytes()


def build_manifest(
    image: bytes,
    *,
    suite: int = C.SUITE_HYBRID_D44,
    key_id: int = 0x0001,
    slot: int = 0,
    svn: int = 1,
    hw_rev: int = 1,
    target_tag: bytes = b"ECU1",
    leaf_index: int = 0,
    nonce: int = 0,
    bound: bool = True,
) -> BootManifest:
    flags = C.FLAG_FIELDS_BOUND if bound else 0
    return BootManifest(
        fmt_ver=1,
        suite=suite,
        key_id=key_id,
        slot=slot,
        flags=flags,
        target_tag=target_tag,
        svn=svn,
        hw_rev=hw_rev,
        image_size=len(image),
        leaf_index=leaf_index,
        nonce=nonce,
        image_sha256=hashlib.sha256(image).digest(),
    )


def manifest_blob_size(manifest: BootManifest, *, ecdsa_len: int = 0, mldsa_len: int = 0,
                       hbs_len: int = 0, extra: int = 0) -> int:
    return C.MANIFEST_HEADER_SIZE + ecdsa_len + mldsa_len + hbs_len + extra
