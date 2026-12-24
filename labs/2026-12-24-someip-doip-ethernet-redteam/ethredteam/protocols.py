"""Wire-format encoders/decoders and dataclasses for SOME/IP, SOME/IP-SD, and DoIP."""

from __future__ import annotations

from dataclasses import dataclass
import struct

from .constants import (
    DOIP_HEADER_LEN,
    DOIP_INV_VERSION,
    DOIP_VERSION,
    SOMEIP_HEADER_LEN,
    SOMEIP_MSG_REQUEST,
    SOMEIP_PROTO_VER,
)


@dataclass(frozen=True)
class SomeipHeader:
    service_id: int
    method_id: int
    declared_length: int  # Bytes following the length field (min 8)
    client_id: int = 0x0001
    session_id: int = 0x0001
    proto_ver: int = SOMEIP_PROTO_VER
    iface_ver: int = 0x01
    msg_type: int = SOMEIP_MSG_REQUEST
    ret_code: int = 0x00

    def encode(self) -> bytes:
        return struct.pack(
            ">HHIHHBBBB",
            self.service_id & 0xFFFF,
            self.method_id & 0xFFFF,
            self.declared_length & 0xFFFFFFFF,
            self.client_id & 0xFFFF,
            self.session_id & 0xFFFF,
            self.proto_ver & 0xFF,
            self.iface_ver & 0xFF,
            self.msg_type & 0xFF,
            self.ret_code & 0xFF,
        )

    @classmethod
    def decode(cls, data: bytes) -> "SomeipHeader":
        if len(data) < SOMEIP_HEADER_LEN:
            raise ValueError(f"SOME/IP header too short: {len(data)} < {SOMEIP_HEADER_LEN}")
        sid, mid, length, cid, sess, pver, iver, mtype, rcode = struct.unpack(
            ">HHIHHBBBB", data[:SOMEIP_HEADER_LEN]
        )
        return cls(sid, mid, length, cid, sess, pver, iver, mtype, rcode)


@dataclass(frozen=True)
class SdEntry:
    entry_type: int
    service_id: int
    instance_id: int
    ttl: int
    peer_ip: str
    eventgroup_id: int = 0
    authenticated: bool = False
    is_server_role: bool = False


@dataclass(frozen=True)
class DoipMessage:
    payload_type: int
    declared_length: int
    actual_payload: bytes = b""
    version: int = DOIP_VERSION
    inv_version: int = DOIP_INV_VERSION
    source_ip: str = "10.0.0.10"
    source_addr: int = 0x0E80
    authenticated: bool = False

    def encode_header(self) -> bytes:
        return struct.pack(
            ">BBHI",
            self.version & 0xFF,
            self.inv_version & 0xFF,
            self.payload_type & 0xFFFF,
            self.declared_length & 0xFFFFFFFF,
        )

    @classmethod
    def decode_header(cls, data: bytes) -> tuple[int, int, int, int]:
        if len(data) < DOIP_HEADER_LEN:
            raise ValueError(f"DoIP header too short: {len(data)} < {DOIP_HEADER_LEN}")
        return struct.unpack(">BBHI", data[:DOIP_HEADER_LEN])
