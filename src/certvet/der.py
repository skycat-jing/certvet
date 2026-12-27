"""Minimal DER reader used by certvet. Standard library only."""

from __future__ import annotations

from typing import List, Tuple


class DerError(ValueError):
    pass


def read_tlv(data: bytes, offset: int = 0) -> Tuple[int, bytes, int]:
    """Read one tag-length-value at offset and return (tag, value, next_offset)."""
    if offset >= len(data):
        raise DerError("unexpected end of data")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise DerError("unexpected end of data")
    length = data[offset]
    offset += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4:
            raise DerError("unsupported length encoding")
        if offset + count > len(data):
            raise DerError("truncated length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise DerError("value runs past the end of data")
    return tag, data[offset:end], end


def parse_children(data: bytes) -> List[Tuple[int, bytes]]:
    """Split a constructed value into its child (tag, value) pairs."""
    children: List[Tuple[int, bytes]] = []
    offset = 0
    while offset < len(data):
        tag, value, offset = read_tlv(data, offset)
        children.append((tag, value))
    return children


def decode_oid(data: bytes) -> str:
    if not data:
        raise DerError("empty OID")
    first = data[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    value = 0
    pending = False
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if byte & 0x80:
            pending = True
        else:
            arcs.append(value)
            value = 0
            pending = False
    if pending:
        raise DerError("truncated OID")
    return ".".join(str(arc) for arc in arcs)


def decode_integer(value: bytes) -> int:
    if not value:
        raise DerError("empty INTEGER")
    return int.from_bytes(value, "big", signed=True)


def decode_boolean(value: bytes) -> bool:
    if not value:
        raise DerError("empty BOOLEAN")
    return value[0] != 0


def decode_bit_string(value: bytes) -> Tuple[int, bytes]:
    """Return (unused_bits, payload) for a BIT STRING value."""
    if not value:
        raise DerError("empty BIT STRING")
    unused = value[0]
    if unused > 7:
        raise DerError("bad BIT STRING padding")
    return unused, value[1:]
