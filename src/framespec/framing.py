"""Industrial framing codecs: COBS (0x00 delimited) and SLIP (RFC 1055)."""

from typing import List, Tuple

SLIP_END = 0xC0
SLIP_ESC = 0xDB
SLIP_ESC_END = 0xDC
SLIP_ESC_ESC = 0xDD


class FramingError(ValueError):
    """Raised when a COBS or SLIP frame is malformed."""


def cobs_encode(data: bytes) -> bytes:
    """Encode arbitrary bytes using Consistent Overhead Byte Stuffing (no trailing 0x00)."""
    out = bytearray()
    idx = 0
    length = len(data)
    while idx < length:
        code_idx = len(out)
        out.append(0)
        code = 1
        while idx < length and data[idx] != 0 and code < 255:
            out.append(data[idx])
            idx += 1
            code += 1
        out[code_idx] = code
        if idx < length and data[idx] == 0:
            if code == 255:
                # Full 254-byte block has no implicit trailing 0x00; keep data[idx] for next block!
                continue
            idx += 1
            if idx == length:
                out.append(1)
    if length == 0:
        out.append(1)
    return bytes(out)


def cobs_decode(encoded: bytes) -> bytes:
    """Decode a single COBS frame (without trailing 0x00 delimiter)."""
    if not encoded:
        raise FramingError("Empty COBS frame")
    out = bytearray()
    idx = 0
    length = len(encoded)
    while idx < length:
        code = encoded[idx]
        if code == 0:
            raise FramingError("Unexpected 0x00 delimiter inside COBS frame")
        idx += 1
        end = idx + code - 1
        if end > length:
            raise FramingError("Truncated COBS block")
        for b in encoded[idx:end]:
            if b == 0:
                raise FramingError("Unexpected 0x00 inside COBS data block")
            out.append(b)
        idx = end
        if code < 255 and idx < length:
            out.append(0)
    return bytes(out)


def cobs_wrap(data: bytes) -> bytes:
    """Encode payload with COBS and append 0x00 frame delimiter."""
    return cobs_encode(data) + b"\x00"


def slip_encode(data: bytes) -> bytes:
    """Encode payload with RFC 1055 SLIP framing (leading & trailing END bytes)."""
    out = bytearray([SLIP_END])
    for b in data:
        if b == SLIP_END:
            out.extend((SLIP_ESC, SLIP_ESC_END))
        elif b == SLIP_ESC:
            out.extend((SLIP_ESC, SLIP_ESC_ESC))
        else:
            out.append(b)
    out.append(SLIP_END)
    return bytes(out)


def slip_decode(encoded: bytes) -> bytes:
    """Decode a single SLIP frame payload (without outer END delimiters)."""
    out = bytearray()
    idx = 0
    length = len(encoded)
    while idx < length:
        b = encoded[idx]
        if b == SLIP_END:
            raise FramingError("Unexpected SLIP END (0xC0) inside frame")
        if b == SLIP_ESC:
            idx += 1
            if idx >= length:
                raise FramingError("Dangling SLIP ESC (0xDB) at end of frame")
            nxt = encoded[idx]
            if nxt == SLIP_ESC_END:
                out.append(SLIP_END)
            elif nxt == SLIP_ESC_ESC:
                out.append(SLIP_ESC)
            else:
                raise FramingError(f"Invalid SLIP escape sequence: 0xDB 0x{nxt:02X}")
        else:
            out.append(b)
        idx += 1
    return bytes(out)


def split_delimited_stream(raw: bytes, delimiter: int) -> Tuple[List[Tuple[int, bytes]], int]:
    """Split a raw byte stream by delimiter byte.

    Returns list of (byte_offset, chunk_bytes) for non-empty frames and trailing unterminated byte count.
    """
    frames: List[Tuple[int, bytes]] = []
    start = 0
    total = len(raw)
    delim_b = bytes([delimiter])
    while start < total:
        end = raw.find(delim_b, start)
        if end == -1:
            return frames, total - start
        if end > start:
            frames.append((start, raw[start:end]))
        start = end + 1
    return frames, 0
