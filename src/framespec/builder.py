"""Packet Builder: encode structured field dicts into framed wire packets with CRC & byte spans."""

import base64
import struct
from typing import Any, Dict, List, Optional

from .checksum import compute_checksum
from .framing import cobs_encode, slip_encode
from .spec import BinarySpec, FieldSpec, MessageSpec


def _coerce_field_value(f: FieldSpec, raw_val: Any) -> Any:
    if f.is_var_tail:
        if raw_val is None or raw_val == "":
            return b""
        if isinstance(raw_val, (bytes, bytearray)):
            return bytes(raw_val)
        s = str(raw_val).strip()
        if f.field_type == "ascii":
            return s.encode("utf-8", errors="replace")
        cleaned = "".join(s.split()).replace("0x", "").replace("0X", "")
        return bytes.fromhex(cleaned) if cleaned else b""

    if f.is_float:
        v = float(raw_val if raw_val not in (None, "") else 0.0)
        return (v - f.offset) / f.scale if f.scale != 0 else v

    if raw_val in (None, ""):
        return 0

    if isinstance(raw_val, str):
        rs = raw_val.strip()
        if f.enum_map:
            for k, lbl in f.enum_map.items():
                if lbl.lower() == rs.lower():
                    return int(k)
        if rs.lower().startswith("0x"):
            return int(rs, 16)
        num = float(rs)
    else:
        num = float(raw_val)

    raw_int = int(round((num - f.offset) / f.scale)) if (not f.is_bitfield and not f.enum_map and f.scale != 1.0) else int(round(num))
    bits = f.byte_size * 8
    if f.is_signed:
        lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
    else:
        lo, hi = 0, (1 << bits) - 1
    return max(lo, min(hi, raw_int))


def build_packet(
    spec: BinarySpec,
    values: Dict[str, Any],
    msg_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Encode a single frame according to BinarySpec and return wire hex, base64, C array, and byte spans."""
    ep = spec.endian_prefix
    msg_obj: Optional[MessageSpec] = None
    if spec.is_multiplexed:
        if msg_id is None:
            msg_obj = spec.messages[0]
        else:
            msg_obj = spec.get_message_by_id(int(msg_id))
            if msg_obj is None:
                raise ValueError(f"Unknown msg_id 0x{int(msg_id):X} for spec '{spec.name}'")
        fields = msg_obj.fields
    else:
        fields = spec.fields

    fixed_fields = [f for f in fields if not f.is_var_tail]
    tail_fields = [f for f in fields if f.is_var_tail]

    fixed_buf = bytearray()
    tail_buf = bytearray()
    payload_spans: List[Dict[str, Any]] = []
    header_len = spec.sync_size + spec.id_size + spec.length_size
    cur = header_len

    for f in fixed_fields:
        rv = _coerce_field_value(f, values.get(f.name, 0))
        chunk = struct.pack(ep + f.struct_char, rv)
        fixed_buf.extend(chunk)
        eng = rv if f.is_bitfield else (f.enum_map.get(int(rv), rv) if f.enum_map else round(float(rv) * f.scale + f.offset, 6))
        payload_spans.append(
            {
                "start": cur,
                "end": cur + len(chunk),
                "name": f.name,
                "type": f.field_type,
                "raw_value": rv,
                "value": eng,
                "unit": f.unit,
                "color": f.color,
            }
        )
        cur += len(chunk)

    for f in tail_fields:
        tb = _coerce_field_value(f, values.get(f.name, ""))
        tail_buf.extend(tb)
        payload_spans.append(
            {
                "start": cur,
                "end": cur + len(tb),
                "name": f.name,
                "type": f.field_type,
                "raw_value": tb.hex(" ").upper(),
                "value": tb.decode("utf-8", errors="replace") if f.field_type == "ascii" else tb.hex(" ").upper(),
                "unit": "B",
                "color": f.color,
            }
        )
        cur += len(tb)

    pay_all = bytes(fixed_buf + tail_buf)
    body = bytearray()
    spans: List[Dict[str, Any]] = []

    if spec.sync_size > 0:
        body.extend(spec.sync)
        spans.append(
            {
                "start": 0,
                "end": spec.sync_size,
                "name": "sync",
                "type": "sync",
                "raw_value": spec.sync.hex(" ").upper(),
                "value": spec.sync.hex(" ").upper(),
                "unit": "",
                "color": "#64748b",
            }
        )

    if msg_obj is not None and spec.id_type:
        id_b = struct.pack(ep + ("B" if spec.id_type == "u8" else "H"), msg_obj.msg_id)
        spans.append(
            {
                "start": len(body),
                "end": len(body) + len(id_b),
                "name": spec.id_field or "msg_id",
                "type": spec.id_type,
                "raw_value": f"0x{msg_obj.msg_id:02X}",
                "value": f"{msg_obj.name} (0x{msg_obj.msg_id:02X})",
                "unit": "",
                "color": "#94a3b8",
            }
        )
        body.extend(id_b)

    if spec.length_type:
        len_b = struct.pack(ep + ("B" if spec.length_type == "u8" else "H"), len(pay_all))
        spans.append(
            {
                "start": len(body),
                "end": len(body) + len(len_b),
                "name": "length",
                "type": spec.length_type,
                "raw_value": len(pay_all),
                "value": len(pay_all),
                "unit": "B",
                "color": "#64748b",
            }
        )
        body.extend(len_b)

    body.extend(pay_all)
    spans.extend(payload_spans)

    cs_val = 0
    if spec.checksum_bytes > 0:
        scope_start = spec.sync_size if spec.checksum_scope == "after_sync" else 0
        cs_val = compute_checksum(spec.checksum, bytes(body[scope_start:]))
        cs_fmt = "B" if spec.checksum_bytes == 1 else (f"{ep}H" if spec.checksum_bytes == 2 else f"{ep}I")
        cs_b = struct.pack(cs_fmt, cs_val)
        spans.append(
            {
                "start": len(body),
                "end": len(body) + len(cs_b),
                "name": spec.checksum,
                "type": "checksum",
                "raw_value": f"0x{cs_val:0{spec.checksum_bytes * 2}X}",
                "value": f"0x{cs_val:0{spec.checksum_bytes * 2}X}",
                "unit": "",
                "color": "#10b981",
            }
        )
        body.extend(cs_b)

    raw_frame = bytes(body)
    if spec.framing == "cobs":
        wire = cobs_encode(raw_frame) + b"\x00"
    elif spec.framing == "slip":
        wire = slip_encode(raw_frame) + b"\xC0"
    else:
        wire = raw_frame

    c_bytes = ", ".join(f"0x{b:02X}" for b in wire)
    return {
        "spec_name": spec.name,
        "framing": spec.framing,
        "message": msg_obj.name if msg_obj else spec.name,
        "msg_id": f"0x{msg_obj.msg_id:02X}" if msg_obj else None,
        "checksum_name": spec.checksum,
        "checksum_hex": f"0x{cs_val:0{max(2, spec.checksum_bytes * 2)}X}",
        "frame_length": len(raw_frame),
        "wire_length": len(wire),
        "frame_hex": raw_frame.hex(" ").upper(),
        "wire_hex": wire.hex(" ").upper(),
        "wire_base64": base64.b64encode(wire).decode("ascii"),
        "c_array": f"const uint8_t tx_frame[{len(wire)}] = {{ {c_bytes} }};",
        "byte_spans": spans,
    }
