"""High-throughput protocol decoders (sync/COBS/SLIP, multi-ID mux, CAN DBC/ASC, ASCII) + exporters."""

import csv
import io
import json
import math
import re
import struct
from typing import Any, Dict, List, Optional, Tuple

from .checksum import compute_checksum
from .framing import (
    FramingError,
    SLIP_END,
    cobs_decode,
    slip_decode,
    split_delimited_stream,
)
from .spec import BinarySpec, DbcSignal, DbcSpec, FieldSpec, MessageSpec, UNIT_SCALE


def _extract_checksum_value(spec: BinarySpec, chunk: bytes) -> int:
    cb = spec.checksum_bytes
    if cb == 0:
        return 0
    if cb == 1:
        return chunk[0]
    if cb == 2:
        return struct.unpack(f"{spec.endian_prefix}H", chunk)[0]
    return struct.unpack(f"{spec.endian_prefix}I", chunk)[0]


def _decode_bitfield_flags(raw_val: int, bits: Dict[int, str]) -> List[str]:
    return [label for bit_idx, label in sorted(bits.items()) if raw_val & (1 << bit_idx)]


def _unpack_fields_fast(
    fields: List[FieldSpec],
    compiled_struct: Optional[struct.Struct],
    fixed_bytes: bytes,
    tail_bytes: bytes,
    base_offset: int,
    include_spans: bool,
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, List[str]], Dict[str, str], List[Dict[str, Any]]]:
    raw_values: Dict[str, Any] = {}
    values: Dict[str, Any] = {}
    flags: Dict[str, List[str]] = {}
    enums: Dict[str, str] = {}
    spans: List[Dict[str, Any]] = []

    unpacked = compiled_struct.unpack(fixed_bytes) if compiled_struct else ()
    u_idx = 0
    cursor = base_offset

    for f in fields:
        if f.is_var_tail:
            if f.field_type == "ascii":
                txt = tail_bytes.decode("utf-8", errors="replace")
                raw_values[f.name] = txt
                values[f.name] = txt
                disp: Any = txt
            else:
                hx = tail_bytes.hex(" ").upper()
                raw_values[f.name] = hx
                values[f.name] = hx
                disp = f"({len(tail_bytes)} B) {hx}"
            if include_spans:
                spans.append(
                    {
                        "start": cursor,
                        "end": cursor + len(tail_bytes),
                        "name": f.name,
                        "type": f.field_type,
                        "raw_value": raw_values[f.name],
                        "value": disp,
                        "unit": f.unit,
                        "color": f.color,
                    }
                )
            cursor += len(tail_bytes)
            continue

        rval = unpacked[u_idx]
        u_idx += 1

        if f.is_bitfield:
            ir = int(rval)
            raw_values[f.name] = ir
            values[f.name] = ir
            fl = _decode_bitfield_flags(ir, f.bits)
            flags[f.name] = fl
            disp = ", ".join(fl) if fl else "0x0"
        elif f.is_float:
            fv = float(rval)
            if not math.isfinite(fv):
                raw_values[f.name] = None
                values[f.name] = None
                disp = None
            else:
                eng = round(fv * f.scale + f.offset, 6)
                raw_values[f.name] = round(fv, 6)
                values[f.name] = eng
                disp = eng
        else:
            ir = int(rval)
            raw_values[f.name] = ir
            if f.enum_map:
                lbl = f.enum_map.get(ir, f"UNKNOWN({ir})")
                enums[f.name] = lbl
                values[f.name] = ir
                disp = f"{lbl} ({ir})"
            else:
                eng = round(ir * f.scale + f.offset, 6)
                values[f.name] = eng
                disp = eng

        if include_spans:
            spans.append(
                {
                    "start": cursor,
                    "end": cursor + f.byte_size,
                    "name": f.name,
                    "type": "bitfield" if f.is_bitfield else ("enum" if f.enum_map else f.field_type),
                    "raw_value": raw_values[f.name],
                    "value": disp,
                    "unit": f.unit,
                    "color": f.color,
                }
            )
        cursor += f.byte_size

    return raw_values, values, flags, enums, spans


def decode_binary_stream(
    spec: BinarySpec,
    raw: bytes,
    max_frame_details: int = 2000,
) -> Dict[str, Any]:
    """Decode sync, COBS, or SLIP binary streams (single-message or multi-ID multiplexed).

    For very large logs (> max_frame_details), all waveform samples and anomaly counts are
    retained accurately while detailed Hex byte_spans are capped to keep JSON/memory fast.
    """
    framing = spec.framing
    sync = spec.sync
    sync_size = spec.sync_size
    cs_bytes = spec.checksum_bytes
    endian_prefix = spec.endian_prefix

    frames: List[Dict[str, Any]] = []
    corrupt_frames: List[Dict[str, Any]] = []
    dropped_events: List[Dict[str, Any]] = []
    unknown_msg_ids: Dict[str, int] = {}
    resync_bytes = 0
    trailing_bytes = 0
    total_len = len(raw)

    # Precompile struct unpackers for maximum throughput (50k frames in < 1s)
    cs_struct: Optional[struct.Struct] = None
    if cs_bytes == 1:
        cs_struct = struct.Struct("B")
    elif cs_bytes == 2:
        cs_struct = struct.Struct(f"{endian_prefix}H")
    elif cs_bytes == 4:
        cs_struct = struct.Struct(f"{endian_prefix}I")

    id_struct: Optional[struct.Struct] = None
    if spec.is_multiplexed and spec.id_type:
        id_struct = struct.Struct(f"{endian_prefix}{'B' if spec.id_type == 'u8' else 'H'}")
    len_struct: Optional[struct.Struct] = None
    if spec.length_type:
        len_struct = struct.Struct(f"{endian_prefix}{'B' if spec.length_type == 'u8' else 'H'}")

    msg_map: Dict[int, MessageSpec] = {m.msg_id: m for m in spec.messages}
    msg_structs: Dict[int, Optional[struct.Struct]] = {}
    for m in spec.messages:
        fixed_fmt = "".join(f.struct_char for f in m.fields if not f.is_var_tail)
        msg_structs[m.msg_id] = struct.Struct(endian_prefix + fixed_fmt) if fixed_fmt else None

    single_fixed_fmt = "".join(f.struct_char for f in spec.fields if not f.is_var_tail)
    single_struct = struct.Struct(endian_prefix + single_fixed_fmt) if single_fixed_fmt else None

    seq_field = spec.get_field(spec.seq_field) if spec.seq_field else None
    seq_mod = (1 << (seq_field.byte_size * 8)) if seq_field else None
    prev_seq: Optional[int] = None

    ts_field = spec.get_field(spec.timestamp_field) if spec.timestamp_field else None
    ts_scale = UNIT_SCALE.get(spec.timestamp_unit, 1e-3)
    default_dt = (1.0 / spec.sample_rate_hz) if spec.sample_rate_hz else 0.01

    # Channel accumulators (avoid building full frame dicts twice for 50k speed)
    channel_defs: List[Tuple[str, FieldSpec]] = []
    if spec.is_multiplexed:
        for m in spec.messages:
            for f in m.fields:
                if f.is_var_tail or f.name in (spec.timestamp_field, spec.seq_field):
                    continue
                channel_defs.append((f"{m.name}.{f.name}", f))
    else:
        for f in spec.fields:
            if f.is_var_tail or f.name in (spec.timestamp_field, spec.seq_field):
                continue
            channel_defs.append((f.name, f))

    ch_series: Dict[str, List[Optional[float]]] = {cn: [] for cn, _ in channel_defs}
    abs_times: List[float] = []
    valid_count = 0

    def process_candidate(offset: int, frame_bytes: bytes) -> bool:
        """Validate & decode one framed packet (after COBS/SLIP unstuffing if applicable). Returns True if valid."""
        nonlocal prev_seq, valid_count
        flen = len(frame_bytes)
        min_len = sync_size + spec.id_size + spec.length_size + cs_bytes
        if flen < min_len:
            if len(corrupt_frames) < 500:
                corrupt_frames.append(
                    {
                        "byte_offset": offset,
                        "reason": "frame_too_short",
                        "expected_checksum": f">={min_len}B",
                        "actual_checksum": f"{flen}B",
                        "raw_hex": frame_bytes.hex(" ").upper()[:160],
                        "bytes": list(frame_bytes[:64]),
                    }
                )
            return False

        payload_end = flen - cs_bytes
        if cs_bytes > 0 and cs_struct is not None:
            scope_start = sync_size if spec.checksum_scope == "after_sync" else 0
            expected_cs = compute_checksum(spec.checksum, frame_bytes[scope_start:payload_end])
            actual_cs = cs_struct.unpack_from(frame_bytes, payload_end)[0]
            if expected_cs != actual_cs:
                if len(corrupt_frames) < 500:
                    corrupt_frames.append(
                        {
                            "byte_offset": offset,
                            "reason": "checksum_mismatch",
                            "expected_checksum": f"0x{expected_cs:0{cs_bytes * 2}X}",
                            "actual_checksum": f"0x{actual_cs:0{cs_bytes * 2}X}",
                            "raw_hex": frame_bytes.hex(" ").upper()[:160],
                            "bytes": list(frame_bytes[:64]),
                        }
                    )
                return False
        else:
            actual_cs = 0

        cursor = sync_size
        msg_obj: Optional[MessageSpec] = None
        if spec.is_multiplexed and id_struct is not None:
            mid = id_struct.unpack_from(frame_bytes, cursor)[0]
            cursor += spec.id_size
            msg_obj = msg_map.get(mid)
            if msg_obj is None:
                key = f"0x{mid:02X}"
                unknown_msg_ids[key] = unknown_msg_ids.get(key, 0) + 1
                return True  # valid checksum, just unmapped msg_id

        if spec.length_type and len_struct is not None:
            cursor += spec.length_size

        active_fields = msg_obj.fields if msg_obj is not None else spec.fields
        active_struct = msg_structs[msg_obj.msg_id] if msg_obj is not None else single_struct
        fixed_sz = active_struct.size if active_struct is not None else 0
        if cursor + fixed_sz > payload_end:
            if len(corrupt_frames) < 500:
                corrupt_frames.append(
                    {
                        "byte_offset": offset,
                        "reason": "payload_length_mismatch",
                        "expected_checksum": f">={fixed_sz}B",
                        "actual_checksum": f"{payload_end - cursor}B",
                        "raw_hex": frame_bytes.hex(" ").upper()[:160],
                        "bytes": list(frame_bytes[:64]),
                    }
                )
            return False

        fixed_bytes = frame_bytes[cursor : cursor + fixed_sz]
        tail_bytes = frame_bytes[cursor + fixed_sz : payload_end]
        include_detail = valid_count < max_frame_details

        raw_vals, vals, flgs, enums, fspans = _unpack_fields_fast(
            active_fields, active_struct, fixed_bytes, tail_bytes, cursor, include_detail
        )

        # Prefix channels for multiplexed messages
        if msg_obj is not None:
            pref_vals: Dict[str, Any] = {f"{msg_obj.name}.{k}": v for k, v in vals.items()}
            for cn, _ in channel_defs:
                ch_series[cn].append(pref_vals.get(cn))
        else:
            pref_vals = vals
            for cn, _ in channel_defs:
                ch_series[cn].append(vals.get(cn))

        # Timestamp
        if ts_field is not None and ts_field.name in raw_vals and raw_vals[ts_field.name] is not None:
            ts_s = float(raw_vals[ts_field.name]) * ts_scale
        elif abs_times:
            ts_s = abs_times[-1] + default_dt
        else:
            ts_s = valid_count * default_dt
        abs_times.append(ts_s)

        # Sequence drop detection
        seq_val: Optional[int] = None
        if seq_field is not None and seq_mod is not None and seq_field.name in raw_vals:
            seq_val = int(raw_vals[seq_field.name])
            if prev_seq is not None:
                diff = (seq_val - prev_seq) % seq_mod
                if 1 < diff < (seq_mod // 2):
                    dropped_events.append(
                        {
                            "frame_index": valid_count,
                            "timestamp_s": round(ts_s, 6),
                            "prev_seq": prev_seq,
                            "curr_seq": seq_val,
                            "dropped": diff - 1,
                        }
                    )
            prev_seq = seq_val

        if include_detail:
            byte_spans: List[Dict[str, Any]] = []
            if sync_size > 0:
                byte_spans.append(
                    {
                        "start": 0,
                        "end": sync_size,
                        "name": "sync",
                        "type": "sync",
                        "raw_value": frame_bytes[:sync_size].hex(" ").upper(),
                        "value": frame_bytes[:sync_size].hex(" ").upper(),
                        "unit": "",
                        "color": "#64748b",
                    }
                )
            if msg_obj is not None:
                byte_spans.append(
                    {
                        "start": sync_size,
                        "end": sync_size + spec.id_size,
                        "name": spec.id_field or "msg_id",
                        "type": spec.id_type or "u8",
                        "raw_value": f"0x{msg_obj.msg_id:02X}",
                        "value": f"{msg_obj.name} (0x{msg_obj.msg_id:02X})",
                        "unit": "",
                        "color": "#94a3b8",
                    }
                )
            if spec.length_type:
                lstart = sync_size + spec.id_size
                byte_spans.append(
                    {
                        "start": lstart,
                        "end": lstart + spec.length_size,
                        "name": "length",
                        "type": spec.length_type,
                        "raw_value": payload_end - cursor,
                        "value": payload_end - cursor,
                        "unit": "B",
                        "color": "#64748b",
                    }
                )
            byte_spans.extend(fspans)
            if cs_bytes > 0:
                byte_spans.append(
                    {
                        "start": payload_end,
                        "end": flen,
                        "name": spec.checksum,
                        "type": "checksum",
                        "raw_value": f"0x{actual_cs:0{cs_bytes * 2}X}",
                        "value": f"OK (0x{actual_cs:0{cs_bytes * 2}X})",
                        "unit": "",
                        "color": "#10b981",
                    }
                )
            frames.append(
                {
                    "index": valid_count,
                    "byte_offset": offset,
                    "timestamp_s": round(ts_s, 6),
                    "seq": seq_val,
                    "msg_id": f"0x{msg_obj.msg_id:02X}" if msg_obj else None,
                    "message": msg_obj.name if msg_obj else spec.name,
                    "raw_hex": frame_bytes.hex(" ").upper(),
                    "values": pref_vals,
                    "raw_values": raw_vals,
                    "flags": flgs,
                    "enums": enums,
                    "byte_spans": byte_spans,
                }
            )
        valid_count += 1
        return True

    # Dispatch by framing strategy
    if framing == "cobs":
        chunks, trailing_bytes = split_delimited_stream(raw, 0x00)
        for off, ch in chunks:
            try:
                unstuffed = cobs_decode(ch)
            except FramingError as exc:
                if len(corrupt_frames) < 500:
                    corrupt_frames.append(
                        {
                            "byte_offset": off,
                            "reason": f"cobs_error: {exc}",
                            "expected_checksum": "COBS",
                            "actual_checksum": "BAD",
                            "raw_hex": ch.hex(" ").upper()[:160],
                            "bytes": list(ch[:64]),
                        }
                    )
                continue
            process_candidate(off, unstuffed)
    elif framing == "slip":
        chunks, trailing_bytes = split_delimited_stream(raw, SLIP_END)
        for off, ch in chunks:
            try:
                unstuffed = slip_decode(ch)
            except FramingError as exc:
                if len(corrupt_frames) < 500:
                    corrupt_frames.append(
                        {
                            "byte_offset": off,
                            "reason": f"slip_error: {exc}",
                            "expected_checksum": "SLIP",
                            "actual_checksum": "BAD",
                            "raw_hex": ch.hex(" ").upper()[:160],
                            "bytes": list(ch[:64]),
                        }
                    )
                continue
            process_candidate(off, unstuffed)
    else:
        pos = 0
        fixed_frame_size = spec.frame_size
        is_var_len_sync = bool(spec.length_type and len_struct is not None)
        while pos < total_len:
            if sync_size > 0:
                found = raw.find(sync, pos)
                if found == -1:
                    resync_bytes += total_len - pos
                    break
                if found > pos:
                    resync_bytes += found - pos
                    pos = found
            if is_var_len_sync and len_struct is not None:
                hdr_min = sync_size + spec.id_size + spec.length_size
                if pos + hdr_min > total_len:
                    trailing_bytes = total_len - pos
                    break
                pay_len = len_struct.unpack_from(raw, pos + sync_size + spec.id_size)[0]
                flen = hdr_min + pay_len + cs_bytes
                if flen > 4096 or pos + flen > total_len:
                    if pos + flen > total_len and flen <= 4096:
                        trailing_bytes = total_len - pos
                        break
                    pos += 1
                    resync_bytes += 1
                    continue
            else:
                flen = fixed_frame_size
                if pos + flen > total_len:
                    trailing_bytes = total_len - pos
                    break

            ok = process_candidate(pos, raw[pos : pos + flen])
            if ok:
                pos += flen
            else:
                pos += 1
                resync_bytes += 1

    t0 = abs_times[0] if abs_times else 0.0
    rel_times = [round(t - t0, 6) for t in abs_times]

    channels = [
        {
            "name": cn,
            "unit": f.unit,
            "color": f.color,
            "type": "bitfield" if f.is_bitfield else ("enum" if f.enum_map else f.field_type),
            "warn_min": f.warn_min,
            "warn_max": f.warn_max,
            "values": ch_series[cn],
            "bits": {str(k): v for k, v in sorted(f.bits.items())} if f.is_bitfield else {},
            "enum": {str(k): v for k, v in sorted(f.enum_map.items())} if f.enum_map else {},
        }
        for cn, f in channel_defs
    ]

    total_dropped = sum(ev["dropped"] for ev in dropped_events)
    return {
        "mode": "binary",
        "spec_name": spec.name,
        "spec": spec.to_dict(),
        "total_bytes": total_len,
        "valid_frame_count": valid_count,
        "corrupt_frame_count": len(corrupt_frames),
        "dropped_frame_count": total_dropped,
        "resync_bytes": resync_bytes,
        "trailing_bytes": trailing_bytes,
        "unknown_msg_ids": unknown_msg_ids,
        "time_origin_s": round(t0, 6),
        "times_s": rel_times,
        "channels": channels,
        "frames": frames,
        "frames_truncated": valid_count > len(frames),
        "corrupt_frames": corrupt_frames,
        "dropped_events": dropped_events,
    }


def _extract_dbc_raw_int(data: bytes, sig: DbcSignal) -> int:
    total_bits = len(data) * 8
    raw = 0
    if sig.byte_order == 1:
        for k in range(sig.length):
            gbit = sig.start_bit + k
            if gbit < 0 or gbit >= total_bits:
                raise ValueError(f"Signal '{sig.name}' exceeds CAN payload length ({len(data)} bytes)")
            byte_idx = gbit // 8
            bit_idx = gbit % 8
            bit = (data[byte_idx] >> bit_idx) & 1
            raw |= bit << k
    else:
        pos = sig.start_bit
        for _ in range(sig.length):
            byte_idx = pos // 8
            bit_idx = pos % 8
            if byte_idx < 0 or byte_idx >= len(data):
                raise ValueError(f"Signal '{sig.name}' exceeds CAN payload length ({len(data)} bytes)")
            bit = (data[byte_idx] >> bit_idx) & 1
            raw = (raw << 1) | bit
            pos = ((byte_idx + 1) * 8 + 7) if bit_idx == 0 else (pos - 1)
    return raw


def extract_dbc_signal(data: bytes, sig: DbcSignal) -> float:
    """Extract an Intel (@1) or Motorola (@0) signal (int or IEEE-754 float) from raw CAN payload bytes."""
    raw = _extract_dbc_raw_int(data, sig)
    if sig.is_float and sig.length == 32:
        fmt = "<f" if sig.byte_order == 1 else ">f"
        raw_b = raw.to_bytes(4, "little" if sig.byte_order == 1 else "big")
        val = struct.unpack(fmt, raw_b)[0]
        return round(val * sig.scale + sig.offset, 6)
    if sig.is_float and sig.length == 64:
        fmt = "<d" if sig.byte_order == 1 else ">d"
        raw_b = raw.to_bytes(8, "little" if sig.byte_order == 1 else "big")
        val = struct.unpack(fmt, raw_b)[0]
        return round(val * sig.scale + sig.offset, 6)
    if sig.is_signed and (raw & (1 << (sig.length - 1))):
        raw -= 1 << sig.length
    return round(raw * sig.scale + sig.offset, 6)


def pack_dbc_signal(buf: bytearray, sig: DbcSignal, eng_value: float) -> None:
    """Inverse helper: encode an engineering value into a CAN payload buffer."""
    if sig.is_float and sig.length == 32:
        scaled = (eng_value - sig.offset) / sig.scale
        b = struct.pack("<f" if sig.byte_order == 1 else ">f", scaled)
        uval = int.from_bytes(b, "little" if sig.byte_order == 1 else "big")
    elif sig.is_float and sig.length == 64:
        scaled = (eng_value - sig.offset) / sig.scale
        b = struct.pack("<d" if sig.byte_order == 1 else ">d", scaled)
        uval = int.from_bytes(b, "little" if sig.byte_order == 1 else "big")
    else:
        raw = int(round((eng_value - sig.offset) / sig.scale))
        uval = raw & ((1 << sig.length) - 1)
    if sig.byte_order == 1:
        for k in range(sig.length):
            gbit = sig.start_bit + k
            byte_idx = gbit // 8
            bit_idx = gbit % 8
            if (uval >> k) & 1:
                buf[byte_idx] |= 1 << bit_idx
            else:
                buf[byte_idx] &= ~(1 << bit_idx)
    else:
        pos = sig.start_bit
        for k in range(sig.length - 1, -1, -1):
            byte_idx = pos // 8
            bit_idx = pos % 8
            if (uval >> k) & 1:
                buf[byte_idx] |= 1 << bit_idx
            else:
                buf[byte_idx] &= ~(1 << bit_idx)
            pos = ((byte_idx + 1) * 8 + 7) if bit_idx == 0 else (pos - 1)


_ASC_RE = re.compile(
    r"^\s*(?P<ts>\d+(?:\.\d+)?)\s+\d+\s+(?P<id>[0-9A-Fa-f]+x?)\s+(?:Rx|Tx)\s+d\s+(?P<dlc>\d+)\s*(?P<data>.*)$"
)
_CANDUMP_RE = re.compile(
    r"^\s*\((?P<ts>\d+(?:\.\d+)?)\)\s+\S+\s+(?P<id>[0-9A-Fa-f]+)#(?:#[0-9A-Fa-f])?(?P<data>[0-9A-Fa-f]*)\s*$"
)
_GVRET_RE = re.compile(
    r"^\s*(?P<ts>\d+),(?P<id>[0-9A-Fa-f]+),(?:true|false),\d+,(?P<dlc>\d+),(?P<data>.*)$",
    re.IGNORECASE,
)
_CARBUS_TRC_RE = re.compile(
    r"^\s*(?P<ts>\d+,\d+)\t\d+\t[0-9A-Fa-f]+\t(?P<id>[0-9A-Fa-f]+)\t(?P<dlc>\d+)\t(?P<data>[0-9A-Fa-f\s]+)"
)
_PCAN_V1_RE = re.compile(
    r"^\s*\d+\)\s+(?P<ts>\d+(?:\.\d+)?)\s+(?:Rx|Tx)\s+(?P<id>[0-9A-Fa-f]+)\s+(?P<dlc>\d+)\s+(?P<data>[0-9A-Fa-f\s]*)$"
)
_PCAN_V2_RE = re.compile(
    r"^\s*\d+\s+(?P<ts>\d+(?:\.\d+)?)\s+(?:DT|FD|BR|ESI)\s+(?P<id>[0-9A-Fa-f]+)\s+(?:Rx|Tx)\s+(?P<dlc>\d+)\s+(?P<data>[0-9A-Fa-f\s]*)$"
)
_SIMPLE_CAN_RE = re.compile(
    r"^\s*(?P<ts>\d+(?:\.\d+)?)[,\s]+(?:0x)?(?P<id>[0-9A-Fa-f]+)[,\s]+(?P<data>.+?)\s*$"
)


def _parse_can_line(line: str) -> Optional[Tuple[float, int, int, bytes]]:
    m = _ASC_RE.match(line)
    if m:
        ts = float(m.group("ts"))
        fid = int(m.group("id").rstrip("xX"), 16)
        dlc = int(m.group("dlc"))
        hex_tokens = m.group("data").strip().split()[:dlc]
        if len(hex_tokens) != dlc:
            raise ValueError(f"Declared DLC {dlc} but got {len(hex_tokens)} bytes")
        return ts, fid, dlc, bytes(int(tok, 16) for tok in hex_tokens)

    m = _CANDUMP_RE.match(line)
    if m:
        ts = float(m.group("ts"))
        fid = int(m.group("id"), 16)
        hex_s = m.group("data").strip()
        if len(hex_s) % 2 != 0:
            raise ValueError("Odd hex length in candump frame")
        data = bytes.fromhex(hex_s)
        return ts, fid, len(data), data

    m = _GVRET_RE.match(line)
    if m:
        ts = int(m.group("ts")) * 1e-6  # SavvyCAN GVRET timestamps are microseconds
        fid = int(m.group("id"), 16)
        dlc = int(m.group("dlc"))
        toks = [t.strip() for t in m.group("data").split(",") if t.strip()][:dlc]
        if len(toks) < dlc:
            raise ValueError(f"GVRET DLC {dlc} but got {len(toks)} bytes")
        return ts, fid, dlc, bytes(int(tok, 16) for tok in toks)

    m = _CARBUS_TRC_RE.match(line)
    if m:
        ts = float(m.group("ts").replace(",", ".")) * 1e-3  # ms -> s
        fid = int(m.group("id"), 16)
        dlc = int(m.group("dlc"))
        toks = m.group("data").strip().split()[:dlc]
        if len(toks) < dlc:
            raise ValueError(f"TRC DLC {dlc} but got {len(toks)} bytes")
        return ts, fid, dlc, bytes(int(tok, 16) for tok in toks)

    for pat in (_PCAN_V1_RE, _PCAN_V2_RE):
        m = pat.match(line)
        if m:
            ts = float(m.group("ts")) * 1e-3  # PCAN timestamps are milliseconds
            fid = int(m.group("id"), 16)
            dlc = int(m.group("dlc"))
            toks = m.group("data").strip().split()[:dlc]
            if len(toks) < dlc:
                raise ValueError(f"PCAN TRC DLC {dlc} but got {len(toks)} bytes")
            return ts, fid, dlc, bytes(int(tok, 16) for tok in toks)

    m = _SIMPLE_CAN_RE.match(line)
    if m:
        ts = float(m.group("ts"))
        fid = int(m.group("id"), 16)
        rest = m.group("data").strip()
        parts = re.split(r"[\s,]+", rest)
        if len(parts) == 1 and re.fullmatch(r"[0-9A-Fa-f]+", parts[0]) and len(parts[0]) % 2 == 0:
            data = bytes.fromhex(parts[0])
        else:
            if len(parts) > 1 and parts[0].isdigit() and int(parts[0]) == len(parts) - 1:
                parts = parts[1:]
            data = bytes(int(tok[2:] if tok[:2] in ("0x", "0X") else tok, 16) for tok in parts)
        return ts, fid, len(data), data
    return None


def decode_can_asc(dbc: DbcSpec, text: str, max_frame_details: int = 2000) -> Dict[str, Any]:
    """Decode CAN .asc / candump (incl. CAN-FD) / SavvyCAN GVRET .csv / PCAN & CarBus .trc logs."""
    frames: List[Dict[str, Any]] = []
    corrupt_frames: List[Dict[str, Any]] = []
    unknown_ids: Dict[str, int] = {}

    sig_meta: Dict[str, DbcSignal] = {}
    for msg in dbc.messages.values():
        for sig in msg.signals:
            sig_meta[f"{msg.name}.{sig.name}"] = sig

    per_channel_points: Dict[str, List[Optional[float]]] = {k: [] for k in sig_meta}
    abs_times: List[float] = []
    valid_count = 0

    for lineno, raw_line in enumerate((text or "").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith(("//", "#", ";", "@", "date ", "base ", "internal ", "Begin ", "End ", "Time Stamp,")):
            continue
        try:
            parsed = _parse_can_line(line)
        except Exception as exc:
            if len(corrupt_frames) < 500:
                corrupt_frames.append(
                    {
                        "byte_offset": lineno,
                        "reason": f"can_parse_error: {exc}",
                        "expected_checksum": "-",
                        "actual_checksum": "-",
                        "raw_hex": line[:120],
                        "bytes": [],
                    }
                )
            continue
        if parsed is None:
            continue
        ts, fid, dlc, payload = parsed
        msg = dbc.messages.get(fid)
        if msg is None:
            key = f"0x{fid:X}"
            unknown_ids[key] = unknown_ids.get(key, 0) + 1
            continue
        if dlc < msg.dlc:
            if len(corrupt_frames) < 500:
                corrupt_frames.append(
                    {
                        "byte_offset": lineno,
                        "reason": f"short_dlc (msg={msg.name} expected>={msg.dlc} got={dlc})",
                        "expected_checksum": f"DLC {msg.dlc}",
                        "actual_checksum": f"DLC {dlc}",
                        "raw_hex": payload.hex(" ").upper(),
                        "bytes": list(payload),
                    }
                )
            continue

        # Determine active multiplexer selector value (if any)
        mux_val: Optional[int] = None
        for sig in msg.signals:
            if sig.is_multiplexer:
                try:
                    mux_val = _extract_dbc_raw_int(payload, sig)
                except Exception:
                    mux_val = None
                break

        row_values: Dict[str, Any] = {}
        enums: Dict[str, str] = {}
        include_detail = valid_count < max_frame_details
        byte_spans: List[Dict[str, Any]] = []
        decode_err: Optional[str] = None
        for sig in msg.signals:
            if sig.multiplex_value is not None and mux_val is not None and sig.multiplex_value != mux_val:
                continue
            ch_name = f"{msg.name}.{sig.name}"
            try:
                val = extract_dbc_signal(payload, sig)
            except Exception as exc:
                decode_err = str(exc)
                break
            row_values[ch_name] = val
            disp: Any = val
            if sig.value_table:
                lbl = sig.value_table.get(int(round(val)))
                if lbl:
                    enums[ch_name] = lbl
                    disp = f"{lbl} ({val})"
            if include_detail:
                start_byte = max(0, min(len(payload) - 1, sig.start_bit // 8))
                end_byte = min(len(payload), start_byte + max(1, (sig.length + 7) // 8))
                byte_spans.append(
                    {
                        "start": start_byte,
                        "end": end_byte,
                        "name": ch_name,
                        "type": f"{'intel' if sig.byte_order == 1 else 'motorola'}:{sig.length}b",
                        "raw_value": val,
                        "value": disp,
                        "unit": sig.unit,
                        "color": sig.color,
                    }
                )
        if decode_err:
            if len(corrupt_frames) < 500:
                corrupt_frames.append(
                    {
                        "byte_offset": lineno,
                        "reason": decode_err,
                        "expected_checksum": f"DLC {msg.dlc}",
                        "actual_checksum": f"DLC {dlc}",
                        "raw_hex": payload.hex(" ").upper(),
                        "bytes": list(payload),
                    }
                )
            continue

        abs_times.append(ts)
        for ch in per_channel_points:
            per_channel_points[ch].append(row_values.get(ch))

        if include_detail:
            frames.append(
                {
                    "index": valid_count,
                    "byte_offset": lineno,
                    "timestamp_s": round(ts, 6),
                    "seq": None,
                    "can_id": f"0x{fid:X}",
                    "message": msg.name,
                    "raw_hex": payload.hex(" ").upper(),
                    "values": row_values,
                    "raw_values": row_values,
                    "flags": {},
                    "enums": enums,
                    "byte_spans": byte_spans,
                }
            )
        valid_count += 1

    t0 = abs_times[0] if abs_times else 0.0
    rel_times = [round(t - t0, 6) for t in abs_times]
    channels = [
        {
            "name": ch_name,
            "unit": sig.unit,
            "color": sig.color,
            "type": f"can_{'intel' if sig.byte_order == 1 else 'motorola'}",
            "warn_min": None,
            "warn_max": None,
            "values": per_channel_points[ch_name],
            "bits": {},
            "enum": {str(k): v for k, v in sorted(sig.value_table.items())},
        }
        for ch_name, sig in sig_meta.items()
    ]

    return {
        "mode": "can_dbc",
        "spec_name": dbc.name,
        "spec": dbc.to_dict(),
        "total_bytes": len((text or "").encode("utf-8")),
        "valid_frame_count": valid_count,
        "corrupt_frame_count": len(corrupt_frames),
        "dropped_frame_count": 0,
        "resync_bytes": 0,
        "trailing_bytes": 0,
        "unknown_can_ids": unknown_ids,
        "time_origin_s": round(t0, 6),
        "times_s": rel_times,
        "channels": channels,
        "frames": frames,
        "frames_truncated": valid_count > len(frames),
        "corrupt_frames": corrupt_frames,
        "dropped_events": [],
    }


_KV_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)")
_TS_NAMES = ("ts_s", "time_s", "time", "timestamp", "t", "ts_ms", "time_ms", "ts")
_PALETTE = ["#38bdf8", "#34d399", "#fbbf24", "#a78bfa", "#f472b6", "#fb923c", "#2dd4bf", "#60a5fa"]


def decode_ascii_log(text: str) -> Dict[str, Any]:
    """Decode ASCII serial logs in either key=value format or CSV with header."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        return {
            "mode": "ascii",
            "spec_name": "ascii_log",
            "spec": None,
            "total_bytes": 0,
            "valid_frame_count": 0,
            "corrupt_frame_count": 0,
            "dropped_frame_count": 0,
            "resync_bytes": 0,
            "trailing_bytes": 0,
            "time_origin_s": 0.0,
            "times_s": [],
            "channels": [],
            "frames": [],
            "frames_truncated": False,
            "corrupt_frames": [],
            "dropped_events": [],
        }

    is_csv = ("," in lines[0]) and ("=" not in lines[0])
    frames: List[Dict[str, Any]] = []
    corrupt_frames: List[Dict[str, Any]] = []
    channel_order: List[str] = []
    rows_raw: List[Tuple[float, Dict[str, float], str]] = []

    if is_csv:
        headers = [h.strip() for h in lines[0].split(",")]
        for lineno, line in enumerate(lines[1:], 2):
            parts = [p.strip() for p in line.split(",")]
            if len(parts) != len(headers):
                corrupt_frames.append(
                    {
                        "byte_offset": lineno,
                        "reason": f"csv_column_mismatch (expected {len(headers)} got {len(parts)})",
                        "expected_checksum": "-",
                        "actual_checksum": "-",
                        "raw_hex": line[:120],
                        "bytes": [],
                    }
                )
                continue
            vals: Dict[str, float] = {}
            bad = False
            for h, p in zip(headers, parts):
                try:
                    vals[h] = float(p)
                except ValueError:
                    bad = True
                    break
            if bad:
                corrupt_frames.append(
                    {
                        "byte_offset": lineno,
                        "reason": "csv_non_numeric",
                        "expected_checksum": "-",
                        "actual_checksum": "-",
                        "raw_hex": line[:120],
                        "bytes": [],
                    }
                )
                continue
            ts_key = next((k for k in _TS_NAMES if k in vals), None)
            ts = vals.pop(ts_key) if ts_key else len(rows_raw) * 0.01
            if ts_key and ts_key.endswith("_ms"):
                ts *= 1e-3
            for k in vals:
                if k not in channel_order:
                    channel_order.append(k)
            rows_raw.append((ts, vals, line))
    else:
        for lineno, line in enumerate(lines, 1):
            matches = _KV_RE.findall(line)
            if not matches:
                corrupt_frames.append(
                    {
                        "byte_offset": lineno,
                        "reason": "ascii_unparseable_line",
                        "expected_checksum": "-",
                        "actual_checksum": "-",
                        "raw_hex": line[:120],
                        "bytes": [],
                    }
                )
                continue
            vals = {k: float(v) for k, v in matches}
            ts_key = next((k for k in _TS_NAMES if k in vals), None)
            ts = vals.pop(ts_key) if ts_key else len(rows_raw) * 0.01
            if ts_key and ts_key.endswith("_ms"):
                ts *= 1e-3
            for k in vals:
                if k not in channel_order:
                    channel_order.append(k)
            rows_raw.append((ts, vals, line))

    t0 = rows_raw[0][0] if rows_raw else 0.0
    rel_times: List[float] = []
    ch_series: Dict[str, List[Optional[float]]] = {k: [] for k in channel_order}

    for idx, (ts, vals, line) in enumerate(rows_raw):
        rel_t = round(ts - t0, 6)
        rel_times.append(rel_t)
        for k in channel_order:
            ch_series[k].append(vals.get(k))
        if idx < 2000:
            frames.append(
                {
                    "index": idx,
                    "byte_offset": idx,
                    "timestamp_s": round(ts, 6),
                    "seq": None,
                    "raw_hex": line[:120],
                    "values": vals,
                    "raw_values": vals,
                    "flags": {},
                    "enums": {},
                    "byte_spans": [],
                }
            )

    channels = [
        {
            "name": k,
            "unit": "",
            "color": _PALETTE[i % len(_PALETTE)],
            "type": "ascii_float",
            "warn_min": None,
            "warn_max": None,
            "values": ch_series[k],
            "bits": {},
            "enum": {},
        }
        for i, k in enumerate(channel_order)
    ]

    return {
        "mode": "ascii_csv" if is_csv else "ascii_kv",
        "spec_name": "ascii_csv" if is_csv else "ascii_kv",
        "spec": None,
        "total_bytes": len((text or "").encode("utf-8")),
        "valid_frame_count": len(rows_raw),
        "corrupt_frame_count": len(corrupt_frames),
        "dropped_frame_count": 0,
        "resync_bytes": 0,
        "trailing_bytes": 0,
        "time_origin_s": round(t0, 6),
        "times_s": rel_times,
        "channels": channels,
        "frames": frames,
        "frames_truncated": len(rows_raw) > len(frames),
        "corrupt_frames": corrupt_frames,
        "dropped_events": [],
    }


def export_csv(decoded: Dict[str, Any]) -> str:
    """Export decoded multi-channel telemetry as RFC 4180 CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    times = decoded.get("times_s", [])
    channels = decoded.get("channels", [])
    header = ["time_s"] + [c["name"] for c in channels]
    writer.writerow(header)
    for i, t in enumerate(times):
        row = [t] + ["" if (i >= len(c["values"]) or c["values"][i] is None) else c["values"][i] for c in channels]
        writer.writerow(row)
    return buf.getvalue()


def export_jsonl(decoded: Dict[str, Any]) -> str:
    """Export decoded multi-channel telemetry as JSON Lines."""
    times = decoded.get("times_s", [])
    channels = decoded.get("channels", [])
    lines: List[str] = []
    for i, t in enumerate(times):
        rec: Dict[str, Any] = {"time_s": t}
        for c in channels:
            if i < len(c["values"]) and c["values"][i] is not None:
                rec[c["name"]] = c["values"][i]
        lines.append(json.dumps(rec, ensure_ascii=False))
    return "\n".join(lines) + ("\n" if lines else "")


def export_pcap(raw_frames: List[Tuple[float, bytes]], udp_port: int = 5555) -> bytes:
    """Build a standard libpcap (Ethernet + IPv4 + UDP) capture for Wireshark Lua Dissector pairing."""
    out = bytearray()
    out.extend(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    eth_hdr = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    src_ip = bytes([127, 0, 0, 1])
    dst_ip = bytes([127, 0, 0, 1])
    sport = 50000
    dport = int(udp_port) & 0xFFFF
    for ts, payload in raw_frames:
        sec = int(max(0.0, ts))
        usec = int(round((max(0.0, ts) - sec) * 1_000_000)) % 1_000_000
        udp_len = 8 + len(payload)
        ip_len = 20 + udp_len
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 0, 0, 64, 17, 0, src_ip, dst_ip)
        udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
        pkt = eth_hdr + ip_hdr + udp_hdr + payload
        out.extend(struct.pack("<IIII", sec, usec, len(pkt), len(pkt)))
        out.extend(pkt)
    return bytes(out)
