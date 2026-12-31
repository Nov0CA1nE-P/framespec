"""Auto-Sniff: heuristic reverse-engineering of unknown binary telemetry streams."""

from collections import Counter
import struct
from typing import Any, Dict, List, Optional, Tuple

from .checksum import CHECKSUM_SIZES, compute_checksum
from .framing import cobs_decode, split_delimited_stream

COMMON_SYNCS = [
    b"\xB5\x62",  # u-blox UBX
    b"\xAA\x55",
    b"\xEB\x90",
    b"\x5A\xA5",
    b"\x55\xAA",
    b"\xFE\xEF",
    b"\xA5\x5A",
    b"\xAA\xAA",
    b"\x7E",
    b"\xAA",
    b"\x5A",
    b"\xFE",
    b"\xEB",
]

TEST_CHECKSUMS = [
    "crc16_ccitt",
    "crc16_modbus",
    "crc16_xmodem",
    "crc16_mcrf4xx",
    "fletcher16",
    "fletcher8",
    "crc32",
    "crc8",
    "crc8_maxim",
    "xor8",
    "sum8",
]


def _cs_unpack_val(cs_name: str, endian: str, chunk: bytes) -> int:
    cb = CHECKSUM_SIZES[cs_name]
    if cb == 1:
        return chunk[0]
    prefix = "<" if endian == "little" else ">"
    if cb == 2:
        return struct.unpack(f"{prefix}H", chunk)[0]
    return struct.unpack(f"{prefix}I", chunk)[0]


def _infer_fields(frames: List[bytes], payload_start: int, payload_end: int, endian: str) -> List[Dict[str, Any]]:
    """Infer monotonic counters (seq/ts) and active sensor channels from aligned frames."""
    pay_len = payload_end - payload_start
    if pay_len <= 0:
        return [{"name": "raw_byte", "type": "u8"}]
    prefix = "<" if endian == "little" else ">"
    payloads = [fr[payload_start:payload_end] for fr in frames]

    def is_monotonic_u(offset: int, fmt_char: str) -> Tuple[bool, int]:
        sz = struct.calcsize(fmt_char)
        if offset + sz > pay_len:
            return False, 0
        vals = [struct.unpack_from(prefix + fmt_char, p, offset)[0] for p in payloads]
        diffs = [vals[i] - vals[i - 1] for i in range(1, len(vals))]
        pos_steps = [d for d in diffs if d > 0]
        if len(pos_steps) >= max(2, int(0.75 * len(diffs))):
            med = sorted(pos_steps)[len(pos_steps) // 2]
            if med == 1:
                return True, 1  # likely seq
            if 1 < med <= 10000:
                return True, med  # likely timestamp tick
        return False, 0

    fields: List[Dict[str, Any]] = []
    pos = 0
    ch_idx = 1
    used_seq = False
    used_ts = False

    while pos < pay_len:
        rem = pay_len - pos
        # Check u32 monotonic timestamp first
        if rem >= 4 and not used_ts:
            ok, med = is_monotonic_u(pos, "I")
            if ok and med > 1:
                fields.append({"name": "ts_ms", "type": "u32", "unit": "ms"})
                used_ts = True
                pos += 4
                continue
        # Check u16 monotonic seq/timestamp
        if rem >= 2:
            ok, med = is_monotonic_u(pos, "H")
            if ok:
                if med == 1 and not used_seq:
                    fields.append({"name": "seq", "type": "u16"})
                    used_seq = True
                elif not used_ts:
                    fields.append({"name": "ts_ms", "type": "u16", "unit": "ms"})
                    used_ts = True
                else:
                    fields.append({"name": f"counter_{ch_idx}", "type": "u16"})
                    ch_idx += 1
                pos += 2
                continue
        # Check u8 monotonic seq
        if rem >= 1 and not used_seq:
            ok, med = is_monotonic_u(pos, "B")
            if ok and med == 1:
                fields.append({"name": "seq", "type": "u8"})
                used_seq = True
                pos += 1
                continue
        # Default remaining bytes as i16 sensors (fallback u8 for trailing odd byte)
        if rem >= 2:
            vals_u = [struct.unpack_from(prefix + "H", p, pos)[0] for p in payloads]
            vals_i = [struct.unpack_from(prefix + "h", p, pos)[0] for p in payloads]
            # Prefer u16 if all values look cleanly positive and some exceed 25000 or look like mV
            if all(v >= 0 for v in vals_i) and max(vals_u) > 5000 and min(vals_u) > 2000:
                ftype = "u16"
            elif any(v < 0 for v in vals_i):
                ftype = "i16"
            else:
                ftype = "i16"
            fields.append({"name": f"ch_{ch_idx}", "type": ftype})
            ch_idx += 1
            pos += 2
        else:
            fields.append({"name": f"flags_{ch_idx}", "type": "u8"})
            ch_idx += 1
            pos += 1
    return fields


def _render_yaml_draft(
    name: str,
    framing: str,
    sync: bytes,
    endian: str,
    checksum: str,
    checksum_scope: str,
    fields: List[Dict[str, Any]],
) -> str:
    lines = [
        f"name: {name}",
        'version: "0.1"',
        'description: "Auto-sniffed schema draft (verify units/scales against firmware)"',
        f"framing: {framing}",
    ]
    if framing == "sync":
        lines.append(f'sync: "{sync.hex(" ").upper()}"')
    lines.extend(
        [
            f"endian: {endian}",
            f"checksum: {checksum}",
            f"checksum_scope: {checksum_scope}",
        ]
    )
    if any(f["name"] == "ts_ms" for f in fields):
        lines.append("timestamp_field: ts_ms")
        lines.append("timestamp_unit: ms")
    if any(f["name"] == "seq" for f in fields):
        lines.append("seq_field: seq")
    lines.append("sample_rate_hz: 100")
    lines.append("fields:")
    for f in fields:
        lines.append(f"  - name: {f['name']}")
        lines.append(f"    type: {f['type']}")
        if f.get("unit"):
            lines.append(f"    unit: {f['unit']}")
    return "\n".join(lines) + "\n"


def _evaluate_checksums(
    frames: List[bytes],
    sync_len: int,
    allow_scopes: Tuple[str, ...],
) -> Optional[Dict[str, Any]]:
    if not frames:
        return None
    flen = len(frames[0])
    best: Optional[Dict[str, Any]] = None
    for cs_name in TEST_CHECKSUMS:
        cb = CHECKSUM_SIZES[cs_name]
        if flen <= sync_len + cb:
            continue
        scopes = allow_scopes if sync_len > 0 else ("all",)
        for endian in (("little", "big") if cb > 1 else ("little",)):
            for scope in scopes:
                s_start = sync_len if scope == "after_sync" else 0
                hits = 0
                for fr in frames:
                    exp = compute_checksum(cs_name, fr[s_start : flen - cb])
                    act = _cs_unpack_val(cs_name, endian, fr[flen - cb :])
                    if exp == act:
                        hits += 1
                rate = hits / len(frames)
                # Prefer high match rate, stronger checksum (more bytes), and natural after_sync scope
                rank_key = (
                    round(rate, 4),
                    1 if rate >= 0.7 else 0,
                    cb,
                    1 if scope == "after_sync" else 0,
                )
                if best is None or rank_key > best["_rank"]:
                    best = {
                        "checksum": cs_name,
                        "checksum_bytes": cb,
                        "endian": endian,
                        "checksum_scope": scope,
                        "match_hits": hits,
                        "tested_frames": len(frames),
                        "match_rate": round(rate, 4),
                        "_rank": rank_key,
                    }
    return best


def sniff_binary_stream(raw: bytes, max_candidates: int = 3) -> Dict[str, Any]:
    """Infer sync header, frame stride, framing, checksum, endianness, and draft YAML schema."""
    total_len = len(raw)
    if total_len < 12:
        return {
            "ok": False,
            "reason": f"Need at least 12 bytes to sniff binary structure (got {total_len} B).",
            "total_bytes": total_len,
            "candidates": [],
        }

    # Guard against stuck/degenerate lines (e.g. all-0x00, constant-byte UART hang, repeating 2-byte idle)
    sample_prefix = raw[:4096]
    if len(set(sample_prefix)) <= 2:
        return {
            "ok": False,
            "reason": "Degenerate or stuck repeating byte pattern detected (<= 2 unique bytes).",
            "total_bytes": total_len,
            "candidates": [],
        }

    ascii_sample = window = raw[:12288]
    ascii_check = ascii_sample[:2048]
    printable_ratio = (
        sum(1 for b in ascii_check if b in (9, 10, 13) or 32 <= b <= 126) / max(1, len(ascii_check))
    )

    candidates: List[Dict[str, Any]] = []

    # 1. Check COBS framing hypothesis (0x00 delimiter)
    if raw.count(0x00) >= 5:
        chunks, _ = split_delimited_stream(raw[:16384], 0x00)
        decoded_chunks: List[bytes] = []
        for _, ch in chunks[:50]:
            try:
                decoded_chunks.append(cobs_decode(ch))
            except Exception:
                pass
        if len(chunks) >= 5 and len(decoded_chunks) / max(1, min(len(chunks), 50)) >= 0.65:
            len_counts = Counter(len(d) for d in decoded_chunks)
            mode_len, mode_cnt = len_counts.most_common(1)[0]
            same_len = [d for d in decoded_chunks if len(d) == mode_len]
            if len(same_len) >= 4:
                cs_best = _evaluate_checksums(same_len[:40], 0, ("all",))
                if cs_best and cs_best["match_rate"] >= 0.65:
                    fields = _infer_fields(same_len[:30], 0, mode_len - cs_best["checksum_bytes"], cs_best["endian"])
                    conf = round(min(0.99, 0.55 * cs_best["match_rate"] + 0.44 * (mode_cnt / len(decoded_chunks))), 3)
                    draft = _render_yaml_draft(
                        "sniffed_cobs",
                        "cobs",
                        b"",
                        cs_best["endian"],
                        cs_best["checksum"],
                        "all",
                        fields,
                    )
                    candidates.append(
                        {
                            "framing": "cobs",
                            "sync_hex": "0x00 (delim)",
                            "frame_size": mode_len,
                            "endian": cs_best["endian"],
                            "checksum": cs_best["checksum"],
                            "checksum_scope": "all",
                            "match_rate": cs_best["match_rate"],
                            "tested_frames": cs_best["tested_frames"],
                            "confidence": conf,
                            "inferred_fields": fields,
                            "yaml_draft": draft,
                        }
                    )

    # 2. Check sync-header fixed-stride hypotheses
    window = raw[:12288]
    bigram_counts = Counter(window[i : i + 2] for i in range(len(window) - 1))
    sync_pool: List[bytes] = list(COMMON_SYNCS)
    for bg, cnt in bigram_counts.most_common(12):
        if bg in (b"\x00\x00", b"\xFF\xFF") or cnt < 5:
            continue
        if bg not in sync_pool:
            sync_pool.append(bg)

    seen_keys = set()
    for sync in sync_pool:
        positions: List[int] = []
        p = 0
        while len(positions) < 120:
            idx = window.find(sync, p)
            if idx == -1:
                break
            positions.append(idx)
            p = idx + 1
        if len(positions) < 4:
            continue

        # Stride histogram from consecutive and next-next diffs
        deltas = Counter()
        for i in range(len(positions) - 1):
            d = positions[i + 1] - positions[i]
            if 6 <= d <= 256:
                deltas[d] += 1
        if not deltas:
            continue

        for stride, _ in deltas.most_common(2):
            key = (sync, stride)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            # Collect aligned frames starting at positions that contain sync and leave room for stride
            sample_frames: List[bytes] = []
            for pos in positions:
                if pos + stride <= len(raw) and (pos + stride == len(raw) or raw[pos + stride : pos + stride + len(sync)] == sync or len(sample_frames) < 4):
                    sample_frames.append(raw[pos : pos + stride])
                if len(sample_frames) >= 40:
                    break
            if len(sample_frames) < 4:
                continue

            # Regularity ratio: how often next sync appears at pos + stride
            reg_hits = sum(
                1
                for pos in positions
                if pos + stride + len(sync) <= len(window)
                and window[pos + stride : pos + stride + len(sync)] == sync
            )
            reg_denom = max(1, sum(1 for pos in positions if pos + stride + len(sync) <= len(window)))
            reg_rate = reg_hits / reg_denom

            cs_best = _evaluate_checksums(sample_frames, len(sync), ("after_sync", "all"))
            if not cs_best:
                continue
            if cs_best["match_rate"] < 0.65 and reg_rate < 0.6:
                continue

            conf = round(
                min(
                    0.99,
                    0.68 * cs_best["match_rate"]
                    + 0.22 * reg_rate
                    + 0.05 * min(2, len(sync))
                    + 0.04 * (1 if cs_best["checksum_bytes"] >= 2 else 0),
                ),
                3,
            )
            # Only keep high-quality candidates if checksum matched cleanly, or fallback stride hint
            cb = cs_best["checksum_bytes"]
            chosen_cs = cs_best["checksum"] if cs_best["match_rate"] >= 0.5 else "none"
            if chosen_cs == "none" and (reg_rate < 0.80 or conf < 0.50 or printable_ratio > 0.95):
                continue
            pay_end = stride - (cb if chosen_cs != "none" else 0)
            fields = _infer_fields(sample_frames[:30], len(sync), pay_end, cs_best["endian"])
            draft = _render_yaml_draft(
                "sniffed_proto",
                "sync",
                sync,
                cs_best["endian"],
                chosen_cs,
                cs_best["checksum_scope"],
                fields,
            )
            candidates.append(
                {
                    "framing": "sync",
                    "sync_hex": sync.hex(" ").upper(),
                    "frame_size": stride,
                    "endian": cs_best["endian"],
                    "checksum": chosen_cs,
                    "checksum_scope": cs_best["checksum_scope"],
                    "match_rate": cs_best["match_rate"],
                    "regularity_rate": round(reg_rate, 3),
                    "tested_frames": cs_best["tested_frames"],
                    "confidence": conf,
                    "inferred_fields": fields,
                    "yaml_draft": draft,
                }
            )

    # 3. Check variable-length Sync + [MsgID] + Length-Field hypotheses (e.g. u-blox UBX, MAVLink-like)
    def _sniff_varlen_sync() -> None:
        win = raw[:32768]
        for sync in sync_pool:
            if len(sync) < 2:
                continue
            first_pos = win.find(sync)
            if first_pos == -1 or win.count(sync) < 4:
                continue
            s_len = len(sync)
            for id_size in (2, 1, 0):
                for len_type in ("u16", "u8"):
                    l_size = 2 if len_type == "u16" else 1
                    for endian in (("little", "big") if l_size == 2 else ("little",)):
                        ep = "<" if endian == "little" else ">"
                        l_fmt = f"{ep}{'H' if l_size == 2 else 'B'}"
                        hdr_len = s_len + id_size + l_size
                        for cs_bytes in (2, 1, 4):
                            pos = first_pos
                            vframes: List[bytes] = []
                            aligned_jumps = 0
                            total_jumps = 0
                            while pos < len(win) and len(vframes) < 60:
                                idx = win.find(sync, pos)
                                if idx == -1 or idx + hdr_len + cs_bytes > len(win):
                                    break
                                pay_len = struct.unpack_from(l_fmt, win, idx + s_len + id_size)[0]
                                flen = hdr_len + pay_len + cs_bytes
                                if pay_len == 0 or flen > 2048 or idx + flen > len(win):
                                    pos = idx + 1
                                    continue
                                total_jumps += 1
                                next_off = idx + flen
                                if next_off == len(win) or win[next_off : next_off + s_len] == sync:
                                    aligned_jumps += 1
                                vframes.append(win[idx : next_off])
                                pos = next_off
                            if len(vframes) < 4 or aligned_jumps / max(1, total_jumps) < 0.60:
                                continue
                            if len(set(b"".join(vframes))) < 4:
                                continue
                            if cs_bytes == 1 and (len(vframes) < 5 or len(set(vframes)) < 2):
                                continue
                            for cs_name in TEST_CHECKSUMS:
                                if CHECKSUM_SIZES[cs_name] != cs_bytes:
                                    continue
                                for scope in ("after_sync", "all"):
                                    s_start = s_len if scope == "after_sync" else 0
                                    hits = 0
                                    for fr in vframes:
                                        exp = compute_checksum(cs_name, fr[s_start : len(fr) - cs_bytes])
                                        act = _cs_unpack_val(cs_name, endian, fr[len(fr) - cs_bytes :])
                                        if exp == act:
                                            hits += 1
                                    rate = hits / len(vframes)
                                    if rate < 0.85:
                                        continue
                                    msg_seen: Dict[int, int] = {}
                                    for fr in vframes:
                                        if id_size == 2:
                                            mid = struct.unpack_from(f"{ep}H", fr, s_len)[0]
                                        elif id_size == 1:
                                            mid = fr[s_len]
                                        else:
                                            mid = 0
                                        if mid not in msg_seen:
                                            msg_seen[mid] = len(fr) - hdr_len - cs_bytes
                                    lines = [
                                        "name: sniffed_varlen",
                                        'version: "0.1"',
                                        'description: "Auto-sniffed variable-length protocol draft"',
                                        "framing: sync",
                                        f'sync: "{sync.hex(" ").upper()}"',
                                        f"endian: {endian}",
                                        f"checksum: {cs_name}",
                                        f"checksum_scope: {scope}",
                                        f"id_type: {'u16' if id_size == 2 else 'u8'}" if id_size else "",
                                        f"length_type: {len_type}",
                                        "sample_rate_hz: 10",
                                        "messages:" if id_size else "fields:",
                                    ]
                                    lines = [ln for ln in lines if ln != ""]
                                    if id_size:
                                        for mid, plen in list(msg_seen.items())[:16]:
                                            lines.append(f"  - id: 0x{mid:0{id_size * 2}X}")
                                            lines.append(f"    name: msg_{mid:0{id_size * 2}X}")
                                            lines.append("    fields:")
                                            lines.append("      - name: payload")
                                            lines.append("        type: bytes")
                                            lines.append(f"        # observed payload size: {plen} bytes")
                                    else:
                                        lines.append("  - name: payload")
                                        lines.append("    type: bytes")
                                    conf = round(min(0.995, 0.72 * rate + 0.23 * (aligned_jumps / max(1, total_jumps)) + 0.045), 3)
                                    candidates.append(
                                        {
                                            "framing": "sync_varlen",
                                            "sync_hex": sync.hex(" ").upper(),
                                            "frame_size": f"var ({hdr_len}+N+{cs_bytes}B)",
                                            "endian": endian,
                                            "id_type": f"u{id_size * 8}" if id_size else "none",
                                            "length_type": len_type,
                                            "checksum": cs_name,
                                            "checksum_scope": scope,
                                            "match_rate": round(rate, 4),
                                            "regularity_rate": round(aligned_jumps / max(1, total_jumps), 3),
                                            "tested_frames": len(vframes),
                                            "observed_messages": len(msg_seen),
                                            "confidence": conf,
                                            "inferred_fields": [],
                                            "yaml_draft": "\n".join(lines) + "\n",
                                        }
                                    )

    _sniff_varlen_sync()

    # Deduplicate same (frame_size, checksum, endian) keeping longest sync
    candidates.sort(
        key=lambda c: (
            round(c["confidence"], 3),
            round(c["match_rate"], 3),
            len(c["sync_hex"]),
        ),
        reverse=True,
    )
    deduped: List[Dict[str, Any]] = []
    seen_sig = set()
    for c in candidates:
        sig = (c["framing"], c["frame_size"], c["checksum"], c["endian"], c["sync_hex"])
        if sig in seen_sig:
            continue
        seen_sig.add(sig)
        # Skip single-byte suffix if full 2-byte sync with same stride+checksum already ranked higher
        if c["framing"] == "sync" and len(c["sync_hex"]) == 2 and any(
            d["framing"] == "sync"
            and d["frame_size"] == c["frame_size"]
            and d["checksum"] == c["checksum"]
            and len(d["sync_hex"]) > 2
            and d["confidence"] >= c["confidence"] - 0.05
            for d in deduped
        ):
            continue
        deduped.append(c)
        if len(deduped) >= max_candidates:
            break

    return {
        "ok": len(deduped) > 0,
        "total_bytes": total_len,
        "candidates": deduped,
        "reason": "" if deduped else "No repeating framing or checksum structure detected.",
    }
