"""Independent oracle verification: FrameSpec v2.0 vs pyubx2 & cantools on real hardware data.

Run with:
    uv run --with cantools --with pyubx2 python3 tests/verify_against_oracles.py
"""

from io import BytesIO
import math
from pathlib import Path
import random
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import cantools
from pyubx2 import UBXReader

from framespec.decoder import decode_binary_stream, decode_can_asc, extract_dbc_signal, _parse_can_line, _extract_dbc_raw_int
from framespec.spec import decode_dbc_bytes, parse_binary_spec, parse_dbc

DATASETS = ROOT / "evidence" / "real_datasets"

# Official u-blox UBX NAV protocol spec (LE u16 msg_id: [cls, id] -> (id<<8)|cls)
UBX_NAV_SPEC_YAML = """name: ublox_ubx_nav
version: "2.0"
description: "u-blox UBX binary GNSS NAV messages (fletcher8 CK_A/CK_B)"
framing: sync
sync: "B5 62"
endian: little
checksum: fletcher8
checksum_scope: after_sync
id_type: u16
length_type: u16
sample_rate_hz: 1
messages:
  - id: 0x0701
    name: NAV_PVT
    description: "Navigation Position Velocity Time Solution (92B)"
    fields:
      - name: iTOW
        type: u32
        unit: ms
      - name: year
        type: u16
        unit: yr
      - name: month
        type: u8
      - name: day
        type: u8
      - name: hour
        type: u8
      - name: min
        type: u8
      - name: sec
        type: u8
      - name: valid
        type: u8
      - name: tAcc
        type: u32
        unit: ns
      - name: nano
        type: i32
        unit: ns
      - name: fixType
        type: u8
      - name: flags
        type: u8
      - name: flags2
        type: u8
      - name: numSV
        type: u8
      - name: lon
        type: i32
        scale: 0.0000001
        unit: deg
      - name: lat
        type: i32
        scale: 0.0000001
        unit: deg
      - name: height
        type: i32
        unit: mm
      - name: hMSL
        type: i32
        unit: mm
      - name: hAcc
        type: u32
        unit: mm
      - name: vAcc
        type: u32
        unit: mm
      - name: velN
        type: i32
        unit: mm/s
      - name: velE
        type: i32
        unit: mm/s
      - name: velD
        type: i32
        unit: mm/s
      - name: gSpeed
        type: i32
        unit: mm/s
      - name: headMot
        type: i32
        scale: 0.00001
        unit: deg
      - name: sAcc
        type: u32
        unit: mm/s
      - name: headAcc
        type: u32
        scale: 0.00001
        unit: deg
      - name: pDOP
        type: u16
        scale: 0.01
      - name: flags3
        type: u16
      - name: reserved0
        type: u32
      - name: headVeh
        type: i32
        scale: 0.00001
        unit: deg
      - name: magDec
        type: i16
        scale: 0.01
        unit: deg
      - name: magAcc
        type: u16
        scale: 0.01
        unit: deg
  - id: 0x0201
    name: NAV_POSLLH
    description: "Geodetic Position Solution (28B)"
    fields:
      - name: iTOW
        type: u32
        unit: ms
      - name: lon
        type: i32
        scale: 0.0000001
        unit: deg
      - name: lat
        type: i32
        scale: 0.0000001
        unit: deg
      - name: height
        type: i32
        unit: mm
      - name: hMSL
        type: i32
        unit: mm
      - name: hAcc
        type: u32
        unit: mm
      - name: vAcc
        type: u32
        unit: mm
  - id: 0x0301
    name: NAV_STATUS
    description: "Receiver Navigation Status (16B)"
    fields:
      - name: iTOW
        type: u32
        unit: ms
      - name: gpsFix
        type: u8
      - name: flags
        type: u8
      - name: fixStat
        type: u8
      - name: flags2
        type: u8
      - name: ttff
        type: u32
        unit: ms
      - name: msss
        type: u32
        unit: ms
  - id: 0x0401
    name: NAV_DOP
    description: "Dilution of precision (18B)"
    fields:
      - name: iTOW
        type: u32
        unit: ms
      - name: gDOP
        type: u16
        scale: 0.01
      - name: pDOP
        type: u16
        scale: 0.01
      - name: tDOP
        type: u16
        scale: 0.01
      - name: vDOP
        type: u16
        scale: 0.01
      - name: hDOP
        type: u16
        scale: 0.01
      - name: nDOP
        type: u16
        scale: 0.01
      - name: eDOP
        type: u16
        scale: 0.01
"""


def verify_ubx() -> dict:
    print("=== [CATEGORY 1] 真实 u-blox GNSS 抓包 vs pyubx2 (仅 4 种 NAV 消息) ===")
    spec = parse_binary_spec(UBX_NAV_SPEC_YAML)
    target_names = {"NAV-PVT": "NAV_PVT", "NAV-POSLLH": "NAV_POSLLH", "NAV-STATUS": "NAV_STATUS", "NAV-DOP": "NAV_DOP"}
    check_fields = {
        "NAV_PVT": ["iTOW", "year", "month", "day", "numSV", "lon", "lat", "hMSL", "gSpeed"],
        "NAV_POSLLH": ["iTOW", "lon", "lat", "height", "hMSL"],
        "NAV_STATUS": ["iTOW", "gpsFix", "ttff", "msss"],
        "NAV_DOP": ["iTOW", "gDOP", "pDOP", "hDOP", "vDOP"],
    }

    total_frames = 0
    total_checks = 0
    for fname in ("pygpsdata-NAV.log", "pygpsdata-MIXED.log"):
        raw = (DATASETS / fname).read_bytes()
        fs_res = decode_binary_stream(spec, raw, max_frame_details=5000)
        fs_msgs = [f for f in fs_res["frames"]]

        all_py_ubx = 0
        py_msgs = []
        ubr = UBXReader(BytesIO(raw), protfilter=2)  # UBX only
        for _raw_data, parsed in ubr:
            if parsed is not None:
                all_py_ubx += 1
                if parsed.identity in target_names:
                    py_msgs.append((target_names[parsed.identity], parsed))

        assert len(fs_msgs) == len(py_msgs), (
            f"{fname}: frame count mismatch FrameSpec={len(fs_msgs)} vs pyubx2={len(py_msgs)}"
        )
        comparisons = 0
        for idx, (fs_f, (py_name, py_m)) in enumerate(zip(fs_msgs, py_msgs)):
            assert fs_f["message"] == py_name, f"{fname} #{idx}: {fs_f['message']} != {py_name}"
            for fld in check_fields[py_name]:
                fs_v = float(fs_f["values"][f"{py_name}.{fld}"])
                py_v = float(getattr(py_m, fld))
                tol = 1e-4 if fld in ("lon", "lat", "gDOP", "pDOP", "hDOP", "vDOP") else 1e-6
                if not math.isclose(fs_v, py_v, abs_tol=tol, rel_tol=1e-6):
                    raise AssertionError(f"{fname} #{idx} {py_name}.{fld}: FrameSpec={fs_v} vs pyubx2={py_v}")
                comparisons += 1
        total_frames += len(fs_msgs)
        total_checks += comparisons
        print(
            f"  [PASS] {fname:22s}: {len(fs_msgs):3d}/{all_py_ubx:3d} UBX frames compared (4 NAV msgs), "
            f"{comparisons:4d} field checks, 0 mismatches"
        )

    bad_raw = (DATASETS / "pygpsdata-BADCK2.log").read_bytes()
    bad_res = decode_binary_stream(spec, bad_raw)
    assert bad_res["corrupt_frame_count"] >= 1, "Expected checksum error detection on pygpsdata-BADCK2.log"
    print(f"  [PASS] pygpsdata-BADCK2.log  : detected corrupt_frames={bad_res['corrupt_frame_count']}")
    print(f"  --> Subtotal [Cat 1 真实 u-blox 抓包]: {total_frames} 帧 / {total_checks} 项字段检查, 0 mismatches")
    return {"ubx_frames": total_frames, "ubx_checks": total_checks}


def verify_dbc_and_can() -> dict:
    print("\n=== [CATEGORY 3] 9 份真实车规 DBC 定义 + 固定种子(42)随机载荷 vs cantools ===")
    rng = random.Random(42)
    dbc_files = sorted(DATASETS.glob("*.dbc"))
    dbc_rand_checks = 0
    total_mismatches = 0

    for path in dbc_files:
        raw = path.read_bytes()
        text = decode_dbc_bytes(raw)
        fs_dbc = parse_dbc(text, name=path.stem)
        ct_dbc = cantools.database.load_string(text, strict=False)

        # Skip orphan VECTOR__INDEPENDENT_SIG_MSG when comparing message counts
        ct_msgs = {
            m.frame_id: m
            for m in ct_dbc.messages
            if m.frame_id != 0xC0000000 and m.name != "VECTOR__INDEPENDENT_SIG_MSG"
        }
        assert len(fs_dbc.messages) == len(ct_msgs), (
            f"{path.name}: msg count FrameSpec={len(fs_dbc.messages)} vs cantools={len(ct_msgs)}"
        )

        file_checks = 0
        file_mismatches = 0
        for fid, fs_msg in fs_dbc.messages.items():
            ct_msg = ct_msgs[fid]
            assert len(fs_msg.signals) == len(ct_msg.signals), (
                f"{path.name} msg 0x{fid:X}: sig count {len(fs_msg.signals)} != {len(ct_msg.signals)}"
            )
            if fs_msg.dlc <= 0 or fs_msg.dlc > 8:
                continue
            # Test 3 deterministic random payloads per message (skip signals with choice/enum mismatch)
            for _ in range(3):
                payload = bytes(rng.getrandbits(8) for _ in range(fs_msg.dlc))
                try:
                    ct_decoded = ct_msg.decode(payload, decode_choices=False, allow_truncated=True)
                except Exception:
                    continue
                mux_val = None
                for s in fs_msg.signals:
                    if s.is_multiplexer:
                        try:
                            mux_val = _extract_dbc_raw_int(payload, s)
                        except Exception:
                            mux_val = None
                        break
                for fs_sig in fs_msg.signals:
                    if fs_sig.multiplex_value is not None and mux_val is not None and fs_sig.multiplex_value != mux_val:
                        continue
                    if fs_sig.name not in ct_decoded:
                        continue
                    ct_v = ct_decoded[fs_sig.name]
                    if not isinstance(ct_v, (int, float)):
                        continue
                    if math.isnan(ct_v) or math.isinf(ct_v):
                        continue
                    try:
                        fs_v = extract_dbc_signal(payload, fs_sig)
                    except Exception as exc:
                        print(f"    [DIFF] {path.name} 0x{fid:X}.{fs_sig.name}: FrameSpec err={exc}")
                        file_mismatches += 1
                        continue
                    tol = max(1e-4, abs(ct_v) * 1e-5)
                    if not math.isclose(fs_v, float(ct_v), abs_tol=tol, rel_tol=1e-5):
                        print(
                            f"    [DIFF] {path.name} 0x{fid:X}.{fs_sig.name} "
                            f"({fs_sig.start_bit}|{fs_sig.length}@{'1' if fs_sig.byte_order else '0'}): "
                            f"FrameSpec={fs_v} vs cantools={ct_v} raw={payload.hex()}"
                        )
                        file_mismatches += 1
                    file_checks += 1
        dbc_rand_checks += file_checks
        total_mismatches += file_mismatches
        status = "PASS" if file_mismatches == 0 else "FAIL"
        print(f"  [{status}] {path.name:48s}: {len(fs_dbc.messages):3d} msgs, {file_checks:4d} checks (rand payloads), {file_mismatches} mismatches")
    print(f"  --> Subtotal [Cat 3 真实 DBC + 随机载荷]: {len(dbc_files)} DBCs / {dbc_rand_checks} 项信号检查, {total_mismatches} mismatches")

    print("\n=== [CATEGORY 2] 真实车规 CAN 抓包 vs cantools (同一批 107 帧的 2 种格式) ===")
    think_text = decode_dbc_bytes((DATASETS / "ThinkCity.dbc").read_bytes())
    fs_think = parse_dbc(think_text, name="ThinkCity")
    ct_think = cantools.database.load_string(think_text, strict=False)
    trace_sigs_per_format = {}
    for trace_name in ("candump.log", "GVRET_Log.csv"):
        lines = (DATASETS / trace_name).read_text(encoding="utf-8", errors="replace").splitlines()
        res = decode_can_asc(fs_think, "\n".join(lines[:3000]), max_frame_details=500)
        checked = 0
        tr_mismatch = 0
        for ln in lines[:3000]:
            ln_s = ln.strip()
            if not ln_s or ln_s.startswith(("Time Stamp,", "#", "//", ";", "@")):
                continue
            parsed = _parse_can_line(ln_s)
            if parsed is None:
                continue
            _ts, fid, dlc, data = parsed
            if fid not in fs_think.messages:
                continue
            fs_msg = fs_think.messages[fid]
            if dlc < fs_msg.dlc:
                continue
            try:
                ct_vals = ct_think.decode_message(fid, data, decode_choices=False, allow_truncated=True)
            except Exception:
                continue
            for s in fs_msg.signals:
                if s.name not in ct_vals:
                    continue
                fs_v = extract_dbc_signal(data, s)
                ct_v = float(ct_vals[s.name])
                if not math.isclose(fs_v, ct_v, abs_tol=max(1e-4, abs(ct_v) * 1e-5), rel_tol=1e-5):
                    tr_mismatch += 1
                    print(f"    [TRACE DIFF] {trace_name} 0x{fid:X}.{s.name}: FS={fs_v} CT={ct_v}")
                checked += 1
        trace_sigs_per_format[trace_name] = (res["valid_frame_count"], checked)
        total_mismatches += tr_mismatch
        status = "PASS" if tr_mismatch == 0 else "FAIL"
        print(f"  [{status}] REAL TRACE {trace_name:16s} vs ThinkCity.dbc: valid={res['valid_frame_count']:4d} sig_checks={checked:4d} mismatches={tr_mismatch}")

    trc_lines = (DATASETS / "CarBusAnalyzer.trc").read_text(encoding="utf-8", errors="replace").splitlines()
    trc_parsed = sum(1 for ln in trc_lines if _parse_can_line(ln.strip()) is not None)
    assert trc_parsed > 20, f"Expected >20 parsed lines in CarBusAnalyzer.trc, got {trc_parsed}"
    print(f"  [PASS] REAL TRACE CarBusAnalyzer.trc : parsed {trc_parsed} frames (format check only, no matching DBC)")
    unique_can_checks = trace_sigs_per_format["candump.log"][1]
    print(f"  --> Subtotal [Cat 2 真实 CAN 抓包去重]: {trace_sigs_per_format['candump.log'][0]} 帧 × 2 格式 / {unique_can_checks} 项独立检查, {total_mismatches} mismatches")

    assert total_mismatches == 0, f"Found {total_mismatches} total mismatches against cantools!"
    return {"dbc_rand_checks": dbc_rand_checks, "can_unique_frames": trace_sigs_per_format["candump.log"][0], "can_unique_checks": unique_can_checks}


if __name__ == "__main__":
    u = verify_ubx()
    c = verify_dbc_and_can()
    print("\n[ALL ORACLES PASS — SPLIT SUMMARY]")
    print(f"  1) 真实 u-blox 抓包 vs pyubx2 (4 种 NAV 消息): {u['ubx_frames']} 帧 / {u['ubx_checks']} 项字段检查, 0 mismatches")
    print(f"  2) 真实 CAN 抓包 vs cantools (2 种日志格式同批帧): {c['can_unique_frames']} 帧 / {c['can_unique_checks']} 项独立检查, 0 mismatches")
    print(f"  3) 9 份真实 DBC + 随机载荷(seed=42) vs cantools: {c['dbc_rand_checks']} 项信号检查, 0 mismatches")
