"""Comprehensive v1.0 test suite for FrameSpec Pro (30+ tests, C99/C++17, 50k bench, pyz)."""

import base64
import importlib.util
import json
import math
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from framespec import (  # noqa: E402
    CHECKSUM_TEST_VECTORS,
    SpecError,
    analyze_control_pair,
    analyze_dataset,
    cobs_decode,
    cobs_encode,
    cobs_wrap,
    compare_runs,
    compute_checksum,
    compute_fft,
    decode_ascii_log,
    decode_binary_stream,
    decode_can_asc,
    export_csv,
    export_jsonl,
    generate_c99_header,
    generate_cpp17_header,
    generate_dbc_c99_header,
    generate_icd_html,
    generate_icd_markdown,
    generate_python_codec,
    generate_rust_module,
    generate_wireshark_lua,
    issue_license,
    parse_binary_spec,
    parse_dbc,
    render_diff_html_report,
    render_html_report,
    slip_decode,
    slip_encode,
    sniff_binary_stream,
    verify_license,
)
from framespec.demo_data import (  # noqa: E402
    CAN_EV_DBC,
    DRONE_COBS_MUX_YAML,
    SMARTCAR_SPEC_YAML,
    build_ascii_kv_demo,
    build_can_ev_demo,
    build_drone_cobs_mux_demo,
    build_mystery_sensor_bin,
    build_smartcar_demo,
    build_smartcar_v2_demo,
)
from framespec.framing import FramingError  # noqa: E402
from framespec.server import create_server  # noqa: E402


class TestChecksumsAndFraming(unittest.TestCase):
    def test_all_9_checksum_vectors(self):
        for name, vec in CHECKSUM_TEST_VECTORS.items():
            actual = compute_checksum(name, vec["input"].encode("ascii"))
            expected = int(vec["expected"], 16)
            self.assertEqual(actual, expected, f"Mismatch for {name}: got 0x{actual:X}, exp 0x{expected:X}")

    def test_invalid_checksum_raises(self):
        with self.assertRaises(ValueError):
            compute_checksum("sha999", b"abc")

    def test_cobs_roundtrip_and_254_block(self):
        cases = [b"", b"\x00", b"\x00\x00\x00", b"\x11\x22\x00\x33", bytes(range(1, 255)) * 2 + b"\x00\xAB"]
        for raw in cases:
            enc = cobs_encode(raw)
            self.assertNotIn(0x00, enc)
            self.assertEqual(cobs_decode(enc), raw)

    def test_cobs_malformed_rejected(self):
        for bad in (b"", b"\x00\x01", b"\x05\x01\x02"):
            with self.assertRaises(FramingError):
                cobs_decode(bad)

    def test_slip_roundtrip_and_errors(self):
        raw = b"\x01\xC0\x02\xDB\x03\xDB\xC0\xDC\xDD"
        enc = slip_encode(raw)
        self.assertEqual(enc[0], 0xC0)
        self.assertEqual(enc[-1], 0xC0)
        self.assertEqual(slip_decode(enc[1:-1]), raw)
        with self.assertRaises(FramingError):
            slip_decode(b"\x01\xDB")  # dangling escape
        with self.assertRaises(FramingError):
            slip_decode(b"\x01\xDB\xAA")  # invalid escape


class TestSpecAndDecoders(unittest.TestCase):
    def test_yaml_json_and_invalid_specs(self):
        s_yaml = parse_binary_spec(SMARTCAR_SPEC_YAML)
        self.assertEqual(s_yaml.frame_size, 21)
        s_json = parse_binary_spec(json.dumps({
            "name": "mini", "sync": "0x55 0xAA", "endian": "big", "checksum": "crc32",
            "fields": [{"name": "t", "type": "f32"}, {"name": "s", "type": "u8", "enum": {"0": "OFF", "1": "ON"}}],
        }))
        self.assertEqual(s_json.frame_size, 2 + 4 + 1 + 4)
        for bad in ("", "name: 9bad\nfields:\n - name: a\n   type: u8", "name: x\nsync: ZZ\nfields:\n - name: a\n   type: u8", "name: x\nframing: bogus\nfields:\n - name: a\n   type: u8", "name: x\nfields:\n - name: a\n   type: u128", "name: x\nfields:\n - name: a\n   type: bytes\n - name: b\n   type: u8"):
            with self.assertRaises(SpecError, msg=bad):
                parse_binary_spec(bad)

    def test_smartcar_v1_full_pipeline(self):
        spec_text, raw, _ = build_smartcar_demo()
        spec = parse_binary_spec(spec_text)
        dec = decode_binary_stream(spec, raw)
        an = analyze_dataset(dec, spec=spec)
        self.assertEqual(dec["valid_frame_count"], 251)
        self.assertEqual(dec["corrupt_frame_count"], 2)
        self.assertEqual(dec["dropped_frame_count"], 5)
        self.assertEqual(dec["resync_bytes"], 51)
        self.assertAlmostEqual(an["fft_by_channel"]["gyro_z_dps10"]["dominant_hz"], 12.0, delta=0.6)
        self.assertGreater(an["control_metrics"]["overshoot_pct"], 5.0)
        types = {a["type"] for a in an["anomalies"]}
        self.assertTrue({"corrupt_frame", "packet_drop", "threshold_low", "spike"}.issubset(types))

    def test_drone_cobs_multiplexed_and_enums(self):
        spec_yaml, raw, _ = build_drone_cobs_mux_demo()
        spec = parse_binary_spec(spec_yaml)
        self.assertTrue(spec.is_multiplexed)
        dec = decode_binary_stream(spec, raw)
        an = analyze_dataset(dec, spec=spec)
        # 100 IMU + 50 Battery = 150 valid frames
        self.assertEqual(dec["valid_frame_count"], 150)
        self.assertEqual(dec["corrupt_frame_count"], 0)
        msgs = {f["message"] for f in dec["frames"]}
        self.assertEqual(msgs, {"IMU", "Battery"})
        imu_enum = next(f for f in dec["frames"] if f["message"] == "IMU" and f["index"] >= 75)["enums"]["mode"]
        self.assertEqual(imu_enum, "AUTO_WAYPOINT")
        self.assertTrue(any(a["type"] == "threshold_low" for a in an["anomalies"]))

    def test_slip_framing_decoder(self):
        spec = parse_binary_spec("""name: slip_node
framing: slip
endian: little
checksum: crc8_maxim
fields:
  - name: seq
    type: u8
  - name: val
    type: u16
""")
        raw = bytearray()
        for i in range(5):
            pay = struct.pack("<BH", i, 0xC0DB if i == 2 else 100 + i)
            raw.extend(slip_encode(pay + bytes([compute_checksum("crc8_maxim", pay)])))
        dec = decode_binary_stream(spec, bytes(raw))
        self.assertEqual(dec["valid_frame_count"], 5)
        self.assertEqual(dec["frames"][2]["raw_values"]["val"], 0xC0DB)

    def test_can_dbc_val_enum_and_29bit_extended(self):
        dbc_text, asc_text, _ = build_can_ev_demo()
        dbc = parse_dbc(dbc_text, name="ev_motor")
        dec = decode_can_asc(dbc, asc_text)
        self.assertEqual(dec["valid_frame_count"], 127)
        self.assertEqual(dec["corrupt_frame_count"], 1)
        self.assertEqual(dec["unknown_can_ids"], {"0x7DF": 1})
        self.assertEqual(dec["frames"][0]["enums"]["MotorStatus.DriveState"], "OFF")
        self.assertEqual(dec["frames"][25]["enums"]["MotorStatus.DriveState"], "DRIVE")

        ext_dbc = parse_dbc('BO_ 2566844926 J1939Test: 8 ECU\n SG_ Speed : 0|16@1+ (1,0) [0|5000] "rpm" VCU\n')
        self.assertTrue(next(iter(ext_dbc.messages.values())).is_extended)

    def test_variable_length_ascii_tail_and_csv_jsonl_export(self):
        spec = parse_binary_spec("""name: var_log
framing: sync
sync: "AA 55"
endian: little
length_type: u8
checksum: xor8
fields:
  - name: code
    type: u16
  - name: note
    type: ascii
""")
        note = b"OK_BOOT"
        pay = struct.pack("<H", 77) + note
        hdr = b"\xAA\x55" + bytes([len(pay)])
        raw = hdr + pay + bytes([compute_checksum("xor8", bytes([len(pay)]) + pay)])
        dec = decode_binary_stream(spec, raw)
        self.assertEqual(dec["valid_frame_count"], 1)
        self.assertEqual(dec["frames"][0]["values"]["note"], "OK_BOOT")

        sc_yaml, sc_raw, _ = build_smartcar_demo()
        sc_dec = decode_binary_stream(parse_binary_spec(sc_yaml), sc_raw)
        csv_txt = export_csv(sc_dec)
        self.assertTrue(csv_txt.startswith("time_s,"))
        self.assertEqual(len(csv_txt.strip().splitlines()), 252)
        jsonl_txt = export_jsonl(sc_dec)
        self.assertEqual(len(jsonl_txt.strip().splitlines()), 251)

    def test_ascii_kv_and_csv(self):
        log_text, _ = build_ascii_kv_demo()
        dec = decode_ascii_log(log_text)
        self.assertEqual(dec["valid_frame_count"], 126)
        self.assertEqual(dec["corrupt_frame_count"], 2)


class TestAutoSniffAndDiff(unittest.TestCase):
    def test_auto_sniff_mystery_sensor_and_decode(self):
        raw = build_mystery_sensor_bin()
        res = sniff_binary_stream(raw, max_candidates=3)
        self.assertTrue(res["ok"])
        top = res["candidates"][0]
        self.assertEqual(top["framing"], "sync")
        self.assertEqual(top["sync_hex"], "EB 90")
        self.assertEqual(top["frame_size"], 16)
        self.assertEqual(top["checksum"], "crc16_modbus")
        self.assertGreaterEqual(top["match_rate"], 0.95)
        # Draft YAML must directly decode all 80 valid frames!
        draft_spec = parse_binary_spec(top["yaml_draft"])
        dec = decode_binary_stream(draft_spec, raw)
        self.assertEqual(dec["valid_frame_count"], 80)
        self.assertEqual(dec["corrupt_frame_count"], 0)

    def test_auto_sniff_cobs_stream(self):
        buf = bytearray()
        for i in range(40):
            pay = struct.pack("<HHh", i, i * 10, int(100 * math.sin(i * 0.2)))
            cs = compute_checksum("crc16_ccitt", pay)
            buf.extend(cobs_wrap(pay + struct.pack("<H", cs)))
        res = sniff_binary_stream(bytes(buf))
        self.assertTrue(res["ok"])
        top = res["candidates"][0]
        self.assertEqual(top["framing"], "cobs")
        self.assertEqual(top["checksum"], "crc16_ccitt")
        self.assertGreaterEqual(top["match_rate"], 0.95)

    def test_ab_diff_pass_and_fail_gates(self):
        spec_yaml, raw_v1, _ = build_smartcar_demo()
        _, raw_v2, _ = build_smartcar_v2_demo()
        spec = parse_binary_spec(spec_yaml)
        d1 = decode_binary_stream(spec, raw_v1)
        a1 = analyze_dataset(d1, spec=spec)
        d2 = decode_binary_stream(spec, raw_v2)
        a2 = analyze_dataset(d2, spec=spec)

        pass_diff = compare_runs(d1, a1, d2, a2)
        self.assertTrue(pass_diff["passed"], pass_diff["gates"])
        html_doc = render_diff_html_report(pass_diff, synthetic_demo=True)
        self.assertNotIn("https://", html_doc)
        self.assertIn("CI GATE: PASS", html_doc)

        # Reverse comparison (v2 -> v1 regression) must FAIL gates!
        fail_diff = compare_runs(d2, a2, d1, a1)
        self.assertFalse(fail_diff["passed"])


class TestSixTargetCodegen(unittest.TestCase):
    def test_c99_single_mux_and_dbc_compile_clean(self):
        cc = shutil.which("clang") or shutil.which("gcc")
        if not cc:
            self.skipTest("C compiler (clang/gcc) missing")
        sc_spec = parse_binary_spec(SMARTCAR_SPEC_YAML)
        dr_spec = parse_binary_spec(DRONE_COBS_MUX_YAML)
        ev_dbc = parse_dbc(CAN_EV_DBC, name="ev_motor")
        exe = "t.exe" if sys.platform == "win32" else "t"

        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            (t / "smartcar.h").write_text(generate_c99_header(sc_spec), encoding="utf-8")
            (t / "drone.h").write_text(generate_c99_header(dr_spec), encoding="utf-8")
            (t / "ev_can.h").write_text(generate_dbc_c99_header(ev_dbc), encoding="utf-8")
            (t / "test_all.c").write_text(
                r"""#include <assert.h>
#include <stdio.h>
#include "smartcar.h"
#include "drone.h"
#include "ev_can.h"
int main(void) {
    smartcar_pid_frame_t sc = {42u, 1000u, 1800, -321, 120, -45, 11500u, FS_SMARTCAR_PID_FLAGS_MOTOR_ENABLED};
    uint8_t b[64];
    assert(fs_smartcar_pid_pack(&sc, b, sizeof(b)) == (int)FS_SMARTCAR_PID_FRAME_SIZE);
    smartcar_pid_frame_t scrx;
    assert(fs_smartcar_pid_unpack(b, sizeof(b), &scrx) == FS_SMARTCAR_PID_OK);
    assert(scrx.speed_mm_s == -321);

    /* COBS + Mux roundtrip */
    drone_cobs_mux_imu_t imu = {5000u, 123, -456, FS_DRONE_COBS_MUX_IMU_MODE_AUTO_WAYPOINT};
    uint8_t raw_m[64], cobs_m[64], un_m[64];
    int n = fs_drone_cobs_mux_imu_pack(&imu, raw_m, sizeof(raw_m));
    assert(n == (int)FS_DRONE_COBS_MUX_IMU_FRAME_SIZE);
    size_t clen = fs_drone_cobs_mux_cobs_encode(raw_m, (size_t)n, cobs_m, sizeof(cobs_m));
    assert(clen > 0u);
    size_t ulen = fs_drone_cobs_mux_cobs_decode(cobs_m, clen, un_m, sizeof(un_m));
    assert(ulen == (size_t)n);
    drone_cobs_mux_imu_t imurx;
    assert(fs_drone_cobs_mux_imu_unpack(un_m, ulen, &imurx) == FS_DRONE_COBS_MUX_OK);
    assert(imurx.mode == 2 && imurx.pitch_cdeg == -456);

    /* CAN DBC Intel + Motorola roundtrip */
    fs_motorstatus_t m = {2500.0, 88.5, 396.4, -120.2, 2.0};
    uint8_t cb[8];
    assert(fs_motorstatus_pack(&m, cb, 8u) == 8);
    fs_motorstatus_t mrx;
    assert(fs_motorstatus_unpack(cb, 8u, &mrx) == 0);
    assert(mrx.motorrpm == 2500.0 && mrx.busvoltage > 396.0 && mrx.busvoltage < 397.0 && mrx.phasecurrent < -120.0);
    return 0;
}
""",
                encoding="utf-8",
            )
            r = subprocess.run([cc, "-std=c99", "-Wall", "-Wextra", "-Werror", "test_all.c", "-o", exe], cwd=t, text=True, capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(subprocess.run([str(t / exe)], cwd=t).returncode, 0)

    def test_cpp17_single_and_mux_compile_clean(self):
        cxx = shutil.which("clang++") or shutil.which("g++")
        if not cxx:
            self.skipTest("C++ compiler (clang++/g++) missing")
        sc_spec = parse_binary_spec(SMARTCAR_SPEC_YAML)
        dr_spec = parse_binary_spec(DRONE_COBS_MUX_YAML)
        exe = "tc.exe" if sys.platform == "win32" else "tc"
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            (t / "smartcar.hpp").write_text(generate_cpp17_header(sc_spec), encoding="utf-8")
            (t / "drone.hpp").write_text(generate_cpp17_header(dr_spec), encoding="utf-8")
            (t / "test_cpp.cpp").write_text(
                r"""#include <cassert>
#include "smartcar.hpp"
#include "drone.hpp"
int main() {
    using namespace framespec::smartcar_pid;
    Frame tx{7u, 100u, 1800, 1750, 10, -20, 11800u, 3u};
    std::uint8_t buf[Frame::kFrameSize]{};
    assert(tx.pack(buf, sizeof(buf)) == Status::Ok);
    Frame rx{};
    assert(Frame::unpack(buf, sizeof(buf), rx) == Status::Ok);
    assert(rx.speed_mm_s == 1750);

    framespec::drone_cobs_mux::IMU imu{1234u, 55, -66, 2u};
    std::uint8_t mbuf[framespec::drone_cobs_mux::IMU::kFrameSize]{};
    assert(imu.pack(mbuf, sizeof(mbuf)) == framespec::drone_cobs_mux::Status::Ok);
    framespec::drone_cobs_mux::IMU imurx{};
    assert(framespec::drone_cobs_mux::IMU::unpack(mbuf, sizeof(mbuf), imurx) == framespec::drone_cobs_mux::Status::Ok);
    assert(imurx.roll_cdeg == 55);
    return 0;
}
""",
                encoding="utf-8",
            )
            extra_cxx = ["-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH"] if (sys.platform == "win32" and "clang++" in cxx.lower()) else []
            r = subprocess.run([cxx, "-std=c++17", "-Wall", "-Wextra", "-Werror", *extra_cxx, "test_cpp.cpp", "-o", exe], cwd=t, text=True, capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(subprocess.run([str(t / exe)], cwd=t).returncode, 0)

    def test_rust_lua_python_and_icd_outputs(self):
        spec = parse_binary_spec(SMARTCAR_SPEC_YAML)
        rs = generate_rust_module(spec)
        self.assertIn("#![no_std]", rs)
        self.assertIn("pub fn pack", rs)
        lua = generate_wireshark_lua(spec)
        self.assertIn("Proto(", lua)
        self.assertIn("proto_smartcar_pid.dissector", lua)
        icd_h = generate_icd_html(spec)
        self.assertNotIn("https://", icd_h)
        self.assertIn("Interface Control Document", icd_h)
        icd_m = generate_icd_markdown(spec)
        self.assertIn("0x29B1", icd_m)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sc.py"
            p.write_text(generate_python_codec(spec), encoding="utf-8")
            loader = importlib.util.spec_from_file_location("sc", p)
            mod = importlib.util.module_from_spec(loader)
            loader.loader.exec_module(mod)
            sample = {"seq": 1, "ts_ms": 20, "target_mm_s": 500, "speed_mm_s": 490, "steer_cdeg": 0, "gyro_z_dps10": 10, "vbat_mv": 11500, "flags": 1}
            f = mod.pack_raw(sample)
            self.assertEqual(mod.unpack_raw(f), sample)


class TestPerformanceLicenseStreamAndPyz(unittest.TestCase):
    def test_50k_frame_benchmark(self):
        spec = parse_binary_spec(SMARTCAR_SPEC_YAML)
        payload = struct.pack("<HIhhhhHB", 1, 1000, 1800, 1790, 50, 10, 11800, 3)
        cs = compute_checksum("crc16_ccitt", payload)
        one_frame = b"\xAA\x55" + payload + struct.pack("<H", cs)
        raw = one_frame * 50000
        t0 = time.perf_counter()
        dec = decode_binary_stream(spec, raw, max_frame_details=200)
        t1 = time.perf_counter()
        an = analyze_dataset(dec, spec=spec)
        t2 = time.perf_counter()
        self.assertEqual(dec["valid_frame_count"], 50000)
        self.assertEqual(an["summary"]["valid_frames"], 50000)
        decode_s = t1 - t0
        total_s = t2 - t0
        print(f"\n[BENCH 50k] decode={decode_s:.3f}s ({50000/decode_s:,.0f} fps, {len(raw)/1e6/decode_s:.2f} MB/s) total={total_s:.3f}s")
        self.assertLess(total_s, 3.5)

    def test_offline_license_issue_verify_tamper(self):
        from framespec.licensing import generate_keypair_hex
        seed_hex, pub_hex = generate_keypair_hex()
        _, other_pub_hex = generate_keypair_hex()
        tok = issue_license("eng@example.com", tier="pro", seats=1, seed_hex=seed_hex)
        res = verify_license(tok, public_key_hex=pub_hex)
        self.assertTrue(res["valid"])
        self.assertEqual(res["tier"], "pro")
        bad = tok[:-2] + ("AA" if tok[-2:] != "AA" else "BB")
        self.assertFalse(verify_license(bad, public_key_hex=pub_hex)["valid"])
        self.assertFalse(verify_license(tok, public_key_hex=other_pub_hex)["valid"])

    def test_http_v1_endpoints_and_sse_stream(self):
        srv = create_server("127.0.0.1", 0)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{port}"
        try:
            with urllib.request.urlopen(f"{base}/api/health", timeout=5) as r:
                self.assertEqual(json.loads(r.read())["version"], "2.0.0")
            with urllib.request.urlopen(f"{base}/api/demos", timeout=5) as r:
                self.assertEqual(len(json.loads(r.read())["demos"]), 7)

            # Sniff endpoint
            req = urllib.request.Request(f"{base}/api/sniff", data=json.dumps({"demo_mystery": True}).encode(), headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as r:
                sn = json.loads(r.read())
                self.assertTrue(sn["ok"])
                self.assertEqual(sn["candidates"][0]["sync_hex"], "EB 90")

            # Diff endpoint
            req_d = urllib.request.Request(f"{base}/api/diff", data=json.dumps({"demo_pair": "smartcar_v1_vs_v2"}).encode(), headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req_d, timeout=5) as r:
                self.assertTrue(json.loads(r.read())["passed"])

            # Export CSV & ICD
            req_csv = urllib.request.Request(f"{base}/api/export-csv", data=json.dumps({"demo_id": "smartcar_pid"}).encode(), headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req_csv, timeout=5) as r:
                self.assertIn("time_s,", r.read().decode("utf-8"))

            req_icd = urllib.request.Request(f"{base}/api/export-icd", data=json.dumps({"spec_text": SMARTCAR_SPEC_YAML, "demo_id": "smartcar_pid"}).encode(), headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req_icd, timeout=5) as r:
                self.assertIn("Interface Control Document", r.read().decode("utf-8"))

            # Start simulator and receive at least 1 real SSE frame
            req_s = urllib.request.Request(f"{base}/api/stream/start", data=json.dumps({"mode": "sim", "rate_hz": 25}).encode(), headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req_s, timeout=5) as r:
                self.assertTrue(json.loads(r.read())["running"])
            seen_frame = False
            with urllib.request.urlopen(f"{base}/api/stream", timeout=5) as r:
                for _ in range(10):
                    line = r.readline().decode("utf-8", errors="replace").strip()
                    if line.startswith("data: "):
                        obj = json.loads(line[6:])
                        if obj.get("kind") == "frame":
                            seen_frame = True
                            break
            self.assertTrue(seen_frame)
            # Explicitly test empty POST body (Content-Length: 0) on /api/stream/stop
            stop_req = urllib.request.Request(f"{base}/api/stream/stop", data=b"", headers={"Content-Length": "0"}, method="POST")
            with urllib.request.urlopen(stop_req, timeout=5) as sr:
                self.assertEqual(sr.status, 200)
                self.assertFalse(json.loads(sr.read())["running"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_portable_pyz_standalone_execution(self):
        pyz = ROOT / "output" / "dist" / "framespec.pyz"
        if not pyz.is_file():
            self.skipTest("Run src/build_portable.py first")
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            r = subprocess.run([sys.executable, str(pyz), "demo", "--out", str(t / "d")], cwd=t, text=True, encoding="utf-8", errors="replace", capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            rs = subprocess.run([sys.executable, str(pyz), "sniff", "--data", str(t / "d" / "mystery_sensor.bin")], cwd=t, text=True, encoding="utf-8", errors="replace", capture_output=True)
            self.assertEqual(rs.returncode, 0, rs.stderr)
            self.assertIn("EB 90", rs.stdout)
            rd = subprocess.run([sys.executable, str(pyz), "diff", "--demo-eval", "--mode", "binary", "--spec", str(t / "d" / "smartcar_pid.yaml"), "--baseline", str(t / "d" / "smartcar_pid.bin"), "--candidate", str(t / "d" / "smartcar_pid_v2.bin")], cwd=t, text=True, encoding="utf-8", errors="replace", capture_output=True)
            self.assertEqual(rd.returncode, 0, rd.stdout + rd.stderr)
            rf = subprocess.run([sys.executable, str(pyz), "diff", "--demo-eval", "--mode", "binary", "--spec", str(t / "d" / "smartcar_pid.yaml"), "--baseline", str(t / "d" / "smartcar_pid_v2.bin"), "--candidate", str(t / "d" / "smartcar_pid.bin")], cwd=t, text=True, encoding="utf-8", errors="replace", capture_output=True)
            self.assertEqual(rf.returncode, 1, rf.stdout)

    def test_fft_and_control_helpers(self):
        vals = [2.0 * math.sin(2.0 * math.pi * 12.0 * i / 100.0) for i in range(256)]
        f = compute_fft(vals, 100.0)
        self.assertAlmostEqual(f["dominant_hz"], 12.0, delta=0.3)
        cm = analyze_control_pair([i * 0.01 for i in range(100)], [0 if i < 10 else 1 for i in range(100)], [0 if i < 10 else 1 - math.exp(-(i - 10) * 0.2) for i in range(100)])
        self.assertTrue(cm["ok"])


if __name__ == "__main__":
    unittest.main()
