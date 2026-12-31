"""Comprehensive v2.0.0 tests: real hardware captures, Ed25519 RFC 8032, PTY serial, Packet Builder, PCAP & ZIP."""

import base64
import io
import json
import os
from pathlib import Path
try:
    import pty
except ImportError:  # Windows
    pty = None  # type: ignore[assignment]
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib import request as urlreq
import zipfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from framespec import ed25519_pure
from framespec.builder import build_packet
from framespec.checksum import CHECKSUM_TEST_VECTORS, compute_checksum
from framespec.codegen import generate_c99_header, generate_cpp17_header
from framespec.decoder import _parse_can_line, decode_binary_stream, decode_can_asc, export_pcap
from framespec.licensing import generate_keypair_hex, issue_license, verify_license
from framespec.server import create_server
from framespec.sniffer import sniff_binary_stream
from framespec.spec import parse_binary_spec, parse_dbc
from framespec.streamer import LiveStreamManager
from framespec.templates import (
    COBS_SENSOR_MUX_YAML,
    SMARTCAR_TEMPLATE_YAML,
    UBX_NAV_SPEC_YAML,
    load_real_ev_can_demo,
    load_real_ubx_mixed_demo,
    load_real_ubx_nav_raw,
)


class TestV2ChecksumsAndEd25519(unittest.TestCase):
    def test_all_12_checksum_vectors_including_fletcher8_and_mcrf4xx(self) -> None:
        self.assertIn("fletcher8", CHECKSUM_TEST_VECTORS)
        self.assertIn("crc16_mcrf4xx", CHECKSUM_TEST_VECTORS)
        for name, vec in CHECKSUM_TEST_VECTORS.items():
            got = compute_checksum(name, vec["input"].encode("ascii"))
            exp = int(vec["expected"], 16)
            self.assertEqual(got, exp, f"Checksum {name}: got 0x{got:X} != exp 0x{exp:X}")

    def test_rfc8032_ed25519_official_vectors(self) -> None:
        vectors = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ]
        for sk_h, pk_h, msg_h, sig_h in vectors:
            sk, pk, msg, sig = map(bytes.fromhex, (sk_h, pk_h, msg_h, sig_h))
            self.assertEqual(ed25519_pure.public_key_from_seed(sk), pk)
            self.assertEqual(ed25519_pure.sign(sk, msg), sig)
            self.assertTrue(ed25519_pure.verify(pk, msg, sig))
            self.assertFalse(ed25519_pure.verify(pk, msg + b"\x01", sig))
            bad = bytearray(sig)
            bad[5] ^= 0x40
            self.assertFalse(ed25519_pure.verify(pk, msg, bytes(bad)))

    def test_fs2_license_lifecycle_and_legacy_rejection(self) -> None:
        seed_h, pub_h = generate_keypair_hex()
        tok = issue_license("pro@example.org", tier="pro", seats=2, seed_hex=seed_h, order_id="ORD-9")
        self.assertTrue(tok.startswith("FS2."))
        ok = verify_license(tok, public_key_hex=pub_h)
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["alg"], "Ed25519")
        self.assertEqual(ok["seats"], 2)
        self.assertFalse(verify_license(tok)["valid"])  # wrong pubkey
        self.assertFalse(verify_license("FS1.a.b")["valid"])


class TestV2RealHardwareAndFormats(unittest.TestCase):
    def test_zero_hint_sniff_real_ubx_nav(self) -> None:
        raw = load_real_ubx_nav_raw()
        res = sniff_binary_stream(raw)
        self.assertTrue(res["ok"])
        top = res["candidates"][0]
        self.assertEqual(top["sync_hex"], "B5 62")
        self.assertEqual(top["checksum"], "fletcher8")
        self.assertEqual(top["length_type"], "u16")
        self.assertEqual(top["match_rate"], 1.0)
        self.assertGreaterEqual(top["confidence"], 0.99)

    def test_real_ubx_mixed_and_real_ev_can_demos(self) -> None:
        spec_txt, raw, meta = load_real_ubx_mixed_demo()
        self.assertFalse(meta["synthetic_demo"])
        dec = decode_binary_stream(parse_binary_spec(spec_txt), raw)
        self.assertGreater(dec["valid_frame_count"], 20)
        self.assertEqual(dec["corrupt_frame_count"], 0)

        dbc_txt, log_txt, cmeta = load_real_ev_can_demo()
        self.assertFalse(cmeta["synthetic_demo"])
        cdec = decode_can_asc(parse_dbc(dbc_txt, name="thinkcity"), log_txt)
        self.assertGreaterEqual(cdec["valid_frame_count"], 20)

    def test_can_fd_gvret_and_pcan_line_parsers(self) -> None:
        # CAN-FD candump
        p_fd = _parse_can_line("(1.250000) can0 123##00102030405060708090A0B0C")
        self.assertIsNotNone(p_fd)
        self.assertEqual(p_fd[1], 0x123)
        self.assertEqual(p_fd[2], 12)
        # GVRET csv (microseconds -> seconds)
        p_gv = _parse_can_line("166064000,0000021A,false,0,8,FE,36,12,FE,69,05,07,AD,")
        self.assertIsNotNone(p_gv)
        self.assertAlmostEqual(p_gv[0], 166.064, places=6)
        self.assertEqual(p_gv[1], 0x21A)
        # PCAN v1.1 & v2.1
        p_v1 = _parse_can_line("1)     12.500 Rx     0123  4  DE AD BE EF")
        self.assertIsNotNone(p_v1)
        self.assertAlmostEqual(p_v1[0], 0.0125, places=6)
        p_v2 = _parse_can_line("1      25.000 DT     0200 Rx 3  01 02 03")
        self.assertIsNotNone(p_v2)
        self.assertEqual(p_v2[3], b"\x01\x02\x03")


class TestV2PtySerialBuilderPcapAndCodegen(unittest.TestCase):
    @unittest.skipIf(pty is None, "POSIX PTY unavailable on Windows")
    def test_native_posix_pty_serial_stream_and_capture(self) -> None:
        master_fd, slave_fd = pty.openpty()
        slave_path = os.ttyname(slave_fd)
        mgr = LiveStreamManager()
        try:
            st = mgr.start_serial(slave_path, 115200, SMARTCAR_TEMPLATE_YAML)
            self.assertEqual(st["mode"], "serial")
            spec = parse_binary_spec(SMARTCAR_TEMPLATE_YAML)
            for seq in range(5):
                pkt = build_packet(spec, {"seq": seq, "ts_ms": seq * 10, "target_mm_s": 1.0, "speed_mm_s": 0.9, "steer_cdeg": 0, "gyro_z_dps10": 1.5, "vbat_mv": 11.8, "flags": 3})
                os.write(master_fd, bytes.fromhex(pkt["wire_hex"].replace(" ", "")))
                time.sleep(0.02)
            time.sleep(0.25)
            st2 = mgr.status()
            self.assertEqual(st2["valid_frames"], 5)
            self.assertEqual(st2["corrupt_frames"], 0)
            self.assertGreater(len(mgr.get_capture_bytes()), 80)
        finally:
            mgr.stop()
            os.close(master_fd)
            os.close(slave_fd)

    def test_packet_builder_sync_cobs_and_pcap(self) -> None:
        sp = parse_binary_spec(SMARTCAR_TEMPLATE_YAML)
        built = build_packet(sp, {"seq": 7, "ts_ms": 120, "target_mm_s": 1.2, "speed_mm_s": 1.1, "steer_cdeg": -2.5, "gyro_z_dps10": 4.0, "vbat_mv": 11.7, "flags": 1})
        raw = bytes.fromhex(built["wire_hex"].replace(" ", ""))
        dec = decode_binary_stream(sp, raw)
        self.assertEqual(dec["valid_frame_count"], 1)
        self.assertAlmostEqual(dec["frames"][0]["values"]["target_mm_s"], 1.2, places=3)

        sp_cobs = parse_binary_spec(COBS_SENSOR_MUX_YAML)
        b_cobs = build_packet(sp_cobs, {"seq": 1, "mode": "AUTO", "rssi_dbm": -62}, msg_id=2)
        cdec = decode_binary_stream(sp_cobs, bytes.fromhex(b_cobs["wire_hex"].replace(" ", "")))
        self.assertEqual(cdec["valid_frame_count"], 1)
        self.assertEqual(cdec["frames"][0]["enums"]["mode"], "AUTO")

        pcap = export_pcap([(0.0, raw), (0.01, raw)], udp_port=5555)
        magic, vmaj, vmin = struct.unpack_from("<IHH", pcap, 0)
        self.assertEqual((magic, vmaj, vmin), (0xA1B2C3D4, 2, 4))
        self.assertEqual(len(pcap), 24 + 2 * (16 + 42 + len(raw)))

    def test_c99_and_cpp17_compile_fletcher8_and_mcrf4xx(self) -> None:
        cc = shutil.which("clang") or shutil.which("gcc")
        cxx = shutil.which("clang++") or shutil.which("g++")
        if not cc or not cxx:
            self.skipTest("C/C++ compiler missing")
        c_exe = "tc.exe" if sys.platform == "win32" else "tc"
        cpp_exe = "tcpp.exe" if sys.platform == "win32" else "tcpp"
        extra_cxx = ["-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH"] if (sys.platform == "win32" and "clang++" in cxx.lower()) else []
        for cs in ("fletcher8", "crc16_mcrf4xx"):
            yaml = f"""name: chk_{cs}
version: "1.0"
framing: sync
sync: "B5 62"
endian: little
checksum: {cs}
checksum_scope: after_sync
fields:
  - name: seq
    type: u16
  - name: val
    type: i32
"""
            sp = parse_binary_spec(yaml)
            with tempfile.TemporaryDirectory() as td:
                tp = Path(td)
                (tp / "proto.h").write_text(generate_c99_header(sp), encoding="utf-8")
                (tp / "proto.hpp").write_text(generate_cpp17_header(sp), encoding="utf-8")
                (tp / "t.c").write_text(
                    '#include "proto.h"\nint main(void){uint8_t b[64];chk_'
                    + cs
                    + "_frame_t m={1,-42};chk_"
                    + cs
                    + "_frame_t o;int n=fs_chk_"
                    + cs
                    + "_pack(&m,b,sizeof(b));return n<=0||fs_chk_"
                    + cs
                    + "_unpack(b,(size_t)n,&o)!=0||o.val!=-42;}\n",
                    encoding="utf-8",
                )
                (tp / "t.cpp").write_text(
                    '#include "proto.hpp"\nint main(){uint8_t b[64];framespec::chk_'
                    + cs
                    + "::Frame m{7,-99},o;return m.pack(b,sizeof(b))!=framespec::chk_"
                    + cs
                    + "::Status::Ok||framespec::chk_"
                    + cs
                    + "::Frame::unpack(b,sizeof(b),o)!=framespec::chk_"
                    + cs
                    + "::Status::Ok||o.val!=-99;}\n",
                    encoding="utf-8",
                )
                subprocess.run([cc, "-std=c99", "-Wall", "-Wextra", "-Werror", str(tp / "t.c"), "-o", str(tp / c_exe)], check=True)
                subprocess.run([str(tp / c_exe)], check=True)
                subprocess.run([cxx, "-std=c++17", "-Wall", "-Wextra", "-Werror", *extra_cxx, str(tp / "t.cpp"), "-o", str(tp / cpp_exe)], check=True)
                subprocess.run([str(tp / cpp_exe)], check=True)

    def test_http_v2_endpoints(self) -> None:
        srv = create_server(port=0)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            base = f"http://127.0.0.1:{port}"
            def get_json(path: str):
                with urlreq.urlopen(base + path, timeout=5) as r:
                    return r.status, json.loads(r.read().decode())
            def post_raw(path: str, obj: dict):
                req = urlreq.Request(base + path, data=json.dumps(obj).encode(), headers={"Content-Type": "application/json"}, method="POST")
                with urlreq.urlopen(req, timeout=8) as r:
                    return r.status, r.read()

            sc, health = get_json("/api/health")
            self.assertEqual(sc, 200)
            self.assertEqual(health["version"], "2.0.0")
            _, tpls = get_json("/api/templates")
            self.assertGreaterEqual(len(tpls["templates"]), 5)
            sc, _ = get_json("/api/serial/ports")
            self.assertEqual(sc, 200)

            sc, body = post_raw("/api/sniff", {"demo_real_ubx": True})
            sn = json.loads(body.decode())
            self.assertEqual(sn["candidates"][0]["checksum"], "fletcher8")

            sc, body = post_raw("/api/build-packet", {"spec_text": SMARTCAR_TEMPLATE_YAML, "values": {"seq": 3, "vbat_mv": 12.1}})
            self.assertIn("wire_hex", json.loads(body.decode()))

            sc, pcap = post_raw("/api/export-pcap", {"demo_id": "real_ubx_nav"})
            self.assertEqual(struct.unpack_from("<I", pcap, 0)[0], 0xA1B2C3D4)

            sc, zdata = post_raw("/api/export-bundle", {"spec_text": UBX_NAV_SPEC_YAML, "demo_id": "real_ubx_nav"})
            with zipfile.ZipFile(io.BytesIO(zdata)) as zf:
                names = zf.namelist()
                self.assertEqual(len(names), 8)
                self.assertTrue(any(n.endswith("_proto.h") for n in names))
                self.assertTrue(any(n.endswith("_dissector.lua") for n in names))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
