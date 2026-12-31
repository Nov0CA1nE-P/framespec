"""Audit regression tests covering REVIEW_2026-12-31.md P0-1, P0-2, P1-2, P1-4, and P2-3."""

import datetime
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
from urllib import error as urlerr
from urllib import request as urlreq
import zipfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from demo_test_keys import TEST_DEMO_PUBLIC_KEY_HEX, TEST_DEMO_SEED_HEX  # noqa: E402
from framespec.codegen import generate_rust_module, generate_wireshark_lua  # noqa: E402
from framespec.decoder import decode_ascii_log, decode_binary_stream, decode_can_asc  # noqa: E402
from framespec.licensing import (  # noqa: E402
    IS_DEMO_PUBLIC_KEY,
    PRODUCT_PUBLIC_KEY_HEX,
    LicensingError,
    generate_keypair_hex,
    issue_license,
    require_tier,
    verify_license,
)
from framespec.server import create_server  # noqa: E402
from framespec.sniffer import sniff_binary_stream  # noqa: E402
from framespec.spec import SpecError, decode_dbc_bytes, parse_binary_spec, parse_dbc  # noqa: E402
from framespec.streamer import _Win32SerialPort, list_serial_ports  # noqa: E402
from framespec.templates import COBS_SENSOR_MUX_YAML, SMARTCAR_TEMPLATE_YAML, UBX_NAV_SPEC_YAML  # noqa: E402


class TestAuditP0LicensingAndLocks(unittest.TestCase):
    def setUp(self):
        self._old_lic = os.environ.pop("FRAMESPEC_LICENSE", None)
        self._old_pk = os.environ.pop("FRAMESPEC_PUBLIC_KEY", None)
        self._old_home = os.environ.get("HOME")
        self._old_userprofile = os.environ.get("USERPROFILE")

    def tearDown(self):
        for k, v in (
            ("FRAMESPEC_LICENSE", self._old_lic),
            ("FRAMESPEC_PUBLIC_KEY", self._old_pk),
            ("HOME", self._old_home),
            ("USERPROFILE", self._old_userprofile),
        ):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_no_embedded_seed_in_src_or_dist(self):
        src_text = (ROOT / "src" / "framespec" / "licensing.py").read_text(encoding="utf-8")
        self.assertNotIn("_DEMO_SEED_HEX", src_text)
        self.assertNotIn("000102030405", src_text)
        self.assertNotIn("9f86d081884c", src_text)
        self.assertNotIn('os.environ.get("FRAMESPEC_PUBLIC_KEY")', src_text)
        self.assertEqual(len(bytes.fromhex(PRODUCT_PUBLIC_KEY_HEX)), 32)
        self.assertFalse(IS_DEMO_PUBLIC_KEY)
        self.assertNotEqual(PRODUCT_PUBLIC_KEY_HEX, TEST_DEMO_PUBLIC_KEY_HEX)
        # Test fixture key must NOT validate against production public key!
        fixture_tok = issue_license("demo@example.org", tier="pro", seed_hex=TEST_DEMO_SEED_HEX)
        self.assertFalse(verify_license(fixture_tok)["valid"])
        with self.assertRaises(ValueError):
            issue_license("nobody@example.org", tier="pro")

    def test_attacker_env_public_key_override_rejected(self):
        atk_seed, atk_pub = generate_keypair_hex()
        forged_tok = issue_license("attacker@evil.example", tier="team", seats=99, seed_hex=atk_seed)
        os.environ["FRAMESPEC_PUBLIC_KEY"] = atk_pub
        os.environ["FRAMESPEC_LICENSE"] = forged_tok
        res = verify_license(forged_tok)
        self.assertFalse(res["valid"])
        with self.assertRaises(LicensingError):
            require_tier("pro", feature="ci-diff")

    def test_expired_tampered_low_tier_and_valid_pro(self):
        # Patch product pubkey to fixture pubkey so tests never touch production private seed
        with mock.patch("framespec.licensing.PRODUCT_PUBLIC_KEY_HEX", TEST_DEMO_PUBLIC_KEY_HEX):
            # Expired
            yesterday = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
            exp_tok = issue_license("old@example.org", tier="pro", expires_at=yesterday, seed_hex=TEST_DEMO_SEED_HEX)
            self.assertFalse(verify_license(exp_tok)["valid"])
            os.environ["FRAMESPEC_LICENSE"] = exp_tok
            with self.assertRaises(LicensingError):
                require_tier("pro", feature="export-pcap")

            # Tampered
            valid_tok = issue_license("ok@example.org", tier="pro", seed_hex=TEST_DEMO_SEED_HEX)
            bad_tok = valid_tok[:-3] + ("AAA" if valid_tok[-3:] != "AAA" else "BBB")
            os.environ["FRAMESPEC_LICENSE"] = bad_tok
            with self.assertRaises(LicensingError):
                require_tier("pro", feature="export-bundle")

            # Insufficient tier (community key trying to access pro)
            comm_tok = issue_license("free@example.org", tier="community", seed_hex=TEST_DEMO_SEED_HEX)
            os.environ["FRAMESPEC_LICENSE"] = comm_tok
            with self.assertRaises(LicensingError):
                require_tier("pro", feature="live-udp")

            # Valid Pro unlocks Pro, Demo bypasses even with no license
            os.environ.pop("FRAMESPEC_LICENSE", None)
            self.assertTrue(require_tier("pro", feature="ci-diff", is_demo=True)["valid"])
            os.environ["FRAMESPEC_LICENSE"] = valid_tok
            self.assertEqual(require_tier("pro", feature="ci-diff")["tier"], "pro")

    def test_cli_locked_returns_4_and_sniff_no_match_returns_3(self):
        env = dict(os.environ)
        env.pop("FRAMESPEC_LICENSE", None)
        spec_p = ROOT / "output" / "demo_bundle" / "smartcar_pid.yaml"
        data_p = ROOT / "output" / "demo_bundle" / "smartcar_pid.bin"
        data2_p = ROOT / "output" / "demo_bundle" / "smartcar_pid_v2.bin"

        with tempfile.TemporaryDirectory() as td:
            env["HOME"] = td
            env["USERPROFILE"] = td
            # Locked codegen target (rust) -> rc 4
            r = subprocess.run([sys.executable, "-m", "framespec", "codegen", "--spec", str(spec_p), "--lang", "rust"], env={**env, "PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(r.returncode, 4, r.stderr)
            self.assertIn("PRO", r.stderr.upper())

            # Free target (c99) -> rc 0
            r_free = subprocess.run([sys.executable, "-m", "framespec", "codegen", "--spec", str(spec_p), "--lang", "c99"], env={**env, "PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(r_free.returncode, 0, r_free.stderr)

            # Locked diff -> rc 4; fixture-signed key MUST be rejected against production key (rc 4)
            r_diff = subprocess.run([sys.executable, "-m", "framespec", "diff", "--spec", str(spec_p), "--baseline", str(data_p), "--candidate", str(data2_p)], env={**env, "PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(r_diff.returncode, 4, r_diff.stderr)

            fixture_tok = issue_license("ci@example.org", tier="pro", seed_hex=TEST_DEMO_SEED_HEX)
            r_diff_rej = subprocess.run([sys.executable, "-m", "framespec", "diff", "--spec", str(spec_p), "--baseline", str(data_p), "--candidate", str(data2_p)], env={**env, "PYTHONPATH": str(ROOT / "src"), "FRAMESPEC_LICENSE": fixture_tok}, capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(r_diff_rej.returncode, 4, r_diff_rej.stderr)

            # Unlocked diff when matching public key is patched in-process (tests never touch .secrets/)
            code_unlock = (
                "import sys; sys.path.insert(0, 'src'); "
                "import framespec.licensing as lic; "
                f"lic.PRODUCT_PUBLIC_KEY_HEX = {TEST_DEMO_PUBLIC_KEY_HEX!r}; "
                "from framespec.__main__ import main; "
                f"raise SystemExit(main(['diff','--spec',{str(spec_p)!r},'--baseline',{str(data_p)!r},'--candidate',{str(data2_p)!r}]))"
            )
            r_diff_ok = subprocess.run([sys.executable, "-c", code_unlock], cwd=ROOT, env={**env, "FRAMESPEC_LICENSE": fixture_tok}, capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(r_diff_ok.returncode, 0, r_diff_ok.stderr)

            # True random bytes sniff -> rc 3
            rnd = Path(td) / "rnd.bin"
            rng = random.Random(42)
            rnd.write_bytes(bytes(rng.getrandbits(8) for _ in range(512)))
            r_sn = subprocess.run([sys.executable, "-m", "framespec", "sniff", "--data", str(rnd)], env={**env, "PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(r_sn.returncode, 3, r_sn.stderr)

            # Stuck constant-byte UART stream sniff -> rc 3
            stuck = Path(td) / "stuck.bin"
            stuck.write_bytes(b"\x22" * 512)
            r_st = subprocess.run([sys.executable, "-m", "framespec", "sniff", "--data", str(stuck)], env={**env, "PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(r_st.returncode, 3, r_st.stderr)


class TestAuditP1SecurityAndFuzz(unittest.TestCase):
    def test_http_security_host_csrf_413_traversal_and_402(self):
        old_lic = os.environ.pop("FRAMESPEC_LICENSE", None)
        old_home = os.environ.get("HOME")
        old_up = os.environ.get("USERPROFILE")
        with tempfile.TemporaryDirectory() as td:
            os.environ["HOME"] = td
            os.environ["USERPROFILE"] = td
            srv = create_server("127.0.0.1", 0)
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{port}"
            try:
                def call(path, method="GET", body=None, headers=None):
                    h = dict(headers or {})
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    if data is not None and "Content-Type" not in h:
                        h["Content-Type"] = "application/json"
                    req = urlreq.Request(base + path, data=data, headers=h, method=method)
                    try:
                        with urlreq.urlopen(req, timeout=5) as r:
                            return r.status, r.read()
                    except urlerr.HTTPError as e:
                        return e.code, e.read()

                # 1. Forged Host -> 403
                sc, _ = call("/api/health", headers={"Host": "evil.attacker.com"})
                self.assertEqual(sc, 403)

                # 2. Cross-origin Origin POST -> 403
                sc, _ = call("/api/analyze", "POST", {"demo_id": "smartcar_pid"}, headers={"Origin": "https://evil.example"})
                self.assertEqual(sc, 403)
                sc, _ = call("/api/analyze", "POST", {"demo_id": "smartcar_pid"}, headers={"Origin": "null"})
                self.assertEqual(sc, 403)

                # 3. Bad CSRF token -> 403
                sc, _ = call("/api/analyze", "POST", {"demo_id": "smartcar_pid"}, headers={"X-FrameSpec-Token": "wrong-token"})
                self.assertEqual(sc, 403)

                # 4. Path traversal -> 403
                sc, _ = call("/../../etc/passwd")
                self.assertIn(sc, (403, 404))
                self.assertEqual(sc, 403)

                # 5. Oversized body (> 16 MB) -> 413
                import http.client
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.putrequest("POST", "/api/analyze")
                conn.putheader("Host", f"127.0.0.1:{port}")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(17 * 1024 * 1024))
                conn.endheaders()
                resp = conn.getresponse()
                self.assertEqual(resp.status, 413)
                conn.close()

                # 6. Locked endpoints without license -> 402; demo bypass -> 200
                sc, raw = call("/api/export-bundle", "POST", {"spec_text": SMARTCAR_TEMPLATE_YAML})
                self.assertEqual(sc, 402, raw)
                sc, _ = call("/api/export-bundle", "POST", {"spec_text": SMARTCAR_TEMPLATE_YAML, "demo_id": "smartcar_pid"})
                self.assertEqual(sc, 200)
                sc, _ = call("/api/stream/start", "POST", {"mode": "udp", "port": 0})
                self.assertEqual(sc, 402)
                sc, _ = call("/api/stream/start", "POST", {"mode": "sim", "rate_hz": 25})
                self.assertEqual(sc, 200)
                call("/api/stream/stop", "POST", {})

                # 7. Error paths return 400 (never 500)
                sc, _ = call("/api/analyze", "POST", {"mode": "binary", "spec_text": "bad: [yaml: :::", "data_hex": "AA55"})
                self.assertEqual(sc, 400)
                sc, _ = call("/api/analyze", "POST", {"mode": "binary", "spec_text": SMARTCAR_TEMPLATE_YAML})
                self.assertEqual(sc, 400)
                sc, _ = call("/api/analyze", "POST", {"mode": "can_dbc", "spec_text": "", "data_text": ""})
                self.assertEqual(sc, 400)
                sc, _ = call("/api/sniff", "POST", {})
                self.assertEqual(sc, 400)
            finally:
                srv.shutdown()
                srv.server_close()
                if old_lic is not None:
                    os.environ["FRAMESPEC_LICENSE"] = old_lic
                if old_home is not None:
                    os.environ["HOME"] = old_home
                else:
                    os.environ.pop("HOME", None)
                if old_up is not None:
                    os.environ["USERPROFILE"] = old_up
                else:
                    os.environ.pop("USERPROFILE", None)

    def test_fuzz_200_rounds_no_uncaught_crashes(self):
        rng = random.Random(20261231)
        spec = parse_binary_spec(SMARTCAR_TEMPLATE_YAML)
        t0 = time.perf_counter()
        for i in range(200):
            kind = i % 5
            if kind == 0:
                blob = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 600)))
                sniff_binary_stream(blob)
                decode_binary_stream(spec, blob)
            elif kind == 1:
                # Truncated synthetic frame prefix
                blob = b"\xAA\x55" + bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 20)))
                sniff_binary_stream(blob)
                decode_binary_stream(spec, blob)
            elif kind == 2:
                # Very long ASCII line (20 KB)
                long_line = "k=" + "1" * 20000 + "\n"
                decode_ascii_log(long_line)
            elif kind == 3:
                # Non-UTF-8 DBC bytes
                bad_dbc = bytes([0xFF, 0xFE, 0x80, 0x99]) + b"BO_ 100 Msg: 8 ECU\n SG_ S : 0|8@1+ (1,0) [0|1] \"\\xb0C\" X\n"
                txt = decode_dbc_bytes(bad_dbc)
                try:
                    dbc = parse_dbc(txt, name="fuzz")
                    decode_can_asc(dbc, "(0.1) vcan0 064#0102030405060708\n")
                except SpecError:
                    pass
            else:
                sniff_binary_stream(b"")
                decode_binary_stream(spec, b"")
                decode_ascii_log("")
                try:
                    parse_dbc("")
                except SpecError:
                    pass
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 5.0, f"Fuzz test took too long: {elapsed:.2f}s")

    def test_sniffer_zero_false_positives_on_random_and_stuck_streams(self):
        for seed in range(50):
            rng = random.Random(seed)
            blob = bytes(rng.getrandbits(8) for _ in range(512))
            self.assertFalse(sniff_binary_stream(blob)["ok"], f"FP on random seed={seed}")
        for b in range(256):
            self.assertFalse(sniff_binary_stream(bytes([b]) * 512)["ok"], f"FP on constant 0x{b:02X}")
        self.assertFalse(sniff_binary_stream(b"\xAA\x55" * 256)["ok"])
        candump = ROOT / "evidence" / "real_datasets" / "candump.log"
        if candump.is_file():
            self.assertFalse(sniff_binary_stream(candump.read_bytes())["ok"])

    def test_rust_and_lua_single_and_multiplexed_codegen(self):
        for yaml_text, expect_mux in (
            (SMARTCAR_TEMPLATE_YAML, False),
            (COBS_SENSOR_MUX_YAML, True),
            (UBX_NAV_SPEC_YAML, True),
        ):
            spec = parse_binary_spec(yaml_text)
            rs = generate_rust_module(spec)
            self.assertIn("#![no_std]", rs)
            self.assertIn("use core::convert::TryInto;", rs)
            self.assertIn("BadLength,", rs)
            self.assertLessEqual(rs.count("pub const SYNC:"), 1)
            if expect_mux and spec.length_size > 0:
                self.assertIn("Error::BadLength", rs)
            lua = generate_wireshark_lua(spec)
            self.assertIn('DissectorTable.get("udp.port")', lua)
            self.assertIn("udp_port:add(5555,", lua)
            if expect_mux:
                self.assertIn("msg_id ==", lua)

    def test_win32_serial_mock_and_port_enum(self):
        state = {"opened": None, "dcb_baud": 0, "written": b"", "closed": False}
        chunks = [b"\xAA\x55\x01\x02", b""]

        class FakeK32:
            def CreateFileW(self, path, *_args):
                state["opened"] = path
                return 42

            def GetCommState(self, _h, _dcb_ptr):
                return 1

            def SetCommState(self, _h, dcb_ptr):
                state["dcb_baud"] = dcb_ptr._obj.BaudRate
                return 1

            def SetCommTimeouts(self, _h, _to_ptr):
                return 1

            def ReadFile(self, _h, buf, _sz, nread_ptr, _ov):
                data = chunks.pop(0) if chunks else b""
                buf.raw = data + b"\x00" * (len(buf.raw) - len(data))
                nread_ptr._obj.value = len(data)
                return 1

            def WriteFile(self, _h, data, length, nwritten_ptr, _ov):
                state["written"] += data[:length]
                nwritten_ptr._obj.value = length
                return 1

            def CloseHandle(self, _h):
                state["closed"] = True
                return 1

        wp = _Win32SerialPort("COM3", 115200, kernel32=FakeK32())
        self.assertEqual(state["opened"], r"\\.\COM3")
        self.assertEqual(state["dcb_baud"], 115200)
        self.assertEqual(wp.read(64), b"\xAA\x55\x01\x02")
        self.assertEqual(wp.write(b"OK"), 2)
        self.assertEqual(state["written"], b"OK")
        wp.close()
        self.assertTrue(state["closed"])

        class FakeKey:
            def __enter__(self):
                return self

            def __exit__(self, *_e):
                return False

        fake_winreg = types.SimpleNamespace(
            HKEY_LOCAL_MACHINE=1,
            OpenKey=lambda *_a: FakeKey(),
            EnumValue=lambda _k, idx: [("\\Device\\Serial0", "COM7", 1), ("\\Device\\Serial1", "COM3", 1)][idx] if idx < 2 else (_ for _ in ()).throw(OSError()),
        )
        with mock.patch("framespec.streamer.sys.platform", "win32"), mock.patch("framespec.streamer.winreg", fake_winreg):
            self.assertEqual(list_serial_ports(), ["COM3", "COM7"])


if __name__ == "__main__":
    unittest.main()
