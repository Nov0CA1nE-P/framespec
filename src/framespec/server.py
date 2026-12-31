"""Localhost-only HTTP & SSE server for FrameSpec Pro v2.0.0 (zipapp-compatible)."""

import base64
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
import io
import json
from pathlib import Path
import queue
import secrets
from typing import Any, Dict, List, Tuple
from urllib.parse import unquote, urlparse
import zipfile

from .analyzer import analyze_dataset
from .builder import build_packet
from .codegen import (
    generate_c99_header,
    generate_cpp17_header,
    generate_dbc_c99_header,
    generate_python_codec,
    generate_rust_module,
    generate_wireshark_lua,
)
from .decoder import (
    decode_ascii_log,
    decode_binary_stream,
    decode_can_asc,
    export_csv,
    export_jsonl,
    export_pcap,
)
from .demo_data import (
    build_ascii_kv_demo,
    build_can_ev_demo,
    build_drone_cobs_mux_demo,
    build_mystery_sensor_bin,
    build_smartcar_demo,
    build_smartcar_v2_demo,
    get_demo_catalog,
)
from .diff import compare_runs, render_diff_html_report
from .icd import generate_icd_html, generate_icd_markdown
from .licensing import LicensingError, get_active_license_status, require_tier
from .report import render_html_report
from .sniffer import sniff_binary_stream
from .spec import SpecError, parse_binary_spec, parse_dbc
from .streamer import LIVE_SIM_SPEC_YAML, LiveStreamManager, list_serial_ports, send_localhost_udp
from .templates import (
    get_real_demo_catalog,
    get_template_catalog,
    load_real_ev_can_demo,
    load_real_ubx_mixed_demo,
    load_real_ubx_nav_raw,
)

MAX_BODY_BYTES = 16 * 1024 * 1024  # 16 MB safety guard
_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


class PayloadTooLargeError(Exception):
    pass


def _is_allowed_host(host_hdr: str) -> bool:
    if not host_hdr:
        return True
    h = host_hdr.strip().lower()
    if h.startswith("["):
        end = h.find("]")
        hostname = h[: end + 1] if end != -1 else h
    else:
        hostname = h.split(":", 1)[0]
    return hostname in _ALLOWED_HOSTS


def _origin_is_local(origin_or_ref: str, expected_host: str) -> bool:
    raw = (origin_or_ref or "").strip()
    if not raw or raw.lower() == "null":
        return False
    parsed = urlparse(raw)
    if parsed.scheme != "http":
        return False
    netloc = parsed.netloc.lower()
    if not _is_allowed_host(netloc):
        return False
    if expected_host and netloc != expected_host.lower():
        # Allow 127.0.0.1:<port> vs localhost:<port> if port matches
        ep = expected_host.rsplit(":", 1)[-1] if ":" in expected_host else ""
        np = netloc.rsplit(":", 1)[-1] if ":" in netloc else ""
        if ep and np and ep != np:
            return False
    return True


def _load_webui_html(csrf_token: str = "") -> bytes:
    """Load WebUI HTML cleanly from source directory OR inside a .pyz zipapp and inject CSRF meta."""
    try:
        raw = resources.files("framespec").joinpath("webui/index.html").read_bytes()
    except Exception:
        fallback = Path(__file__).resolve().parent / "webui" / "index.html"
        raw = fallback.read_bytes()
    if csrf_token:
        meta = f'<meta name="framespec-csrf" content="{csrf_token}">\n'.encode("utf-8")
        raw = raw.replace(b"</head>", meta + b"</head>", 1)
    return raw


def _codegen_bundle_binary(spec_text: str, spec) -> Dict[str, str]:
    return {
        "c99": generate_c99_header(spec),
        "cpp17": generate_cpp17_header(spec),
        "rust": generate_rust_module(spec),
        "python": generate_python_codec(spec),
        "lua": generate_wireshark_lua(spec),
        "icd_html": generate_icd_html(spec),
        "spec_text": spec_text,
    }


def _run_analysis_request(payload: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any], bool]:
    demo_id = payload.get("demo_id")
    mode = str(payload.get("mode", "")).strip().lower()
    fft_channel = payload.get("fft_channel") or None

    if demo_id == "real_ubx_nav":
        spec_text, raw_bytes, meta = load_real_ubx_mixed_demo()
        spec = parse_binary_spec(spec_text)
        decoded = decode_binary_stream(spec, raw_bytes)
        analysis = analyze_dataset(decoded, spec=spec, fft_channel=fft_channel)
        return decoded, {
            "meta": meta,
            "synthetic_demo": False,
            "analysis": analysis,
            "codegen": _codegen_bundle_binary(spec_text, spec),
            "decoded": decoded,
            "raw_base64": base64.b64encode(raw_bytes).decode("ascii"),
        }, False

    if demo_id == "real_ev_can_thinkcity":
        dbc_text, log_text, meta = load_real_ev_can_demo()
        dbc = parse_dbc(dbc_text, name="thinkcity_ev_can")
        decoded = decode_can_asc(dbc, log_text)
        analysis = analyze_dataset(decoded, fft_channel=fft_channel)
        return decoded, {
            "meta": meta,
            "synthetic_demo": False,
            "analysis": analysis,
            "codegen": {
                "c99": generate_dbc_c99_header(dbc),
                "cpp17": "// Switch to Binary FrameSpec mode for C++17 generation.",
                "rust": "// Switch to Binary FrameSpec mode for Rust no_std generation.",
                "python": "# Switch to Binary FrameSpec mode for Python codec generation.",
                "lua": "-- Switch to Binary FrameSpec mode for Wireshark Lua dissector.",
                "icd_html": "",
                "spec_text": dbc_text,
            },
            "decoded": decoded,
        }, False

    if demo_id in ("smartcar_pid", "smartcar_pid_v2", "drone_cobs_mux"):
        if demo_id == "smartcar_pid":
            spec_text, raw_bytes, meta = build_smartcar_demo()
        elif demo_id == "smartcar_pid_v2":
            spec_text, raw_bytes, meta = build_smartcar_v2_demo()
        else:
            spec_text, raw_bytes, meta = build_drone_cobs_mux_demo()
        spec = parse_binary_spec(spec_text)
        decoded = decode_binary_stream(spec, raw_bytes)
        analysis = analyze_dataset(decoded, spec=spec, fft_channel=fft_channel)
        return decoded, {
            "meta": meta,
            "synthetic_demo": True,
            "analysis": analysis,
            "codegen": _codegen_bundle_binary(spec_text, spec),
            "decoded": decoded,
            "raw_base64": base64.b64encode(raw_bytes).decode("ascii") if len(raw_bytes) <= 262144 else None,
        }, True

    if demo_id == "can_ev_motor":
        dbc_text, asc_text, meta = build_can_ev_demo()
        dbc = parse_dbc(dbc_text, name="ev_motor_can")
        decoded = decode_can_asc(dbc, asc_text)
        analysis = analyze_dataset(decoded, fft_channel=fft_channel)
        return decoded, {
            "meta": meta,
            "synthetic_demo": True,
            "analysis": analysis,
            "codegen": {
                "c99": generate_dbc_c99_header(dbc),
                "cpp17": "// Switch to Binary FrameSpec mode for C++17 generation.",
                "rust": "// Switch to Binary FrameSpec mode for Rust no_std generation.",
                "python": "# Switch to Binary FrameSpec mode for Python codec generation.",
                "lua": "-- Switch to Binary FrameSpec mode for Wireshark Lua dissector.",
                "icd_html": "",
                "spec_text": dbc_text,
            },
            "decoded": decoded,
        }, True

    if demo_id == "uart_pid_kv":
        log_text, meta = build_ascii_kv_demo()
        decoded = decode_ascii_log(log_text)
        analysis = analyze_dataset(decoded, fft_channel=fft_channel)
        return decoded, {
            "meta": meta,
            "synthetic_demo": True,
            "analysis": analysis,
            "codegen": {
                "c99": "/* Define a Binary FrameSpec to generate C99/C++17/Rust/Lua codecs. */",
                "cpp17": "// Define a Binary FrameSpec to generate C++17 codecs.",
                "rust": "// Define a Binary FrameSpec to generate Rust codecs.",
                "python": "# Define a Binary FrameSpec to generate Python codecs.",
                "lua": "-- Define a Binary FrameSpec to generate Wireshark Lua dissectors.",
                "icd_html": "",
                "spec_text": "",
            },
            "decoded": decoded,
        }, True

    if demo_id:
        raise ValueError(f"Unknown demo_id: {demo_id!r}")

    # Custom upload / live editor path
    spec_text = str(payload.get("spec_text", "") or "")
    if mode == "binary":
        if not spec_text.strip():
            raise SpecError("Binary mode requires a protocol spec (YAML or JSON).")
        spec = parse_binary_spec(spec_text)
        raw_bytes = _extract_raw_bytes(payload)
        decoded = decode_binary_stream(spec, raw_bytes)
        analysis = analyze_dataset(decoded, spec=spec, fft_channel=fft_channel)
        return decoded, {
            "meta": {
                "id": "custom_binary",
                "title": f"自定义二进制流：{spec.name} ({spec.framing})",
                "mode": "binary",
                "synthetic_demo": False,
            },
            "synthetic_demo": False,
            "analysis": analysis,
            "codegen": _codegen_bundle_binary(spec_text, spec),
            "decoded": decoded,
        }, False

    if mode in ("can_dbc", "can"):
        if not spec_text.strip():
            raise SpecError("CAN DBC mode requires DBC definition text.")
        data_text = str(payload.get("data_text", "") or "")
        if not data_text.strip():
            raise ValueError("CAN DBC mode requires 'data_text' (.asc / candump / CSV).")
        dbc = parse_dbc(spec_text, name=str(payload.get("name", "custom_can")))
        decoded = decode_can_asc(dbc, data_text)
        analysis = analyze_dataset(decoded, fft_channel=fft_channel)
        return decoded, {
            "meta": {"id": "custom_can", "title": f"自定义 CAN DBC：{dbc.name}", "mode": "can_dbc", "synthetic_demo": False},
            "synthetic_demo": False,
            "analysis": analysis,
            "codegen": {
                "c99": generate_dbc_c99_header(dbc),
                "cpp17": "// C++17 generation is supported for Binary FrameSpec mode.",
                "rust": "// Rust generation is supported for Binary FrameSpec mode.",
                "python": "# Python codec generation is supported for Binary FrameSpec mode.",
                "lua": "-- Wireshark Lua is supported for Binary FrameSpec mode.",
                "icd_html": "",
                "spec_text": spec_text,
            },
            "decoded": decoded,
        }, False

    if mode in ("ascii", "ascii_kv", "ascii_csv", "csv"):
        data_text = str(payload.get("data_text", "") or "")
        if not data_text.strip():
            raise ValueError("ASCII mode requires 'data_text'.")
        decoded = decode_ascii_log(data_text)
        analysis = analyze_dataset(decoded, fft_channel=fft_channel)
        return decoded, {
            "meta": {"id": "custom_ascii", "title": f"自定义文本遥测：{decoded['mode']}", "mode": decoded["mode"], "synthetic_demo": False},
            "synthetic_demo": False,
            "analysis": analysis,
            "codegen": {"c99": "", "cpp17": "", "rust": "", "python": "", "lua": "", "icd_html": "", "spec_text": ""},
            "decoded": decoded,
        }, False

    raise ValueError(f"Unsupported mode {mode!r}. Use 'binary', 'can_dbc', or 'ascii'.")


def _extract_raw_bytes(payload: Dict[str, Any]) -> bytes:
    if payload.get("demo_real_ubx"):
        return load_real_ubx_nav_raw()
    if payload.get("demo_mystery"):
        return build_mystery_sensor_bin()
    raw_b64 = payload.get("data_base64")
    raw_hex = payload.get("data_hex")
    if raw_b64:
        try:
            return base64.b64decode(raw_b64, validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 data: {exc}") from exc
    if raw_hex:
        cleaned = "".join(str(raw_hex).split()).replace("0x", "").replace("0X", "")
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid hex stream: {exc}") from exc
    raise ValueError("Binary payload requires 'data_base64' or 'data_hex'.")


def _run_diff_request(payload: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    gates = payload.get("gates") if isinstance(payload.get("gates"), dict) else None
    if payload.get("demo_pair") == "smartcar_v1_vs_v2":
        spec_text, raw_a, _ = build_smartcar_demo()
        _, raw_b, _ = build_smartcar_v2_demo()
        spec = parse_binary_spec(spec_text)
        dec_a = decode_binary_stream(spec, raw_a)
        an_a = analyze_dataset(dec_a, spec=spec)
        dec_b = decode_binary_stream(spec, raw_b)
        an_b = analyze_dataset(dec_b, spec=spec)
        return compare_runs(dec_a, an_a, dec_b, an_b, gates=gates, base_label="smartcar_v1 (含故障)", cand_label="smartcar_v2 (调优)"), True

    spec_text = str(payload.get("spec_text", "") or "")
    if not spec_text.strip():
        raise SpecError("Diff requires 'spec_text' (YAML/JSON).")
    spec = parse_binary_spec(spec_text)
    raw_a = base64.b64decode(payload["baseline_base64"], validate=True)
    raw_b = base64.b64decode(payload["candidate_base64"], validate=True)
    dec_a = decode_binary_stream(spec, raw_a)
    an_a = analyze_dataset(dec_a, spec=spec)
    dec_b = decode_binary_stream(spec, raw_b)
    an_b = analyze_dataset(dec_b, spec=spec)
    return compare_runs(
        dec_a, an_a, dec_b, an_b,
        gates=gates,
        base_label=str(payload.get("base_label", "Baseline (A)")),
        cand_label=str(payload.get("cand_label", "Candidate (B)")),
    ), False


def make_handler(streamer: LiveStreamManager, csrf_token: str = ""):
    class FrameSpecHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _check_security_common(self) -> bool:
            host_hdr = self.headers.get("Host", "")
            if not _is_allowed_host(host_hdr):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": f"Forbidden Host header: {host_hdr}"})
                return False
            raw_path = unquote(urlparse(self.path).path)
            if ".." in raw_path.split("/") or "\\" in raw_path:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Path traversal rejected."})
                return False
            return True

        def _check_post_csrf(self) -> bool:
            host_hdr = self.headers.get("Host", "")
            origin = self.headers.get("Origin")
            if origin is not None and not _origin_is_local(origin, host_hdr):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": f"Cross-origin POST rejected: {origin}"})
                return False
            referer = self.headers.get("Referer")
            if referer is not None and not _origin_is_local(referer, host_hdr):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": f"Cross-origin Referer rejected: {referer}"})
                return False
            tok = self.headers.get("X-FrameSpec-Token")
            if tok is not None and csrf_token and not secrets.compare_digest(tok, csrf_token):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid CSRF token."})
                return False
            return True

        def _send_bytes(self, code: int, body: bytes, content_type: str, disposition: str = "") -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if disposition:
                self.send_header("Content-Disposition", disposition)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, obj: Any) -> None:
            self._send_bytes(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _read_json_body(self) -> Dict[str, Any]:
            length_hdr = self.headers.get("Content-Length")
            if not length_hdr:
                return {}
            length = int(length_hdr)
            if length == 0:
                return {}
            if length < 0:
                raise ValueError("Invalid negative Content-Length.")
            if length > MAX_BODY_BYTES:
                raise PayloadTooLargeError(f"Payload too large (max {MAX_BODY_BYTES // (1024 * 1024)} MB)")
            raw = self.rfile.read(length)
            if not raw.strip():
                return {}
            obj = json.loads(raw.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("JSON body must be an object.")
            return obj

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_security_common():
                return
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                try:
                    self._send_bytes(HTTPStatus.OK, _load_webui_html(csrf_token), "text/html; charset=utf-8")
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"WebUI load failed: {exc}"})
                return
            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "service": "framespec", "version": "2.0.0"})
                return
            if path == "/api/demos":
                self._send_json(HTTPStatus.OK, {"demos": get_real_demo_catalog() + get_demo_catalog()})
                return
            if path == "/api/templates":
                self._send_json(HTTPStatus.OK, {"templates": get_template_catalog()})
                return
            if path == "/api/serial/ports":
                self._send_json(HTTPStatus.OK, {"ports": list_serial_ports()})
                return
            if path == "/api/stream/capture.bin":
                cap = streamer.get_capture_bytes()
                self._send_bytes(
                    HTTPStatus.OK,
                    cap,
                    "application/octet-stream",
                    'attachment; filename="framespec_capture.bin"',
                )
                return
            if path == "/api/license":
                self._send_json(HTTPStatus.OK, get_active_license_status())
                return
            if path == "/api/stream/status":
                self._send_json(HTTPStatus.OK, streamer.status())
                return
            if path == "/api/stream":
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = streamer.subscribe()
                try:
                    self.wfile.write(f"data: {json.dumps({'kind': 'hello', **streamer.status()})}\n\n".encode("utf-8"))
                    for hist_ev in streamer.recent(60):
                        self.wfile.write(f"data: {json.dumps(hist_ev, ensure_ascii=False)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    while True:
                        try:
                            ev = q.get(timeout=1.5)
                            self.wfile.write(f"data: {json.dumps(ev, ensure_ascii=False)}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    streamer.unsubscribe(q)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_security_common():
                return
            if not self._check_post_csrf():
                return
            path = urlparse(self.path).path
            try:
                payload = self._read_json_body()
                if path == "/api/analyze":
                    _, result, _ = _run_analysis_request(payload)
                    self._send_json(HTTPStatus.OK, result)
                    return
                if path == "/api/sniff":
                    raw = _extract_raw_bytes(payload)
                    res = sniff_binary_stream(raw, max_candidates=int(payload.get("top", 3)))
                    if payload.get("demo_real_ubx"):
                        res["source"] = "pygpsdata-NAV.log (real u-blox GNSS, BSD-3-Clause)"
                        res["raw_base64"] = base64.b64encode(raw).decode("ascii")
                    elif payload.get("demo_mystery"):
                        res["source"] = "mystery_sensor.bin (synthetic demo)"
                        res["raw_base64"] = base64.b64encode(raw).decode("ascii")
                    self._send_json(HTTPStatus.OK, res)
                    return
                if path == "/api/build-packet":
                    spec_text = str(payload.get("spec_text", "") or "")
                    if not spec_text.strip():
                        raise SpecError("Packet builder requires 'spec_text'.")
                    spec = parse_binary_spec(spec_text)
                    values = payload.get("values") if isinstance(payload.get("values"), dict) else {}
                    mid_raw = payload.get("msg_id")
                    mid = int(str(mid_raw), 0) if mid_raw not in (None, "") else None
                    pkt = build_packet(spec, values, msg_id=mid)
                    tx_port = payload.get("tx_udp_port")
                    if tx_port not in (None, "", 0, "0"):
                        sent = send_localhost_udp(int(tx_port), base64.b64decode(pkt["wire_base64"]))
                        pkt["tx_udp_sent_bytes"] = sent
                        pkt["tx_udp_port"] = int(tx_port)
                    self._send_json(HTTPStatus.OK, pkt)
                    return
                if path == "/api/export-pcap":
                    is_demo = bool(payload.get("demo_id") or payload.get("is_demo_eval"))
                    require_tier("pro", feature="export-pcap", is_demo=is_demo)
                    decoded, _, _ = _run_analysis_request(payload)
                    udp_port = int(payload.get("udp_port", 5555))
                    raw_frames: List[Tuple[float, bytes]] = []
                    for fr in decoded.get("frames", []):
                        rh = str(fr.get("raw_hex", "")).replace(" ", "")
                        if rh:
                            try:
                                raw_frames.append((float(fr.get("timestamp_s", 0.0)), bytes.fromhex(rh)))
                            except ValueError:
                                continue
                    pcap_bytes = export_pcap(raw_frames, udp_port=udp_port)
                    self._send_bytes(
                        HTTPStatus.OK,
                        pcap_bytes,
                        "application/vnd.tcpdump.pcap",
                        f'attachment; filename="{decoded.get("spec_name", "framespec")}.pcap"',
                    )
                    return
                if path == "/api/export-bundle":
                    is_demo = bool(payload.get("demo_id") or payload.get("is_demo_eval"))
                    require_tier("pro", feature="export-bundle", is_demo=is_demo)
                    spec_text = str(payload.get("spec_text", "") or "")
                    if not spec_text.strip():
                        raise SpecError("Bundle export requires 'spec_text' (YAML/JSON).")
                    spec = parse_binary_spec(spec_text)
                    zbuf = io.BytesIO()
                    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                        zf.writestr(f"{spec.name}.yaml", spec_text)
                        zf.writestr(f"{spec.name}_proto.h", generate_c99_header(spec))
                        zf.writestr(f"{spec.name}_proto.hpp", generate_cpp17_header(spec))
                        zf.writestr(f"{spec.name}_proto.rs", generate_rust_module(spec))
                        zf.writestr(f"{spec.name}_codec.py", generate_python_codec(spec))
                        zf.writestr(f"{spec.name}_dissector.lua", generate_wireshark_lua(spec))
                        zf.writestr(f"{spec.name}_icd.html", generate_icd_html(spec))
                        zf.writestr(f"{spec.name}_icd.md", generate_icd_markdown(spec))
                    self._send_bytes(
                        HTTPStatus.OK,
                        zbuf.getvalue(),
                        "application/zip",
                        f'attachment; filename="{spec.name}_6target_bundle.zip"',
                    )
                    return
                if path == "/api/diff":
                    is_demo = payload.get("demo_pair") == "smartcar_v1_vs_v2"
                    require_tier("pro", feature="ci-diff", is_demo=is_demo)
                    diff, synthetic = _run_diff_request(payload)
                    diff["synthetic_demo"] = synthetic
                    self._send_json(HTTPStatus.OK, diff)
                    return
                if path == "/api/export-diff-report":
                    is_demo = payload.get("demo_pair") == "smartcar_v1_vs_v2"
                    require_tier("pro", feature="export-diff-report", is_demo=is_demo)
                    diff, synthetic = _run_diff_request(payload)
                    doc = render_diff_html_report(diff, synthetic_demo=synthetic)
                    self._send_bytes(
                        HTTPStatus.OK,
                        doc.encode("utf-8"),
                        "text/html; charset=utf-8",
                        'attachment; filename="framespec_diff_report.html"',
                    )
                    return
                if path == "/api/export-report":
                    decoded, result, synthetic = _run_analysis_request(payload)
                    doc = render_html_report(decoded, result["analysis"], title=payload.get("title"), synthetic_demo=synthetic)
                    self._send_bytes(
                        HTTPStatus.OK,
                        doc.encode("utf-8"),
                        "text/html; charset=utf-8",
                        'attachment; filename="framespec_report.html"',
                    )
                    return
                if path == "/api/export-icd":
                    is_demo = bool(payload.get("demo_id") or payload.get("is_demo_eval"))
                    require_tier("pro", feature="export-icd", is_demo=is_demo)
                    spec_text = str(payload.get("spec_text", "") or "")
                    if not spec_text.strip():
                        spec_text, _, _ = build_smartcar_demo()
                    spec = parse_binary_spec(spec_text)
                    self._send_bytes(
                        HTTPStatus.OK,
                        generate_icd_html(spec).encode("utf-8"),
                        "text/html; charset=utf-8",
                        f'attachment; filename="{spec.name}_icd.html"',
                    )
                    return
                if path == "/api/export-csv":
                    decoded, _, _ = _run_analysis_request(payload)
                    self._send_bytes(
                        HTTPStatus.OK,
                        export_csv(decoded).encode("utf-8"),
                        "text/csv; charset=utf-8",
                        'attachment; filename="framespec_telemetry.csv"',
                    )
                    return
                if path == "/api/export-jsonl":
                    decoded, _, _ = _run_analysis_request(payload)
                    self._send_bytes(
                        HTTPStatus.OK,
                        export_jsonl(decoded).encode("utf-8"),
                        "application/x-ndjson; charset=utf-8",
                        'attachment; filename="framespec_telemetry.jsonl"',
                    )
                    return
                if path == "/api/stream/start":
                    smode = str(payload.get("mode", "sim")).lower()
                    if smode == "sim":
                        st = streamer.start_simulator(float(payload.get("rate_hz", 25.0)))
                    elif smode == "udp":
                        require_tier("pro", feature="live-udp")
                        port = int(payload.get("port", 9000))
                        spec_text = str(payload.get("spec_text") or LIVE_SIM_SPEC_YAML)
                        st = streamer.start_udp(port, spec_text)
                    elif smode == "serial":
                        require_tier("pro", feature="live-serial")
                        sport = str(payload.get("port", "")).strip()
                        if not sport:
                            raise ValueError("Serial mode requires 'port' path (e.g. /dev/cu.usbserial-*, /dev/ttyUSB0, or COM3).")
                        baud = int(payload.get("baudrate", 115200))
                        spec_text = str(payload.get("spec_text") or LIVE_SIM_SPEC_YAML)
                        st = streamer.start_serial(sport, baud, spec_text)
                    else:
                        raise ValueError(f"Unsupported stream mode: {smode}")
                    self._send_json(HTTPStatus.OK, st)
                    return
                if path == "/api/stream/stop":
                    self._send_json(HTTPStatus.OK, streamer.stop())
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
            except PayloadTooLargeError as exc:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc)})
            except LicensingError as exc:
                self._send_json(
                    HTTPStatus.PAYMENT_REQUIRED,
                    {
                        "error": str(exc),
                        "code": "LICENSE_REQUIRED",
                        "required_tier": exc.required_tier,
                        "feature": exc.feature,
                    },
                )
            except (SpecError, ValueError, KeyError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:  # pragma: no cover
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Internal error: {type(exc).__name__}"})

    return FrameSpecHandler


class FrameSpecServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, handler_cls, streamer: LiveStreamManager, csrf_token: str = ""):
        self.streamer = streamer
        self.csrf_token = csrf_token
        super().__init__(server_address, handler_cls)

    def server_close(self) -> None:
        self.streamer.stop()
        super().server_close()


def create_server(host: str = "127.0.0.1", port: int = 8765) -> FrameSpecServer:
    streamer = LiveStreamManager()
    csrf_token = secrets.token_hex(24)
    return FrameSpecServer((host, port), make_handler(streamer, csrf_token), streamer, csrf_token)


def run_server(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = False) -> None:
    srv = create_server(host=host, port=port)
    actual_port = srv.server_address[1]
    url = f"http://{host}:{actual_port}"
    print(f"FrameSpec Pro v2.0.0 running at {url}  (Press Ctrl+C to stop)")
    if open_browser:
        import webbrowser

        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down FrameSpec server.")
    finally:
        srv.server_close()
