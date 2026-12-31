"""CLI entry point for FrameSpec Pro v2.0.0 (`framespec` / `framespec.pyz`)."""

import argparse
import json
from pathlib import Path
import sys
from typing import Optional, Sequence

from .analyzer import analyze_dataset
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
)
from .diff import compare_runs, render_diff_html_report
from .icd import generate_icd_html, generate_icd_markdown
from .licensing import (
    LicensingError,
    generate_keypair_hex,
    get_active_license_status,
    issue_license,
    require_tier,
    verify_license,
)
from .report import render_html_report
from .server import run_server
from .sniffer import sniff_binary_stream
from .spec import SpecError, decode_dbc_bytes, parse_binary_spec, parse_dbc


def _load_and_decode(mode: str, spec_path: str, data_path: str, fft_channel: str = ""):
    dp = Path(data_path)
    if not dp.is_file():
        raise FileNotFoundError(f"Data file not found: {dp}")
    if mode == "binary":
        if not spec_path:
            raise ValueError("--spec is required for --mode binary")
        spec = parse_binary_spec(Path(spec_path).read_text(encoding="utf-8"))
        dec = decode_binary_stream(spec, dp.read_bytes())
        an = analyze_dataset(dec, spec=spec, fft_channel=fft_channel or None)
        return spec, dec, an
    if mode == "can":
        if not spec_path:
            raise ValueError("--spec (.dbc) is required for --mode can")
        dbc = parse_dbc(Path(spec_path).read_text(encoding="utf-8"), name=Path(spec_path).stem)
        dec = decode_can_asc(dbc, dp.read_text(encoding="utf-8", errors="replace"))
        an = analyze_dataset(dec, fft_channel=fft_channel or None)
        return None, dec, an
    if mode == "ascii":
        dec = decode_ascii_log(dp.read_text(encoding="utf-8", errors="replace"))
        an = analyze_dataset(dec, fft_channel=fft_channel or None)
        return None, dec, an
    raise ValueError(f"Unknown mode: {mode}")


def _cmd_demo(args: argparse.Namespace) -> int:
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    sc_yaml, sc_bin, _ = build_smartcar_demo()
    _, sc_v2_bin, _ = build_smartcar_v2_demo()
    (out_dir / "smartcar_pid.yaml").write_text(sc_yaml, encoding="utf-8")
    (out_dir / "smartcar_pid.bin").write_bytes(sc_bin)
    (out_dir / "smartcar_pid_v2.bin").write_bytes(sc_v2_bin)

    dr_yaml, dr_bin, _ = build_drone_cobs_mux_demo()
    (out_dir / "drone_cobs_mux.yaml").write_text(dr_yaml, encoding="utf-8")
    (out_dir / "drone_cobs_mux.bin").write_bytes(dr_bin)

    (out_dir / "mystery_sensor.bin").write_bytes(build_mystery_sensor_bin())

    ev_dbc, ev_asc, _ = build_can_ev_demo()
    (out_dir / "ev_motor.dbc").write_text(ev_dbc, encoding="utf-8")
    (out_dir / "ev_motor.asc").write_text(ev_asc, encoding="utf-8")

    kv_log, _ = build_ascii_kv_demo()
    (out_dir / "uart_pid_kv.log").write_text(kv_log, encoding="utf-8")

    spec = parse_binary_spec(sc_yaml)
    dec = decode_binary_stream(spec, sc_bin)
    an = analyze_dataset(dec, spec=spec)
    report_path = Path(args.report) if args.report else (out_dir / "smartcar_pid_report.html")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(render_html_report(dec, an, synthetic_demo=True), encoding="utf-8")

    if args.diff_report:
        dec2 = decode_binary_stream(spec, sc_v2_bin)
        an2 = analyze_dataset(dec2, spec=spec)
        diff = compare_runs(dec, an, dec2, an2, base_label="smartcar_v1", cand_label="smartcar_v2_tuned")
        dp = Path(args.diff_report)
        dp.parent.mkdir(parents=True, exist_ok=True)
        dp.write_text(render_diff_html_report(diff, synthetic_demo=True), encoding="utf-8")
        print(f"[OK] Wrote A/B diff report to {dp} (CI={'PASS' if diff['passed'] else 'FAIL'})")

    if args.icd_out:
        ip = Path(args.icd_out)
        ip.parent.mkdir(parents=True, exist_ok=True)
        ip.write_text(generate_icd_html(spec), encoding="utf-8")
        print(f"[OK] Wrote ICD HTML to {ip}")

    print(f"[OK] Wrote v1.0 synthetic demo bundle to {out_dir}")
    print(f"[OK] Wrote self-contained report to {report_path}")
    print(
        f"     valid={an['summary']['valid_frames']} corrupt={an['summary']['corrupt_frames']} "
        f"dropped={an['summary']['dropped_frames']} anomalies={an['summary']['anomaly_count']}"
    )
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    _, decoded, analysis = _load_and_decode(args.mode, args.spec, args.data, args.fft_channel)
    if args.json_out:
        p = Path(args.json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"decoded": decoded, "analysis": analysis}, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[OK] Saved JSON analysis to {p}")
    if args.csv_out:
        p = Path(args.csv_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(export_csv(decoded), encoding="utf-8")
        print(f"[OK] Saved CSV export to {p}")
    if args.jsonl_out:
        p = Path(args.jsonl_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(export_jsonl(decoded), encoding="utf-8")
        print(f"[OK] Saved JSONL export to {p}")
    if args.html_out:
        p = Path(args.html_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_html_report(decoded, analysis, synthetic_demo=args.synthetic), encoding="utf-8")
        print(f"[OK] Saved HTML report to {p}")

    s = analysis["summary"]
    print(
        f"[OK] mode={s['mode']} spec={s['spec_name']} valid={s['valid_frames']} "
        f"corrupt={s['corrupt_frames']} dropped={s['dropped_frames']} "
        f"health={s['packet_health_pct']}% anomalies={s['anomaly_count']}"
    )
    fft_ch = analysis.get("fft_default_channel")
    if fft_ch and analysis["fft_by_channel"].get(fft_ch, {}).get("ok"):
        fobj = analysis["fft_by_channel"][fft_ch]
        print(f"     FFT({fft_ch}): dominant={fobj['dominant_hz']} Hz mag={fobj['dominant_magnitude']} snr={fobj['snr_db']} dB")
    cm = analysis.get("control_metrics")
    if cm and cm.get("ok"):
        print(f"     Control({cm['target_channel']}->{cm['actual_channel']}): RMSE={cm['rmse']} overshoot={cm['overshoot_pct']}% rise={cm['rise_time_s']}s")
    return 0


def _cmd_sniff(args: argparse.Namespace) -> int:
    dp = Path(args.data)
    if not dp.is_file():
        raise FileNotFoundError(f"Binary file not found: {dp}")
    res = sniff_binary_stream(dp.read_bytes(), max_candidates=args.top)
    if args.json_out:
        p = Path(args.json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    if not res["ok"]:
        print(f"[NO MATCH] {res['reason']}", file=sys.stderr)
        return 3
    for i, c in enumerate(res["candidates"], 1):
        sz_txt = f"{c['frame_size']}B" if isinstance(c["frame_size"], int) else str(c["frame_size"])
        print(
            f"[#{i}] conf={c['confidence']:.3f} framing={c['framing']} sync={c['sync_hex']} "
            f"size={sz_txt} endian={c['endian']} checksum={c['checksum']}({c['checksum_scope']}) "
            f"match={c['match_rate']*100:.1f}% ({c['tested_frames']} frames)"
        )
    if args.yaml_out:
        yp = Path(args.yaml_out)
        yp.parent.mkdir(parents=True, exist_ok=True)
        yp.write_text(res["candidates"][0]["yaml_draft"], encoding="utf-8")
        print(f"[OK] Saved top schema draft -> {yp}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    is_demo = bool(args.synthetic or args.demo_eval)
    require_tier("pro", feature="ci-diff", is_demo=is_demo)
    _, dec_a, an_a = _load_and_decode(args.mode, args.spec, args.baseline)
    _, dec_b, an_b = _load_and_decode(args.mode, args.spec, args.candidate)
    gates = {
        "max_corrupt_frames": args.max_corrupt,
        "max_dropped_frames": args.max_dropped,
        "max_rmse_delta": args.max_rmse_delta,
        "max_overshoot_delta_pct": args.max_overshoot_delta,
        "max_violations": args.max_violations,
    }
    diff = compare_runs(
        dec_a, an_a, dec_b, an_b,
        gates=gates,
        base_label=Path(args.baseline).name,
        cand_label=Path(args.candidate).name,
    )
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(diff, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.html_out:
        hp = Path(args.html_out)
        hp.parent.mkdir(parents=True, exist_ok=True)
        hp.write_text(render_diff_html_report(diff, synthetic_demo=args.synthetic), encoding="utf-8")
        print(f"[OK] Saved A/B diff report -> {hp}")
    verdict = "PASS" if diff["passed"] else "FAIL"
    print(f"[CI {verdict}] {diff['base_label']} vs {diff['cand_label']}")
    for g in diff["gates"]:
        print(f"  [{'PASS' if g['passed'] else 'FAIL'}] {g['gate']}: {g['detail']} (limit {g['limit']})")
    return 0 if diff["passed"] else 1


def _cmd_codegen(args: argparse.Namespace) -> int:
    sp = Path(args.spec)
    if not sp.is_file():
        raise FileNotFoundError(f"Spec file not found: {sp}")
    raw_text = sp.read_text(encoding="utf-8")
    lang = args.lang
    if lang not in ("c99", "dbc_c99"):
        require_tier("pro", feature=f"codegen:{lang}", is_demo=bool(args.demo_eval))
    if lang == "dbc_c99":
        dbc = parse_dbc(raw_text, name=sp.stem)
        code = generate_dbc_c99_header(dbc)
    else:
        spec = parse_binary_spec(raw_text)
        if lang == "c99":
            code = generate_c99_header(spec)
        elif lang == "cpp17":
            code = generate_cpp17_header(spec)
        elif lang == "rust":
            code = generate_rust_module(spec)
        elif lang == "python":
            code = generate_python_codec(spec)
        elif lang == "lua":
            code = generate_wireshark_lua(spec)
        elif lang == "icd_html":
            code = generate_icd_html(spec)
        elif lang == "icd_md":
            code = generate_icd_markdown(spec)
        else:
            raise ValueError(f"Unsupported lang: {lang}")

    if args.out:
        op = Path(args.out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(code, encoding="utf-8")
        print(f"[OK] Generated {lang} ({len(code):,} bytes) -> {op}")
    else:
        sys.stdout.write(code)
    return 0


def _cmd_export_pcap(args: argparse.Namespace) -> int:
    require_tier("pro", feature="export-pcap", is_demo=bool(args.demo_eval))
    _, decoded, _ = _load_and_decode("binary", args.spec, args.data)
    raw_frames = [
        (float(fr.get("timestamp_s", 0.0)), bytes.fromhex(str(fr["raw_hex"]).replace(" ", "")))
        for fr in decoded.get("frames", [])
        if fr.get("raw_hex")
    ]
    data = export_pcap(raw_frames, udp_port=args.udp_port)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    print(f"[OK] Exported {len(raw_frames)} frames ({len(data):,} bytes) -> {out}")
    return 0


def _cmd_license(args: argparse.Namespace) -> int:
    if args.lic_cmd == "status":
        print(json.dumps(get_active_license_status(), ensure_ascii=False, indent=2))
        return 0
    if args.lic_cmd == "keygen":
        seed_hex, pub_hex = generate_keypair_hex()
        print(json.dumps({"alg": "Ed25519", "private_seed_hex": seed_hex, "public_key_hex": pub_hex}, indent=2))
        return 0
    if args.lic_cmd == "verify":
        res = verify_license(args.token, public_key_hex=args.pubkey or None)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["valid"] else 1
    if args.lic_cmd == "issue":
        tok = issue_license(
            email=args.email,
            tier=args.tier,
            seats=args.seats,
            updates_until=args.until or None,
            seed_hex=args.seed or None,
            order_id=args.order_id or "",
        )
        print(tok)
        return 0
    return 2


def _cmd_serve(args: argparse.Namespace) -> int:
    run_server(host="127.0.0.1", port=args.port, open_browser=args.open)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="framespec",
        description="FrameSpec Pro v2.0.0 — Binary/UBX/COBS/SLIP/CAN decoder, Auto-Sniff, CI Diff, Ed25519 & 6-target codegen",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Generate v1.0 synthetic demo bundle and reports")
    p_demo.add_argument("--out", default="output/demo_bundle")
    p_demo.add_argument("--report", default="")
    p_demo.add_argument("--diff-report", default="")
    p_demo.add_argument("--icd-out", default="")
    p_demo.set_defaults(func=_cmd_demo)

    p_an = sub.add_parser("analyze", help="Analyze binary (sync/COBS/SLIP), CAN DBC/ASC, or ASCII log")
    p_an.add_argument("--mode", choices=("binary", "can", "ascii"), required=True)
    p_an.add_argument("--spec", default="")
    p_an.add_argument("--data", required=True)
    p_an.add_argument("--fft-channel", default="")
    p_an.add_argument("--json-out", default="")
    p_an.add_argument("--csv-out", default="")
    p_an.add_argument("--jsonl-out", default="")
    p_an.add_argument("--html-out", default="")
    p_an.add_argument("--synthetic", action="store_true")
    p_an.set_defaults(func=_cmd_analyze)

    p_sn = sub.add_parser("sniff", help="Auto-detect framing, sync header, checksum & draft YAML from raw .bin")
    p_sn.add_argument("--data", required=True)
    p_sn.add_argument("--top", type=int, default=3)
    p_sn.add_argument("--yaml-out", default="")
    p_sn.add_argument("--json-out", default="")
    p_sn.set_defaults(func=_cmd_sniff)

    p_df = sub.add_parser("diff", help="A/B telemetry regression diff with CI pass/fail exit code")
    p_df.add_argument("--mode", choices=("binary", "can", "ascii"), default="binary")
    p_df.add_argument("--spec", default="")
    p_df.add_argument("--baseline", required=True)
    p_df.add_argument("--candidate", required=True)
    p_df.add_argument("--max-corrupt", type=int, default=0)
    p_df.add_argument("--max-dropped", type=int, default=0)
    p_df.add_argument("--max-violations", type=int, default=0)
    p_df.add_argument("--max-rmse-delta", type=float, default=0.05)
    p_df.add_argument("--max-overshoot-delta", type=float, default=5.0)
    p_df.add_argument("--json-out", default="")
    p_df.add_argument("--html-out", default="")
    p_df.add_argument("--synthetic", action="store_true")
    p_df.add_argument("--demo-eval", action="store_true", help="Evaluate with built-in/synthetic demo data without Pro license")
    p_df.set_defaults(func=_cmd_diff)

    p_cg = sub.add_parser("codegen", help="Generate C99 (free), or Pro targets: C++17, Rust no_std (Beta), Python, Wireshark Lua (Beta), ICD")
    p_cg.add_argument("--spec", required=True)
    p_cg.add_argument("--lang", choices=("c99", "cpp17", "rust", "python", "lua", "icd_html", "icd_md", "dbc_c99"), default="c99")
    p_cg.add_argument("--out", default="")
    p_cg.add_argument("--demo-eval", action="store_true", help="Evaluate on demo spec without Pro license")
    p_cg.set_defaults(func=_cmd_codegen)

    p_pc = sub.add_parser("export-pcap", help="Wrap decoded binary frames into Wireshark-ready .pcap (Pro)")
    p_pc.add_argument("--spec", required=True)
    p_pc.add_argument("--data", required=True)
    p_pc.add_argument("--udp-port", type=int, default=5555)
    p_pc.add_argument("--out", required=True)
    p_pc.add_argument("--demo-eval", action="store_true", help="Evaluate on demo data without Pro license")
    p_pc.set_defaults(func=_cmd_export_pcap)

    p_lic = sub.add_parser("license", help="Manage offline Ed25519 (FS2) license tokens")
    lsub = p_lic.add_subparsers(dest="lic_cmd", required=True)
    lsub.add_parser("status", help="Show active license status").set_defaults(func=_cmd_license)
    lsub.add_parser("keygen", help="Generate a new RFC 8032 Ed25519 keypair").set_defaults(func=_cmd_license)
    lv = lsub.add_parser("verify", help="Verify an FS2 Ed25519 license token")
    lv.add_argument("token")
    lv.add_argument("--pubkey", default="", help="Override 64-hex Ed25519 public key")
    lv.set_defaults(func=_cmd_license)
    li = lsub.add_parser("issue", help="Sign an offline FS2 Ed25519 license token")
    li.add_argument("--email", required=True)
    li.add_argument("--tier", choices=("community", "pro", "team"), default="pro")
    li.add_argument("--seats", type=int, default=1)
    li.add_argument("--until", default="")
    li.add_argument("--seed", default="", help="64-hex private seed (or FRAMESPEC_LICENSE_SEED)")
    li.add_argument("--order-id", default="")
    li.set_defaults(func=_cmd_license)

    p_sv = sub.add_parser("serve", help="Start local FrameSpec Pro v2.0 WebUI (127.0.0.1 only)")
    p_sv.add_argument("--port", type=int, default=8765)
    p_sv.add_argument("--open", action="store_true")
    p_sv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    # Ensure Unicode status symbols (<=, ->, Chinese) never crash Windows cp1252 consoles
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except LicensingError as exc:
        print(f"[LICENSE REQUIRED] {exc}", file=sys.stderr)
        return 4
    except (SpecError, ValueError, FileNotFoundError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
