"""FrameSpec Pro v2.0.0 — Industrial protocol reverse-sniff, decode, FFT/diff CI & 6-target codegen."""

__version__ = "2.0.0"

from .analyzer import analyze_control_pair, analyze_dataset, compute_fft
from .checksum import CHECKSUMS, CHECKSUM_TEST_VECTORS, checksum_size, compute_checksum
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
)
from .diff import compare_runs, render_diff_html_report
from .framing import cobs_decode, cobs_encode, cobs_wrap, slip_decode, slip_encode
from .icd import generate_icd_html, generate_icd_markdown
from .licensing import get_active_license_status, issue_license, verify_license
from .report import render_html_report
from .sniffer import sniff_binary_stream
from .spec import (
    BinarySpec,
    DbcMessage,
    DbcSignal,
    DbcSpec,
    FieldSpec,
    MessageSpec,
    SpecError,
    parse_binary_spec,
    parse_dbc,
)

__all__ = [
    "__version__",
    "CHECKSUMS",
    "CHECKSUM_TEST_VECTORS",
    "BinarySpec",
    "DbcMessage",
    "DbcSignal",
    "DbcSpec",
    "FieldSpec",
    "MessageSpec",
    "SpecError",
    "analyze_control_pair",
    "analyze_dataset",
    "checksum_size",
    "cobs_decode",
    "cobs_encode",
    "cobs_wrap",
    "compare_runs",
    "compute_checksum",
    "compute_fft",
    "decode_ascii_log",
    "decode_binary_stream",
    "decode_can_asc",
    "export_csv",
    "export_jsonl",
    "generate_c99_header",
    "generate_cpp17_header",
    "generate_dbc_c99_header",
    "generate_icd_html",
    "generate_icd_markdown",
    "generate_python_codec",
    "generate_rust_module",
    "generate_wireshark_lua",
    "get_active_license_status",
    "issue_license",
    "parse_binary_spec",
    "parse_dbc",
    "render_diff_html_report",
    "render_html_report",
    "slip_decode",
    "slip_encode",
    "sniff_binary_stream",
    "verify_license",
]
