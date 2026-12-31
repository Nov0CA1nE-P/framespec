# FrameSpec Pro v2.0.0

[![CI](https://github.com/Nov0CA1nE-P/framespec/actions/workflows/ci.yml/badge.svg)](https://github.com/Nov0CA1nE-P/framespec/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-0ea5e9)](https://nov0ca1ne-p.github.io/framespec/)
[![Release](https://img.shields.io/github/v/release/Nov0CA1nE-P/framespec?color=10b981)](https://github.com/Nov0CA1nE-P/framespec/releases/latest)

**Zero-dependency, single-file (~125 KB `.pyz`) local protocol workbench** for embedded, robotics, drone, GNSS, and automotive CAN engineers.

- **Live Demo & Interactive Reports**: https://nov0ca1ne-p.github.io/framespec/
- **Direct Download (`.pyz` / `.whl` + SHA256)**: https://github.com/Nov0CA1nE-P/framespec/releases/latest

---

## Quickstart (Zero Install)

```sh
# Option A: Standalone single-file executable zipapp (~125 KB)
python3 framespec.pyz serve --port 8765 --open

# Option B: Standard Python wheel
pip install framespec_pro-2.0.0-py3-none-any.whl
framespec serve --port 8765 --open
```

CLI examples:

```sh
# Zero-hint Auto-Sniff on a real u-blox GNSS capture (returns exit code 3 on no match)
python3 framespec.pyz sniff --data evidence/real_datasets/pygpsdata-NAV.log

# Generate strict zero-heap C99 header (free in Community tier)
python3 framespec.pyz codegen --spec output/demo_bundle/smartcar_pid.yaml --lang c99

# Run A/B regression CI diff gate (PASS=0, FAIL=1; --demo-eval unlocks built-in demos)
python3 framespec.pyz diff --demo-eval \
  --spec output/demo_bundle/smartcar_pid.yaml \
  --baseline output/demo_bundle/smartcar_pid.bin \
  --candidate output/demo_bundle/smartcar_pid_v2.bin
```

---

## Key Capabilities

- **Auto-Sniff (fixed-stride, variable-length `id+len`, COBS)**: Automatically detects sync header, endianness, and 12 standard checksums (`crc16_ccitt`, `crc16_modbus`, `crc16_xmodem`, `crc16_mcrf4xx`, `fletcher8`, `fletcher16`, `crc32`, `crc8`, `crc8_maxim`, `xor8`, `sum8`, `none`). Includes degenerate/stuck-line and ASCII false-positive guards (`0/200` FP on 512B random, `0/256` FP on constant-byte streams).
- **Real CAN / DBC & GNSS**: Supports Intel/Motorola bit extraction, multiplexing (`M`/`m`), `SIG_VALTYPE_` floats, `cp1252` fallback, `candump` (incl. CAN-FD), SavvyCAN GVRET `.csv`, and PCAN/CarBus `.trc`.
- **Native Zero-`pyserial` Serial & Packet Builder**: POSIX `termios` (macOS/Linux) and Win32 `kernel32` `ctypes` (Windows; unit-tested via mock, physical COM hardware pending user test). Local `127.0.0.1` UDP loopback Packet Builder.
- **6-Target Codegen & Wireshark `.pcap`**: Strict C99, C++17 (`-Wall -Wextra -Werror`), Rust `#![no_std]` (CI-verified with real `rustc --edition=2018,2021 -D warnings` + round-trip unit tests), Python 3 codec, Wireshark Lua dissector (CI-verified with real `tshark` on single-frame & multiplexed `.pcap`, auto-bound to UDP `5555`), and printable HTML/Markdown ICD.
- **100k+ fps Local Canvas Scope**: Min-Max envelope decimation, dual-cursor `Δt`/`Hz`/`Δy`, Hann FFT + step-response metrics, and local HTTP security (`Host` allowlist, CSRF token, `Origin`/`Referer` check, `16 MB` body cap, path traversal guard).
- **Offline Ed25519 Licensing (`FS2`)**: Client embeds **only** the production Ed25519 public key (zero private seed ships, ignores `FRAMESPEC_PUBLIC_KEY` env override). Honest note: pure-Python distribution cannot stop a user from editing source code directly.

---

## External Oracle Verification (Split Transparently)

Run `uv run --no-project --with cantools --with pyubx2 python3 tests/verify_against_oracles.py`:

| Category | Reference Oracle | Result |
|---|---|---|
| Real u-blox GNSS captures (4 NAV msgs) | `pyubx2` | **113 frames / 692 field checks, 0 mismatches** (`BADCK2`: 2 corrupt detected) |
| Real ThinkCity EV CAN capture (same 107 frames × 2 formats) | `cantools` | **107 frames / 315 unique checks, 0 mismatches** (`CarBusAnalyzer.trc`: 55 frames format check) |
| 9 real automotive `.dbc` files + fixed-seed(`42`) random payloads | `cantools` | **2,958 signal checks, 0 mismatches** |

---

## Development & Verification

```sh
# Run all 6 gates: unit tests, oracles, rebuild .pyz/.whl, parity, node --check, seed leak scan
bash tools/check.sh
```

See [LICENSE](LICENSE) for Community vs. Pro commercial licensing terms and [evidence/real_datasets/SOURCES.md](evidence/real_datasets/SOURCES.md) for third-party sample dataset attribution.

---

## 中文简介

**FrameSpec Pro v2.0.0** 是零第三方依赖、单文件约 **125 KB** 的本地嵌入式/机器人/CAN 协议工程工作台：支持未知 `.bin` 定长/变长/COBS 自动逆向嗅探、真实 u-blox 与车规 CAN/DBC 解析、免 `pyserial` 原生串口（macOS/Linux/Windows）、发包器、A/B CI 回归门禁、6 端代码与 Wireshark `.pcap`/`.lua` 导出，以及纯离线 Ed25519 授权。

- **在线演示与落地页**：https://nov0ca1ne-p.github.io/framespec/
- **下载发行包**：https://github.com/Nov0CA1nE-P/framespec/releases/latest
- **早鸟与协议反馈**：通过仓库 Issues 提交（切勿在公开 Issue 填写私人邮箱或未脱敏日志）。
