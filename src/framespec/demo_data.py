"""Deterministic synthetic demo datasets for FrameSpec Pro v2.0.0 (all synthetic)."""

import math
import random
import struct
from typing import Any, Dict, Tuple

from .checksum import compute_checksum
from .decoder import pack_dbc_signal
from .framing import cobs_wrap
from .spec import parse_binary_spec, parse_dbc

SMARTCAR_SPEC_YAML = """name: smartcar_pid
version: "1.0"
description: "STM32 smart-car PID & IMU telemetry frame (synthetic demo)"
framing: sync
sync: "AA 55"
endian: little
checksum: crc16_ccitt
checksum_scope: after_sync
timestamp_field: ts_ms
timestamp_unit: ms
seq_field: seq
sample_rate_hz: 100
fields:
  - name: seq
    type: u16
    description: "Monotonic packet sequence counter"
  - name: ts_ms
    type: u32
    unit: ms
    description: "MCU tick timestamp"
  - name: target_mm_s
    type: i16
    scale: 0.001
    unit: m/s
    description: "Target wheel speed setpoint"
  - name: speed_mm_s
    type: i16
    scale: 0.001
    unit: m/s
    description: "Measured wheel speed"
  - name: steer_cdeg
    type: i16
    scale: 0.01
    unit: deg
    warn_min: -35
    warn_max: 35
    description: "Servo steering angle"
  - name: gyro_z_dps10
    type: i16
    scale: 0.1
    unit: deg/s
    description: "Yaw rate from IMU"
  - name: vbat_mv
    type: u16
    scale: 0.001
    unit: V
    warn_min: 10.6
    warn_max: 12.8
    description: "3S LiPo battery voltage"
  - name: flags
    type: bitfield
    width: u8
    description: "System status flags"
    bits:
      0: motor_enabled
      1: pid_locked
      2: battery_low
      3: imu_saturated
"""

DRONE_COBS_MUX_YAML = """name: drone_cobs_mux
version: "1.0"
description: "COBS-framed multi-message-ID drone telemetry (synthetic demo)"
framing: cobs
endian: little
checksum: crc16_modbus
checksum_scope: all
id_type: u8
id_field: msg_id
timestamp_field: ts_ms
timestamp_unit: ms
sample_rate_hz: 50
messages:
  - id: 0x01
    name: IMU
    description: "3-axis gyro & flight mode"
    fields:
      - name: ts_ms
        type: u32
        unit: ms
      - name: roll_cdeg
        type: i16
        scale: 0.01
        unit: deg
      - name: pitch_cdeg
        type: i16
        scale: 0.01
        unit: deg
      - name: mode
        type: u8
        enum:
          0: IDLE
          1: STABILIZE
          2: AUTO_WAYPOINT
          3: LAND
  - id: 0x02
    name: Battery
    description: "Pack voltage & current"
    fields:
      - name: ts_ms
        type: u32
        unit: ms
      - name: pack_mv
        type: u16
        scale: 0.001
        unit: V
        warn_min: 14.0
      - name: current_ca
        type: i16
        scale: 0.01
        unit: A
"""

CAN_EV_DBC = """VERSION ""
NS_ :

BS_:

BU_: VCU MCU BMS

BO_ 385 MotorStatus: 8 MCU
 SG_ MotorRPM : 0|16@1- (1,0) [-10000|10000] "rpm" VCU
 SG_ TorqueNm : 16|16@1- (0.1,0) [-500|500] "Nm" VCU
 SG_ BusVoltage : 39|16@0+ (0.1,0) [0|1000] "V" VCU
 SG_ PhaseCurrent : 55|16@0- (0.1,0) [-600|600] "A" VCU
 SG_ DriveState : 62|2@0+ (1,0) [0|3] "" VCU

VAL_ 385 DriveState 0 "OFF" 1 "READY" 2 "DRIVE" 3 "FAULT" ;
"""


def _build_smartcar_stream(tuned: bool = False, seed: int = 20261231) -> Tuple[str, bytes]:
    rng = random.Random(seed)
    spec = parse_binary_spec(SMARTCAR_SPEC_YAML)
    fmt = spec.endian_prefix + "".join(f.struct_char for f in spec.fields)
    buf = bytearray()

    if not tuned:
        buf.extend(bytes.fromhex("DE AD BE EF 12 34"))

    dropped_seqs = set() if tuned else {92, 93, 94}
    corrupt_seqs = set() if tuned else {60, 185}

    for seq in range(256):
        if seq in dropped_seqs:
            continue
        t = seq * 0.01
        ts_ms = 10000 + seq * 10
        target_mm_s = 0 if seq < 25 else 1800

        if seq < 25:
            speed_mm_s = int(round(rng.gauss(0, 4 if tuned else 6)))
        else:
            dt_step = t - 0.25
            zeta = 0.82 if tuned else 0.50
            wn = 12.5 if tuned else 11.0
            wd = wn * math.sqrt(1 - zeta * zeta)
            resp = 1.0 - math.exp(-zeta * wn * dt_step) * (
                math.cos(wd * dt_step) + (zeta / math.sqrt(1 - zeta * zeta)) * math.sin(wd * dt_step)
            )
            vib_amp = 10.0 if tuned else 38.0
            speed_mm_s = int(round(1800.0 * resp + vib_amp * math.sin(2.0 * math.pi * 12.0 * t) + rng.gauss(0, 4 if tuned else 8)))

        steer_cdeg = int(round(1400.0 * math.sin(2.0 * math.pi * 0.8 * t) + (40 if tuned else 180) * math.sin(2.0 * math.pi * 12.0 * t)))
        gyro_amp = 95.0 if tuned else 280.0
        gyro_val = gyro_amp * math.sin(2.0 * math.pi * 12.0 * t) + 85.0 * math.cos(2.0 * math.pi * 0.8 * t) + rng.gauss(0, 4 if tuned else 5)
        if not tuned and seq == 140:
            gyro_val = 1950.0
        gyro_z_dps10 = int(round(gyro_val))

        vbat_mv = 11880 - int(seq * 1.1) + int(round(rng.gauss(0, 8 if tuned else 12)))
        flags = 0x03
        if not tuned and 168 <= seq <= 172:
            vbat_mv = 10280 + (seq - 168) * 35
            flags |= 0x04
        if not tuned and seq == 140:
            flags |= 0x08

        payload = struct.pack(fmt, seq, ts_ms, target_mm_s, speed_mm_s, steer_cdeg, gyro_z_dps10, vbat_mv, flags)
        cs = compute_checksum(spec.checksum, payload)
        frame = bytearray(spec.sync + payload + struct.pack("<H", cs))

        if seq in corrupt_seqs:
            frame[-3] ^= 0x5A
        if not tuned and seq == 120:
            buf.extend(bytes.fromhex("FF 00 AA"))
        buf.extend(frame)
    return SMARTCAR_SPEC_YAML, bytes(buf)


def build_smartcar_demo() -> Tuple[str, bytes, Dict[str, Any]]:
    spec_yaml, raw = _build_smartcar_stream(tuned=False, seed=20261231)
    meta = {
        "id": "smartcar_pid",
        "title": "STM32 智能车 PID + IMU 二进制遥测（v1 含故障 · 模拟演示）",
        "mode": "binary",
        "synthetic_demo": True,
        "description": "256 步 @ 100 Hz，注入：前置噪声、2 处 CRC 错帧、3 帧丢包、12 Hz 机械共振、电池压降越界、陀螺仪毛刺。",
    }
    return spec_yaml, raw, meta


def build_smartcar_v2_demo() -> Tuple[str, bytes, Dict[str, Any]]:
    spec_yaml, raw = _build_smartcar_stream(tuned=True, seed=20261232)
    meta = {
        "id": "smartcar_pid_v2",
        "title": "STM32 智能车 PID v2 调优固件（零错帧低超调 · 模拟演示）",
        "mode": "binary",
        "synthetic_demo": True,
        "description": "阻尼比 ζ 从 0.50 调优至 0.82、消除 CRC 错帧与丢包，用于 A/B 回归门禁演示。",
    }
    return spec_yaml, raw, meta


def build_drone_cobs_mux_demo() -> Tuple[str, bytes, Dict[str, Any]]:
    """Build a COBS-framed multi-message-ID stream (IMU 0x01 + Battery 0x02)."""
    buf = bytearray()
    for i in range(100):
        t = i * 0.02
        ts_ms = 5000 + i * 20
        roll = int(round(850 * math.sin(2 * math.pi * 1.1 * t)))
        pitch = int(round(420 * math.cos(2 * math.pi * 0.7 * t)))
        mode = 0 if i < 10 else (1 if i < 40 else (2 if i < 85 else 3))
        imu_body = struct.pack("<BIhhB", 0x01, ts_ms, roll, pitch, mode)
        cs = compute_checksum("crc16_modbus", imu_body)
        buf.extend(cobs_wrap(imu_body + struct.pack("<H", cs)))

        if i % 2 == 0:
            pack_mv = 15800 - i * 12 if i != 60 else 13650
            curr_ca = int(round(1200 + 350 * math.sin(2 * math.pi * 0.5 * t)))
            bat_body = struct.pack("<BIHh", 0x02, ts_ms, pack_mv, curr_ca)
            cs2 = compute_checksum("crc16_modbus", bat_body)
            buf.extend(cobs_wrap(bat_body + struct.pack("<H", cs2)))

    meta = {
        "id": "drone_cobs_mux",
        "title": "无人机 COBS + 多消息 ID 遥测（IMU + Battery · 模拟演示）",
        "mode": "binary",
        "synthetic_demo": True,
        "description": "COBS (0x00 分隔) + crc16_modbus，同一串口混合复用 0x01 IMU（含飞行模式枚举）与 0x02 Battery（含压降告警）。",
    }
    return DRONE_COBS_MUX_YAML, bytes(buf), meta


def build_mystery_sensor_bin() -> bytes:
    """Build an unlabeled raw binary stream (0xEB 90 + u16 seq + u32 ts_ms + 3x i16 + crc16_modbus BE)."""
    rng = random.Random(777)
    buf = bytearray(bytes.fromhex("99 13 00 42"))  # leading junk
    for seq in range(80):
        t = seq * 0.01
        ts_ms = 2000 + seq * 10
        ax = int(round(1200 * math.sin(2 * math.pi * 3.0 * t) + rng.gauss(0, 10)))
        ay = int(round(800 * math.cos(2 * math.pi * 1.5 * t) + rng.gauss(0, 8)))
        temp = int(round(250 + 5 * math.sin(t)))
        payload = struct.pack("<HIhhh", seq, ts_ms, ax, ay, temp)
        cs = compute_checksum("crc16_modbus", payload)
        buf.extend(b"\xEB\x90" + payload + struct.pack("<H", cs))
    return bytes(buf)


def build_can_ev_demo() -> Tuple[str, str, Dict[str, Any]]:
    dbc = parse_dbc(CAN_EV_DBC, name="ev_motor_can")
    msg = dbc.messages[385]
    lines = [
        "date Thu Dec 31 10:00:00 2026",
        "base hex  timestamps absolute",
        "// Synthetic demo CAN trace generated by FrameSpec",
    ]
    for i in range(128):
        t = i * 0.02
        rpm = 3000.0 * (1.0 - math.exp(-t * 2.2)) + 180.0 * math.sin(2.0 * math.pi * 6.0 * t)
        torque = 120.0 * math.exp(-t * 0.9) + 18.0 * math.sin(2.0 * math.pi * 2.0 * t)
        bus_v = 398.5 - 8.5 * math.exp(-((t - 1.2) ** 2) / 0.08)
        phase_i = 165.0 * math.exp(-t * 0.7) + 12.0 * math.sin(2.0 * math.pi * 6.0 * t)
        state = 0 if i < 6 else (1 if i < 16 else 2)
        if i == 55:
            lines.append(f"{t:8.4f} 1  181 Rx d 4 10 20 30 40")
            continue
        payload = bytearray(8)
        pack_dbc_signal(payload, msg.signals[0], rpm)
        pack_dbc_signal(payload, msg.signals[1], torque)
        pack_dbc_signal(payload, msg.signals[2], bus_v)
        pack_dbc_signal(payload, msg.signals[3], phase_i)
        pack_dbc_signal(payload, msg.signals[4], state)
        lines.append(f"{t:8.4f} 1  181 Rx d 8 {' '.join(f'{b:02X}' for b in payload)}")
        if i == 30:
            lines.append(f"{t + 0.005:8.4f} 1  7DF Rx d 8 02 01 0C 00 00 00 00 00")

    meta = {
        "id": "can_ev_motor",
        "title": "电驱 CAN 总线 DBC + ASC 混编解码（含 VAL_ 枚举 · 模拟演示）",
        "mode": "can_dbc",
        "synthetic_demo": True,
        "description": "128 帧 @ 50 Hz，混合 Intel (@1) / Motorola (@0) 信号与 DriveState 枚举值表，含 DLC 错帧。",
    }
    return CAN_EV_DBC, "\n".join(lines) + "\n", meta


def build_ascii_kv_demo() -> Tuple[str, Dict[str, Any]]:
    rng = random.Random(42)
    lines = ["# Synthetic demo UART key=value telemetry log generated by FrameSpec"]
    for i in range(128):
        t = i * 0.01
        if i in (33, 88):
            lines.append("WARN: <garbage UART framing noise> ###")
            continue
        target = 0.0 if i < 20 else 50.0
        temp = target * (1.0 - math.exp(-(t - 0.2) * 3.0)) if i >= 20 else 0.0
        temp += 1.4 * math.sin(2.0 * math.pi * 8.0 * t) + rng.gauss(0, 0.25)
        pwm = max(0.0, min(100.0, (target - temp) * 4.5 + 12.0))
        lines.append(f"ts_ms={i * 10} target={target:.2f} actual={temp:.2f} pwm={pwm:.1f}")

    meta = {
        "id": "uart_pid_kv",
        "title": "UART key=value 温控日志（模拟演示数据）",
        "mode": "ascii",
        "synthetic_demo": True,
        "description": "128 行 @ 100 Hz，免 Schema 自动提取字段，容忍 2 行串口乱码。",
    }
    return "\n".join(lines) + "\n", meta


def get_demo_catalog() -> list:
    _, _, m1 = build_smartcar_demo()
    _, _, m2 = build_smartcar_v2_demo()
    _, _, m3 = build_drone_cobs_mux_demo()
    _, _, m4 = build_can_ev_demo()
    _, m5 = build_ascii_kv_demo()
    return [m1, m2, m3, m4, m5]
