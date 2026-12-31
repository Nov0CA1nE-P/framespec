"""Built-in industrial protocol templates & curated real open-source hardware captures."""

from importlib import resources
from pathlib import Path
from typing import Any, Dict, List, Tuple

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

MODBUS_RTU_READ_RESP_YAML = """name: modbus_rtu_fc03
version: "1.0"
description: "Modbus RTU Holding Register Response template (CRC-16/Modbus LE)"
framing: sync
sync: "01 03"
endian: big
checksum: crc16_modbus
checksum_scope: all
length_type: u8
sample_rate_hz: 10
fields:
  - name: payload
    type: bytes
"""

SMARTCAR_TEMPLATE_YAML = """name: smartcar_pid
version: "1.0"
description: "STM32 SmartCar PID & IMU binary telemetry frame"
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
  - name: ts_ms
    type: u32
    unit: ms
  - name: target_mm_s
    type: i16
    scale: 0.001
    unit: m/s
  - name: speed_mm_s
    type: i16
    scale: 0.001
    unit: m/s
  - name: steer_cdeg
    type: i16
    scale: 0.01
    unit: deg
    warn_min: -35
    warn_max: 35
  - name: gyro_z_dps10
    type: i16
    scale: 0.1
    unit: deg/s
  - name: vbat_mv
    type: u16
    scale: 0.001
    unit: V
    warn_min: 10.6
    warn_max: 12.8
  - name: flags
    type: bitfield
    width: u8
    bits:
      0: motor_enabled
      1: pid_locked
      2: battery_low
      3: imu_saturated
"""

COBS_SENSOR_MUX_YAML = """name: cobs_imu_mux
version: "1.0"
description: "COBS-framed multi-message telemetry (0x00 delimiter)"
framing: cobs
endian: little
checksum: crc16_ccitt
checksum_scope: all
id_type: u8
sample_rate_hz: 50
messages:
  - id: 0x01
    name: IMU
    fields:
      - name: seq
        type: u16
      - name: roll_cdeg
        type: i16
        scale: 0.01
        unit: deg
      - name: pitch_cdeg
        type: i16
        scale: 0.01
        unit: deg
      - name: vbat_mv
        type: u16
        scale: 0.001
        unit: V
  - id: 0x02
    name: STATUS
    fields:
      - name: seq
        type: u16
      - name: mode
        type: u8
        enum:
          0: IDLE
          1: ARMED
          2: AUTO
      - name: rssi_dbm
        type: i8
        unit: dBm
"""

MINIMAL_DBC_TEMPLATE = """VERSION ""
BS_:
BU_: MCU INV

BO_ 256 MotorState: 8 MCU
 SG_ MotorSpeed : 0|16@1- (1,0) [-10000|10000] "rpm" INV
 SG_ PhaseCurrent : 16|16@1- (0.1,0) [-500|500] "A" INV
 SG_ Mode : 32|4@1+ (1,0) [0|15] "" INV

VAL_ 256 Mode 0 "OFF" 1 "READY" 2 "RUN" 3 "FAULT" ;
"""


def _read_sample_bytes(filename: str) -> bytes:
    """Read bundled real open-source hardware sample cleanly from source or .pyz zipapp."""
    try:
        return resources.files("framespec").joinpath(f"real_samples/{filename}").read_bytes()
    except Exception:
        fallback = Path(__file__).resolve().parent / "real_samples" / filename
        return fallback.read_bytes()


def load_real_ubx_mixed_demo() -> Tuple[str, bytes, Dict[str, Any]]:
    raw = _read_sample_bytes("ubx_mixed_real.bin")
    meta = {
        "id": "real_ubx_nav",
        "title": "真实硬件：u-blox GNSS UBX+NMEA 混排流",
        "mode": "binary",
        "synthetic_demo": False,
        "source_repo": "semuconsulting/pyubx2 (BSD-3-Clause)",
        "source_file": "tests/pygpsdata-MIXED.log (前 12 KB 实采切片)",
        "description": "真实 u-blox 接收机 NMEA 文本与 UBX 二进制混排抓包（前 12 KB 切片），4 种 NAV 消息已与 pyubx2 逐帧对比 0 偏差（其余消息类型暂未纳入 Schema）。",
    }
    return UBX_NAV_SPEC_YAML, raw, meta


def load_real_ev_can_demo() -> Tuple[str, str, Dict[str, Any]]:
    dbc_text = _read_sample_bytes("ev_thinkcity_real.dbc").decode("utf-8", errors="replace")
    log_text = _read_sample_bytes("ev_thinkcity_real.log").decode("utf-8", errors="replace")
    meta = {
        "id": "real_ev_can_thinkcity",
        "title": "真实硬件：ThinkCity 电动车 CAN candump",
        "mode": "can_dbc",
        "synthetic_demo": False,
        "source_repo": "collin80/SavvyCAN (MIT)",
        "source_file": "examples/candump.log + ThinkCity.dbc (前 600 帧实采切片)",
        "description": "真实电动车 CAN 总线 candump 抓包与对应 22 条 DBC 报文定义（前 600 帧切片），已与 cantools 逐信号对比 0 偏差。",
    }
    return dbc_text, log_text, meta


def load_real_ubx_nav_raw() -> bytes:
    """Return 2,920-byte real u-blox NAV stream (ideal for zero-hint Auto-Sniff)."""
    return _read_sample_bytes("ubx_nav_real.bin")


def get_template_catalog() -> List[Dict[str, str]]:
    return [
        {
            "id": "ubx_nav",
            "mode": "binary",
            "title": "u-blox UBX GNSS (B5 62 + fletcher8 + varlen)",
            "content": UBX_NAV_SPEC_YAML,
        },
        {
            "id": "smartcar_pid",
            "mode": "binary",
            "title": "STM32 SmartCar PID + IMU (AA 55 + CRC16-CCITT)",
            "content": SMARTCAR_TEMPLATE_YAML,
        },
        {
            "id": "cobs_imu_mux",
            "mode": "binary",
            "title": "COBS 多消息复用遥测 (0x00 定界 + CRC16)",
            "content": COBS_SENSOR_MUX_YAML,
        },
        {
            "id": "modbus_rtu",
            "mode": "binary",
            "title": "Modbus RTU 读保持寄存器 (CRC16-Modbus)",
            "content": MODBUS_RTU_READ_RESP_YAML,
        },
        {
            "id": "can_dbc_minimal",
            "mode": "can_dbc",
            "title": "CAN DBC 最小模板 (BO_ / SG_ / VAL_)",
            "content": MINIMAL_DBC_TEMPLATE,
        },
    ]


def get_real_demo_catalog() -> List[Dict[str, Any]]:
    return [
        {
            "id": "real_ubx_nav",
            "title": "真实硬件：u-blox GNSS UBX+NMEA 混排流",
            "mode": "binary",
            "synthetic_demo": False,
            "source_repo": "semuconsulting/pyubx2 (BSD-3-Clause)",
            "description": "真实 u-blox 二进制抓包，含 NAV-PVT/POSLLH/STATUS/DOP 与真实 NMEA 干扰。",
        },
        {
            "id": "real_ev_can_thinkcity",
            "title": "真实硬件：ThinkCity 电动车 CAN 总线",
            "mode": "can_dbc",
            "synthetic_demo": False,
            "source_repo": "collin80/SavvyCAN (MIT)",
            "description": "真实电动车 CAN candump 抓包 + 22 条实车 DBC 报文。",
        },
    ]
