"""Standard embedded checksum and CRC implementations (9 algorithms, zero external deps)."""

from typing import Callable, Dict
import zlib


def crc16_ccitt(data: bytes) -> int:
    """CRC-16/CCITT-FALSE: poly=0x1021, init=0xFFFF, non-reflected. Check("123456789")=0x29B1."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


def crc16_modbus(data: bytes) -> int:
    """CRC-16/MODBUS: poly=0xA001 (reflected 0x8005), init=0xFFFF. Check("123456789")=0x4B37."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if (crc & 0x0001) else (crc >> 1)
    return crc & 0xFFFF


def crc16_xmodem(data: bytes) -> int:
    """CRC-16/XMODEM: poly=0x1021, init=0x0000, non-reflected. Check("123456789")=0x31C3."""
    crc = 0x0000
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


def crc32_ieee(data: bytes) -> int:
    """CRC-32/ISO-HDLC (IEEE 802.3). Check("123456789")=0xCBF43926."""
    return zlib.crc32(data) & 0xFFFFFFFF


def crc8(data: bytes) -> int:
    """CRC-8 (SMBus/ATM): poly=0x07, init=0x00, non-reflected. Check("123456789")=0xF4."""
    crc = 0x00
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if (crc & 0x80) else (crc << 1) & 0xFF
    return crc


def crc8_maxim(data: bytes) -> int:
    """CRC-8/MAXIM-DOW (1-Wire): poly=0x8C (reflected 0x31), init=0x00. Check("123456789")=0xA1."""
    crc = 0x00
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc >> 1) ^ 0x8C) & 0xFF if (crc & 0x01) else (crc >> 1) & 0xFF
    return crc


def xor8(data: bytes) -> int:
    """8-bit longitudinal XOR checksum."""
    acc = 0
    for byte in data:
        acc ^= byte
    return acc & 0xFF


def sum8(data: bytes) -> int:
    """8-bit modular sum checksum."""
    return sum(data) & 0xFF


def fletcher16(data: bytes) -> int:
    """Fletcher-16 checksum (mod 255). Check("abcde")=0xC8F0."""
    sum1 = 0
    sum2 = 0
    for byte in data:
        sum1 = (sum1 + byte) % 255
        sum2 = (sum2 + sum1) % 255
    return ((sum2 << 8) | sum1) & 0xFFFF


def fletcher8(data: bytes) -> int:
    """8-bit Fletcher checksum (u-blox UBX CK_A/CK_B, mod 256).

    Returned as (ck_b << 8) | ck_a so little-endian <H matches wire order [CK_A, CK_B].
    Check("123456789")=0x15DD.
    """
    ck_a = 0
    ck_b = 0
    for byte in data:
        ck_a = (ck_a + byte) & 0xFF
        ck_b = (ck_b + ck_a) & 0xFF
    return ((ck_b << 8) | ck_a) & 0xFFFF


def crc16_mcrf4xx(data: bytes) -> int:
    """CRC-16/MCRF4XX (X.25 / MAVLink base): poly=0x8408 (reflected 0x1021), init=0xFFFF. Check("123456789")=0x6F91."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if (crc & 0x0001) else (crc >> 1)
    return crc & 0xFFFF


CHECKSUMS: Dict[str, Callable[[bytes], int]] = {
    "none": lambda _data: 0,
    "crc16_ccitt": crc16_ccitt,
    "crc16_modbus": crc16_modbus,
    "crc16_xmodem": crc16_xmodem,
    "crc16_mcrf4xx": crc16_mcrf4xx,
    "crc32": crc32_ieee,
    "crc8": crc8,
    "crc8_maxim": crc8_maxim,
    "xor8": xor8,
    "sum8": sum8,
    "fletcher16": fletcher16,
    "fletcher8": fletcher8,
}

CHECKSUM_SIZES: Dict[str, int] = {
    "none": 0,
    "crc16_ccitt": 2,
    "crc16_modbus": 2,
    "crc16_xmodem": 2,
    "crc16_mcrf4xx": 2,
    "crc32": 4,
    "crc8": 1,
    "crc8_maxim": 1,
    "xor8": 1,
    "sum8": 1,
    "fletcher16": 2,
    "fletcher8": 2,
}

CHECKSUM_TEST_VECTORS: Dict[str, Dict[str, str]] = {
    "none": {"input": "123456789", "expected": "0x0"},
    "crc16_ccitt": {"input": "123456789", "expected": "0x29B1"},
    "crc16_modbus": {"input": "123456789", "expected": "0x4B37"},
    "crc16_xmodem": {"input": "123456789", "expected": "0x31C3"},
    "crc16_mcrf4xx": {"input": "123456789", "expected": "0x6F91"},
    "crc32": {"input": "123456789", "expected": "0xCBF43926"},
    "crc8": {"input": "123456789", "expected": "0xF4"},
    "crc8_maxim": {"input": "123456789", "expected": "0xA1"},
    "xor8": {"input": "123456789", "expected": "0x31"},
    "sum8": {"input": "123456789", "expected": "0xDD"},
    "fletcher16": {"input": "abcde", "expected": "0xC8F0"},
    "fletcher8": {"input": "123456789", "expected": "0x15DD"},
}


def checksum_size(name: str) -> int:
    key = (name or "none").strip().lower()
    if key not in CHECKSUM_SIZES:
        supported = ", ".join(CHECKSUM_SIZES.keys())
        raise ValueError(f"Unsupported checksum '{name}'. Supported: {supported}")
    return CHECKSUM_SIZES[key]


def compute_checksum(name: str, data: bytes) -> int:
    key = (name or "none").strip().lower()
    if key not in CHECKSUMS:
        supported = ", ".join(CHECKSUMS.keys())
        raise ValueError(f"Unsupported checksum '{name}'. Supported: {supported}")
    return CHECKSUMS[key](data)
