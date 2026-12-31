"""Real-time local telemetry streamer: 25 Hz simulator, localhost UDP & native POSIX serial."""

from collections import deque
import ctypes
import errno
import glob
import math
import os
import queue
import random
import select
import socket
import struct
import sys
import threading
import time
from typing import Any, Deque, Dict, List, Optional

from .checksum import compute_checksum
from .spec import BinarySpec, parse_binary_spec

try:
    import termios
    import tty

    _HAS_TERMIOS = True
except ImportError:  # pragma: no cover (Windows)
    termios = None  # type: ignore[assignment]
    tty = None  # type: ignore[assignment]
    _HAS_TERMIOS = False

if sys.platform == "win32":  # pragma: no cover (Windows)
    import winreg
else:
    winreg = None  # type: ignore[assignment]


class _Win32DCB(ctypes.Structure):
    """Exact 28-byte Win32 DCB layout for pure-stdlib Windows serial configuration."""

    _fields_ = [
        ("DCBlength", ctypes.c_uint32),
        ("BaudRate", ctypes.c_uint32),
        ("fBitFields", ctypes.c_uint32),
        ("wReserved", ctypes.c_uint16),
        ("XonLim", ctypes.c_uint16),
        ("XoffLim", ctypes.c_uint16),
        ("ByteSize", ctypes.c_uint8),
        ("Parity", ctypes.c_uint8),
        ("StopBits", ctypes.c_uint8),
        ("XonChar", ctypes.c_char),
        ("XoffChar", ctypes.c_char),
        ("ErrorChar", ctypes.c_char),
        ("EofChar", ctypes.c_char),
        ("EvtChar", ctypes.c_char),
        ("wReserved1", ctypes.c_uint16),
    ]


class _Win32CommTimeouts(ctypes.Structure):
    """Exact 20-byte Win32 COMMTIMEOUTS layout."""

    _fields_ = [
        ("ReadIntervalTimeout", ctypes.c_uint32),
        ("ReadTotalTimeoutMultiplier", ctypes.c_uint32),
        ("ReadTotalTimeoutConstant", ctypes.c_uint32),
        ("WriteTotalTimeoutMultiplier", ctypes.c_uint32),
        ("WriteTotalTimeoutConstant", ctypes.c_uint32),
    ]


class _Win32SerialPort:
    """Zero-dependency Windows serial port wrapper using kernel32 via ctypes."""

    _GENERIC_RW = 0xC0000000
    _OPEN_EXISTING = 3
    _INVALID_HANDLES = (None, 0, -1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)

    def __init__(self, port: str, baudrate: int, kernel32: Any = None) -> None:
        self._k32 = kernel32 if kernel32 is not None else ctypes.windll.kernel32  # type: ignore[attr-defined]
        dev_path = port if port.startswith("\\\\.\\") else f"\\\\.\\{port}"
        handle = self._k32.CreateFileW(dev_path, self._GENERIC_RW, 0, None, self._OPEN_EXISTING, 0, None)
        if handle in self._INVALID_HANDLES:
            raise OSError(f"Failed to open Windows serial port {port!r} (handle={handle!r}).")
        self._handle = handle
        try:
            dcb = _Win32DCB()
            dcb.DCBlength = ctypes.sizeof(_Win32DCB)
            if not self._k32.GetCommState(self._handle, ctypes.byref(dcb)):
                raise OSError(f"GetCommState failed for {port!r}.")
            dcb.BaudRate = int(baudrate)
            dcb.ByteSize = 8
            dcb.Parity = 0
            dcb.StopBits = 0
            dcb.fBitFields = (dcb.fBitFields & ~0x3030) | 0x0001  # fBinary=1, no flow-control pause
            if not self._k32.SetCommState(self._handle, ctypes.byref(dcb)):
                raise OSError(f"SetCommState failed for {port!r} @ {baudrate}.")
            timeouts = _Win32CommTimeouts(50, 1, 100, 1, 200)
            if not self._k32.SetCommTimeouts(self._handle, ctypes.byref(timeouts)):
                raise OSError(f"SetCommTimeouts failed for {port!r}.")
        except Exception:
            self.close()
            raise

    def read(self, size: int = 4096) -> bytes:
        if self._handle is None:
            return b""
        buf = ctypes.create_string_buffer(size)
        nread = ctypes.c_uint32(0)
        ok = self._k32.ReadFile(self._handle, buf, int(size), ctypes.byref(nread), None)
        if not ok:
            raise OSError("Windows serial ReadFile failed.")
        return buf.raw[: nread.value]

    def write(self, data: bytes) -> int:
        if self._handle is None:
            raise OSError("Windows serial port is closed.")
        nwritten = ctypes.c_uint32(0)
        ok = self._k32.WriteFile(self._handle, data, len(data), ctypes.byref(nwritten), None)
        if not ok:
            raise OSError("Windows serial WriteFile failed.")
        return int(nwritten.value)

    def close(self) -> None:
        h = self._handle
        if h is not None:
            self._handle = None
            try:
                self._k32.CloseHandle(h)
            except Exception:
                pass

MAX_CAPTURE_BYTES = 4 * 1024 * 1024  # 4 MB ring buffer for recorded raw .bin

LIVE_SIM_SPEC_YAML = """name: live_rover_sim
version: "1.0"
description: "Live simulated rover PID & IMU telemetry (synthetic live stream)"
sync: "AA 55"
endian: little
checksum: crc16_ccitt
checksum_scope: after_sync
timestamp_field: ts_ms
timestamp_unit: ms
seq_field: seq
sample_rate_hz: 25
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
  - name: gyro_z_dps10
    type: i16
    scale: 0.1
    unit: deg/s
  - name: vbat_mv
    type: u16
    scale: 0.001
    unit: V
    warn_min: 10.6
"""

_BAUD_MAP: Dict[int, int] = {}
if _HAS_TERMIOS:
    for _b in (9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600):
        _attr = getattr(termios, f"B{_b}", None)
        if _attr is not None:
            _BAUD_MAP[_b] = _attr


def list_serial_ports() -> List[str]:
    """Enumerate available serial devices using stdlib globs/winreg (zero pyserial dependency)."""
    if sys.platform == "darwin":
        patterns = ("/dev/cu.usb*", "/dev/cu.SLAB*", "/dev/cu.wchusb*", "/dev/cu.Bluetooth-Incoming-Port")
    elif sys.platform.startswith("linux"):
        patterns = ("/dev/ttyUSB*", "/dev/ttyACM*", "/dev/ttyAMA*")
    elif sys.platform == "win32":
        if winreg is None:
            return []
        ports: List[str] = []
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM") as key:
                idx = 0
                while True:
                    try:
                        _, value, _ = winreg.EnumValue(key, idx)
                        if value:
                            ports.append(str(value))
                        idx += 1
                    except OSError:
                        break
        except OSError:
            return []
        return sorted(set(ports))
    else:
        return []
    found: List[str] = []
    for pat in patterns:
        found.extend(sorted(glob.glob(pat)))
    return sorted(set(found))


def send_localhost_udp(port: int, payload: bytes) -> int:
    """Send raw bytes strictly to 127.0.0.1:<port> for local testing."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        return s.sendto(payload, ("127.0.0.1", int(port)))


class LiveStreamManager:
    """Thread-safe ring buffer, raw .bin recorder, and SSE fan-out for live binary telemetry."""

    def __init__(self, max_points: int = 300) -> None:
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._mode: str = "stopped"
        self._udp_port: Optional[int] = None
        self._serial_port: Optional[str] = None
        self._serial_fd: Optional[int] = None
        self._serial_win: Optional[_Win32SerialPort] = None
        self._serial_baud: Optional[int] = None
        self._spec: BinarySpec = parse_binary_spec(LIVE_SIM_SPEC_YAML)
        self._valid = 0
        self._corrupt = 0
        self._dropped = 0
        self._last_seq: Optional[int] = None
        self._start_ts = 0.0
        self._history: Deque[Dict[str, Any]] = deque(maxlen=max_points)
        self._capture = bytearray()
        self._rx_buf = bytearray()
        self._subscribers: List[queue.Queue] = []

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self._mode != "stopped",
                "mode": self._mode,
                "udp_port": self._udp_port,
                "serial_port": self._serial_port,
                "serial_baud": self._serial_baud,
                "spec_name": self._spec.name,
                "valid_frames": self._valid,
                "corrupt_frames": self._corrupt,
                "dropped_frames": self._dropped,
                "buffer_len": len(self._history),
                "capture_bytes": len(self._capture),
            }

    def get_capture_bytes(self) -> bytes:
        with self._lock:
            return bytes(self._capture)

    def _record_raw(self, data: bytes) -> None:
        with self._lock:
            self._capture.extend(data)
            if len(self._capture) > MAX_CAPTURE_BYTES:
                del self._capture[: len(self._capture) - MAX_CAPTURE_BYTES]

    def recent(self, limit: int = 60) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._history)[-limit:]

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=120)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _broadcast(self, event: Dict[str, Any]) -> None:
        with self._lock:
            dead: List[queue.Queue] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(event)
                except queue.Full:
                    try:
                        q.get_nowait()
                        q.put_nowait(event)
                    except Exception:
                        dead.append(q)
            for q in dead:
                if q in self._subscribers:
                    self._subscribers.remove(q)

    def send_serial(self, payload: bytes) -> int:
        with self._lock:
            fd = self._serial_fd
            win_port = self._serial_win
        if fd is not None:
            return os.write(fd, payload)
        if win_port is not None:
            return win_port.write(payload)
        raise ValueError("No active serial stream open.")

    def stop(self) -> Dict[str, Any]:
        self._stop_evt.set()
        th = self._thread
        if th is not None and th.is_alive():
            th.join(timeout=2.0)
        with self._lock:
            if self._serial_fd is not None:
                try:
                    os.close(self._serial_fd)
                except OSError:
                    pass
                self._serial_fd = None
            if self._serial_win is not None:
                self._serial_win.close()
                self._serial_win = None
            self._mode = "stopped"
            self._udp_port = None
            self._serial_port = None
            self._serial_baud = None
            self._thread = None
        return self.status()

    def _reset_counters(self, spec: BinarySpec) -> None:
        self._spec = spec
        self._valid = 0
        self._corrupt = 0
        self._dropped = 0
        self._last_seq = None
        self._history.clear()
        self._capture.clear()
        self._rx_buf.clear()
        self._start_ts = time.monotonic()

    def start_simulator(self, rate_hz: float = 25.0) -> Dict[str, Any]:
        self.stop()
        rate_hz = max(1.0, min(50.0, float(rate_hz)))
        with self._lock:
            self._reset_counters(parse_binary_spec(LIVE_SIM_SPEC_YAML))
            self._mode = "sim"
            self._stop_evt.clear()
            self._thread = threading.Thread(target=self._run_sim, args=(rate_hz,), daemon=True)
            self._thread.start()
        return self.status()

    def start_udp(self, port: int, spec_text: str) -> Dict[str, Any]:
        self.stop()
        spec = parse_binary_spec(spec_text)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", int(port)))
        sock.settimeout(0.25)
        actual_port = sock.getsockname()[1]
        with self._lock:
            self._reset_counters(spec)
            self._mode = "udp"
            self._udp_port = actual_port
            self._stop_evt.clear()
            self._thread = threading.Thread(target=self._run_udp, args=(sock,), daemon=True)
            self._thread.start()
        return self.status()

    def start_serial(self, port: str, baudrate: int, spec_text: str) -> Dict[str, Any]:
        """Open a POSIX serial device (termios) or Windows COM port (kernel32 ctypes)."""
        baud = int(baudrate)
        spec = parse_binary_spec(spec_text)
        self.stop()
        if _HAS_TERMIOS:
            fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            try:
                tty.setraw(fd)
                attrs = termios.tcgetattr(fd)
                bconst = _BAUD_MAP.get(baud, termios.B115200)
                attrs[4] = bconst
                attrs[5] = bconst
                attrs[2] |= termios.CLOCAL | termios.CREAD
                termios.tcsetattr(fd, termios.TCSANOW, attrs)
            except Exception:
                os.close(fd)
                raise

            with self._lock:
                self._reset_counters(spec)
                self._mode = "serial"
                self._serial_port = port
                self._serial_baud = baud
                self._serial_fd = fd
                self._stop_evt.clear()
                self._thread = threading.Thread(target=self._run_serial, args=(fd,), daemon=True)
                self._thread.start()
            return self.status()

        if sys.platform == "win32":
            win_port = _Win32SerialPort(port, baud)
            with self._lock:
                self._reset_counters(spec)
                self._mode = "serial"
                self._serial_port = port
                self._serial_baud = baud
                self._serial_win = win_port
                self._stop_evt.clear()
                self._thread = threading.Thread(target=self._run_serial_win, args=(win_port,), daemon=True)
                self._thread.start()
            return self.status()

        raise ValueError(f"Unsupported platform for native serial capture: {sys.platform}")

    def _ingest_stream_chunk(self, chunk: bytes) -> None:
        self._record_raw(chunk)
        spec = self._spec
        self._rx_buf.extend(chunk)
        flen = spec.frame_size
        if flen <= 0:
            self._rx_buf.clear()
            return
        sync = spec.sync
        while len(self._rx_buf) >= flen:
            if sync:
                idx = self._rx_buf.find(sync)
                if idx == -1:
                    keep = max(0, len(sync) - 1)
                    if keep:
                        del self._rx_buf[:-keep]
                    else:
                        self._rx_buf.clear()
                    return
                if idx > 0:
                    del self._rx_buf[:idx]
                if len(self._rx_buf) < flen:
                    return
            candidate = bytes(self._rx_buf[:flen])
            ok = self._ingest_frame_bytes(candidate, record=False)
            if ok:
                del self._rx_buf[:flen]
            else:
                del self._rx_buf[:1]

    def _ingest_frame_bytes(self, raw: bytes, record: bool = True) -> bool:
        if record:
            self._record_raw(raw)
        spec = self._spec
        if spec.is_multiplexed or len(raw) < spec.frame_size:
            with self._lock:
                self._corrupt += 1
            return False
        if spec.sync and raw[: spec.sync_size] != spec.sync:
            with self._lock:
                self._corrupt += 1
            return False
        pay_end = spec.sync_size + spec.payload_size
        scope_start = spec.sync_size if spec.checksum_scope == "after_sync" else 0
        if spec.checksum_bytes > 0:
            exp = compute_checksum(spec.checksum, raw[scope_start:pay_end])
            fmt_c = "B" if spec.checksum_bytes == 1 else (f"{spec.endian_prefix}H" if spec.checksum_bytes == 2 else f"{spec.endian_prefix}I")
            act = struct.unpack_from(fmt_c, raw, pay_end)[0]
            if exp != act:
                with self._lock:
                    self._corrupt += 1
                self._broadcast(
                    {
                        "kind": "corrupt",
                        "t": round(time.monotonic() - self._start_ts, 3),
                        "expected": f"0x{exp:X}",
                        "actual": f"0x{act:X}",
                        "valid": self._valid,
                        "corrupt": self._corrupt,
                        "dropped": self._dropped,
                    }
                )
                return False

        fixed_fields = [f for f in spec.fields if not f.is_var_tail]
        fmt = spec.endian_prefix + "".join(f.struct_char for f in fixed_fields)
        unpacked = struct.unpack_from(fmt, raw, spec.sync_size)
        vals: Dict[str, float] = {}
        seq_val: Optional[int] = None
        for f, rv in zip(fixed_fields, unpacked):
            if f.name == spec.seq_field:
                seq_val = int(rv)
            vals[f.name] = round(float(rv) * f.scale + f.offset, 5)

        t_rel = round(time.monotonic() - self._start_ts, 3)
        with self._lock:
            if seq_val is not None and self._last_seq is not None:
                diff = (seq_val - self._last_seq) & 0xFFFF
                if 1 < diff < 32768:
                    self._dropped += diff - 1
            if seq_val is not None:
                self._last_seq = seq_val
            self._valid += 1
            sample = {
                "kind": "frame",
                "t": t_rel,
                "seq": seq_val,
                "values": vals,
                "valid": self._valid,
                "corrupt": self._corrupt,
                "dropped": self._dropped,
                "capture_bytes": len(self._capture),
                "synthetic_demo": self._mode == "sim",
            }
            self._history.append(sample)
        self._broadcast(sample)
        return True

    def _run_sim(self, rate_hz: float) -> None:
        rng = random.Random(int(time.time()) & 0xFFFF)
        dt = 1.0 / rate_hz
        seq = 0
        fmt = "<HIhhhH"
        while not self._stop_evt.is_set():
            t = seq * dt
            cycle = t % 6.0
            target = 0 if cycle < 1.5 else (1600 if cycle < 4.0 else 800)
            speed = int(round(target + 220 * math.sin(2 * math.pi * 0.65 * t) * math.exp(-(cycle % 2.5)) + 35 * math.sin(2 * math.pi * 4.5 * t) + rng.gauss(0, 12)))
            gyro = int(round(260 * math.sin(2 * math.pi * 3.2 * t) + rng.gauss(0, 8)))
            vbat = int(round(11800 - 150 * math.sin(t * 0.3) + rng.gauss(0, 15)))
            if seq > 0 and seq % 90 == 0:
                vbat = 10320
            payload = struct.pack(fmt, seq & 0xFFFF, int(t * 1000) & 0xFFFFFFFF, target, speed, gyro, vbat)
            cs = compute_checksum("crc16_ccitt", payload)
            pkt = bytearray(b"\xAA\x55" + payload + struct.pack("<H", cs))
            if seq > 0 and seq % 55 == 0:
                pkt[-3] ^= 0x55
            self._ingest_frame_bytes(bytes(pkt))
            seq += 1
            time.sleep(dt)

    def _run_udp(self, sock: socket.socket) -> None:
        try:
            while not self._stop_evt.is_set():
                try:
                    data, _ = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if data:
                    self._ingest_frame_bytes(data)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _run_serial(self, fd: int) -> None:
        while not self._stop_evt.is_set():
            try:
                rlist, _, _ = select.select([fd], [], [], 0.2)
            except (OSError, ValueError):
                break
            if not rlist:
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                break
            if not chunk:
                continue
            self._ingest_stream_chunk(chunk)

    def _run_serial_win(self, win_port: _Win32SerialPort) -> None:
        while not self._stop_evt.is_set():
            try:
                chunk = win_port.read(4096)
            except OSError:
                break
            if not chunk:
                time.sleep(0.01)
                continue
            self._ingest_stream_chunk(chunk)
