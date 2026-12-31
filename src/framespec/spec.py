"""Protocol schema v1.0 parser/validator (YAML subset / JSON + CAN DBC w/ VAL_ enums)."""

from dataclasses import dataclass, field
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .checksum import CHECKSUM_SIZES


class SpecError(ValueError):
    """Raised when a binary protocol spec or DBC definition is invalid."""


TYPE_INFO: Dict[str, Tuple[str, int, bool, bool]] = {
    # type_name: (struct_char, byte_size, is_signed, is_float)
    "u8": ("B", 1, False, False),
    "i8": ("b", 1, True, False),
    "u16": ("H", 2, False, False),
    "i16": ("h", 2, True, False),
    "u32": ("I", 4, False, False),
    "i32": ("i", 4, True, False),
    "f32": ("f", 4, True, True),
    "f64": ("d", 8, True, True),
}

C_TYPES: Dict[str, str] = {
    "u8": "uint8_t",
    "i8": "int8_t",
    "u16": "uint16_t",
    "i16": "int16_t",
    "u32": "uint32_t",
    "i32": "int32_t",
    "f32": "float",
    "f64": "double",
}

RUST_TYPES: Dict[str, str] = {
    "u8": "u8",
    "i8": "i8",
    "u16": "u16",
    "i16": "i16",
    "u32": "u32",
    "i32": "i32",
    "f32": "f32",
    "f64": "f64",
}

PALETTE = [
    "#38bdf8",
    "#34d399",
    "#fbbf24",
    "#a78bfa",
    "#f472b6",
    "#fb923c",
    "#2dd4bf",
    "#60a5fa",
    "#e879f9",
    "#facc15",
]

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
UNIT_SCALE = {"s": 1.0, "ms": 1e-3, "us": 1e-6}
VALID_FRAMINGS = ("sync", "cobs", "slip")


@dataclass
class FieldSpec:
    name: str
    field_type: str  # u8/i8/u16/i16/u32/i32/f32/f64/bytes/ascii
    is_bitfield: bool = False
    is_var_tail: bool = False
    scale: float = 1.0
    offset: float = 0.0
    unit: str = ""
    bits: Dict[int, str] = field(default_factory=dict)
    enum_map: Dict[int, str] = field(default_factory=dict)
    warn_min: Optional[float] = None
    warn_max: Optional[float] = None
    description: str = ""
    byte_offset: int = 0
    byte_size: int = 1
    color: str = "#38bdf8"

    @property
    def struct_char(self) -> str:
        return TYPE_INFO[self.field_type][0]

    @property
    def c_type(self) -> str:
        if self.is_var_tail:
            return "uint8_t"
        return C_TYPES[self.field_type]

    @property
    def rust_type(self) -> str:
        return RUST_TYPES.get(self.field_type, "u8")

    @property
    def is_float(self) -> bool:
        return (not self.is_var_tail) and TYPE_INFO[self.field_type][3]

    @property
    def is_signed(self) -> bool:
        return (not self.is_var_tail) and TYPE_INFO[self.field_type][2]

    def to_dict(self) -> Dict[str, Any]:
        declared = "bitfield" if self.is_bitfield else self.field_type
        return {
            "name": self.name,
            "type": declared,
            "wire_type": self.field_type,
            "is_var_tail": self.is_var_tail,
            "scale": self.scale,
            "offset": self.offset,
            "unit": self.unit,
            "bits": {str(k): v for k, v in sorted(self.bits.items())},
            "enum": {str(k): v for k, v in sorted(self.enum_map.items())},
            "warn_min": self.warn_min,
            "warn_max": self.warn_max,
            "description": self.description,
            "byte_offset": self.byte_offset,
            "byte_size": self.byte_size,
            "color": self.color,
        }


@dataclass
class MessageSpec:
    msg_id: int
    name: str
    fields: List[FieldSpec]
    description: str = ""
    payload_offset: int = 0  # offset after header (sync + optional msg_id/len)

    @property
    def fixed_payload_size(self) -> int:
        return sum(f.byte_size for f in self.fields if not f.is_var_tail)

    @property
    def has_var_tail(self) -> bool:
        return any(f.is_var_tail for f in self.fields)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.msg_id,
            "id_hex": f"0x{self.msg_id:02X}",
            "name": self.name,
            "description": self.description,
            "fixed_payload_size": self.fixed_payload_size,
            "has_var_tail": self.has_var_tail,
            "fields": [f.to_dict() for f in self.fields],
        }


@dataclass
class BinarySpec:
    name: str
    sync: bytes
    endian: str
    checksum: str
    checksum_scope: str  # "after_sync" | "all"
    fields: List[FieldSpec]
    timestamp_field: Optional[str] = None
    timestamp_unit: str = "ms"
    seq_field: Optional[str] = None
    sample_rate_hz: Optional[float] = None
    description: str = ""
    version: str = "1.0"
    framing: str = "sync"  # "sync" | "cobs" | "slip"
    id_type: Optional[str] = None  # u8 | u16 when multiplexed
    id_field: Optional[str] = None
    length_type: Optional[str] = None  # u8 | u16 for variable-length sync frames
    messages: List[MessageSpec] = field(default_factory=list)

    @property
    def is_multiplexed(self) -> bool:
        return len(self.messages) > 0 and self.id_type is not None

    @property
    def id_size(self) -> int:
        return TYPE_INFO[self.id_type][1] if self.id_type else 0

    @property
    def length_size(self) -> int:
        return TYPE_INFO[self.length_type][1] if self.length_type else 0

    @property
    def endian_prefix(self) -> str:
        return "<" if self.endian == "little" else ">"

    @property
    def sync_size(self) -> int:
        return len(self.sync) if self.framing == "sync" else 0

    @property
    def payload_size(self) -> int:
        return sum(f.byte_size for f in self.fields if not f.is_var_tail)

    @property
    def has_var_tail(self) -> bool:
        return any(f.is_var_tail for f in self.fields)

    @property
    def checksum_bytes(self) -> int:
        return CHECKSUM_SIZES[self.checksum]

    @property
    def frame_size(self) -> int:
        return self.sync_size + self.payload_size + self.checksum_bytes

    def get_message_by_id(self, msg_id: int) -> Optional[MessageSpec]:
        for m in self.messages:
            if m.msg_id == msg_id:
                return m
        return None

    def get_field(self, name: str) -> Optional[FieldSpec]:
        for f in self.fields:
            if f.name == name:
                return f
        for m in self.messages:
            for f in m.fields:
                if f.name == name:
                    return f
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "framing": self.framing,
            "sync_hex": " ".join(f"{b:02X}" for b in self.sync),
            "sync_size": self.sync_size,
            "endian": self.endian,
            "checksum": self.checksum,
            "checksum_scope": self.checksum_scope,
            "checksum_bytes": self.checksum_bytes,
            "payload_size": self.payload_size,
            "frame_size": self.frame_size,
            "has_var_tail": self.has_var_tail,
            "is_multiplexed": self.is_multiplexed,
            "id_type": self.id_type,
            "id_field": self.id_field,
            "length_type": self.length_type,
            "timestamp_field": self.timestamp_field,
            "timestamp_unit": self.timestamp_unit,
            "seq_field": self.seq_field,
            "sample_rate_hz": self.sample_rate_hz,
            "fields": [f.to_dict() for f in self.fields],
            "messages": [m.to_dict() for m in self.messages],
        }


@dataclass
class DbcSignal:
    name: str
    start_bit: int
    length: int
    byte_order: int  # 1 = Intel (little-endian), 0 = Motorola (big-endian)
    is_signed: bool
    scale: float
    offset: float
    minimum: float
    maximum: float
    unit: str
    color: str = "#38bdf8"
    value_table: Dict[int, str] = field(default_factory=dict)
    is_multiplexer: bool = False
    multiplex_value: Optional[int] = None
    is_float: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "start_bit": self.start_bit,
            "length": self.length,
            "byte_order": "intel" if self.byte_order == 1 else "motorola",
            "is_signed": self.is_signed,
            "is_float": self.is_float,
            "is_multiplexer": self.is_multiplexer,
            "multiplex_value": self.multiplex_value,
            "scale": self.scale,
            "offset": self.offset,
            "min": self.minimum,
            "max": self.maximum,
            "unit": self.unit,
            "color": self.color,
            "enum": {str(k): v for k, v in sorted(self.value_table.items())},
        }


@dataclass
class DbcMessage:
    frame_id: int
    name: str
    dlc: int
    sender: str
    is_extended: bool = False
    signals: List[DbcSignal] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.frame_id,
            "id_hex": f"0x{self.frame_id:X}",
            "name": self.name,
            "dlc": self.dlc,
            "sender": self.sender,
            "is_extended": self.is_extended,
            "signals": [s.to_dict() for s in self.signals],
        }


@dataclass
class DbcSpec:
    name: str
    messages: Dict[int, DbcMessage]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "messages": [m.to_dict() for m in sorted(self.messages.values(), key=lambda x: x.frame_id)],
        }


def _strip_comment(line: str) -> str:
    in_quote: Optional[str] = None
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote is not None:
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == "#":
                return line[:i]
    return line


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"') and len(val) >= 2) or (
        val.startswith("'") and val.endswith("'") and len(val) >= 2
    ):
        inner = val[1:-1]
        if val.startswith('"'):
            return inner.replace('\\"', '"').replace("\\\\", "\\")
        return inner.replace("''", "'")
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    if re.fullmatch(r"-?0x[0-9a-fA-F]+", val):
        return int(val, 16)
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?(?:\d+\.\d*|\.\d+|\d+[eE][+-]?\d+|\d+\.\d+[eE][+-]?\d+)", val):
        return float(val)
    return val


def _split_kv(text: str, lineno: int) -> Tuple[str, str]:
    in_quote: Optional[str] = None
    for i, ch in enumerate(text):
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == ":":
                key = text[:i].strip()
                if not key:
                    raise SpecError(f"Line {lineno}: empty key before ':'")
                return key, text[i + 1 :].strip()
    raise SpecError(f"Line {lineno}: expected 'key: value', got {text!r}")


def _parse_inline_mapping(text: str, lineno: int) -> Dict[str, Any]:
    inner = text.strip()[1:-1].strip()
    if not inner:
        return {}
    out: Dict[str, Any] = {}
    parts: List[str] = []
    cur: List[str] = []
    in_quote: Optional[str] = None
    for ch in inner:
        if in_quote is not None:
            cur.append(ch)
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
                cur.append(ch)
            elif ch == ",":
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    for part in parts:
        k, v = _split_kv(part, lineno)
        out[str(_parse_scalar(k))] = _parse_scalar(v)
    return out


def _parse_yaml_subset(text: str) -> Dict[str, Any]:
    """Indentation-driven YAML subset parser supporting nested dicts & lists (fields, messages, bits, enum)."""
    lines: List[Tuple[int, int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        cleaned = _strip_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        lead = cleaned[: len(cleaned) - len(cleaned.lstrip(" \t"))]
        if "\t" in lead:
            raise SpecError(f"Line {lineno}: tabs are not allowed for indentation in YAML spec")
        lines.append((lineno, len(lead), cleaned.strip()))

    if not lines:
        return {}

    def parse_block(idx: int, min_indent: int) -> Tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        _, first_indent, first_text = lines[idx]
        if first_text.startswith("- "):
            return parse_list(idx, first_indent)
        return parse_dict(idx, first_indent)

    def parse_list(idx: int, list_indent: int) -> Tuple[List[Any], int]:
        arr: List[Any] = []
        while idx < len(lines):
            lineno, indent, text = lines[idx]
            if indent < list_indent or (indent == list_indent and not text.startswith("- ")):
                break
            if not text.startswith("- "):
                raise SpecError(f"Line {lineno}: expected list item starting with '- '")
            rest = text[2:].strip()
            idx += 1
            if not rest:
                if idx < len(lines) and lines[idx][1] > indent:
                    val, idx = parse_block(idx, indent + 1)
                    arr.append(val)
                else:
                    arr.append({})
                continue
            if ":" in rest and not (rest.startswith('"') or rest.startswith("'")):
                k, v = _split_kv(rest, lineno)
                item: Dict[str, Any] = {}
                if v == "":
                    if idx < len(lines) and lines[idx][1] > indent:
                        child, idx = parse_block(idx, indent + 1)
                        item[k] = child
                    else:
                        item[k] = {}
                elif v.startswith("{") and v.endswith("}"):
                    item[k] = _parse_inline_mapping(v, lineno)
                else:
                    item[k] = _parse_scalar(v)
                # Parse subsequent sibling keys belonging to this list-item mapping
                if idx < len(lines) and lines[idx][1] > indent and not lines[idx][2].startswith("- "):
                    more, idx = parse_dict(idx, lines[idx][1])
                    item.update(more)
                arr.append(item)
            else:
                arr.append(_parse_scalar(rest))
        return arr, idx

    def parse_dict(idx: int, dict_indent: int) -> Tuple[Dict[str, Any], int]:
        obj: Dict[str, Any] = {}
        while idx < len(lines):
            lineno, indent, text = lines[idx]
            if indent < dict_indent:
                break
            if text.startswith("- "):
                break
            if indent > dict_indent:
                raise SpecError(f"Line {lineno}: unexpected indentation")
            k, v = _split_kv(text, lineno)
            key = str(_parse_scalar(k))
            idx += 1
            if v == "":
                if idx < len(lines) and (
                    lines[idx][1] > dict_indent
                    or (lines[idx][1] == dict_indent and lines[idx][2].startswith("- "))
                ):
                    child, idx = parse_block(idx, lines[idx][1])
                    obj[key] = child
                else:
                    obj[key] = {}
            elif v.startswith("{") and v.endswith("}"):
                obj[key] = _parse_inline_mapping(v, lineno)
            else:
                obj[key] = _parse_scalar(v)
        return obj, idx

    root, _ = parse_dict(0, lines[0][1])
    return root


def parse_sync_bytes(sync_val: Any) -> bytes:
    if sync_val is None or sync_val == "":
        return b""
    if isinstance(sync_val, int):
        if not (0 <= sync_val <= 0xFFFFFFFF):
            raise SpecError(f"Sync integer out of range: {sync_val}")
        length = max(1, (sync_val.bit_length() + 7) // 8)
        return sync_val.to_bytes(length, "big")
    if not isinstance(sync_val, str):
        raise SpecError(f"Invalid sync value: {sync_val!r}")
    s = sync_val.strip()
    if not s:
        return b""
    tokens = re.split(r"[\s,]+", s)
    out = bytearray()
    for tok in tokens:
        t = tok.strip()
        if t.lower().startswith("0x"):
            t = t[2:]
        if not t or not re.fullmatch(r"[0-9a-fA-F]+", t) or len(t) % 2 != 0:
            raise SpecError(f"Invalid hex sync byte token: {tok!r} (expected e.g. 'AA 55' or '0xAA 0x55')")
        out.extend(bytes.fromhex(t))
    return bytes(out)


def _to_float_opt(val: Any, field_name: str, attr: str) -> Optional[float]:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except (TypeError, ValueError) as exc:
        raise SpecError(f"Field '{field_name}' attribute '{attr}' must be numeric, got {val!r}") from exc


def _parse_int_map(raw_map: Any, field_name: str, attr_name: str, max_key: Optional[int] = None) -> Dict[int, str]:
    out: Dict[int, str] = {}
    if not raw_map:
        return out
    if not isinstance(raw_map, dict):
        raise SpecError(f"Field '{field_name}' '{attr_name}' must be a mapping.")
    for bk, bv in raw_map.items():
        ks = str(bk).strip()
        try:
            bi = int(ks, 0)
        except ValueError as exc:
            raise SpecError(f"Field '{field_name}' {attr_name} key must be integer, got {bk!r}") from exc
        if max_key is not None and not (0 <= bi < max_key):
            raise SpecError(f"Field '{field_name}' {attr_name} index {bi} out of range 0..{max_key - 1}")
        out[bi] = str(bv).strip()
    return out


def _compile_fields(raw_fields: Any, start_offset: int, color_seed: int = 0) -> List[FieldSpec]:
    if not isinstance(raw_fields, list) or not raw_fields:
        raise SpecError("Field list must be a non-empty list.")
    fields: List[FieldSpec] = []
    seen_names = set()
    offset = start_offset

    for idx, rf in enumerate(raw_fields):
        if not isinstance(rf, dict):
            raise SpecError(f"Field #{idx + 1} must be a mapping.")
        fname = str(rf.get("name", "")).strip()
        if not fname or not IDENT_RE.match(fname):
            raise SpecError(f"Field #{idx + 1} name must be a valid C identifier, got {fname!r}")
        if fname in seen_names:
            raise SpecError(f"Duplicate field name: '{fname}'")
        seen_names.add(fname)

        declared_type = str(rf.get("type", "")).strip().lower()
        is_bitfield = declared_type == "bitfield"
        is_var_tail = declared_type in ("bytes", "ascii")
        if is_var_tail:
            if idx != len(raw_fields) - 1:
                raise SpecError(f"Variable tail field '{fname}' ({declared_type}) must be the last field.")
            wire_type = declared_type
            bsize = 0
        elif is_bitfield:
            wire_type = str(rf.get("wire_type", rf.get("width", "u8"))).strip().lower()
            if wire_type not in ("u8", "u16", "u32"):
                raise SpecError(f"Bitfield '{fname}' wire_type/width must be u8, u16, or u32, got {wire_type!r}")
            bsize = TYPE_INFO[wire_type][1]
        else:
            if declared_type not in TYPE_INFO:
                supported = ", ".join(list(TYPE_INFO.keys()) + ["bitfield", "bytes", "ascii"])
                raise SpecError(f"Field '{fname}' has unknown type '{declared_type}'. Supported: {supported}")
            wire_type = declared_type
            bsize = TYPE_INFO[wire_type][1]

        scale_val = _to_float_opt(rf.get("scale", 1.0), fname, "scale")
        scale = 1.0 if scale_val is None else scale_val
        offset_val = _to_float_opt(rf.get("offset", 0.0), fname, "offset")
        foffset = 0.0 if offset_val is None else offset_val
        warn_min = _to_float_opt(rf.get("warn_min"), fname, "warn_min")
        warn_max = _to_float_opt(rf.get("warn_max"), fname, "warn_max")

        max_bits = (TYPE_INFO[wire_type][1] * 8) if (not is_var_tail) else None
        bits = _parse_int_map(rf.get("bits"), fname, "bits", max_key=max_bits) if not is_var_tail else {}
        enum_map = _parse_int_map(rf.get("enum"), fname, "enum") if not is_var_tail else {}

        fs = FieldSpec(
            name=fname,
            field_type=wire_type,
            is_bitfield=is_bitfield,
            is_var_tail=is_var_tail,
            scale=scale,
            offset=foffset,
            unit=str(rf.get("unit", "") or "").strip(),
            bits=bits,
            enum_map=enum_map,
            warn_min=warn_min,
            warn_max=warn_max,
            description=str(rf.get("description", "") or "").strip(),
            byte_offset=offset,
            byte_size=bsize,
            color=PALETTE[(color_seed + idx) % len(PALETTE)],
        )
        offset += bsize
        fields.append(fs)
    return fields


def parse_binary_spec(text: str) -> BinarySpec:
    """Parse a FrameSpec binary protocol definition (single-message or multi-message ID mux)."""
    raw_text = (text or "").strip()
    if not raw_text:
        raise SpecError("Protocol spec is empty.")
    if raw_text.startswith("{"):
        try:
            doc = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise SpecError(f"Invalid JSON spec: {exc}") from exc
    else:
        doc = _parse_yaml_subset(raw_text)

    if not isinstance(doc, dict):
        raise SpecError("Protocol spec root must be an object/mapping.")

    name = str(doc.get("name", "")).strip()
    if not name or not IDENT_RE.match(name):
        raise SpecError(f"Spec 'name' must be a valid C identifier, got {name!r}")

    framing = str(doc.get("framing", "sync")).strip().lower()
    if framing not in VALID_FRAMINGS:
        raise SpecError(f"Invalid framing '{framing}'. Supported: {', '.join(VALID_FRAMINGS)}")

    sync = parse_sync_bytes(doc.get("sync", "")) if framing == "sync" else b""
    endian = str(doc.get("endian", "little")).strip().lower()
    if endian not in ("little", "big"):
        raise SpecError(f"Invalid endian '{endian}'. Must be 'little' or 'big'.")

    checksum = str(doc.get("checksum", "none")).strip().lower()
    if checksum not in CHECKSUM_SIZES:
        raise SpecError(f"Invalid checksum '{checksum}'. Supported: {', '.join(CHECKSUM_SIZES.keys())}")

    checksum_scope = str(doc.get("checksum_scope", "after_sync")).strip().lower()
    if checksum_scope not in ("after_sync", "all"):
        raise SpecError(f"Invalid checksum_scope '{checksum_scope}'. Must be 'after_sync' or 'all'.")
    if framing != "sync":
        checksum_scope = "all"

    ts_unit = str(doc.get("timestamp_unit", "ms")).strip().lower()
    if ts_unit not in UNIT_SCALE:
        raise SpecError(f"Invalid timestamp_unit '{ts_unit}'. Must be 's', 'ms', or 'us'.")

    sample_rate = _to_float_opt(doc.get("sample_rate_hz"), name, "sample_rate_hz")
    if sample_rate is not None and sample_rate <= 0:
        raise SpecError("sample_rate_hz must be > 0.")

    length_type_raw = doc.get("length_type")
    length_type: Optional[str] = None
    if length_type_raw not in (None, ""):
        lt = str(length_type_raw).strip().lower()
        if lt not in ("u8", "u16"):
            raise SpecError(f"length_type must be 'u8' or 'u16', got {lt!r}")
        length_type = lt

    raw_messages = doc.get("messages")
    raw_fields = doc.get("fields")

    fields: List[FieldSpec] = []
    messages: List[MessageSpec] = []
    id_type: Optional[str] = None
    id_field: Optional[str] = None

    if raw_messages:
        if not isinstance(raw_messages, list):
            raise SpecError("'messages' must be a list.")
        id_type = str(doc.get("id_type", "u8")).strip().lower()
        if id_type not in ("u8", "u16"):
            raise SpecError(f"id_type must be 'u8' or 'u16', got {id_type!r}")
        id_field = str(doc.get("id_field", "msg_id")).strip()
        header_after_sync = TYPE_INFO[id_type][1] + (TYPE_INFO[length_type][1] if length_type else 0)
        seen_ids = set()
        seen_mnames = set()
        c_seed = 0
        for midx, rm in enumerate(raw_messages):
            if not isinstance(rm, dict):
                raise SpecError(f"Message #{midx + 1} must be a mapping.")
            mid_raw = rm.get("id")
            try:
                mid = int(str(mid_raw), 0)
            except (TypeError, ValueError) as exc:
                raise SpecError(f"Message #{midx + 1} requires integer 'id', got {mid_raw!r}") from exc
            if mid in seen_ids:
                raise SpecError(f"Duplicate message id: {mid}")
            seen_ids.add(mid)
            mname = str(rm.get("name", "")).strip()
            if not mname or not IDENT_RE.match(mname):
                raise SpecError(f"Message #{midx + 1} name must be valid C identifier, got {mname!r}")
            if mname in seen_mnames:
                raise SpecError(f"Duplicate message name: '{mname}'")
            seen_mnames.add(mname)
            mfields = _compile_fields(rm.get("fields"), len(sync) + header_after_sync, color_seed=c_seed)
            c_seed += len(mfields)
            messages.append(
                MessageSpec(
                    msg_id=mid,
                    name=mname,
                    fields=mfields,
                    description=str(rm.get("description", "") or "").strip(),
                    payload_offset=len(sync) + header_after_sync,
                )
            )
    elif raw_fields:
        fields = _compile_fields(raw_fields, len(sync))
    else:
        raise SpecError("Spec must contain either a non-empty 'fields' list or 'messages' list.")

    all_field_names = {f.name for f in fields}
    for m in messages:
        all_field_names.update(f.name for f in m.fields)

    ts_field = doc.get("timestamp_field")
    ts_field_s = str(ts_field).strip() if ts_field not in (None, "") else None
    if ts_field_s and ts_field_s not in all_field_names:
        raise SpecError(f"timestamp_field '{ts_field_s}' does not match any defined field.")

    seq_field = doc.get("seq_field")
    seq_field_s = str(seq_field).strip() if seq_field not in (None, "") else None
    if seq_field_s and seq_field_s not in all_field_names:
        raise SpecError(f"seq_field '{seq_field_s}' does not match any defined field.")

    return BinarySpec(
        name=name,
        sync=sync,
        endian=endian,
        checksum=checksum,
        checksum_scope=checksum_scope,
        fields=fields,
        timestamp_field=ts_field_s,
        timestamp_unit=ts_unit,
        seq_field=seq_field_s,
        sample_rate_hz=sample_rate,
        description=str(doc.get("description", "") or "").strip(),
        version=str(doc.get("version", "1.0") or "1.0").strip(),
        framing=framing,
        id_type=id_type,
        id_field=id_field,
        length_type=length_type,
        messages=messages,
    )


_BO_RE = re.compile(r"^\s*BO_\s+(\d+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(\d+)\s+(\S+)")
_SG_RE = re.compile(
    r"^\s*SG_\s+([A-Za-z_][A-Za-z0-9_]*)\s*(M|m\d+M?)?\s*:\s*"
    r"(\d+)\|(\d+)@([01])([+-])\s*"
    r"\(\s*([^,]+)\s*,\s*([^)]+)\s*\)\s*"
    r"\[\s*([^|]+)\s*\|\s*([^\]]+)\s*\]\s*"
    r'"([^"]*)"'
)
_VAL_RE = re.compile(r"^\s*VAL_\s+(\d+)\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.+?)\s*;?\s*$")
_VAL_PAIR_RE = re.compile(r'(-?\d+)\s+"([^"]*)"')
_SIG_VALTYPE_RE = re.compile(r"^\s*SIG_VALTYPE_\s+(\d+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(\d+)\s*;?\s*$")


def decode_dbc_bytes(raw: bytes) -> str:
    """Decode DBC bytes trying UTF-8 first with cp1252 fallback (common in Vector/CANdb++ files)."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def parse_dbc(text: str, name: str = "can_dbc") -> DbcSpec:
    """Parse standard CAN DBC BO_, SG_ (incl. M/m multiplexing), VAL_, and SIG_VALTYPE_ definitions."""
    messages: Dict[int, DbcMessage] = {}
    current_msg: Optional[DbcMessage] = None
    skip_current = False
    color_idx = 0

    for lineno, line in enumerate((text or "").splitlines(), 1):
        bo = _BO_RE.match(line)
        if bo:
            raw_id = int(bo.group(1))
            mname = bo.group(2)
            # Vector placeholder message for orphan/independent signals
            if raw_id == 0xC0000000 or mname == "VECTOR__INDEPENDENT_SIG_MSG":
                current_msg = None
                skip_current = True
                continue
            skip_current = False
            is_ext = bool(raw_id & 0x80000000)
            frame_id = raw_id & 0x1FFFFFFF
            msg = DbcMessage(
                frame_id=frame_id,
                name=mname,
                dlc=int(bo.group(3)),
                sender=bo.group(4),
                is_extended=is_ext,
            )
            messages[frame_id] = msg
            current_msg = msg
            continue

        sg = _SG_RE.match(line)
        if sg:
            if skip_current:
                continue
            if current_msg is None:
                raise SpecError(f"DBC line {lineno}: SG_ found before any BO_ message definition.")
            mux_tok = sg.group(2) or ""
            is_mux = mux_tok.endswith("M")
            mux_val: Optional[int] = None
            if mux_tok.startswith("m"):
                num_s = mux_tok[1:].rstrip("M")
                if num_s.isdigit():
                    mux_val = int(num_s)
            try:
                sig = DbcSignal(
                    name=sg.group(1),
                    start_bit=int(sg.group(3)),
                    length=int(sg.group(4)),
                    byte_order=int(sg.group(5)),
                    is_signed=(sg.group(6) == "-"),
                    scale=float(sg.group(7).strip()),
                    offset=float(sg.group(8).strip()),
                    minimum=float(sg.group(9).strip()),
                    maximum=float(sg.group(10).strip()),
                    unit=sg.group(11),
                    color=PALETTE[color_idx % len(PALETTE)],
                    is_multiplexer=is_mux,
                    multiplex_value=mux_val,
                )
            except ValueError as exc:
                raise SpecError(f"DBC line {lineno}: invalid numeric value in SG_: {exc}") from exc
            color_idx += 1
            if sig.length <= 0 or sig.length > 64:
                raise SpecError(f"DBC line {lineno}: signal '{sig.name}' length {sig.length} invalid.")
            current_msg.signals.append(sig)
            continue

        sv = _SIG_VALTYPE_RE.match(line)
        if sv:
            raw_id = int(sv.group(1)) & 0x1FFFFFFF
            sname = sv.group(2)
            vtype = int(sv.group(3))
            msg = messages.get(raw_id)
            if msg and vtype in (1, 2):
                sig = next((s for s in msg.signals if s.name == sname), None)
                if sig:
                    sig.is_float = True
            continue

        vm = _VAL_RE.match(line)
        if vm:
            raw_id = int(vm.group(1)) & 0x1FFFFFFF
            sname = vm.group(2)
            msg = messages.get(raw_id)
            if msg:
                sig = next((s for s in msg.signals if s.name == sname), None)
                if sig:
                    for k_s, label in _VAL_PAIR_RE.findall(vm.group(3)):
                        sig.value_table[int(k_s)] = label
            continue

    if not messages:
        raise SpecError("No valid BO_ message definitions found in DBC text.")
    return DbcSpec(name=name, messages=messages)
