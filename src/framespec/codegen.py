"""Multi-target production codec generator: C99, C++17, Rust no_std, Python, Wireshark Lua, CAN DBC C99."""

from typing import List, Optional

from .spec import BinarySpec, DbcSpec, FieldSpec, MessageSpec


def _c_checksum_type(name: str) -> str:
    if name == "crc32":
        return "uint32_t"
    if name in ("crc16_ccitt", "crc16_modbus", "crc16_xmodem", "crc16_mcrf4xx", "fletcher16", "fletcher8"):
        return "uint16_t"
    return "uint8_t"


def _c_checksum_fn(name: str, fn_prefix: str, qual: str = "static inline") -> str:
    if name == "none":
        return ""
    if name == "crc16_ccitt":
        return f"""{qual} uint16_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint16_t crc = 0xFFFFu;
    size_t i;
    int bit;
    for (i = 0; i < len; ++i) {{
        crc ^= (uint16_t)((uint16_t)data[i] << 8);
        for (bit = 0; bit < 8; ++bit) {{
            crc = (crc & 0x8000u) ? (uint16_t)(((uint16_t)(crc << 1)) ^ 0x1021u) : (uint16_t)(crc << 1);
        }}
    }}
    return crc;
}}"""
    if name == "crc16_modbus":
        return f"""{qual} uint16_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint16_t crc = 0xFFFFu;
    size_t i;
    int bit;
    for (i = 0; i < len; ++i) {{
        crc ^= (uint16_t)data[i];
        for (bit = 0; bit < 8; ++bit) {{
            crc = (crc & 0x0001u) ? (uint16_t)((crc >> 1) ^ 0xA001u) : (uint16_t)(crc >> 1);
        }}
    }}
    return crc;
}}"""
    if name == "crc16_xmodem":
        return f"""{qual} uint16_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint16_t crc = 0x0000u;
    size_t i;
    int bit;
    for (i = 0; i < len; ++i) {{
        crc ^= (uint16_t)((uint16_t)data[i] << 8);
        for (bit = 0; bit < 8; ++bit) {{
            crc = (crc & 0x8000u) ? (uint16_t)(((uint16_t)(crc << 1)) ^ 0x1021u) : (uint16_t)(crc << 1);
        }}
    }}
    return crc;
}}"""
    if name == "crc32":
        return f"""{qual} uint32_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    int bit;
    for (i = 0; i < len; ++i) {{
        crc ^= (uint32_t)data[i];
        for (bit = 0; bit < 8; ++bit) {{
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }}
    }}
    return crc ^ 0xFFFFFFFFu;
}}"""
    if name == "crc8":
        return f"""{qual} uint8_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint8_t crc = 0x00u;
    size_t i;
    int bit;
    for (i = 0; i < len; ++i) {{
        crc ^= data[i];
        for (bit = 0; bit < 8; ++bit) {{
            crc = (crc & 0x80u) ? (uint8_t)(((uint8_t)(crc << 1)) ^ 0x07u) : (uint8_t)(crc << 1);
        }}
    }}
    return crc;
}}"""
    if name == "crc8_maxim":
        return f"""{qual} uint8_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint8_t crc = 0x00u;
    size_t i;
    int bit;
    for (i = 0; i < len; ++i) {{
        crc ^= data[i];
        for (bit = 0; bit < 8; ++bit) {{
            crc = (crc & 0x01u) ? (uint8_t)((crc >> 1) ^ 0x8Cu) : (uint8_t)(crc >> 1);
        }}
    }}
    return crc;
}}"""
    if name == "xor8":
        return f"""{qual} uint8_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint8_t acc = 0u;
    size_t i;
    for (i = 0; i < len; ++i) {{ acc ^= data[i]; }}
    return acc;
}}"""
    if name == "sum8":
        return f"""{qual} uint8_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint8_t acc = 0u;
    size_t i;
    for (i = 0; i < len; ++i) {{ acc = (uint8_t)(acc + data[i]); }}
    return acc;
}}"""
    if name == "fletcher16":
        return f"""{qual} uint16_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint16_t sum1 = 0u;
    uint16_t sum2 = 0u;
    size_t i;
    for (i = 0; i < len; ++i) {{
        sum1 = (uint16_t)((sum1 + data[i]) % 255u);
        sum2 = (uint16_t)((sum2 + sum1) % 255u);
    }}
    return (uint16_t)((sum2 << 8) | sum1);
}}"""
    if name == "fletcher8":
        return f"""{qual} uint16_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint8_t ck_a = 0u;
    uint8_t ck_b = 0u;
    size_t i;
    for (i = 0; i < len; ++i) {{
        ck_a = (uint8_t)(ck_a + data[i]);
        ck_b = (uint8_t)(ck_b + ck_a);
    }}
    return (uint16_t)(((uint16_t)ck_b << 8) | (uint16_t)ck_a);
}}"""
    if name == "crc16_mcrf4xx":
        return f"""{qual} uint16_t {fn_prefix}_checksum(const uint8_t *data, size_t len) {{
    uint16_t crc = 0xFFFFu;
    size_t i;
    int bit;
    for (i = 0; i < len; ++i) {{
        crc ^= (uint16_t)data[i];
        for (bit = 0; bit < 8; ++bit) {{
            crc = (crc & 0x0001u) ? (uint16_t)((crc >> 1) ^ 0x8408u) : (uint16_t)(crc >> 1);
        }}
    }}
    return crc;
}}"""
    return ""


def _c_framing_helpers(framing: str, fn_prefix: str, qual: str = "static inline") -> str:
    if framing == "cobs":
        return f"""{qual} size_t {fn_prefix}_cobs_encode(const uint8_t *in, size_t len, uint8_t *out, size_t out_cap) {{
    size_t read_i = 0u;
    size_t write_i = 1u;
    size_t code_i = 0u;
    uint8_t code = 1u;
    if (out_cap == 0u) {{ return 0u; }}
    while (read_i < len) {{
        if (in[read_i] == 0u) {{
            out[code_i] = code;
            code_i = write_i++;
            if (write_i > out_cap) {{ return 0u; }}
            code = 1u;
        }} else {{
            if (write_i >= out_cap) {{ return 0u; }}
            out[write_i++] = in[read_i];
            ++code;
            if (code == 0xFFu) {{
                out[code_i] = code;
                code_i = write_i++;
                if (write_i > out_cap) {{ return 0u; }}
                code = 1u;
            }}
        }}
        ++read_i;
    }}
    out[code_i] = code;
    return write_i;
}}

{qual} size_t {fn_prefix}_cobs_decode(const uint8_t *in, size_t len, uint8_t *out, size_t out_cap) {{
    size_t read_i = 0u;
    size_t write_i = 0u;
    while (read_i < len) {{
        uint8_t code = in[read_i++];
        uint8_t j;
        if (code == 0u || read_i + (size_t)(code - 1u) > len) {{ return 0u; }}
        for (j = 1u; j < code; ++j) {{
            if (write_i >= out_cap) {{ return 0u; }}
            out[write_i++] = in[read_i++];
        }}
        if (code < 0xFFu && read_i < len) {{
            if (write_i >= out_cap) {{ return 0u; }}
            out[write_i++] = 0u;
        }}
    }}
    return write_i;
}}
"""
    if framing == "slip":
        return f"""{qual} size_t {fn_prefix}_slip_encode(const uint8_t *in, size_t len, uint8_t *out, size_t out_cap) {{
    size_t i = 0u;
    size_t w = 0u;
    if (out_cap < 2u) {{ return 0u; }}
    out[w++] = 0xC0u;
    for (i = 0u; i < len; ++i) {{
        if (in[i] == 0xC0u) {{
            if (w + 2u >= out_cap) {{ return 0u; }}
            out[w++] = 0xDBu; out[w++] = 0xDCu;
        }} else if (in[i] == 0xDBu) {{
            if (w + 2u >= out_cap) {{ return 0u; }}
            out[w++] = 0xDBu; out[w++] = 0xDDu;
        }} else {{
            if (w + 1u >= out_cap) {{ return 0u; }}
            out[w++] = in[i];
        }}
    }}
    out[w++] = 0xC0u;
    return w;
}}
"""
    return ""


def _write_int_expr(buf: str, offset: int, size: int, endian: str, expr: str, indent: str = "    ") -> str:
    if size == 1:
        return f"{indent}{buf}[{offset}] = (uint8_t)({expr});"
    lines = []
    for i in range(size):
        shift = (i * 8) if endian == "little" else ((size - 1 - i) * 8)
        lines.append(f"{indent}{buf}[{offset + i}] = (uint8_t)((({expr}) >> {shift}) & 0xFFu);")
    return "\n".join(lines)


def _read_int_expr(buf: str, offset: int, size: int, endian: str, utype: str) -> str:
    if size == 1:
        return f"({utype}){buf}[{offset}]"
    parts = []
    for i in range(size):
        shift = (i * 8) if endian == "little" else ((size - 1 - i) * 8)
        parts.append(f"(({utype}){buf}[{offset + i}] << {shift})")
    return "(" + " | ".join(parts) + ")"


def _safe_ident(s: str) -> str:
    cleaned = "".join(ch if ch.isalnum() else "_" for ch in s.upper())
    return cleaned or "VAL"


def _emit_c_field_rw(fields: List[FieldSpec], endian: str, is_cpp: bool = False) -> tuple:
    pack_lines: List[str] = []
    unpack_lines: List[str] = []
    mc = "std::memcpy" if is_cpp else "memcpy"
    for f in fields:
        if f.is_var_tail:
            continue
        off = f.byte_offset
        if f.field_type == "u8":
            pack_lines.append(_write_int_expr("out_buf", off, 1, endian, f"msg->{f.name}"))
            unpack_lines.append(f"    msg->{f.name} = in_buf[{off}];")
        elif f.field_type == "i8":
            pack_lines.append(_write_int_expr("out_buf", off, 1, endian, f"(uint8_t)msg->{f.name}"))
            unpack_lines.append(f"    msg->{f.name} = (int8_t)in_buf[{off}];")
        elif f.field_type in ("u16", "i16"):
            pack_lines.append(_write_int_expr("out_buf", off, 2, endian, f"(uint16_t)msg->{f.name}"))
            rexpr = _read_int_expr("in_buf", off, 2, endian, "uint16_t")
            cast = "(int16_t)" if f.is_signed else "(uint16_t)"
            unpack_lines.append(f"    msg->{f.name} = {cast}{rexpr};")
        elif f.field_type in ("u32", "i32"):
            pack_lines.append(_write_int_expr("out_buf", off, 4, endian, f"(uint32_t)msg->{f.name}"))
            rexpr = _read_int_expr("in_buf", off, 4, endian, "uint32_t")
            cast = "(int32_t)" if f.is_signed else "(uint32_t)"
            unpack_lines.append(f"    msg->{f.name} = {cast}{rexpr};")
        elif f.field_type == "f32":
            tmp = f"tmp_{f.name}"
            pack_lines.append(
                f"    {{\n        uint32_t {tmp} = 0u;\n        {mc}(&{tmp}, &msg->{f.name}, 4);\n"
                + _write_int_expr("out_buf", off, 4, endian, tmp, indent="        ")
                + "\n    }"
            )
            rexpr = _read_int_expr("in_buf", off, 4, endian, "uint32_t")
            unpack_lines.append(
                f"    {{\n        uint32_t {tmp} = {rexpr};\n        {mc}(&msg->{f.name}, &{tmp}, 4);\n    }}"
            )
        elif f.field_type == "f64":
            tmp = f"tmp_{f.name}"
            pack_lines.append(
                f"    {{\n        uint64_t {tmp} = 0u;\n        {mc}(&{tmp}, &msg->{f.name}, 8);\n"
                + _write_int_expr("out_buf", off, 8, endian, tmp, indent="        ")
                + "\n    }"
            )
            rexpr = _read_int_expr("in_buf", off, 8, endian, "uint64_t")
            unpack_lines.append(
                f"    {{\n        uint64_t {tmp} = {rexpr};\n        {mc}(&msg->{f.name}, &{tmp}, 8);\n    }}"
            )
    return pack_lines, unpack_lines


def generate_c99_header(spec: BinarySpec) -> str:
    """Generate a strict C99, zero-heap, alignment-safe header (supports sync/COBS/SLIP & multi-ID)."""
    fn = f"fs_{spec.name.lower()}"
    guard = f"FRAMESPEC_{spec.name.upper()}_H"
    upper = f"FS_{spec.name.upper()}"
    cs_type = _c_checksum_type(spec.checksum)
    cs_fn = _c_checksum_fn(spec.checksum, fn, "static inline")
    frame_helpers = _c_framing_helpers(spec.framing, fn, "static inline")

    macros = [
        f"#define {upper}_SYNC_SIZE     ({spec.sync_size}u)",
        f"#define {upper}_CHECKSUM_SIZE ({spec.checksum_bytes}u)",
        f"#define {upper}_OK            (0)",
        f"#define {upper}_ERR_ARG       (-1)",
        f"#define {upper}_ERR_LEN       (-2)",
        f"#define {upper}_ERR_SYNC      (-3)",
        f"#define {upper}_ERR_CRC       (-4)",
        f"#define {upper}_ERR_MSG_ID    (-5)",
    ]
    if not spec.is_multiplexed:
        macros.insert(1, f"#define {upper}_PAYLOAD_SIZE  ({spec.payload_size}u)")
        macros.insert(3, f"#define {upper}_FRAME_SIZE    ({spec.frame_size}u)")

    def build_enum_bit_macros(prefix: str, flds: List[FieldSpec]) -> List[str]:
        out: List[str] = []
        for f in flds:
            if f.is_bitfield and f.bits:
                for bi, lbl in sorted(f.bits.items()):
                    out.append(f"#define {prefix}_{f.name.upper()}_{_safe_ident(lbl)} (1u << {bi})")
            if f.enum_map:
                for ev, lbl in sorted(f.enum_map.items()):
                    out.append(f"#define {prefix}_{f.name.upper()}_{_safe_ident(lbl)} ({ev})")
        return out

    def build_cs_blocks(flen_expr: str, scope_off: int, scope_len_expr: str, cs_off_expr: str) -> tuple:
        if spec.checksum_bytes == 0:
            return "    /* no checksum */", "    /* no checksum */"
        if spec.checksum_bytes == 1:
            p = f"    out_buf[{cs_off_expr}] = {fn}_checksum(out_buf + {scope_off}u, {scope_len_expr});"
            u = (
                f"    {{\n        uint8_t exp_cs = {fn}_checksum(in_buf + {scope_off}u, {scope_len_expr});\n"
                f"        if (exp_cs != in_buf[{cs_off_expr}]) {{ return {upper}_ERR_CRC; }}\n    }}"
            )
            return p, u
        ut = "uint32_t" if spec.checksum_bytes == 4 else "uint16_t"
        p = (
            f"    {{\n        {cs_type} cs = {fn}_checksum(out_buf + {scope_off}u, {scope_len_expr});\n"
            + _write_int_expr("out_buf", 0, spec.checksum_bytes, spec.endian, "cs", indent="        ").replace(
                "out_buf[", f"out_buf[({cs_off_expr}) + "
            )
            + "\n    }"
        )
        parts = []
        for i in range(spec.checksum_bytes):
            shift = (i * 8) if spec.endian == "little" else ((spec.checksum_bytes - 1 - i) * 8)
            parts.append(f"(({ut})in_buf[({cs_off_expr}) + {i}u] << {shift})")
        rexpr = "(" + " | ".join(parts) + ")"
        u = (
            f"    {{\n        {cs_type} exp_cs = {fn}_checksum(in_buf + {scope_off}u, {scope_len_expr});\n"
            f"        {cs_type} act_cs = ({cs_type}){rexpr};\n"
            f"        if (exp_cs != act_cs) {{ return {upper}_ERR_CRC; }}\n    }}"
        )
        return p, u

    sync_writes = [f"    out_buf[{i}] = 0x{b:02X}u;" for i, b in enumerate(spec.sync)]
    sync_checks = [f"    if (in_buf[{i}] != 0x{b:02X}u) {{ return {upper}_ERR_SYNC; }}" for i, b in enumerate(spec.sync)]

    bodies: List[str] = []
    if spec.is_multiplexed:
        for m in spec.messages:
            m_up = f"{upper}_{m.name.upper()}"
            m_fn = f"{fn}_{m.name.lower()}"
            m_st = f"{spec.name}_{m.name.lower()}_t"
            fixed_fields = [f for f in m.fields if not f.is_var_tail]
            m_frame_sz = spec.sync_size + spec.id_size + spec.length_size + m.fixed_payload_size + spec.checksum_bytes
            macros.append(f"#define {m_up}_ID         (0x{m.msg_id:02X}u)")
            macros.append(f"#define {m_up}_FRAME_SIZE ({m_frame_sz}u)")
            macros.extend(build_enum_bit_macros(m_up, fixed_fields))

            sfields = [f"    {f.c_type} {f.name};" + (f" /* {f.unit} */" if f.unit else "") for f in fixed_fields]
            pl, ul = _emit_c_field_rw(fixed_fields, spec.endian)
            id_w = _write_int_expr("out_buf", spec.sync_size, spec.id_size, spec.endian, f"{m_up}_ID")
            id_r = _read_int_expr("in_buf", spec.sync_size, spec.id_size, spec.endian, "uint16_t" if spec.id_size == 2 else "uint8_t")
            scope_off = spec.sync_size if spec.checksum_scope == "after_sync" else 0
            scope_len = f"{m_frame_sz - scope_off - spec.checksum_bytes}u"
            cs_off = f"{m_frame_sz - spec.checksum_bytes}u"
            csp, csu = build_cs_blocks(f"{m_frame_sz}u", scope_off, scope_len, cs_off)

            bodies.append(
                f"""typedef struct {{
{chr(10).join(sfields)}
}} {m_st};

static inline int {m_fn}_pack(const {m_st} *msg, uint8_t *out_buf, size_t out_cap) {{
    if (msg == NULL || out_buf == NULL) {{ return {upper}_ERR_ARG; }}
    if (out_cap < {m_up}_FRAME_SIZE) {{ return {upper}_ERR_LEN; }}
{chr(10).join(sync_writes)}
{id_w}
{chr(10).join(pl)}
{csp}
    return (int){m_up}_FRAME_SIZE;
}}

static inline int {m_fn}_unpack(const uint8_t *in_buf, size_t in_len, {m_st} *msg) {{
    if (in_buf == NULL || msg == NULL) {{ return {upper}_ERR_ARG; }}
    if (in_len < {m_up}_FRAME_SIZE) {{ return {upper}_ERR_LEN; }}
{chr(10).join(sync_checks)}
    if ({id_r} != {m_up}_ID) {{ return {upper}_ERR_MSG_ID; }}
{csu}
{chr(10).join(ul)}
    return {upper}_OK;
}}"""
            )
    else:
        fixed_fields = [f for f in spec.fields if not f.is_var_tail]
        macros.extend(build_enum_bit_macros(upper, fixed_fields))
        sfields = [f"    {f.c_type} {f.name};" + (f" /* {f.unit} | scale={f.scale} */" if f.unit else "") for f in fixed_fields]
        pl, ul = _emit_c_field_rw(fixed_fields, spec.endian)
        scope_off = spec.sync_size if spec.checksum_scope == "after_sync" else 0
        scope_len = f"{spec.frame_size - scope_off - spec.checksum_bytes}u"
        cs_off = f"{spec.frame_size - spec.checksum_bytes}u"
        csp, csu = build_cs_blocks(f"{spec.frame_size}u", scope_off, scope_len, cs_off)
        st_name = f"{spec.name}_frame_t"
        bodies.append(
            f"""typedef struct {{
{chr(10).join(sfields)}
}} {st_name};

static inline int {fn}_pack(const {st_name} *msg, uint8_t *out_buf, size_t out_cap) {{
    if (msg == NULL || out_buf == NULL) {{ return {upper}_ERR_ARG; }}
    if (out_cap < {upper}_FRAME_SIZE) {{ return {upper}_ERR_LEN; }}
{chr(10).join(sync_writes)}
{chr(10).join(pl)}
{csp}
    return (int){upper}_FRAME_SIZE;
}}

static inline int {fn}_unpack(const uint8_t *in_buf, size_t in_len, {st_name} *msg) {{
    if (in_buf == NULL || msg == NULL) {{ return {upper}_ERR_ARG; }}
    if (in_len < {upper}_FRAME_SIZE) {{ return {upper}_ERR_LEN; }}
{chr(10).join(sync_checks)}
{csu}
{chr(10).join(ul)}
    return {upper}_OK;
}}"""
        )

    return f"""/*
 * Auto-generated by FrameSpec Pro v2.0.0 — Single Source of Truth (Strict C99)
 * Protocol : {spec.name} (v{spec.version})
 * Framing  : {spec.framing} | Endian: {spec.endian} | Checksum: {spec.checksum} ({spec.checksum_scope})
 * Sync     : {' '.join(f'0x{b:02X}' for b in spec.sync) or 'none'}
 * Guarantees: Zero heap allocation, alignment-safe byte shifts, -Wall -Wextra -Werror clean.
 */
#ifndef {guard}
#define {guard}

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {{
#endif

{chr(10).join(macros)}

{cs_fn + chr(10) + chr(10) if cs_fn else ""}{frame_helpers + chr(10) if frame_helpers else ""}{chr(10).join(bodies)}

#ifdef __cplusplus
}}
#endif

#endif /* {guard} */
"""


def generate_cpp17_header(spec: BinarySpec) -> str:
    """Generate a modern C++17 header wrapping the strict zero-allocation codec in a namespace."""
    ns = spec.name.lower()
    guard = f"FRAMESPEC_CPP17_{spec.name.upper()}_HPP"
    cs_fn = _c_checksum_fn(spec.checksum, "checksum_impl", "inline")
    c_type_map = {"none": "void", "crc32": "std::uint32_t"}
    fixed_fields = [f for f in spec.fields if not f.is_var_tail]

    if spec.is_multiplexed:
        enum_items = ",\n    ".join(f"{m.name} = 0x{m.msg_id:02X}u" for m in spec.messages)
        structs = []
        for m in spec.messages:
            mf = [f for f in m.fields if not f.is_var_tail]
            sf = "\n    ".join(f"{f.c_type} {f.name}{{}};" for f in mf)
            pl, ul = _emit_c_field_rw(mf, spec.endian, is_cpp=True)
            m_sz = spec.sync_size + spec.id_size + spec.length_size + m.fixed_payload_size + spec.checksum_bytes
            scope_off = spec.sync_size if spec.checksum_scope == "after_sync" else 0
            cs_type = _c_checksum_type(spec.checksum)
            cs_p = ""
            cs_u = ""
            if spec.checksum_bytes > 0:
                cs_p = (
                    f"    const {cs_type} cs = checksum_impl_checksum(out_buf + {scope_off}u, {m_sz - scope_off - spec.checksum_bytes}u);\n"
                    + _write_int_expr("out_buf", m_sz - spec.checksum_bytes, spec.checksum_bytes, spec.endian, "cs")
                )
                cs_u = (
                    f"    const {cs_type} exp_cs = checksum_impl_checksum(in_buf + {scope_off}u, {m_sz - scope_off - spec.checksum_bytes}u);\n"
                    f"    const {cs_type} act_cs = static_cast<{cs_type}>({_read_int_expr('in_buf', m_sz - spec.checksum_bytes, spec.checksum_bytes, spec.endian, cs_type)});\n"
                    f"    if (exp_cs != act_cs) return Status::ErrChecksum;\n"
                )
            sw = "\n".join(f"    out_buf[{i}] = 0x{b:02X}u;" for i, b in enumerate(spec.sync))
            sc = "\n".join(f"    if (in_buf[{i}] != 0x{b:02X}u) return Status::ErrSync;" for i, b in enumerate(spec.sync))
            idw = _write_int_expr("out_buf", spec.sync_size, spec.id_size, spec.endian, f"0x{m.msg_id:02X}u")
            idr = _read_int_expr("in_buf", spec.sync_size, spec.id_size, spec.endian, "std::uint16_t" if spec.id_size == 2 else "std::uint8_t")
            structs.append(
                f"""struct {m.name} {{
    static constexpr std::size_t kFrameSize = {m_sz}u;
    static constexpr MsgId kMsgId = MsgId::{m.name};
    {sf}

    [[nodiscard]] Status pack(std::uint8_t* out_buf, std::size_t out_cap) const noexcept {{
        const {m.name}* msg = this;
        if (!out_buf) return Status::ErrArg;
        if (out_cap < kFrameSize) return Status::ErrLen;
{sw}
{idw}
{chr(10).join(pl)}
{cs_p}
        return Status::Ok;
    }}

    [[nodiscard]] static Status unpack(const std::uint8_t* in_buf, std::size_t in_len, {m.name}& out) noexcept {{
        {m.name}* msg = &out;
        if (!in_buf) return Status::ErrArg;
        if (in_len < kFrameSize) return Status::ErrLen;
{sc}
        if ({idr} != static_cast<std::uint16_t>(kMsgId)) return Status::ErrMsgId;
{cs_u}{chr(10).join(ul)}
        return Status::Ok;
    }}
}};"""
            )
        body = f"enum class MsgId : std::uint16_t {{\n    {enum_items}\n}};\n\n" + "\n\n".join(structs)
    else:
        sf = "\n    ".join(f"{f.c_type} {f.name}{{}};" for f in fixed_fields)
        pl, ul = _emit_c_field_rw(fixed_fields, spec.endian, is_cpp=True)
        sz = spec.frame_size
        scope_off = spec.sync_size if spec.checksum_scope == "after_sync" else 0
        cs_type = _c_checksum_type(spec.checksum)
        cs_p = ""
        cs_u = ""
        if spec.checksum_bytes > 0:
            cs_p = (
                f"    const {cs_type} cs = checksum_impl_checksum(out_buf + {scope_off}u, {sz - scope_off - spec.checksum_bytes}u);\n"
                + _write_int_expr("out_buf", sz - spec.checksum_bytes, spec.checksum_bytes, spec.endian, "cs")
            )
            cs_u = (
                f"    const {cs_type} exp_cs = checksum_impl_checksum(in_buf + {scope_off}u, {sz - scope_off - spec.checksum_bytes}u);\n"
                f"    const {cs_type} act_cs = static_cast<{cs_type}>({_read_int_expr('in_buf', sz - spec.checksum_bytes, spec.checksum_bytes, spec.endian, cs_type)});\n"
                f"    if (exp_cs != act_cs) return Status::ErrChecksum;\n"
            )
        sw = "\n".join(f"    out_buf[{i}] = 0x{b:02X}u;" for i, b in enumerate(spec.sync))
        sc = "\n".join(f"    if (in_buf[{i}] != 0x{b:02X}u) return Status::ErrSync;" for i, b in enumerate(spec.sync))
        body = f"""struct Frame {{
    static constexpr std::size_t kFrameSize = {sz}u;
    {sf}

    [[nodiscard]] Status pack(std::uint8_t* out_buf, std::size_t out_cap) const noexcept {{
        const Frame* msg = this;
        if (!out_buf) return Status::ErrArg;
        if (out_cap < kFrameSize) return Status::ErrLen;
{sw}
{chr(10).join(pl)}
{cs_p}
        return Status::Ok;
    }}

    [[nodiscard]] static Status unpack(const std::uint8_t* in_buf, std::size_t in_len, Frame& out) noexcept {{
        Frame* msg = &out;
        if (!in_buf) return Status::ErrArg;
        if (in_len < kFrameSize) return Status::ErrLen;
{sc}
{cs_u}{chr(10).join(ul)}
        return Status::Ok;
    }}
}};"""

    _ = c_type_map
    return f"""// Auto-generated by FrameSpec Pro v2.0.0 — Modern C++17 Zero-Heap Codec
// Protocol: {spec.name} (v{spec.version}) | Framing: {spec.framing} | Checksum: {spec.checksum}
#pragma once
#ifndef {guard}
#define {guard}

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace framespec::{ns} {{

enum class Status : int {{
    Ok = 0,
    ErrArg = -1,
    ErrLen = -2,
    ErrSync = -3,
    ErrChecksum = -4,
    ErrMsgId = -5,
}};

{cs_fn.replace('checksum_impl(', 'checksum_impl(') if cs_fn else ''}

{body}

}} // namespace framespec::{ns}

#endif // {guard}
"""


def generate_rust_module(spec: BinarySpec) -> str:
    """Generate a #![no_std] compatible Rust codec module."""
    endian_fn = "le" if spec.endian == "little" else "be"
    cs_name = spec.checksum
    cs_bytes = spec.checksum_bytes
    cs_ret = "u32" if cs_bytes == 4 else ("u16" if cs_bytes == 2 else "u8")

    cs_impl = "pub fn checksum(_data: &[u8]) -> u8 { 0 }"
    if cs_name == "crc16_ccitt":
        cs_impl = """pub fn checksum(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}"""
    elif cs_name == "crc16_modbus":
        cs_impl = """pub fn checksum(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xA001 } else { crc >> 1 };
        }
    }
    crc
}"""
    elif cs_name == "crc16_xmodem":
        cs_impl = """pub fn checksum(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}"""
    elif cs_name == "crc32":
        cs_impl = """pub fn checksum(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    crc ^ 0xFFFF_FFFF
}"""
    elif cs_name == "crc8":
        cs_impl = """pub fn checksum(data: &[u8]) -> u8 {
    let mut crc: u8 = 0x00;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            crc = if crc & 0x80 != 0 { (crc << 1) ^ 0x07 } else { crc << 1 };
        }
    }
    crc
}"""
    elif cs_name == "crc8_maxim":
        cs_impl = """pub fn checksum(data: &[u8]) -> u8 {
    let mut crc: u8 = 0x00;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x8C } else { crc >> 1 };
        }
    }
    crc
}"""
    elif cs_name == "xor8":
        cs_impl = "pub fn checksum(data: &[u8]) -> u8 { data.iter().fold(0u8, |a, &b| a ^ b) }"
    elif cs_name == "sum8":
        cs_impl = "pub fn checksum(data: &[u8]) -> u8 { data.iter().fold(0u8, |a, &b| a.wrapping_add(b)) }"
    elif cs_name == "fletcher16":
        cs_impl = """pub fn checksum(data: &[u8]) -> u16 {
    let mut s1: u16 = 0;
    let mut s2: u16 = 0;
    for &b in data { s1 = (s1 + b as u16) % 255; s2 = (s2 + s1) % 255; }
    (s2 << 8) | s1
}"""
    elif cs_name == "fletcher8":
        cs_impl = """pub fn checksum(data: &[u8]) -> u16 {
    let mut ck_a: u8 = 0;
    let mut ck_b: u8 = 0;
    for &b in data { ck_a = ck_a.wrapping_add(b); ck_b = ck_b.wrapping_add(ck_a); }
    ((ck_b as u16) << 8) | (ck_a as u16)
}"""
    elif cs_name == "crc16_mcrf4xx":
        cs_impl = """pub fn checksum(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x8408 } else { crc >> 1 };
        }
    }
    crc
}"""

    def rust_pack_unpack(sname: str, flds: List[FieldSpec], fsize: int, msg_id: Optional[int] = None, payload_len: Optional[int] = None) -> str:
        fixed = [f for f in flds if not f.is_var_tail]
        struct_def = "\n".join(f"    pub {f.name}: {f.rust_type}," for f in fixed)
        pack_lines = [f"        out[..{spec.sync_size}].copy_from_slice(&SYNC);"] if spec.sync_size else []
        unpack_checks = [f"        if buf[..{spec.sync_size}] != SYNC {{ return Err(Error::BadSync); }}"] if spec.sync_size else []
        if msg_id is not None:
            id_t = "u16" if spec.id_size == 2 else "u8"
            pack_lines.append(f"        out[{spec.sync_size}..{spec.sync_size + spec.id_size}].copy_from_slice(&({msg_id} as {id_t}).to_{endian_fn}_bytes());")
            unpack_checks.append(
                f"        let mid = {id_t}::from_{endian_fn}_bytes(buf[{spec.sync_size}..{spec.sync_size + spec.id_size}].try_into().unwrap());\n"
                f"        if mid != {msg_id} {{ return Err(Error::BadMsgId); }}"
            )
            if spec.length_size > 0 and payload_len is not None:
                len_off = spec.sync_size + spec.id_size
                len_t = "u16" if spec.length_size == 2 else "u8"
                pack_lines.append(
                    f"        out[{len_off}..{len_off + spec.length_size}].copy_from_slice(&({payload_len} as {len_t}).to_{endian_fn}_bytes());"
                )
                unpack_checks.append(
                    f"        let plen = {len_t}::from_{endian_fn}_bytes(buf[{len_off}..{len_off + spec.length_size}].try_into().unwrap());\n"
                    f"        if plen as usize != {payload_len} {{ return Err(Error::BadLength); }}"
                )
        unpack_fields = []
        for f in fixed:
            o, e = f.byte_offset, f.byte_offset + f.byte_size
            pack_lines.append(f"        out[{o}..{e}].copy_from_slice(&self.{f.name}.to_{endian_fn}_bytes());")
            unpack_fields.append(f"            {f.name}: {f.rust_type}::from_{endian_fn}_bytes(buf[{o}..{e}].try_into().unwrap()),")
        scope_off = spec.sync_size if spec.checksum_scope == "after_sync" else 0
        if cs_bytes > 0:
            pack_lines.append(f"        let cs = checksum(&out[{scope_off}..{fsize - cs_bytes}]);")
            pack_lines.append(f"        out[{fsize - cs_bytes}..{fsize}].copy_from_slice(&cs.to_{endian_fn}_bytes());")
            unpack_checks.append(f"        let exp = checksum(&buf[{scope_off}..{fsize - cs_bytes}]);")
            unpack_checks.append(f"        let act = {cs_ret}::from_{endian_fn}_bytes(buf[{fsize - cs_bytes}..{fsize}].try_into().unwrap());")
            unpack_checks.append("        if exp != act { return Err(Error::BadChecksum); }")
        return f"""#[derive(Debug, Clone, Copy, PartialEq)]
pub struct {sname} {{
{struct_def}
}}

impl {sname} {{
    pub const FRAME_SIZE: usize = {fsize};

    pub fn pack(&self, out: &mut [u8]) -> Result<usize, Error> {{
        if out.len() < Self::FRAME_SIZE {{ return Err(Error::BufferTooShort); }}
{chr(10).join(pack_lines)}
        Ok(Self::FRAME_SIZE)
    }}

    pub fn unpack(buf: &[u8]) -> Result<Self, Error> {{
        if buf.len() < Self::FRAME_SIZE {{ return Err(Error::BufferTooShort); }}
{chr(10).join(unpack_checks)}
        Ok(Self {{
{chr(10).join(unpack_fields)}
        }})
    }}
}}"""

    sync_arr = ", ".join(f"0x{b:02X}" for b in spec.sync)
    sync_const = f"pub const SYNC: [u8; {spec.sync_size}] = [{sync_arr}];\n\n" if spec.sync_size else ""
    if spec.is_multiplexed:
        blocks = []
        for m in spec.messages:
            m_sz = spec.sync_size + spec.id_size + spec.length_size + m.fixed_payload_size + cs_bytes
            blocks.append(rust_pack_unpack(m.name, m.fields, m_sz, msg_id=m.msg_id, payload_len=m.fixed_payload_size))
        body = "\n\n".join(blocks)
    else:
        body = rust_pack_unpack("Frame", spec.fields, spec.frame_size)

    return f"""//! Auto-generated by FrameSpec Pro v2.0.0 — Rust `#![no_std]` Codec
//! Protocol: {spec.name} (v{spec.version}) | Framing: {spec.framing} | Checksum: {cs_name}
#![no_std]
#![allow(dead_code, non_camel_case_types, non_snake_case)]

use core::convert::TryInto;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {{
    BufferTooShort,
    BadSync,
    BadChecksum,
    BadMsgId,
    BadLength,
}}

{sync_const}{cs_impl}

{body}
"""


def generate_python_codec(spec: BinarySpec) -> str:
    """Generate a standalone zero-dependency Python 3 codec module."""
    cs_func = """def _checksum(data: bytes) -> int:
    return 0
"""
    cs_map = {
        "crc16_ccitt": """def _checksum(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc
""",
        "crc16_modbus": """def _checksum(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if (crc & 1) else (crc >> 1)
    return crc & 0xFFFF
""",
        "crc16_xmodem": """def _checksum(data: bytes) -> int:
    crc = 0x0000
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc
""",
        "crc32": """def _checksum(data: bytes) -> int:
    import zlib
    return zlib.crc32(data) & 0xFFFFFFFF
""",
        "crc8": """def _checksum(data: bytes) -> int:
    crc = 0x00
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if (crc & 0x80) else (crc << 1) & 0xFF
    return crc
""",
        "crc8_maxim": """def _checksum(data: bytes) -> int:
    crc = 0x00
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ 0x8C) & 0xFF if (crc & 1) else (crc >> 1) & 0xFF
    return crc
""",
        "xor8": """def _checksum(data: bytes) -> int:
    acc = 0
    for b in data: acc ^= b
    return acc & 0xFF
""",
        "sum8": """def _checksum(data: bytes) -> int:
    return sum(data) & 0xFF
""",
        "fletcher16": """def _checksum(data: bytes) -> int:
    s1 = s2 = 0
    for b in data:
        s1 = (s1 + b) % 255
        s2 = (s2 + s1) % 255
    return ((s2 << 8) | s1) & 0xFFFF
""",
        "fletcher8": """def _checksum(data: bytes) -> int:
    ck_a = ck_b = 0
    for b in data:
        ck_a = (ck_a + b) & 0xFF
        ck_b = (ck_b + ck_a) & 0xFF
    return ((ck_b << 8) | ck_a) & 0xFFFF
""",
        "crc16_mcrf4xx": """def _checksum(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if (crc & 1) else (crc >> 1)
    return crc & 0xFFFF
""",
    }
    cs_func = cs_map.get(spec.checksum, cs_func)
    cs_fmt = "" if spec.checksum_bytes == 0 else ("B" if spec.checksum_bytes == 1 else (f"{spec.endian_prefix}H" if spec.checksum_bytes == 2 else f"{spec.endian_prefix}I"))

    if spec.is_multiplexed:
        msgs_dict = {
            m.msg_id: (m.name, spec.endian_prefix + "".join(f.struct_char for f in m.fields if not f.is_var_tail), [f.name for f in m.fields if not f.is_var_tail])
            for m in spec.messages
        }
        id_fmt = f"{spec.endian_prefix}{'B' if spec.id_type == 'u8' else 'H'}"
        return f'''"""Auto-generated by FrameSpec Pro v2.0.0 — Multiplexed Python Codec ({spec.name})."""
import struct
from typing import Any, Dict, Tuple

PROTOCOL_NAME = {spec.name!r}
FRAMING = {spec.framing!r}
SYNC = {spec.sync!r}
ID_FMT = {id_fmt!r}
CS_FMT = {cs_fmt!r}
MESSAGES = {msgs_dict!r}

{cs_func}
def pack_message(msg_id: int, values: Dict[str, Any]) -> bytes:
    name, fmt, fnames = MESSAGES[msg_id]
    header = SYNC + struct.pack(ID_FMT, msg_id)
    payload = struct.pack(fmt, *(values[n] for n in fnames))
    if not CS_FMT:
        return header + payload
    scope = payload if {spec.checksum_scope == 'after_sync'!r} else (header + payload)
    if {spec.is_multiplexed!r}:
        scope = (header[len(SYNC):] + payload) if {spec.checksum_scope == 'after_sync'!r} else (header + payload)
    return header + payload + struct.pack(CS_FMT, _checksum(scope))

def unpack_message(frame: bytes) -> Tuple[str, Dict[str, Any]]:
    if SYNC and frame[:len(SYNC)] != SYNC:
        raise ValueError("Bad sync bytes")
    cs_sz = struct.calcsize(CS_FMT) if CS_FMT else 0
    if cs_sz:
        scope_start = len(SYNC) if {spec.checksum_scope == 'after_sync'!r} else 0
        exp = _checksum(frame[scope_start:len(frame)-cs_sz])
        act = struct.unpack(CS_FMT, frame[len(frame)-cs_sz:])[0]
        if exp != act:
            raise ValueError(f"Checksum mismatch: 0x{{exp:X}} != 0x{{act:X}}")
    mid = struct.unpack_from(ID_FMT, frame, len(SYNC))[0]
    name, fmt, fnames = MESSAGES[mid]
    vals = struct.unpack_from(fmt, frame, len(SYNC) + struct.calcsize(ID_FMT))
    return name, dict(zip(fnames, vals))
'''

    fmt = spec.endian_prefix + "".join(f.struct_char for f in spec.fields if not f.is_var_tail)
    field_names = [f.name for f in spec.fields if not f.is_var_tail]
    scales = {f.name: (f.scale, f.offset) for f in spec.fields if not f.is_var_tail}
    scope_slice = f"frame[{spec.sync_size}:{spec.sync_size + spec.payload_size}]" if spec.checksum_scope == "after_sync" else f"frame[:{spec.sync_size + spec.payload_size}]"
    pack_scope = "payload" if spec.checksum_scope == "after_sync" else "SYNC + payload"
    pack_cs_line = (
        "    return SYNC + payload\n"
        if spec.checksum_bytes == 0
        else f"    cs = _checksum({pack_scope})\n    return SYNC + payload + struct.pack({cs_fmt!r}, cs)\n"
    )
    unpack_cs_block = (
        ""
        if spec.checksum_bytes == 0
        else (
            f"    expected = _checksum({scope_slice})\n"
            f"    actual = struct.unpack({cs_fmt!r}, frame[{spec.sync_size + spec.payload_size}:FRAME_SIZE])[0]\n"
            f"    if expected != actual:\n"
            f"        raise ValueError(f'Checksum mismatch: expected 0x{{expected:X}}, got 0x{{actual:X}}')\n"
        )
    )
    return f'''"""Auto-generated by FrameSpec Pro v2.0.0 for protocol '{spec.name}' (zero external deps)."""
import struct
from typing import Any, Dict

PROTOCOL_NAME = {spec.name!r}
FRAMING = {spec.framing!r}
SYNC = {spec.sync!r}
PAYLOAD_FMT = {fmt!r}
PAYLOAD_SIZE = {spec.payload_size}
CHECKSUM_SIZE = {spec.checksum_bytes}
FRAME_SIZE = {spec.frame_size}
FIELD_NAMES = {field_names!r}
SCALES = {scales!r}

{cs_func}
def pack_raw(values: Dict[str, Any]) -> bytes:
    """Pack raw wire values into a single validated frame."""
    payload = struct.pack(PAYLOAD_FMT, *(values[n] for n in FIELD_NAMES))
{pack_cs_line}

def unpack_raw(frame: bytes) -> Dict[str, Any]:
    """Validate sync/checksum and unpack raw wire values from a frame."""
    if len(frame) < FRAME_SIZE:
        raise ValueError(f"Frame too short: expected {{FRAME_SIZE}}, got {{len(frame)}}")
    if SYNC and frame[:len(SYNC)] != SYNC:
        raise ValueError(f"Bad sync bytes: {{frame[:len(SYNC)].hex(' ').upper()}}")
{unpack_cs_block}    raw = struct.unpack(PAYLOAD_FMT, frame[len(SYNC):len(SYNC) + PAYLOAD_SIZE])
    return dict(zip(FIELD_NAMES, raw))


def unpack_engineering(frame: bytes) -> Dict[str, float]:
    """Unpack frame and apply scale/offset engineering conversions."""
    raw = unpack_raw(frame)
    return {{n: round(v * SCALES[n][0] + SCALES[n][1], 6) for n, v in raw.items()}}
'''


def generate_wireshark_lua(spec: BinarySpec) -> str:
    """Generate a ready-to-drop Wireshark Lua Dissector (.lua) for the protocol."""
    pname = _safe_ident(spec.name).lower()
    p_upper = _safe_ident(spec.name).upper()
    le = spec.endian == "little"
    lua_type_map = {
        "u8": "uint8", "i8": "int8",
        "u16": "uint16", "i16": "int16",
        "u32": "uint32", "i32": "int32",
        "f32": "float", "f64": "double",
    }

    pf_decls: List[str] = []
    pf_names: List[str] = []
    dissect_lines: List[str] = []

    def emit_field_decl(var_prefix: str, flt_prefix: str, f: FieldSpec, indent: str) -> str:
        vname = f"pf_{var_prefix}{_safe_ident(f.name).lower()}"
        flt_name = f"{pname}.{flt_prefix}{_safe_ident(f.name).lower()}"
        if f.is_var_tail:
            pf_decls.append(f'local {vname} = ProtoField.bytes("{flt_name}", "{f.name}")')
            pf_names.append(vname)
            return f"{indent}if length > {f.byte_offset} then subtree:add({vname}, buffer({f.byte_offset})) end"
        lt = lua_type_map.get(f.field_type, "uint8")
        base = "base.HEX" if f.is_bitfield else "base.DEC"
        unit_lbl = f"{f.name} ({f.unit})" if f.unit else f.name
        if f.enum_map:
            vs_name = f"vs_{var_prefix}{_safe_ident(f.name).lower()}"
            ev_tbl = "{" + ", ".join(f'[{k}] = "{v}"' for k, v in sorted(f.enum_map.items())) + "}"
            pf_decls.append(f"local {vs_name} = {ev_tbl}")
            pf_decls.append(f'local {vname} = ProtoField.{lt}("{flt_name}", "{unit_lbl}", {base}, {vs_name})')
        elif f.field_type in ("f32", "f64"):
            pf_decls.append(f'local {vname} = ProtoField.{lt}("{flt_name}", "{unit_lbl}")')
        else:
            pf_decls.append(f'local {vname} = ProtoField.{lt}("{flt_name}", "{unit_lbl}", {base})')
        pf_names.append(vname)
        add_fn = "add_le" if (le and f.byte_size > 1) else "add"
        return (
            f"{indent}if length >= {f.byte_offset + f.byte_size} then "
            f"subtree:{add_fn}({vname}, buffer({f.byte_offset}, {f.byte_size})) end"
        )

    if spec.sync_size > 0:
        pf_decls.append(f'local pf_sync = ProtoField.bytes("{pname}.sync", "Sync Header")')
        pf_names.append("pf_sync")
        dissect_lines.append(f"    if length >= {spec.sync_size} then subtree:add(pf_sync, buffer(0, {spec.sync_size})) end")

    if spec.is_multiplexed:
        id_lt = "uint16" if spec.id_size == 2 else "uint8"
        id_add = "add_le" if (le and spec.id_size > 1) else "add"
        id_read = "le_uint" if (le and spec.id_size > 1) else "uint"
        pf_decls.append(f'local pf_msg_id = ProtoField.{id_lt}("{pname}.msg_id", "Message ID", base.HEX)')
        pf_names.append("pf_msg_id")
        min_hdr = spec.sync_size + spec.id_size + spec.length_size
        dissect_lines.append(f"    local msg_id = nil")
        dissect_lines.append(f"    if length >= {spec.sync_size + spec.id_size} then")
        dissect_lines.append(f"        local id_rng = buffer({spec.sync_size}, {spec.id_size})")
        dissect_lines.append(f"        msg_id = id_rng:{id_read}()")
        dissect_lines.append(f"        subtree:{id_add}(pf_msg_id, id_rng)")
        dissect_lines.append(f"    end")
        if spec.length_size > 0:
            len_off = spec.sync_size + spec.id_size
            len_lt = "uint16" if spec.length_size == 2 else "uint8"
            len_add = "add_le" if (le and spec.length_size > 1) else "add"
            pf_decls.append(f'local pf_length = ProtoField.{len_lt}("{pname}.length", "Payload Length", base.DEC)')
            pf_names.append("pf_length")
            dissect_lines.append(
                f"    if length >= {len_off + spec.length_size} then "
                f"subtree:{len_add}(pf_length, buffer({len_off}, {spec.length_size})) end"
            )
        for idx, m in enumerate(spec.messages):
            mp = _safe_ident(m.name).lower()
            kw = "if" if idx == 0 else "elseif"
            dissect_lines.append(f"    {kw} msg_id == 0x{m.msg_id:X} then")
            dissect_lines.append(f'        subtree:append_text(" [{m.name}]")')
            for f in m.fields:
                dissect_lines.append(emit_field_decl(f"{mp}_", f"{mp}.", f, "        "))
        if spec.messages:
            dissect_lines.append("    end")
        min_frame = max(1, min_hdr + spec.checksum_bytes)
    else:
        for f in spec.fields:
            dissect_lines.append(emit_field_decl("", "", f, "    "))
        min_frame = max(1, spec.frame_size)

    if spec.checksum_bytes > 0:
        c_lt = "uint32" if spec.checksum_bytes == 4 else ("uint16" if spec.checksum_bytes == 2 else "uint8")
        pf_decls.append(f'local pf_cs = ProtoField.{c_lt}("{pname}.checksum", "Checksum ({spec.checksum})", base.HEX)')
        pf_names.append("pf_cs")
        cs_add = "add_le" if (le and spec.checksum_bytes > 1) else "add"
        dissect_lines.append(
            f"    if length >= {spec.checksum_bytes} then "
            f"subtree:{cs_add}(pf_cs, buffer(length - {spec.checksum_bytes}, {spec.checksum_bytes})) end"
        )

    pf_refs = ", ".join(pf_names)

    return f"""-- Auto-generated by FrameSpec Pro v2.0.0 — Wireshark Lua Dissector
-- Protocol: {spec.name} (v{spec.version}) | Endian: {spec.endian} | Checksum: {spec.checksum}
-- Install: copy to ~/.local/lib/wireshark/plugins/ (or Windows AppData\\Wireshark\\plugins\\)

local proto_{pname} = Proto("{pname}", "{p_upper} Telemetry Protocol")

{chr(10).join(pf_decls)}

proto_{pname}.fields = {{ {pf_refs} }}

function proto_{pname}.dissector(buffer, pinfo, tree)
    local length = buffer:len()
    if length < {min_frame} then return end

    pinfo.cols.protocol = "{p_upper}"
    local subtree = tree:add(proto_{pname}, buffer(), "{p_upper} Frame (" .. length .. " bytes)")
{chr(10).join(dissect_lines)}
end

-- Auto-bind UDP port 5555 (matches FrameSpec .pcap export default):
local udp_port = DissectorTable.get("udp.port")
if udp_port then
    udp_port:add(5555, proto_{pname})
end
"""


def generate_dbc_c99_header(dbc: DbcSpec) -> str:
    """Generate a strict C99 zero-heap pack/unpack header from a standard CAN DBC file."""
    guard = f"FRAMESPEC_DBC_{_safe_ident(dbc.name)}_H"
    msg_blocks: List[str] = []
    for msg in sorted(dbc.messages.values(), key=lambda m: m.frame_id):
        mname = msg.name.lower()
        mup = _safe_ident(f"{dbc.name}_{msg.name}")
        struct_fields = []
        unpack_lines = []
        pack_lines = []
        for s in msg.signals:
            sname = s.name.lower()
            ctype = "int64_t" if s.is_signed else "uint64_t"
            struct_fields.append(f"    double {sname}; /* {s.unit} scale={s.scale} offset={s.offset} */")
            fn_get = "fs_dbc_get_intel" if s.byte_order == 1 else "fs_dbc_get_motorola"
            fn_set = "fs_dbc_set_intel" if s.byte_order == 1 else "fs_dbc_set_motorola"
            if s.is_signed:
                unpack_lines.append(
                    f"    {{\n"
                    f"        uint64_t r = {fn_get}(data, {s.start_bit}u, {s.length}u);\n"
                    f"        {ctype} sr = fs_dbc_sign_extend(r, {s.length}u);\n"
                    f"        out->{sname} = (double)sr * ({s.scale}) + ({s.offset});\n"
                    f"    }}"
                )
            else:
                unpack_lines.append(
                    f"    out->{sname} = (double){fn_get}(data, {s.start_bit}u, {s.length}u) * ({s.scale}) + ({s.offset});"
                )
            pack_lines.append(
                f"    {{\n"
                f"        int64_t r = (int64_t)((msg->{sname} - ({s.offset})) / ({s.scale}));\n"
                f"        {fn_set}(data, {s.start_bit}u, {s.length}u, (uint64_t)r);\n"
                f"    }}"
            )
        msg_blocks.append(
            f"""#define {mup}_ID  (0x{msg.frame_id:X}u)
#define {mup}_DLC ({msg.dlc}u)

typedef struct {{
{chr(10).join(struct_fields)}
}} fs_{mname}_t;

static inline int fs_{mname}_unpack(const uint8_t *data, size_t len, fs_{mname}_t *out) {{
    if (data == NULL || out == NULL || len < {mup}_DLC) {{ return -1; }}
{chr(10).join(unpack_lines)}
    return 0;
}}

static inline int fs_{mname}_pack(const fs_{mname}_t *msg, uint8_t *data, size_t cap) {{
    if (msg == NULL || data == NULL || cap < {mup}_DLC) {{ return -1; }}
    memset(data, 0, {mup}_DLC);
{chr(10).join(pack_lines)}
    return (int){mup}_DLC;
}}"""
        )

    return f"""/* Auto-generated by FrameSpec Pro v2.0.0 — CAN DBC C99 Header ({dbc.name}) */
#ifndef {guard}
#define {guard}

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static inline uint64_t fs_dbc_get_intel(const uint8_t *d, unsigned start, unsigned len) {{
    uint64_t val = 0u;
    unsigned k;
    for (k = 0u; k < len; ++k) {{
        unsigned g = start + k;
        uint64_t bit = (uint64_t)((d[g >> 3] >> (g & 7u)) & 1u);
        val |= (bit << k);
    }}
    return val;
}}

static inline uint64_t fs_dbc_get_motorola(const uint8_t *d, unsigned start, unsigned len) {{
    uint64_t val = 0u;
    unsigned pos = start;
    unsigned k;
    for (k = 0u; k < len; ++k) {{
        unsigned bi = pos >> 3;
        unsigned bb = pos & 7u;
        uint64_t bit = (uint64_t)((d[bi] >> bb) & 1u);
        val = (val << 1) | bit;
        pos = (bb == 0u) ? ((bi + 1u) * 8u + 7u) : (pos - 1u);
    }}
    return val;
}}

static inline void fs_dbc_set_intel(uint8_t *d, unsigned start, unsigned len, uint64_t val) {{
    unsigned k;
    for (k = 0u; k < len; ++k) {{
        unsigned g = start + k;
        unsigned bi = g >> 3;
        uint8_t mask = (uint8_t)(1u << (g & 7u));
        if ((val >> k) & 1u) {{ d[bi] |= mask; }} else {{ d[bi] &= (uint8_t)(~mask); }}
    }}
}}

static inline void fs_dbc_set_motorola(uint8_t *d, unsigned start, unsigned len, uint64_t val) {{
    unsigned pos = start;
    unsigned k;
    for (k = len; k > 0u; --k) {{
        unsigned bi = pos >> 3;
        unsigned bb = pos & 7u;
        uint8_t mask = (uint8_t)(1u << bb);
        if ((val >> (k - 1u)) & 1u) {{ d[bi] |= mask; }} else {{ d[bi] &= (uint8_t)(~mask); }}
        pos = (bb == 0u) ? ((bi + 1u) * 8u + 7u) : (pos - 1u);
    }}
}}

static inline int64_t fs_dbc_sign_extend(uint64_t raw, unsigned len) {{
    if (len == 0u || len >= 64u) {{ return (int64_t)raw; }}
    if (raw & (1ULL << (len - 1u))) {{
        return (int64_t)(raw | (~0ULL << len));
    }}
    return (int64_t)raw;
}}

{chr(10).join(msg_blocks)}

#endif /* {guard} */
"""
