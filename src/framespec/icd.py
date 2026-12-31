"""Visual Interface Control Document (ICD) generator in HTML (offline) and Markdown."""

import datetime
import html
from typing import List

from .checksum import CHECKSUM_TEST_VECTORS
from .codegen import generate_c99_header
from .spec import BinarySpec, FieldSpec


def _byte_map_blocks(spec: BinarySpec, fields: List[FieldSpec], msg_id_hex: str = "") -> str:
    blocks = []
    if spec.sync_size > 0:
        blocks.append(
            f'<div class="bcell" style="--c:#64748b;grid-column:span {max(1, spec.sync_size)}">'
            f'<div class="boff">0..{spec.sync_size - 1}</div><div class="bname">SYNC</div>'
            f'<div class="btype">{html.escape(spec.sync.hex(" ").upper())}</div></div>'
        )
    if msg_id_hex:
        blocks.append(
            f'<div class="bcell" style="--c:#94a3b8;grid-column:span {max(1, spec.id_size)}">'
            f'<div class="boff">{spec.sync_size}</div><div class="bname">MSG_ID</div>'
            f'<div class="btype">{html.escape(msg_id_hex)}</div></div>'
        )
    for f in fields:
        if f.is_var_tail:
            blocks.append(
                f'<div class="bcell" style="--c:{f.color};grid-column:span 3">'
                f'<div class="boff">{f.byte_offset}..N</div><div class="bname">{html.escape(f.name)}</div>'
                f'<div class="btype">{html.escape(f.field_type)} (var)</div></div>'
            )
            continue
        rng = f"{f.byte_offset}" if f.byte_size == 1 else f"{f.byte_offset}..{f.byte_offset + f.byte_size - 1}"
        blocks.append(
            f'<div class="bcell" style="--c:{f.color};grid-column:span {max(1, min(8, f.byte_size))}">'
            f'<div class="boff">{rng}</div><div class="bname">{html.escape(f.name)}</div>'
            f'<div class="btype">{html.escape("bitfield" if f.is_bitfield else f.field_type)}</div></div>'
        )
    if spec.checksum_bytes > 0:
        blocks.append(
            f'<div class="bcell" style="--c:#10b981;grid-column:span {max(1, spec.checksum_bytes)}">'
            f'<div class="boff">tail ({spec.checksum_bytes}B)</div><div class="bname">{html.escape(spec.checksum.upper())}</div>'
            f'<div class="btype">{html.escape(spec.checksum_scope)}</div></div>'
        )
    return "".join(blocks)


def _field_rows_html(fields: List[FieldSpec]) -> str:
    rows = []
    for f in fields:
        rng = f"{f.byte_offset}" if f.byte_size == 1 else f"{f.byte_offset}..{f.byte_offset + f.byte_size - 1}"
        if f.is_var_tail:
            rng = f"{f.byte_offset}..N"
        notes = []
        if f.description:
            notes.append(html.escape(f.description))
        if f.bits:
            notes.append("Bits: " + ", ".join(f"{k}={html.escape(v)}" for k, v in sorted(f.bits.items())))
        if f.enum_map:
            notes.append("Enum: " + ", ".join(f"{k}={html.escape(v)}" for k, v in sorted(f.enum_map.items())))
        if f.warn_min is not None or f.warn_max is not None:
            notes.append(f"Warn: [{f.warn_min}, {f.warn_max}]")
        scale_str = f"×{f.scale} + {f.offset}" if (f.scale != 1.0 or f.offset != 0.0) else "1:1"
        rows.append(
            f"<tr>"
            f"<th><span class='dot' style='background:{f.color}'></span>{html.escape(f.name)}</th>"
            f"<td class='mono'>{rng}</td><td>{f.byte_size or 'var'}</td>"
            f"<td class='mono'>{html.escape('bitfield' if f.is_bitfield else f.field_type)}</td>"
            f"<td class='mono'>{scale_str}</td><td>{html.escape(f.unit or '-')}</td>"
            f"<td>{'<br>'.join(notes) or '-'}</td></tr>"
        )
    return "".join(rows)


def generate_icd_html(spec: BinarySpec) -> str:
    """Generate a self-contained printable ICD HTML document."""
    gen_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    vec = CHECKSUM_TEST_VECTORS.get(spec.checksum, {"input": "123456789", "expected": "0x0"})
    c_snippet = html.escape(generate_c99_header(spec))

    sections = []
    if spec.is_multiplexed:
        for m in spec.messages:
            sz = spec.sync_size + spec.id_size + spec.length_size + m.fixed_payload_size + spec.checksum_bytes
            sections.append(
                f"""<section class="card">
                <h2>消息 0x{m.msg_id:02X} — {html.escape(m.name)}（固定长度 {sz} B）</h2>
                <p class="muted">{html.escape(m.description or '')}</p>
                <div class="bgrid">{_byte_map_blocks(spec, m.fields, f'0x{m.msg_id:02X}')}</div>
                <div class="twrap"><table><thead><tr><th>字段</th><th>偏移</th><th>字节</th><th>类型</th><th>换算</th><th>单位</th><th>说明/枚举/位域</th></tr></thead>
                <tbody>{_field_rows_html(m.fields)}</tbody></table></div>
                </section>"""
            )
    else:
        sections.append(
            f"""<section class="card">
            <h2>帧字节布局图（总长 {spec.frame_size} B）</h2>
            <div class="bgrid">{_byte_map_blocks(spec, spec.fields)}</div>
            <div class="twrap"><table><thead><tr><th>字段</th><th>偏移</th><th>字节</th><th>类型</th><th>换算</th><th>单位</th><th>说明/枚举/位域</th></tr></thead>
            <tbody>{_field_rows_html(spec.fields)}</tbody></table></div>
            </section>"""
        )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{html.escape(spec.name)} — Interface Control Document (ICD)</title>
<style>
  :root {{ color-scheme: dark; --bg:#080d18; --panel:#0f172a; --panel2:#15213a; --border:#243554; --text:#e2e8f0; --muted:#94a3b8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:26px; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif; line-height:1.5; }}
  .wrap {{ max-width:1120px; margin:0 auto; display:flex; flex-direction:column; gap:16px; }}
  header {{ border-bottom:1px solid var(--border); padding-bottom:14px; display:flex; justify-content:space-between; flex-wrap:wrap; gap:12px; }}
  h1 {{ margin:0; font-size:1.5rem; }} h2 {{ margin:0 0 12px; font-size:1.05rem; }}
  .muted {{ color:var(--muted); font-size:.86rem; margin:0 0 10px; }}
  .meta-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:10px; }}
  .mcard {{ background:var(--panel); border:1px solid var(--border); border-radius:9px; padding:10px 12px; }}
  .mcard .k {{ color:var(--muted); font-size:.74rem; }} .mcard .v {{ font-weight:700; font-family:ui-monospace,monospace; font-size:1rem; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; }}
  .bgrid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(64px,1fr)); gap:6px; margin-bottom:14px; }}
  .bcell {{ border:1px solid var(--c); background:color-mix(in srgb, var(--c) 14%, #060b16); border-radius:7px; padding:7px 8px; text-align:center; font-family:ui-monospace,monospace; }}
  .boff {{ font-size:.66rem; color:var(--muted); }} .bname {{ font-size:.8rem; font-weight:700; color:#f8fafc; overflow:hidden; text-overflow:ellipsis; }} .btype {{ font-size:.66rem; color:#cbd5e1; }}
  .twrap {{ overflow:auto; border:1px solid var(--border); border-radius:8px; }}
  table {{ width:100%; border-collapse:collapse; font-size:.84rem; }}
  th, td {{ padding:8px 10px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; }}
  thead th {{ background:var(--panel2); white-space:nowrap; }}
  .dot {{ display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:6px; }}
  .mono {{ font-family:ui-monospace,monospace; }}
  pre {{ margin:0; padding:14px; background:#050912; border:1px solid var(--border); border-radius:8px; overflow:auto; font-family:ui-monospace,monospace; font-size:.78rem; color:#dbeafe; max-height:420px; }}
  @media print {{ body {{ background:#fff; color:#111; }} .card,.mcard {{ border-color:#cbd5e1; background:#fff; }} pre {{ color:#111; background:#f8fafc; }} }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>接口控制文档 (ICD) — {html.escape(spec.name)} v{html.escape(spec.version)}</h1>
      <p class="muted" style="margin-top:4px">{html.escape(spec.description or 'Generated by FrameSpec Pro v2.0.0')} · 生成时间 {gen_at}</p>
    </div>
    <div style="font-family:ui-monospace,monospace;font-size:.8rem;color:#38bdf8">Single Source of Truth · Offline Printable</div>
  </header>

  <section class="meta-grid">
    <div class="mcard"><div class="k">成帧方式</div><div class="v">{html.escape(spec.framing.upper())}</div></div>
    <div class="mcard"><div class="k">同步头</div><div class="v">{html.escape(spec.sync.hex(' ').upper() or 'N/A')}</div></div>
    <div class="mcard"><div class="k">字节序</div><div class="v">{html.escape(spec.endian)}</div></div>
    <div class="mcard"><div class="k">校验算法</div><div class="v">{html.escape(spec.checksum)}</div></div>
    <div class="mcard"><div class="k">校验范围</div><div class="v">{html.escape(spec.checksum_scope)}</div></div>
    <div class="mcard"><div class="k">标准测试向量</div><div class="v">"{html.escape(vec['input'])}" → {html.escape(vec['expected'])}</div></div>
  </section>

  {''.join(sections)}

  <section class="card">
    <h2>配套 C99 参考编解码头文件</h2>
    <pre>{c_snippet}</pre>
  </section>
</div>
</body></html>
"""


def generate_icd_markdown(spec: BinarySpec) -> str:
    """Generate a clean Markdown ICD document for Git repos / Notion / Wiki."""
    vec = CHECKSUM_TEST_VECTORS.get(spec.checksum, {"input": "123456789", "expected": "0x0"})
    lines = [
        f"# ICD: {spec.name} (v{spec.version})",
        "",
        f"- **Framing**: `{spec.framing}` | **Sync**: `{spec.sync.hex(' ').upper() or 'N/A'}` | **Endian**: `{spec.endian}`",
        f"- **Checksum**: `{spec.checksum}` (scope=`{spec.checksum_scope}`) | Test vector: `\"{vec['input']}\" -> {vec['expected']}`",
        "",
    ]
    def dump_table(flds: List[FieldSpec]) -> None:
        lines.append("| Offset | Size | Name | Type | Scale/Offset | Unit | Notes |")
        lines.append("|---:|---:|---|---|---|---|---|")
        for f in flds:
            rng = f"{f.byte_offset}..N" if f.is_var_tail else (f"{f.byte_offset}" if f.byte_size == 1 else f"{f.byte_offset}..{f.byte_offset+f.byte_size-1}")
            sc = f"x{f.scale}+{f.offset}" if (f.scale != 1.0 or f.offset != 0.0) else "1:1"
            note = f.description
            if f.enum_map:
                note += " Enum:" + ",".join(f"{k}={v}" for k, v in sorted(f.enum_map.items()))
            if f.bits:
                note += " Bits:" + ",".join(f"{k}={v}" for k, v in sorted(f.bits.items()))
            lines.append(f"| `{rng}` | {f.byte_size or 'var'} | `{f.name}` | `{'bitfield' if f.is_bitfield else f.field_type}` | `{sc}` | {f.unit or '-'} | {note or '-'} |")
        lines.append("")

    if spec.is_multiplexed:
        for m in spec.messages:
            lines.append(f"## Message `0x{m.msg_id:02X}` — {m.name}")
            dump_table(m.fields)
    else:
        lines.append(f"## Frame Layout ({spec.frame_size} bytes)")
        dump_table(spec.fields)
    return "\n".join(lines)
