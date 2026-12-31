"""Self-contained offline HTML telemetry report generator (zero external CDN dependencies)."""

import datetime
import html
import json
from typing import Any, Dict, Optional


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for inline <script> (prevents </script> breakout)."""
    return json.dumps(obj, ensure_ascii=False).replace("</", "<\\/")


def render_html_report(
    decoded: Dict[str, Any],
    analysis: Dict[str, Any],
    title: Optional[str] = None,
    synthetic_demo: bool = False,
) -> str:
    """Render a single-file, offline-openable interactive HTML report."""
    summary = analysis.get("summary", {})
    spec_name = summary.get("spec_name") or decoded.get("spec_name") or "telemetry"
    report_title = title or f"FrameSpec Analysis Report — {spec_name}"
    generated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    badge_html = (
        '<span class="badge badge-warn">模拟演示数据（Synthetic Demo）</span>'
        if synthetic_demo
        else '<span class="badge badge-ok">本地实测数据文件</span>'
    )

    # Trim frames for compact report size while keeping all anomalies & first/sampled rows
    frames = decoded.get("frames", [])
    sampled_frames = frames[:120]
    compact_payload = {
        "times_s": decoded.get("times_s", []),
        "channels": decoded.get("channels", []),
        "fft_default_channel": analysis.get("fft_default_channel"),
        "fft_by_channel": analysis.get("fft_by_channel", {}),
        "anomalies": analysis.get("anomalies", []),
        "control_metrics": analysis.get("control_metrics"),
    }

    stats_rows = []
    for st in analysis.get("channel_stats", []):
        vcls = "bad" if st["violations"] > 0 else ""
        scls = "warn" if st["spikes"] > 0 else ""
        stats_rows.append(
            f"<tr>"
            f"<th><span class='dot' style='background:{html.escape(st['color'])}'></span>{html.escape(st['name'])}</th>"
            f"<td>{html.escape(st['unit'] or '-')}</td>"
            f"<td>{st['min']}</td><td>{st['max']}</td><td>{st['mean']}</td>"
            f"<td>{st['rms']}</td><td>{st['p95']}</td>"
            f"<td class='{vcls}'>{st['violations']}</td>"
            f"<td class='{scls}'>{st['spikes']}</td>"
            f"</tr>"
        )

    anomaly_rows = []
    for a in analysis.get("anomalies", []):
        sev = a["severity"]
        ts_str = f"{a['timestamp_s']:.4f} s" if a["timestamp_s"] is not None else "-"
        fidx = str(a["frame_index"]) if a["frame_index"] is not None else "-"
        anomaly_rows.append(
            f"<tr>"
            f"<td><span class='sev sev-{html.escape(sev)}'>{html.escape(sev.upper())}</span></td>"
            f"<td>{html.escape(a['type'])}</td>"
            f"<td>{fidx}</td><td>{ts_str}</td>"
            f"<td>{html.escape(str(a['channel']))}</td>"
            f"<td>{html.escape(a['message'])}</td>"
            f"</tr>"
        )
    if not anomaly_rows:
        anomaly_rows.append('<tr><td colspan="6" style="color:#94a3b8;text-align:center">未检测到异常事件</td></tr>')

    frame_rows = []
    for fr in sampled_frames:
        vals_summary = ", ".join(
            f"{k}={v}" for k, v in list(fr.get("values", {}).items())[:6]
        )
        raw_preview = html.escape(fr.get("raw_hex", "")[:64])
        frame_rows.append(
            f"<tr>"
            f"<td>#{fr['index']}</td>"
            f"<td>{fr['timestamp_s']:.4f}</td>"
            f"<td>{fr['seq'] if fr.get('seq') is not None else '-'}</td>"
            f"<td>{html.escape(vals_summary)}</td>"
            f"<td class='mono'>{raw_preview}</td>"
            f"</tr>"
        )

    cm = analysis.get("control_metrics")
    if cm and cm.get("ok"):
        cm_html = f"""
        <section class="card">
          <h2>控制回路追踪指标（{html.escape(cm['target_channel'])} → {html.escape(cm['actual_channel'])}）</h2>
          <div class="kpi-grid kpi-tight">
            <div class="kpi"><span class="k-label">RMSE</span><span class="k-val">{cm['rmse']}</span></div>
            <div class="kpi"><span class="k-label">MAE</span><span class="k-val">{cm['mae']}</span></div>
            <div class="kpi"><span class="k-label">最大误差</span><span class="k-val">{cm['max_abs_error']}</span></div>
            <div class="kpi"><span class="k-label">稳态误差</span><span class="k-val">{cm['steady_state_error']}</span></div>
            <div class="kpi"><span class="k-label">超调量</span><span class="k-val">{cm['overshoot_pct'] if cm['overshoot_pct'] is not None else '-'}%</span></div>
            <div class="kpi"><span class="k-label">上升时间 (10–90%)</span><span class="k-val">{cm['rise_time_s'] if cm['rise_time_s'] is not None else '-'} s</span></div>
          </div>
        </section>"""
    else:
        cm_html = ""

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{html.escape(report_title)}</title>
<style>
  :root {{
    color-scheme: dark;
    --bg: #0b1120;
    --panel: #111827;
    --panel-2: #172033;
    --border: #263248;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --ok: #34d399;
    --warn: #fbbf24;
    --bad: #f87171;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px;
    background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", sans-serif;
    font-variant-numeric: tabular-nums;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1200px; margin: 0 auto; display: flex; flex-direction: column; gap: 18px; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 14px; }}
  h1 {{ margin: 0; font-size: 1.4rem; letter-spacing: -0.02em; }}
  h2 {{ margin: 0 0 12px; font-size: 1.02rem; color: #f1f5f9; }}
  .meta {{ color: var(--muted); font-size: 0.85rem; }}
  .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }}
  .badge-warn {{ background: rgba(251,191,36,.15); color: var(--warn); border: 1px solid rgba(251,191,36,.4); }}
  .badge-ok {{ background: rgba(52,211,153,.15); color: var(--ok); border: 1px solid rgba(52,211,153,.4); }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; display: flex; flex-direction: column; gap: 4px; }}
  .k-label {{ color: var(--muted); font-size: 0.78rem; }}
  .k-val {{ font-size: 1.32rem; font-weight: 700; color: #f8fafc; }}
  .k-val.bad {{ color: var(--bad); }}
  .k-val.ok {{ color: var(--ok); }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }}
  canvas {{ width: 100%; height: 280px; display: block; background: #070d19; border-radius: 8px; border: 1px solid var(--border); }}
  .table-wrap {{ overflow: auto; max-height: 360px; border: 1px solid var(--border); border-radius: 8px; }}
  table {{ width: 100%; border-collapse: separate; border-spacing: 0; font-size: 0.84rem; }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; white-space: nowrap; }}
  thead th {{ position: sticky; top: 0; background: var(--panel-2); color: #cbd5e1; z-index: 1; }}
  tbody th {{ position: sticky; left: 0; background: var(--panel); font-weight: 600; }}
  .dot {{ display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem; color: #94a3b8; }}
  .bad {{ color: var(--bad); font-weight: 600; }}
  .warn {{ color: var(--warn); font-weight: 600; }}
  .sev {{ padding: 2px 7px; border-radius: 4px; font-size: 0.72rem; font-weight: 700; }}
  .sev-critical {{ background: rgba(248,113,113,.16); color: var(--bad); }}
  .sev-warning {{ background: rgba(251,191,36,.16); color: var(--warn); }}
  .row-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }}
  .legend {{ display: flex; flex-wrap: wrap; gap: 12px; font-size: 0.8rem; color: var(--muted); margin-top: 8px; }}
  @media (max-width: 820px) {{ .row-2 {{ grid-template-columns: 1fr; }} }}
  footer {{ text-align: center; color: var(--muted); font-size: 0.78rem; padding: 8px 0 18px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>{html.escape(report_title)}</h1>
      <div class="meta">模式：{html.escape(str(summary.get('mode')))} · 协议：{html.escape(str(spec_name))} · 生成时间：{generated_at} · 完全离线单文件报告</div>
    </div>
    {badge_html}
  </header>

  <section class="kpi-grid">
    <div class="kpi"><span class="k-label">有效帧数</span><span class="k-val ok">{summary.get('valid_frames', 0)}</span></div>
    <div class="kpi"><span class="k-label">CRC / 解析错帧</span><span class="k-val {'bad' if summary.get('corrupt_frames', 0) else ''}">{summary.get('corrupt_frames', 0)}</span></div>
    <div class="kpi"><span class="k-label">序列丢包数</span><span class="k-val {'bad' if summary.get('dropped_frames', 0) else ''}">{summary.get('dropped_frames', 0)}</span></div>
    <div class="kpi"><span class="k-label">帧健康率</span><span class="k-val">{summary.get('packet_health_pct', 0)}%</span></div>
    <div class="kpi"><span class="k-label">重同步噪声字节</span><span class="k-val">{summary.get('resync_bytes', 0)} B</span></div>
    <div class="kpi"><span class="k-label">采样率 / 时长</span><span class="k-val">{summary.get('sample_rate_hz', 0)} Hz</span><span class="meta">{summary.get('duration_s', 0)} s</span></div>
  </section>

  {cm_html}

  <section class="card">
    <h2>多通道时域波形总览</h2>
    <canvas id="waveCanvas"></canvas>
    <div class="legend" id="waveLegend"></div>
  </section>

  <section class="card">
    <h2 id="fftHeading">单边 FFT 频谱分析</h2>
    <canvas id="fftCanvas" style="height:230px"></canvas>
  </section>

  <div class="row-2">
    <section class="card">
      <h2>通道统计汇总</h2>
      <div class="table-wrap" tabindex="0" role="region" aria-label="通道统计汇总">
        <table>
          <thead><tr><th>通道</th><th>单位</th><th>Min</th><th>Max</th><th>Mean</th><th>RMS</th><th>P95</th><th>越界</th><th>毛刺</th></tr></thead>
          <tbody>{''.join(stats_rows)}</tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>异常事件时间轴（共 {len(analysis.get('anomalies', []))} 条）</h2>
      <div class="table-wrap" tabindex="0" role="region" aria-label="异常事件时间轴">
        <table>
          <thead><tr><th>级别</th><th>类型</th><th>帧号</th><th>时刻</th><th>通道</th><th>说明</th></tr></thead>
          <tbody>{''.join(anomaly_rows)}</tbody>
        </table>
      </div>
    </section>
  </div>

  <section class="card">
    <h2>解码帧样本明细（前 {len(sampled_frames)} / {len(frames)} 帧）</h2>
    <div class="table-wrap" tabindex="0" role="region" aria-label="解码帧样本明细">
      <table>
        <thead><tr><th>帧</th><th>时间戳(s)</th><th>Seq</th><th>工程值摘要</th><th>原始字节 / 文本</th></tr></thead>
        <tbody>{''.join(frame_rows)}</tbody>
      </table>
    </div>
  </section>

  <footer>Generated by FrameSpec Pro v2.0.0 · Offline self-contained report (zero external network calls)</footer>
</div>

<script>
const REPORT_DATA = {_safe_json_for_script(compact_payload)};
(function() {{
  function drawWave() {{
    const canvas = document.getElementById('waveCanvas');
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 900;
    const h = canvas.clientHeight || 280;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);
    const pad = {{ l: 72, r: 28, t: 18, b: 28 }};
    const pw = w - pad.l - pad.r;
    const ph = h - pad.t - pad.b;

    const times = REPORT_DATA.times_s || [];
    const allChs = (REPORT_DATA.channels || []).filter(c => c.type !== 'bitfield');
    const prefChs = allChs.filter(c => !/(\\.iTOW$|\\.reserved|year$|month$|day$)/i.test(c.name));
    const chs = (prefChs.length >= 2 ? prefChs : allChs).slice(0, 5);
    const legend = document.getElementById('waveLegend');
    legend.innerHTML = '';
    if (!times.length || !chs.length) {{
      ctx.fillStyle = '#94a3b8'; ctx.font = '13px sans-serif';
      ctx.fillText('无数值波形数据', w/2 - 50, h/2);
      return;
    }}
    let ymin = Infinity, ymax = -Infinity;
    chs.forEach(c => c.values.forEach(v => {{
      if (v !== null && Number.isFinite(v)) {{ if (v < ymin) ymin = v; if (v > ymax) ymax = v; }}
    }}));
    if (!Number.isFinite(ymin)) return;
    if (ymax === ymin) {{ ymax += 1; ymin -= 1; }}
    const margin = (ymax - ymin) * 0.08;
    ymin -= margin; ymax += margin;
    const tmin = times[0], tmax = times[times.length - 1] || (tmin + 1);
    const tx = t => pad.l + ((t - tmin) / Math.max(1e-9, tmax - tmin)) * pw;
    const ty = y => pad.t + ph - ((y - ymin) / (ymax - ymin)) * ph;

    // Grid
    const fmtY = v => {{
      const av = Math.abs(v);
      if (av >= 1e6) return v.toExponential(1);
      if (av >= 1e4) return Math.round(v).toString();
      if (av >= 100) return v.toFixed(0);
      return v.toFixed(1);
    }};
    ctx.strokeStyle = '#1e293b'; ctx.lineWidth = 1;
    ctx.fillStyle = '#64748b'; ctx.font = '11px monospace';
    ctx.textAlign = 'right';
    for (let i = 0; i <= 4; i++) {{
      const gy = pad.t + (ph * i) / 4;
      ctx.beginPath(); ctx.moveTo(pad.l, gy); ctx.lineTo(w - pad.r, gy); ctx.stroke();
      const val = ymax - ((ymax - ymin) * i) / 4;
      ctx.fillText(fmtY(val), pad.l - 6, gy + 4);
    }}
    for (let i = 0; i <= 5; i++) {{
      const gx = pad.l + (pw * i) / 5;
      ctx.beginPath(); ctx.moveTo(gx, pad.t); ctx.lineTo(gx, pad.t + ph); ctx.stroke();
      const tv = tmin + ((tmax - tmin) * i) / 5;
      ctx.textAlign = i === 0 ? 'left' : (i === 5 ? 'right' : 'center');
      ctx.fillText(tv.toFixed(2) + 's', gx, h - 8);
    }}
    ctx.textAlign = 'left';

    // Anomaly vertical markers
    (REPORT_DATA.anomalies || []).forEach(a => {{
      if (a.timestamp_s !== null && a.timestamp_s >= tmin && a.timestamp_s <= tmax) {{
        const ax = tx(a.timestamp_s);
        ctx.strokeStyle = a.severity === 'critical' ? 'rgba(248,113,113,0.45)' : 'rgba(251,191,36,0.35)';
        ctx.setLineDash([4, 4]);
        ctx.beginPath(); ctx.moveTo(ax, pad.t); ctx.lineTo(ax, pad.t + ph); ctx.stroke();
        ctx.setLineDash([]);
      }}
    }});

    chs.forEach(c => {{
      ctx.strokeStyle = c.color || '#38bdf8';
      ctx.lineWidth = 1.8;
      ctx.beginPath();
      let started = false;
      for (let i = 0; i < times.length; i++) {{
        const v = c.values[i];
        if (v === null || !Number.isFinite(v)) {{ started = false; continue; }}
        const x = tx(times[i]), y = ty(v);
        if (!started) {{ ctx.moveTo(x, y); started = true; }} else ctx.lineTo(x, y);
      }}
      ctx.stroke();
      const item = document.createElement('span');
      item.innerHTML = '<span class="dot" style="background:' + c.color + '"></span>' + c.name + (c.unit ? ' (' + c.unit + ')' : '');
      legend.appendChild(item);
    }});
  }}

  function drawFFT() {{
    const canvas = document.getElementById('fftCanvas');
    const heading = document.getElementById('fftHeading');
    const cname = REPORT_DATA.fft_default_channel;
    const fft = cname && REPORT_DATA.fft_by_channel ? REPORT_DATA.fft_by_channel[cname] : null;
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 900;
    const h = canvas.clientHeight || 230;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);
    if (!fft || !fft.ok) {{
      ctx.fillStyle = '#94a3b8'; ctx.font = '13px sans-serif';
      ctx.fillText('样本不足，未生成 FFT 频谱', w/2 - 80, h/2);
      return;
    }}
    heading.textContent = `单边 FFT 频谱分析 — ${{cname}}（主峰 ${{fft.dominant_hz}} Hz · 幅值 ${{fft.dominant_magnitude}} · SNR ${{fft.snr_db}} dB）`;
    const pad = {{ l: 72, r: 28, t: 18, b: 28 }};
    const pw = w - pad.l - pad.r;
    const ph = h - pad.t - pad.b;
    const freqs = fft.freqs_hz, mags = fft.magnitudes;
    const fmax = freqs[freqs.length - 1] || 1;
    const mmax = Math.max(1e-9, ...mags.slice(1)) * 1.15;

    ctx.strokeStyle = '#1e293b'; ctx.fillStyle = '#64748b'; ctx.font = '11px monospace';
    for (let i = 0; i <= 4; i++) {{
      const gy = pad.t + (ph * i) / 4;
      ctx.beginPath(); ctx.moveTo(pad.l, gy); ctx.lineTo(w - pad.r, gy); ctx.stroke();
      ctx.fillText((mmax * (1 - i / 4)).toFixed(2), 6, gy + 4);
    }}
    for (let i = 0; i <= 5; i++) {{
      const gx = pad.l + (pw * i) / 5;
      ctx.beginPath(); ctx.moveTo(gx, pad.t); ctx.lineTo(gx, pad.t + ph); ctx.stroke();
      ctx.textAlign = i === 0 ? 'left' : (i === 5 ? 'right' : 'center');
      ctx.fillText((fmax * i / 5).toFixed(1) + 'Hz', gx, h - 8);
    }}
    ctx.textAlign = 'left';
    ctx.strokeStyle = '#38bdf8'; ctx.fillStyle = 'rgba(56,189,248,0.18)'; ctx.lineWidth = 1.6;
    ctx.beginPath(); ctx.moveTo(pad.l, pad.t + ph);
    for (let i = 0; i < freqs.length; i++) {{
      const x = pad.l + (freqs[i] / fmax) * pw;
      const y = pad.t + ph - (mags[i] / mmax) * ph;
      ctx.lineTo(x, y);
    }}
    ctx.lineTo(pad.l + pw, pad.t + ph); ctx.closePath(); ctx.fill(); ctx.stroke();

    // Peak marker
    const px = pad.l + (fft.dominant_hz / fmax) * pw;
    const py = pad.t + ph - (fft.dominant_magnitude / mmax) * ph;
    ctx.fillStyle = '#fbbf24';
    ctx.beginPath(); ctx.arc(px, py, 4, 0, Math.PI * 2); ctx.fill();
    ctx.font = '11px sans-serif';
    ctx.fillText(`${{fft.dominant_hz}} Hz`, Math.min(px + 8, w - 70), Math.max(py - 6, 16));
  }}

  drawWave();
  drawFFT();
  window.addEventListener('resize', () => {{ drawWave(); drawFFT(); }});
}})();
</script>
</body>
</html>
"""
