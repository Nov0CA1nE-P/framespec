"""A/B telemetry regression diff engine & CI gatekeeper with offline HTML overlay report."""

import datetime
import html
import json
from typing import Any, Dict, List, Optional


DEFAULT_GATES = {
    "max_corrupt_frames": 0,
    "max_dropped_frames": 0,
    "max_rmse_delta": 0.05,
    "max_overshoot_delta_pct": 5.0,
    "max_violations": 0,
}


def _safe_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False).replace("</", "<\\/")


def compare_runs(
    base_dec: Dict[str, Any],
    base_an: Dict[str, Any],
    cand_dec: Dict[str, Any],
    cand_an: Dict[str, Any],
    gates: Optional[Dict[str, Any]] = None,
    base_label: str = "Baseline (A)",
    cand_label: str = "Candidate (B)",
) -> Dict[str, Any]:
    """Compare two telemetry runs (A vs B) and evaluate CI pass/fail regression gates."""
    active_gates = dict(DEFAULT_GATES)
    if gates:
        for k, v in gates.items():
            if v is not None:
                active_gates[k] = v

    bs = base_an.get("summary", {})
    cs = cand_an.get("summary", {})

    summary_diff = {
        "valid_frames_a": bs.get("valid_frames", 0),
        "valid_frames_b": cs.get("valid_frames", 0),
        "corrupt_frames_a": bs.get("corrupt_frames", 0),
        "corrupt_frames_b": cs.get("corrupt_frames", 0),
        "corrupt_delta": cs.get("corrupt_frames", 0) - bs.get("corrupt_frames", 0),
        "dropped_frames_a": bs.get("dropped_frames", 0),
        "dropped_frames_b": cs.get("dropped_frames", 0),
        "dropped_delta": cs.get("dropped_frames", 0) - bs.get("dropped_frames", 0),
        "health_pct_a": bs.get("packet_health_pct", 0.0),
        "health_pct_b": cs.get("packet_health_pct", 0.0),
        "health_delta_pct": round(cs.get("packet_health_pct", 0.0) - bs.get("packet_health_pct", 0.0), 2),
        "anomalies_a": bs.get("anomaly_count", 0),
        "anomalies_b": cs.get("anomaly_count", 0),
        "anomalies_delta": cs.get("anomaly_count", 0) - bs.get("anomaly_count", 0),
    }

    # Shared channel stats comparison
    a_stats = {st["name"]: st for st in base_an.get("channel_stats", [])}
    b_stats = {st["name"]: st for st in cand_an.get("channel_stats", [])}
    channel_diffs: List[Dict[str, Any]] = []
    total_violations_b = 0

    for cname in a_stats:
        if cname not in b_stats:
            continue
        sa, sb = a_stats[cname], b_stats[cname]
        total_violations_b += sb.get("violations", 0)
        fa = base_an.get("fft_by_channel", {}).get(cname, {})
        fb = cand_an.get("fft_by_channel", {}).get(cname, {})
        channel_diffs.append(
            {
                "channel": cname,
                "unit": sa.get("unit", ""),
                "mean_a": sa["mean"],
                "mean_b": sb["mean"],
                "mean_delta": round(sb["mean"] - sa["mean"], 4),
                "rms_a": sa["rms"],
                "rms_b": sb["rms"],
                "rms_delta": round(sb["rms"] - sa["rms"], 4),
                "max_a": sa["max"],
                "max_b": sb["max"],
                "violations_a": sa["violations"],
                "violations_b": sb["violations"],
                "dominant_hz_a": fa.get("dominant_hz") if fa.get("ok") else None,
                "dominant_hz_b": fb.get("dominant_hz") if fb.get("ok") else None,
                "dominant_mag_a": fa.get("dominant_magnitude") if fa.get("ok") else None,
                "dominant_mag_b": fb.get("dominant_magnitude") if fb.get("ok") else None,
            }
        )

    # Control metrics diff
    cm_a = base_an.get("control_metrics")
    cm_b = cand_an.get("control_metrics")
    control_diff: Optional[Dict[str, Any]] = None
    if cm_a and cm_b and cm_a.get("ok") and cm_b.get("ok"):
        ov_a = cm_a.get("overshoot_pct")
        ov_b = cm_b.get("overshoot_pct")
        rt_a = cm_a.get("rise_time_s")
        rt_b = cm_b.get("rise_time_s")
        control_diff = {
            "target_channel": cm_a["target_channel"],
            "actual_channel": cm_a["actual_channel"],
            "rmse_a": cm_a["rmse"],
            "rmse_b": cm_b["rmse"],
            "rmse_delta": round(cm_b["rmse"] - cm_a["rmse"], 4),
            "mae_a": cm_a["mae"],
            "mae_b": cm_b["mae"],
            "mae_delta": round(cm_b["mae"] - cm_a["mae"], 4),
            "overshoot_a": ov_a,
            "overshoot_b": ov_b,
            "overshoot_delta_pct": round(ov_b - ov_a, 2) if (ov_a is not None and ov_b is not None) else None,
            "rise_time_a": rt_a,
            "rise_time_b": rt_b,
            "rise_time_delta_s": round(rt_b - rt_a, 4) if (rt_a is not None and rt_b is not None) else None,
            "steady_err_a": cm_a["steady_state_error"],
            "steady_err_b": cm_b["steady_state_error"],
        }

    # Evaluate CI gates
    gate_checks: List[Dict[str, Any]] = []

    def add_gate(name: str, actual: Any, limit: Any, ok: bool, detail: str) -> None:
        gate_checks.append(
            {"gate": name, "actual": actual, "limit": limit, "passed": bool(ok), "detail": detail}
        )

    max_corr = active_gates["max_corrupt_frames"]
    add_gate(
        "max_corrupt_frames",
        summary_diff["corrupt_frames_b"],
        f"<= {max_corr}",
        summary_diff["corrupt_frames_b"] <= max_corr,
        f"CRC/解析错帧 {summary_diff['corrupt_frames_b']} (A={summary_diff['corrupt_frames_a']})",
    )
    max_drop = active_gates["max_dropped_frames"]
    add_gate(
        "max_dropped_frames",
        summary_diff["dropped_frames_b"],
        f"<= {max_drop}",
        summary_diff["dropped_frames_b"] <= max_drop,
        f"丢包数 {summary_diff['dropped_frames_b']} (A={summary_diff['dropped_frames_a']})",
    )
    max_viol = active_gates["max_violations"]
    add_gate(
        "max_violations",
        total_violations_b,
        f"<= {max_viol}",
        total_violations_b <= max_viol,
        f"阈值越界总计 {total_violations_b}",
    )
    if control_diff is not None:
        max_rmse_d = active_gates["max_rmse_delta"]
        add_gate(
            "max_rmse_delta",
            control_diff["rmse_delta"],
            f"<= {max_rmse_d}",
            control_diff["rmse_delta"] <= max_rmse_d,
            f"ΔRMSE = {control_diff['rmse_delta']:+.4f} ({control_diff['rmse_a']} -> {control_diff['rmse_b']})",
        )
        if control_diff["overshoot_delta_pct"] is not None:
            max_ov_d = active_gates["max_overshoot_delta_pct"]
            add_gate(
                "max_overshoot_delta_pct",
                control_diff["overshoot_delta_pct"],
                f"<= {max_ov_d}%",
                control_diff["overshoot_delta_pct"] <= max_ov_d,
                f"Δ超调 = {control_diff['overshoot_delta_pct']:+.2f}% ({control_diff['overshoot_a']}% -> {control_diff['overshoot_b']}%)",
            )

    passed = all(g["passed"] for g in gate_checks)

    # Align overlay series by step_time if available
    step_a = (cm_a or {}).get("step_time_s") or 0.0
    step_b = (cm_b or {}).get("step_time_s") or 0.0
    align_channel = (
        control_diff["actual_channel"]
        if control_diff
        else (channel_diffs[0]["channel"] if channel_diffs else None)
    )
    overlay: Dict[str, Any] = {"channel": align_channel, "aligned_by_step": bool(cm_a and cm_b and cm_a.get("step_time_s") is not None)}
    if align_channel:
        ch_a = next((c for c in base_dec.get("channels", []) if c["name"] == align_channel), None)
        ch_b = next((c for c in cand_dec.get("channels", []) if c["name"] == align_channel), None)
        overlay["times_a"] = [round(t - step_a, 5) for t in base_dec.get("times_s", [])]
        overlay["values_a"] = ch_a["values"] if ch_a else []
        overlay["times_b"] = [round(t - step_b, 5) for t in cand_dec.get("times_s", [])]
        overlay["values_b"] = ch_b["values"] if ch_b else []

    return {
        "base_label": base_label,
        "cand_label": cand_label,
        "passed": passed,
        "summary": summary_diff,
        "channel_diffs": channel_diffs,
        "control_diff": control_diff,
        "gates": gate_checks,
        "overlay": overlay,
    }


def render_diff_html_report(diff: Dict[str, Any], synthetic_demo: bool = False) -> str:
    """Render a self-contained offline A/B regression HTML report."""
    verdict = "PASS" if diff["passed"] else "FAIL"
    v_cls = "ok" if diff["passed"] else "bad"
    gen_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sd = diff["summary"]
    cd = diff.get("control_diff")

    gate_rows = "".join(
        f"<tr><th>{html.escape(g['gate'])}</th>"
        f"<td>{html.escape(str(g['actual']))}</td>"
        f"<td>{html.escape(str(g['limit']))}</td>"
        f"<td class='{'ok' if g['passed'] else 'bad'}'>{'PASS' if g['passed'] else 'FAIL'}</td>"
        f"<td>{html.escape(g['detail'])}</td></tr>"
        for g in diff.get("gates", [])
    )
    ch_rows = "".join(
        f"<tr><th>{html.escape(c['channel'])}</th>"
        f"<td>{c['mean_a']} → {c['mean_b']} ({c['mean_delta']:+})</td>"
        f"<td>{c['rms_a']} → {c['rms_b']} ({c['rms_delta']:+})</td>"
        f"<td>{c['violations_a']} → {c['violations_b']}</td>"
        f"<td>{c['dominant_hz_a'] or '-'} → {c['dominant_hz_b'] or '-'} Hz</td></tr>"
        for c in diff.get("channel_diffs", [])
    )
    ctrl_html = ""
    if cd:
        ctrl_html = f"""
        <section class="card">
          <h2>控制回路指标对比（{html.escape(cd['target_channel'])} → {html.escape(cd['actual_channel'])}）</h2>
          <div class="kpi-row">
            <div class="kpi"><span class="k">RMSE</span><span class="v">{cd['rmse_a']} → {cd['rmse_b']}</span><span class="sub">Δ {cd['rmse_delta']:+.4f}</span></div>
            <div class="kpi"><span class="k">MAE</span><span class="v">{cd['mae_a']} → {cd['mae_b']}</span><span class="sub">Δ {cd['mae_delta']:+.4f}</span></div>
            <div class="kpi"><span class="k">超调量</span><span class="v">{cd['overshoot_a']}% → {cd['overshoot_b']}%</span><span class="sub">Δ {cd['overshoot_delta_pct']:+.2f}%</span></div>
            <div class="kpi"><span class="k">上升时间</span><span class="v">{cd['rise_time_a']}s → {cd['rise_time_b']}s</span><span class="sub">Δ {cd['rise_time_delta_s']:+.4f}s</span></div>
          </div>
        </section>"""

    badge = '<span class="badge warn">模拟演示数据</span>' if synthetic_demo else '<span class="badge ok">实测回归数据</span>'
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>FrameSpec A/B Regression Report — {verdict}</title>
<style>
  :root {{ color-scheme: dark; --bg:#080d18; --panel:#0f172a; --panel2:#16223a; --border:#243554; --text:#e2e8f0; --muted:#94a3b8; --ok:#34d399; --bad:#f87171; --warn:#fbbf24; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif; font-variant-numeric:tabular-nums; }}
  .wrap {{ max-width:1120px; margin:0 auto; display:flex; flex-direction:column; gap:16px; }}
  header {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; border-bottom:1px solid var(--border); padding-bottom:14px; }}
  h1 {{ margin:0; font-size:1.35rem; }} h2 {{ margin:0 0 10px; font-size:1rem; }}
  .verdict {{ font-size:1.1rem; font-weight:800; padding:6px 16px; border-radius:8px; }}
  .verdict.ok {{ background:rgba(52,211,153,.15); color:var(--ok); border:1px solid rgba(52,211,153,.45); }}
  .verdict.bad {{ background:rgba(248,113,113,.15); color:var(--bad); border:1px solid rgba(248,113,113,.45); }}
  .badge {{ font-size:.75rem; padding:2px 9px; border-radius:999px; margin-left:8px; }}
  .badge.warn {{ background:rgba(251,191,36,.15); color:var(--warn); border:1px solid rgba(251,191,36,.4); }}
  .badge.ok {{ background:rgba(52,211,153,.15); color:var(--ok); border:1px solid rgba(52,211,153,.4); }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; }}
  .kpi-row {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:10px; }}
  .kpi {{ background:var(--panel2); border:1px solid var(--border); border-radius:9px; padding:10px 12px; display:flex; flex-direction:column; }}
  .k {{ font-size:.76rem; color:var(--muted); }} .v {{ font-size:1.15rem; font-weight:700; font-family:ui-monospace,monospace; }} .sub {{ font-size:.78rem; color:var(--muted); }}
  .ok {{ color:var(--ok); font-weight:700; }} .bad {{ color:var(--bad); font-weight:700; }}
  canvas {{ width:100%; height:290px; display:block; background:#050a14; border-radius:8px; border:1px solid var(--border); }}
  .table-wrap {{ overflow:auto; border:1px solid var(--border); border-radius:8px; }}
  table {{ width:100%; border-collapse:collapse; font-size:.86rem; }}
  th, td {{ padding:8px 10px; border-bottom:1px solid var(--border); text-align:left; }}
  thead th {{ background:var(--panel2); }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>FrameSpec A/B 回归对比报告 {badge}</h1>
      <div style="color:var(--muted);font-size:.84rem">{html.escape(diff['base_label'])} vs {html.escape(diff['cand_label'])} · 生成于 {gen_at} · 完全离线单文件</div>
    </div>
    <div class="verdict {v_cls}">CI GATE: {verdict}</div>
  </header>

  <section class="kpi-row">
    <div class="kpi"><span class="k">帧健康率</span><span class="v">{sd['health_pct_a']}% → {sd['health_pct_b']}%</span><span class="sub">Δ {sd['health_delta_pct']:+.2f}%</span></div>
    <div class="kpi"><span class="k">CRC / 解析错帧</span><span class="v">{sd['corrupt_frames_a']} → {sd['corrupt_frames_b']}</span><span class="sub">Δ {sd['corrupt_delta']:+d}</span></div>
    <div class="kpi"><span class="k">丢包数</span><span class="v">{sd['dropped_frames_a']} → {sd['dropped_frames_b']}</span><span class="sub">Δ {sd['dropped_delta']:+d}</span></div>
    <div class="kpi"><span class="k">异常事件总数</span><span class="v">{sd['anomalies_a']} → {sd['anomalies_b']}</span><span class="sub">Δ {sd['anomalies_delta']:+d}</span></div>
  </section>

  {ctrl_html}

  <section class="card">
    <h2>波形叠加对比（{html.escape(str(diff.get('overlay',{}).get('channel') or '-'))}，灰虚线 = A / 青实线 = B）</h2>
    <canvas id="ovCanvas"></canvas>
  </section>

  <section class="card">
    <h2>CI 门禁逐项判定</h2>
    <div class="table-wrap"><table><thead><tr><th>规则</th><th>实测值</th><th>阈值</th><th>结果</th><th>说明</th></tr></thead><tbody>{gate_rows}</tbody></table></div>
  </section>

  <section class="card">
    <h2>共享通道统计与主频变化</h2>
    <div class="table-wrap"><table><thead><tr><th>通道</th><th>均值 A→B</th><th>RMS A→B</th><th>越界 A→B</th><th>FFT 主峰 A→B</th></tr></thead><tbody>{ch_rows}</tbody></table></div>
  </section>
</div>
<script>
const OV = {_safe_json(diff.get('overlay', {}))};
(function() {{
  const c = document.getElementById('ovCanvas');
  const dpr = window.devicePixelRatio || 1;
  const w = c.clientWidth || 960, h = c.clientHeight || 290;
  c.width = Math.round(w * dpr); c.height = Math.round(h * dpr);
  const ctx = c.getContext('2d'); ctx.scale(dpr, dpr);
  const ta = OV.times_a || [], va = OV.values_a || [], tb = OV.times_b || [], vb = OV.values_b || [];
  if (!ta.length && !tb.length) {{ ctx.fillStyle='#94a3b8'; ctx.fillText('无可用叠加波形', 40, 40); return; }}
  const allT = ta.concat(tb), allV = va.concat(vb).filter(x => x !== null && Number.isFinite(x));
  const tmin = Math.min(...allT), tmax = Math.max(...allT) || 1;
  let ymin = Math.min(...allV), ymax = Math.max(...allV);
  if (ymax === ymin) {{ ymax += 1; ymin -= 1; }}
  const mg = (ymax - ymin) * 0.08; ymin -= mg; ymax += mg;
  const pad = {{ l:52, r:16, t:18, b:28 }}, pw = w-pad.l-pad.r, ph = h-pad.t-pad.b;
  const tx = t => pad.l + ((t-tmin)/Math.max(1e-9,tmax-tmin))*pw;
  const ty = y => pad.t + ph - ((y-ymin)/(ymax-ymin))*ph;
  ctx.strokeStyle='#15223a'; ctx.fillStyle='#64748b'; ctx.font='11px monospace';
  for(let i=0;i<=4;i++) {{ const gy=pad.t+ph*i/4; ctx.beginPath(); ctx.moveTo(pad.l,gy); ctx.lineTo(w-pad.r,gy); ctx.stroke(); ctx.fillText((ymax-(ymax-ymin)*i/4).toFixed(2), 6, gy+4); }}
  function draw(ts, vs, color, dash) {{
    ctx.strokeStyle=color; ctx.lineWidth=1.8; ctx.setLineDash(dash); ctx.beginPath(); let st=false;
    for(let i=0;i<ts.length;i++) {{ const v=vs[i]; if(v===null||!Number.isFinite(v)){{st=false;continue;}} const x=tx(ts[i]), y=ty(v); if(!st){{ctx.moveTo(x,y);st=true;}}else{{ctx.lineTo(x,y);}} }}
    ctx.stroke(); ctx.setLineDash([]);
  }}
  draw(ta, va, '#94a3b8', [5,4]);
  draw(tb, vb, '#38bdf8', []);
}})();
</script>
</body></html>
"""
