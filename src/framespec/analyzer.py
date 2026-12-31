"""Pure-Python DSP (Radix-2 FFT), channel stats, control metrics, and anomaly detection."""

import math
import statistics
from typing import Any, Dict, List, Optional, Tuple

from .spec import BinarySpec


def _next_pow2(n: int) -> int:
    p = 1
    while p < n:
        p <<= 1
    return p


def _fft_radix2(re: List[float], im: List[float]) -> None:
    """In-place iterative Cooley-Tukey Radix-2 FFT (len must be power of 2)."""
    n = len(re)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            re[i], re[j] = re[j], re[i]
            im[i], im[j] = im[j], im[i]

    size = 2
    while size <= n:
        half = size // 2
        step = -2.0 * math.pi / size
        w_step_r = math.cos(step)
        w_step_i = math.sin(step)
        for start in range(0, n, size):
            wr, wi = 1.0, 0.0
            for k in range(half):
                even = start + k
                odd = even + half
                tr = wr * re[odd] - wi * im[odd]
                ti = wr * im[odd] + wi * re[odd]
                re[odd] = re[even] - tr
                im[odd] = im[even] - ti
                re[even] += tr
                im[even] += ti
                next_wr = wr * w_step_r - wi * w_step_i
                wi = wr * w_step_i + wi * w_step_r
                wr = next_wr
        size <<= 1


def compute_fft(
    values: List[Optional[float]],
    sample_rate_hz: float,
    window: str = "hann",
) -> Dict[str, Any]:
    """Compute single-sided amplitude & dB spectrum with dominant peak and SNR estimate."""
    clean = [float(v) for v in values if v is not None and math.isfinite(float(v))]
    if len(clean) < 8:
        return {
            "ok": False,
            "reason": f"Need at least 8 finite samples for FFT (got {len(clean)}).",
            "sample_rate_hz": round(sample_rate_hz, 4),
            "n_samples": len(clean),
            "freqs_hz": [],
            "magnitudes": [],
            "db": [],
        }
    if sample_rate_hz <= 0 or not math.isfinite(sample_rate_hz):
        return {
            "ok": False,
            "reason": f"Invalid sample_rate_hz: {sample_rate_hz}",
            "sample_rate_hz": 0.0,
            "n_samples": len(clean),
            "freqs_hz": [],
            "magnitudes": [],
            "db": [],
        }

    # Remove DC offset
    mean_v = sum(clean) / len(clean)
    centered = [x - mean_v for x in clean]

    # Windowing with coherent gain normalization
    m = len(centered)
    if window == "hann" and m > 1:
        win = [0.5 * (1.0 - math.cos(2.0 * math.pi * i / (m - 1))) for i in range(m)]
    else:
        win = [1.0] * m
    win_sum = sum(win) or float(m)
    windowed = [x * w for x, w in zip(centered, win)]

    # Pad to power of 2 (cap to 4096 for responsive local analysis)
    n_fft = _next_pow2(m)
    if n_fft > 4096:
        n_fft = 4096
        windowed = windowed[:n_fft]
        win_sum = sum(win[:n_fft]) or float(n_fft)

    re = windowed + [0.0] * (n_fft - len(windowed))
    im = [0.0] * n_fft
    _fft_radix2(re, im)

    half = n_fft // 2
    freqs: List[float] = []
    mags: List[float] = []
    dbs: List[float] = []
    for k in range(half):
        f = k * sample_rate_hz / n_fft
        mag = math.hypot(re[k], im[k]) * (2.0 / win_sum)
        if k == 0:
            mag *= 0.5
        freqs.append(round(f, 4))
        mags.append(round(mag, 6))
        dbs.append(round(20.0 * math.log10(max(mag, 1e-12)), 2))

    # Dominant non-DC peak
    search_mags = mags[1:]
    if search_mags:
        peak_offset = max(range(len(search_mags)), key=lambda i: search_mags[i])
        peak_idx = peak_offset + 1
        dom_hz = freqs[peak_idx]
        dom_mag = mags[peak_idx]
        noise_bins = [mags[i] for i in range(1, len(mags)) if abs(i - peak_idx) > 2]
        if noise_bins:
            noise_floor_rms = math.sqrt(sum(x * x for x in noise_bins) / len(noise_bins))
            snr_db = round(20.0 * math.log10(max(dom_mag, 1e-12) / max(noise_floor_rms, 1e-12)), 2)
        else:
            snr_db = 0.0
    else:
        dom_hz, dom_mag, snr_db = 0.0, 0.0, 0.0

    return {
        "ok": True,
        "window": window,
        "sample_rate_hz": round(sample_rate_hz, 4),
        "n_samples": m,
        "n_fft": n_fft,
        "freq_resolution_hz": round(sample_rate_hz / n_fft, 4),
        "dc_offset": round(mean_v, 6),
        "dominant_hz": dom_hz,
        "dominant_magnitude": dom_mag,
        "snr_db": snr_db,
        "freqs_hz": freqs,
        "magnitudes": mags,
        "db": dbs,
    }


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * pct
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return sorted_vals[int(k)]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def analyze_control_pair(
    times_s: List[float],
    target_vals: List[Optional[float]],
    actual_vals: List[Optional[float]],
    target_name: str = "target",
    actual_name: str = "actual",
) -> Dict[str, Any]:
    """Compute tracking errors (RMSE, MAE, steady-state) and step response metrics."""
    pairs: List[Tuple[float, float, float]] = []
    for t, tg, ac in zip(times_s, target_vals, actual_vals):
        if tg is None or ac is None:
            continue
        if math.isfinite(tg) and math.isfinite(ac):
            pairs.append((float(t), float(tg), float(ac)))
    if len(pairs) < 4:
        return {"ok": False, "reason": "Insufficient paired samples for control metrics."}

    errs = [ac - tg for _, tg, ac in pairs]
    rmse = math.sqrt(sum(e * e for e in errs) / len(errs))
    mae = sum(abs(e) for e in errs) / len(errs)
    max_err = max(abs(e) for e in errs)
    tail_n = max(1, len(errs) // 10)
    steady_state_err = sum(errs[-tail_n:]) / tail_n

    # Detect largest step transition in target
    step_idx: Optional[int] = None
    max_jump = 0.0
    for i in range(1, len(pairs)):
        jump = abs(pairs[i][1] - pairs[i - 1][1])
        if jump > max_jump:
            max_jump = jump
            step_idx = i

    overshoot_pct: Optional[float] = None
    rise_time_s: Optional[float] = None
    step_time_s: Optional[float] = None
    if step_idx is not None and max_jump > 1e-6:
        y0 = pairs[step_idx - 1][2]
        t_step = pairs[step_idx][0]
        target_after = pairs[step_idx][1]
        amp = target_after - y0
        if abs(amp) > 1e-6:
            step_time_s = round(t_step, 4)
            sign = 1.0 if amp > 0 else -1.0
            post = [(t, ac) for t, _, ac in pairs[step_idx:]]
            peak = max((ac - target_after) * sign for _, ac in post)
            overshoot_pct = round(max(0.0, (peak / abs(amp)) * 100.0), 2)

            level_10 = y0 + 0.1 * amp
            level_90 = y0 + 0.9 * amp
            t10 = next((t for t, ac in post if (ac - level_10) * sign >= 0), None)
            t90 = next((t for t, ac in post if (ac - level_90) * sign >= 0), None)
            if t10 is not None and t90 is not None and t90 >= t10:
                rise_time_s = round(t90 - t10, 4)

    return {
        "ok": True,
        "target_channel": target_name,
        "actual_channel": actual_name,
        "rmse": round(rmse, 4),
        "mae": round(mae, 4),
        "max_abs_error": round(max_err, 4),
        "steady_state_error": round(steady_state_err, 4),
        "step_time_s": step_time_s,
        "overshoot_pct": overshoot_pct,
        "rise_time_s": rise_time_s,
    }


def _estimate_sample_rate(times_s: List[float], spec: Optional[BinarySpec]) -> float:
    if len(times_s) >= 2:
        dts = [times_s[i] - times_s[i - 1] for i in range(1, len(times_s)) if times_s[i] > times_s[i - 1]]
        if dts:
            med_dt = statistics.median(dts)
            if med_dt > 0:
                return 1.0 / med_dt
    if spec and spec.sample_rate_hz:
        return spec.sample_rate_hz
    return 100.0


def _pick_default_control_pair(channel_names: List[str]) -> Optional[Tuple[str, str]]:
    lower_map = {n.lower(): n for n in channel_names}
    candidates = [
        ("target_mm_s", "speed_mm_s"),
        ("target_speed", "speed"),
        ("setpoint", "actual"),
        ("target", "measured"),
    ]
    for tg, ac in candidates:
        if tg in lower_map and ac in lower_map:
            return lower_map[tg], lower_map[ac]
    tg_match = next((n for n in channel_names if "target" in n.lower() or "setpoint" in n.lower()), None)
    ac_match = next(
        (n for n in channel_names if n != tg_match and any(k in n.lower() for k in ("speed", "actual", "meas", "rpm"))),
        None,
    )
    if tg_match and ac_match:
        return tg_match, ac_match
    return None


def analyze_dataset(
    decoded: Dict[str, Any],
    spec: Optional[BinarySpec] = None,
    fft_channel: Optional[str] = None,
    control_pair: Optional[Tuple[str, str]] = None,
) -> Dict[str, Any]:
    """Build complete telemetry analysis report (stats, anomalies, FFT, control metrics)."""
    times_s: List[float] = decoded.get("times_s", [])
    channels: List[Dict[str, Any]] = decoded.get("channels", [])
    frames: List[Dict[str, Any]] = decoded.get("frames", [])
    corrupt_frames: List[Dict[str, Any]] = decoded.get("corrupt_frames", [])
    dropped_events: List[Dict[str, Any]] = decoded.get("dropped_events", [])

    sample_rate_hz = _estimate_sample_rate(times_s, spec)
    duration_s = round(times_s[-1] - times_s[0], 4) if len(times_s) >= 2 else 0.0

    anomalies: List[Dict[str, Any]] = []

    # 1. Corrupt frames
    for cf in corrupt_frames:
        anomalies.append(
            {
                "severity": "critical",
                "type": "corrupt_frame",
                "frame_index": None,
                "timestamp_s": None,
                "channel": "-",
                "message": (
                    f"{cf['reason']} @ offset/line {cf['byte_offset']} "
                    f"(exp={cf['expected_checksum']}, got={cf['actual_checksum']})"
                ),
            }
        )

    # 2. Sequence drops
    t0 = decoded.get("time_origin_s", 0.0)
    for de in dropped_events:
        anomalies.append(
            {
                "severity": "warning",
                "type": "packet_drop",
                "frame_index": de["frame_index"],
                "timestamp_s": round(de["timestamp_s"] - t0, 4),
                "channel": spec.seq_field if (spec and spec.seq_field) else "seq",
                "message": f"Dropped {de['dropped']} frame(s): seq {de['prev_seq']} -> {de['curr_seq']}",
            }
        )

    # 3. Timing gaps (> 2.5x median dt)
    if len(times_s) >= 4:
        dts = [times_s[i] - times_s[i - 1] for i in range(1, len(times_s)) if times_s[i] > times_s[i - 1]]
        if dts:
            med_dt = statistics.median(dts)
            for i in range(1, len(times_s)):
                dt = times_s[i] - times_s[i - 1]
                if med_dt > 0 and dt > 2.5 * med_dt:
                    anomalies.append(
                        {
                            "severity": "warning",
                            "type": "timing_gap",
                            "frame_index": i,
                            "timestamp_s": round(times_s[i], 4),
                            "channel": "timestamp",
                            "message": f"Sample gap {dt * 1000:.1f} ms (median {med_dt * 1000:.1f} ms)",
                        }
                    )

    # 4. Channel statistics, warn threshold violations, and robust MAD spike detection
    stats_list: List[Dict[str, Any]] = []
    numeric_channel_names: List[str] = []
    channel_map: Dict[str, Dict[str, Any]] = {}

    for ch in channels:
        cname = ch["name"]
        channel_map[cname] = ch
        if ch.get("type") == "bitfield":
            continue
        vals = ch.get("values", [])
        finite = [float(v) for v in vals if v is not None and math.isfinite(float(v))]
        if not finite:
            continue
        numeric_channel_names.append(cname)
        svals = sorted(finite)
        mean_v = sum(finite) / len(finite)
        std_v = math.sqrt(sum((x - mean_v) ** 2 for x in finite) / len(finite))
        rms_v = math.sqrt(sum(x * x for x in finite) / len(finite))

        wmin = ch.get("warn_min")
        wmax = ch.get("warn_max")
        violations = 0
        if wmin is not None or wmax is not None:
            for idx, v in enumerate(vals):
                if v is None or not math.isfinite(float(v)):
                    continue
                if wmin is not None and v < wmin:
                    violations += 1
                    if violations <= 5:
                        anomalies.append(
                            {
                                "severity": "critical",
                                "type": "threshold_low",
                                "frame_index": idx,
                                "timestamp_s": round(times_s[idx], 4) if idx < len(times_s) else None,
                                "channel": cname,
                                "message": f"{cname}={v} {ch.get('unit','')} < warn_min ({wmin})",
                            }
                        )
                elif wmax is not None and v > wmax:
                    violations += 1
                    if violations <= 5:
                        anomalies.append(
                            {
                                "severity": "critical",
                                "type": "threshold_high",
                                "frame_index": idx,
                                "timestamp_s": round(times_s[idx], 4) if idx < len(times_s) else None,
                                "channel": cname,
                                "message": f"{cname}={v} {ch.get('unit','')} > warn_max ({wmax})",
                            }
                        )

        # Robust MAD first-difference spike detection (skip target/setpoint step channels)
        spikes = 0
        if len(vals) >= 12 and "target" not in cname.lower() and "setpoint" not in cname.lower():
            diffs: List[Tuple[int, float]] = []
            for i in range(1, len(vals)):
                if vals[i] is not None and vals[i - 1] is not None:
                    diffs.append((i, abs(float(vals[i]) - float(vals[i - 1]))))
            if len(diffs) >= 8:
                abs_d = [d for _, d in diffs]
                med_d = statistics.median(abs_d)
                mad = statistics.median([abs(d - med_d) for d in abs_d])
                scale_floor = (svals[-1] - svals[0]) * 0.08
                threshold = max(med_d + 10.0 * max(mad, 1e-6), scale_floor)
                if threshold > 0:
                    # Only flag true isolated spikes (> threshold on jump AND large return)
                    for i in range(1, len(vals) - 1):
                        a, b, c = vals[i - 1], vals[i], vals[i + 1]
                        if a is None or b is None or c is None:
                            continue
                        if abs(b - a) > threshold and abs(b - c) > threshold and abs(c - a) < 0.5 * threshold:
                            spikes += 1
                            if spikes <= 3:
                                anomalies.append(
                                    {
                                        "severity": "warning",
                                        "type": "spike",
                                        "frame_index": i,
                                        "timestamp_s": round(times_s[i], 4) if i < len(times_s) else None,
                                        "channel": cname,
                                        "message": f"Isolated spike on {cname}: {a} -> {b} -> {c}",
                                    }
                                )

        stats_list.append(
            {
                "name": cname,
                "unit": ch.get("unit", ""),
                "color": ch.get("color", "#38bdf8"),
                "count": len(finite),
                "min": round(svals[0], 4),
                "max": round(svals[-1], 4),
                "mean": round(mean_v, 4),
                "std": round(std_v, 4),
                "rms": round(rms_v, 4),
                "p5": round(_percentile(svals, 0.05), 4),
                "p95": round(_percentile(svals, 0.95), 4),
                "warn_min": wmin,
                "warn_max": wmax,
                "violations": violations,
                "spikes": spikes,
            }
        )

    # 5. FFT on selected or default oscillatory channel
    fft_target = fft_channel if (fft_channel and fft_channel in channel_map) else None
    if fft_target is None and numeric_channel_names:
        for pref in ("gyro", "accel", "vib", "speed", "rpm", "current"):
            hit = next((n for n in numeric_channel_names if pref in n.lower()), None)
            if hit:
                fft_target = hit
                break
        if fft_target is None:
            fft_target = numeric_channel_names[0]

    fft_results: Dict[str, Any] = {}
    if fft_target:
        for cname in numeric_channel_names[:6]:
            fft_results[cname] = compute_fft(channel_map[cname]["values"], sample_rate_hz)

    # 6. Control loop metrics
    pair = control_pair or _pick_default_control_pair(numeric_channel_names)
    control_metrics: Optional[Dict[str, Any]] = None
    if pair and pair[0] in channel_map and pair[1] in channel_map:
        control_metrics = analyze_control_pair(
            times_s,
            channel_map[pair[0]]["values"],
            channel_map[pair[1]]["values"],
            target_name=pair[0],
            actual_name=pair[1],
        )

    return {
        "summary": {
            "mode": decoded.get("mode"),
            "spec_name": decoded.get("spec_name"),
            "duration_s": duration_s,
            "sample_rate_hz": round(sample_rate_hz, 2),
            "valid_frames": decoded.get("valid_frame_count", 0),
            "corrupt_frames": decoded.get("corrupt_frame_count", 0),
            "dropped_frames": decoded.get("dropped_frame_count", 0),
            "resync_bytes": decoded.get("resync_bytes", 0),
            "trailing_bytes": decoded.get("trailing_bytes", 0),
            "total_bytes": decoded.get("total_bytes", 0),
            "anomaly_count": len(anomalies),
            "channel_count": len(channels),
            "packet_health_pct": round(
                100.0
                * decoded.get("valid_frame_count", 0)
                / max(
                    1,
                    decoded.get("valid_frame_count", 0)
                    + decoded.get("corrupt_frame_count", 0)
                    + decoded.get("dropped_frame_count", 0),
                ),
                2,
            ),
        },
        "channel_stats": stats_list,
        "anomalies": anomalies,
        "fft_default_channel": fft_target,
        "fft_by_channel": fft_results,
        "control_metrics": control_metrics,
    }
