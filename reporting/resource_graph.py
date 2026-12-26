"""Render a run's resource time-series (<run_id>.resources.json) as small, inline
SVG sparklines for the HTML report — no JS, no external libraries, so the report
stays self-contained and offline-viewable.

One sparkline per metric (CPU %, temperature, RAM %, load, and the temperature of the
sensor board when the run has samples of it). The line is drawn in
segments coloured by the module that was running at each moment, with a shared
module -> colour legend, so you can read "which module cost what" straight off the
timeline. The samples are produced by dashboard.run_sampler during the run.
"""
from __future__ import annotations

from typing import Dict, List, Optional

# Distinct, bright-on-dark palette (no emoji — SVG strokes only). Assigned to
# modules in order of first appearance; cycles if a run has more modules than
# colours (rare — a workflow is a handful of steps).
_PALETTE = [
    "#22D3EE", "#FF9B3D", "#A78BFA", "#46A758", "#F7768E", "#FFC53D",
    "#5EB1EF", "#E06C9F", "#7EE787", "#F0883E", "#C0CAF5", "#9ECE6A",
]

# (json field, label, unit, fixed 0..100?) — temp/load autoscale, cpu/mem are %.
_METRICS = [
    ("cpu", "CPU", "%", True),
    ("temp", "Temp", "°C", False),
    ("mem", "RAM", "%", True),
    ("load", "Load", "", False),
    ("board", "Sensor board", "°C", False),
]

_W = 360.0          # viewBox width
_H = 60.0           # viewBox height
_PAD_L = 4.0
_PAD_R = 4.0
_PAD_T = 16.0       # room for the label/peak text
_PAD_B = 6.0


def _fmt(n: float) -> str:
    """Compact coordinate: drop a trailing .0 so the SVG string stays small."""
    r = round(n, 1)
    return str(int(r)) if r == int(r) else str(r)


def _nice_max(peak: float, floor: float) -> float:
    m = max(peak * 1.15, floor)
    # round up to a readable step
    for step in (1, 2, 5, 10, 20, 25, 50, 100, 200):
        if m <= step:
            return float(step)
    return float(int(m / 100 + 1) * 100)


def _step_colors(samples: List[dict]) -> "tuple[dict, list]":
    """Map each distinct module (in first-seen order) to a colour; return
    (color_by_step, legend_rows). Idle gaps (empty step) use a muted grey."""
    colors: Dict[str, str] = {}
    legend: List[dict] = []
    i = 0
    for s in samples:
        step = (s.get("step") or "").strip()
        if not step or step in colors:
            continue
        colors[step] = _PALETTE[i % len(_PALETTE)]
        legend.append({"step": step, "color": colors[step]})
        i += 1
    colors[""] = "#7E8CA3"   # idle / between steps
    return colors, legend


def _seconds_by_step(samples: List[dict], duration: float) -> Dict[str, float]:
    """Approximate seconds per module: each sample stands for the time until the next."""
    out: Dict[str, float] = {}
    timed = [(float(s["t"]), (s.get("step") or "").strip())
             for s in samples if s.get("t") is not None]
    for (t, step), nxt in zip(timed, timed[1:] + [(duration, "")]):
        out[step] = out.get(step, 0.0) + max(0.0, nxt[0] - t)
    return out


def _segments(pts: List["tuple[float, float, str]"]):
    """Group consecutive points by step into polylines. Each new segment starts
    at the previous segment's last point so the line stays visually continuous;
    the bridging segment takes the incoming module's colour."""
    segs: List["tuple[str, list]"] = []
    cur_step = None
    cur: list = []
    for (x, y, step) in pts:
        if cur and step != cur_step:
            segs.append((cur_step, cur))
            cur = [cur[-1]]          # bridge to the new colour
        cur.append((x, y))
        cur_step = step
    if cur:
        segs.append((cur_step, cur))
    return segs


def _metric_svg(samples: List[dict], field: str, label: str, unit: str,
                is_pct: bool, duration: float, colors: Dict[str, str]) -> Optional[dict]:
    # collect (t, value) with a present numeric value
    vals = [(float(s["t"]), float(s[field]), (s.get("step") or ""))
            for s in samples
            if s.get(field) is not None and s.get("t") is not None]
    if len(vals) < 2:
        return None
    peak = max(v for _, v, _ in vals)
    last = vals[-1][1]
    ymax = 100.0 if is_pct else _nice_max(peak, 1.0)
    ymin = 0.0
    plot_w = _W - _PAD_L - _PAD_R
    plot_h = _H - _PAD_T - _PAD_B
    dur = duration if duration > 0 else max((t for t, _, _ in vals), default=1.0) or 1.0

    def px(t: float) -> float:
        return _PAD_L + (t / dur) * plot_w

    def py(v: float) -> float:
        frac = (v - ymin) / (ymax - ymin) if ymax > ymin else 0.0
        frac = min(max(frac, 0.0), 1.0)
        return _PAD_T + plot_h - frac * plot_h

    pts = [(px(t), py(v), st) for (t, v, st) in vals]
    polylines = []
    for step, seg in _segments(pts):
        color = colors.get(step, colors.get("", "#7E8CA3"))
        coords = " ".join(f"{_fmt(x)},{_fmt(y)}" for (x, y) in seg)
        polylines.append(
            f'<polyline fill="none" stroke="{color}" stroke-width="1.8" '
            f'stroke-linejoin="round" stroke-linecap="round" points="{coords}"/>')
    peak_txt = f"{peak:.0f}{unit}" if is_pct else (
        f"{peak:.0f}{unit}" if peak >= 10 else f"{peak:.1f}{unit}")
    baseline_y = _fmt(_PAD_T + plot_h)
    svg = (
        f'<svg viewBox="0 0 {_fmt(_W)} {_fmt(_H)}" preserveAspectRatio="none" '
        f'role="img" aria-label="{label} over the run, peak {peak_txt}" '
        f'style="width:100%;height:60px;display:block">'
        f'<rect x="0" y="0" width="{_fmt(_W)}" height="{_fmt(_H)}" rx="6" '
        f'fill="#0A0E16" stroke="#22304A"/>'
        f'<line x1="{_fmt(_PAD_L)}" y1="{baseline_y}" x2="{_fmt(_W - _PAD_R)}" '
        f'y2="{baseline_y}" stroke="#22304A" stroke-width="1"/>'
        f'<text x="{_fmt(_PAD_L + 2)}" y="11" fill="#7E8CA3" font-size="10" '
        f'font-family="ui-sans-serif,system-ui,sans-serif">{label}</text>'
        f'<text x="{_fmt(_W - _PAD_R - 2)}" y="11" fill="#EAF1FB" font-size="10" '
        f'text-anchor="end" font-family="ui-monospace,monospace">peak {peak_txt}</text>'
        + "".join(polylines) +
        '</svg>')
    return {"key": field, "label": label, "unit": unit, "svg": svg,
            "peak": peak_txt, "last": (f"{last:.0f}{unit}" if is_pct or last >= 10
                                       else f"{last:.1f}{unit}")}


def render_resource_svgs(data: dict) -> Optional[dict]:
    """Build the report's resource-graph block from a resources.json dict.

    Returns ``{"duration_s", "legend": [...], "metrics": [...]}`` or ``None`` when
    there is nothing worth drawing (no/too-few samples)."""
    if not isinstance(data, dict):
        return None
    samples = data.get("samples") or []
    if len(samples) < 2:
        return None
    duration = float(data.get("duration_s") or 0.0)
    if duration <= 0:
        try:
            duration = max(float(s["t"]) for s in samples if s.get("t") is not None)
        except ValueError:
            return None
    colors, legend = _step_colors(samples)
    metrics = []
    for field, label, unit, is_pct in _METRICS:
        m = _metric_svg(samples, field, label, unit, is_pct, duration, colors)
        if m:
            metrics.append(m)
    if not metrics:
        return None
    seconds = _seconds_by_step(samples, duration)
    for row in legend:
        row["seconds"] = round(seconds.get(row["step"], 0.0), 1)
    return {"duration_s": round(duration, 1), "legend": legend, "metrics": metrics}
