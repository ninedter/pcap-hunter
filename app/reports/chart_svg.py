"""Render the dashboard's PDF charts as self-contained SVG.

The interactive charts still use Plotly. This module draws the trace types and
layout options used by the report from the same figures, without Plotly.js.
"""

from __future__ import annotations

import json
import math
import re
from colorsys import hls_to_rgb, rgb_to_hls
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
from itertools import cycle
from pathlib import Path
from xml.etree.ElementTree import Element, SubElement, tostring

from PIL import ImageColor

from app.reports.colors import severity_color

_NAVY = "#0d2146"
_GRID = "#e9eef5"


def _svg_text(value):
    # XML 1.0 disallows control characters that can occur in saved capture labels.
    return re.sub(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "", str(value))


@dataclass
class _Canvas:
    width: int
    height: int
    alt: str
    root: Element = field(init=False)

    def __post_init__(self):
        self.root = Element(
            "svg",
            {
                "xmlns": "http://www.w3.org/2000/svg",
                "class": "report-chart",
                "viewBox": f"0 0 {self.width} {self.height}",
                "width": str(self.width),
                "height": str(self.height),
                "role": "img",
                "aria-label": _svg_text(self.alt),
                "font-family": "sans-serif",
            },
        )
        self.add("title").text = _svg_text(self.alt)

    def add(self, tag, *, parent=None, **attrs):
        return SubElement(
            self.root if parent is None else parent,
            tag,
            {k.replace("_", "-"): f"{v:.3f}" if isinstance(v, float) else str(v) for k, v in attrs.items()},
        )

    def text(self, x, y, value, *, anchor="start", size=13, color=_NAVY, **attrs):
        self.add("text", x=x, y=y, text_anchor=anchor, font_size=size, fill=color, **attrs).text = _svg_text(value)

    def line(self, x1, y1, x2, y2, color, width=1):
        self.add("line", x1=x1, y1=y1, x2=x2, y2=y2, stroke=color, stroke_width=width)

    def marker(self, x, y, size, color, *, opacity=1, symbol="circle", stroke="none", stroke_width=0):
        radius = size / 2
        attrs = dict(fill=color, opacity=opacity, stroke=stroke, stroke_width=stroke_width)
        if symbol == "diamond":
            self.add("path", d=f"M{x},{y - radius} L{x + radius},{y} {x},{y + radius} {x - radius},{y} Z", **attrs)
        else:
            self.add("circle", cx=x, cy=y, r=radius, **attrs)

    def legend(self, items, x, y, *, wrap=False, color=_NAVY):
        start = x
        for label, fill in items:
            width = 30 + 7 * len(str(label))
            if wrap and x + width > self.width - 20 and x != start:
                x = start
                y += 18
            self.add("rect", x=x, y=y - 10, width=10, height=10, fill=fill)
            self.text(x + 15, y, label, color=color)
            if wrap:
                x += width
            else:
                y += 19


def _number(value):
    try:
        value = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return value if math.isfinite(value) else None


def _time(value):
    try:
        timestamp = datetime.fromisoformat(str(value))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        return timestamp.timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def _pairs(xs, ys, convert=_number):
    for x, y in zip(xs if xs is not None else (), ys if ys is not None else (), strict=False):
        x, y = convert(x), _number(y)
        yield (x, y) if x is not None and y is not None else None


def _path(points):
    return " ".join(f"{'M' if i == 0 else 'L'}{x:.2f},{y:.2f}" for i, (x, y) in enumerate(points))


def _shift_lightness(color, delta):
    red, green, blue, alpha = ImageColor.getcolor(color, "RGBA")
    hue, lightness, saturation = rgb_to_hls(red / 255, green / 255, blue / 255)
    rgb = hls_to_rgb(hue, min(1, max(0, lightness + delta)), saturation)
    shifted = "".join(f"{int(channel * 255 + 0.5):02x}" for channel in rgb)
    return f"#{shifted}" if alpha == 255 else f"#{shifted}{alpha:02x}"


def _pie(canvas, trace, layout):
    explicit_colors = trace.marker.colors or ()
    items = [
        (label, value, explicit_colors[index] if index < len(explicit_colors) else None)
        for index, (label, raw) in enumerate(zip(trace.labels, trace.values, strict=False))
        if (value := _number(raw)) is not None and value > 0
    ]
    items.sort(key=lambda item: item[1], reverse=True)
    if not items:
        return False
    total = sum(item[1] for item in items)
    if not math.isfinite(total):
        return False
    default_count = sum(not color for _, _, color in items)
    if default_count:
        palette = tuple(layout.piecolorway or layout.colorway or layout.template.layout.colorway)
        if layout.extendpiecolors is not False and default_count > len(palette):
            palette += tuple(_shift_lightness(color, delta) for delta in (0.2, -0.2) for color in palette)
        colors = cycle(palette)
        items = [(label, value, color or next(colors)) for label, value, color in items]
    cx, cy = canvas.width * 0.37, (canvas.height + 30) / 2
    outer = min(cx - 15, cy - 35)
    inner = outer * trace.hole
    radius = (outer + inner) / 2
    circumference = 2 * math.pi * radius
    offset = 0
    for _label, value, color in items:
        fraction = value / total
        length = fraction * circumference
        canvas.add(
            "circle",
            cx=cx,
            cy=cy,
            r=radius,
            fill="none",
            stroke=color,
            stroke_width=outer - inner,
            stroke_dasharray=f"{length:.5f} {circumference:.5f}",
            stroke_dashoffset=-offset,
            transform=f"rotate(-90 {cx} {cy})",
        )
        if fraction >= 0.07:
            angle = (offset + length / 2) / radius - math.pi / 2
            canvas.text(
                cx + radius * math.cos(angle),
                cy + radius * math.sin(angle) + 4,
                f"{fraction:.0%}",
                anchor="middle",
                color="#fff",
            )
        offset += length
    # Protocol names and precise shares remain legible even when slices are tiny.
    canvas.legend(
        [(f"{label} ({value / total:.1%})", color) for label, value, color in items],
        canvas.width * 0.66,
        max(51, cy - 9 * (len(items) - 1)),
    )
    return True


def _bar(canvas, trace, layout):
    items = [
        (str(label), value) for label, raw in zip(trace.y, trace.x, strict=False) if (value := _number(raw)) is not None
    ]
    if not items:
        return False
    left = min(canvas.width * 0.44, max(70, max(len(label) for label, _ in items) * 8 + 20))
    right, top, bottom = canvas.width - 25, 42, canvas.height - 48
    largest = max(1, *(abs(value) for _, value in items))
    magnitude = 10 ** math.floor(math.log10(largest / 5))
    step = max(1, next(factor * magnitude for factor in (1, 2, 5, 10) if factor * magnitude >= largest / 5))
    high = max(step, math.ceil(max(value for _, value in items) / step) * step)
    low = min(0, math.floor(min(value for _, value in items) / step) * step)
    x_pos = _scale(left, right, low, high)
    for i in range(round((high - low) / step) + 1):
        tick = low + step * i
        x = x_pos(tick)
        canvas.line(x, top, x, bottom, _GRID)
        canvas.text(x, bottom + 17, f"{tick:,.0f}", anchor="middle")
    row = (bottom - top) / len(items)
    x_zero = x_pos(0)
    for i, (label, value) in enumerate(items):
        y = top + i * row
        canvas.text(left - 8, y + row / 2 + 4, label, anchor="end")
        x_value = x_pos(value)
        canvas.add(
            "rect",
            x=min(x_zero, x_value),
            y=y + row * 0.13,
            width=abs(x_value - x_zero),
            height=row * 0.74,
            fill=trace.marker.color,
            stroke=trace.marker.line.color,
            stroke_width=trace.marker.line.width,
        )
    canvas.text((left + right) / 2, canvas.height - 8, layout.xaxis.title.text, anchor="middle")
    return True


def _scale(start, end, low, high):
    span = high - low
    if not span:
        return lambda value: (start + end) / 2
    return lambda value: start + (end - start) * ((value - low) / span)


def _scatter_points(canvas, trace, points, x_pos, y_pos, *, labels=False):
    marker = trace.marker
    for i, point in enumerate(points):
        if point is None:
            continue
        x, y = point
        color = marker.color if isinstance(marker.color, str) else marker.color[i]
        size = marker.size if isinstance(marker.size, (float, int)) else marker.size[i]
        canvas.marker(
            x_pos(x),
            y_pos(y),
            _number(size) or 5,
            color,
            opacity=marker.opacity or 1,
            symbol=marker.symbol,
            stroke=marker.line.color or "none",
            stroke_width=marker.line.width or 0,
        )
        if labels:
            canvas.text(x_pos(x), y_pos(y) - size / 2 - 3, trace.text[i], anchor="middle", size=11, color="#526079")


def _timeline(canvas, fig):
    traces = [(trace, list(_pairs(trace.x, trace.y, _time))) for trace in fig.data]
    points = [point for _, series in traces for point in series if point is not None]
    if not points:
        return False

    layout = fig.layout
    left, right, top = 85, canvas.width - 86, 45
    legend = [(trace.name, trace.fillcolor if trace.fill else trace.marker.color) for trace, _ in traces]
    legend_rows = max(1, math.ceil(sum(30 + 7 * len(str(label)) for label, _ in legend) / (right - left)))
    bottom = max(top + 35, canvas.height - 70 - 18 * legend_rows)
    times, _ = zip(*points, strict=False)
    first, last = min(times), max(times)
    x_pos = _scale(left + 8, right - 8, first, last)
    for i in range(5 if first != last else 1):
        timestamp = first + (last - first) * i / 4
        x = x_pos(timestamp)
        canvas.line(x, top, x, bottom, _GRID)
        fmt = "%H:%M:%S" if last - first < 86400 else "%m-%d %H:%M"
        if 0 < last - first < 4:
            fmt = "%H:%M:%S.%f"
        tick = datetime.fromtimestamp(timestamp, UTC).strftime(fmt)
        canvas.text(x, bottom + 18, tick[:-3] if fmt.endswith("%f") else tick, anchor="middle")
    axis_title = layout.xaxis.title.text
    first_date = datetime.fromtimestamp(first, UTC).date()
    last_date = datetime.fromtimestamp(last, UTC).date()
    if first_date == last_date:
        axis_title = f"{axis_title} · {first_date.isoformat()}"
    canvas.text((left + right) / 2, bottom + 39, axis_title, anchor="middle")

    axes = {"y": layout.yaxis}
    if volume_axis := getattr(layout, "yaxis2", None):
        axes = {"y2": volume_axis, **axes}
    for axis, style in axes.items():
        values = [p[1] for trace, series in traces for p in series if (trace.yaxis or "y") == axis and p is not None]
        low, high = min(values, default=0), max(values, default=0)
        ticks = style.tickvals
        if ticks:
            low, high = min(ticks) - 0.35, max(ticks) + 0.35
            labels = style.ticktext
        else:
            low, high = min(0, low), max(0, high)
            if low == high:
                high = 1
            ticks = [low + (high - low) * i / 4 for i in range(5)]
            labels = [f"{tick:,.3f}".rstrip("0").rstrip(".") for tick in ticks]
            high += (high - low) * 0.07
        y_pos = _scale(bottom, top, low, high)
        primary = axis == "y"
        color = _NAVY if primary else "#537cab"
        for tick, label in zip(ticks, labels, strict=False):
            y = y_pos(tick)
            if primary:
                canvas.line(left, y, right, y, _GRID)
            canvas.text(
                left - 8 if primary else right + 8, y + 4, label, anchor="end" if primary else "start", color=color
            )
        axis_x = 19 if primary else canvas.width - 19
        middle = (top + bottom) / 2
        canvas.text(
            axis_x,
            middle,
            style.title.text,
            anchor="middle",
            color=color,
            transform=f"rotate({-90 if primary else 90} {axis_x} {middle})",
        )
        for trace, series in traces:
            if (trace.yaxis or "y") != axis:
                continue
            if trace.fill == "tozeroy":
                run = []
                for point in [*series, None]:
                    if point is not None:
                        run.append((x_pos(point[0]), y_pos(point[1])))
                    elif run:
                        baseline = y_pos(0)
                        if len(run) == 1:
                            x, y = run[0]
                            run = [(x - 2, y), (x + 2, y)]
                        d = _path(run) + f" L{run[-1][0]:.2f},{baseline:.2f} {run[0][0]:.2f},{baseline:.2f} Z"
                        canvas.add(
                            "path", d=d, fill=trace.fillcolor, stroke=trace.line.color, stroke_width=trace.line.width
                        )
                        run = []
            else:
                _scatter_points(canvas, trace, series, x_pos, y_pos)
    canvas.legend(legend, left, bottom + 63, wrap=True)
    return True


def _network(canvas, fig):
    half = min(canvas.width / 2 - 40, (canvas.height - 55) / 2 - 22)
    cx, cy = canvas.width / 2, (canvas.height + 35) / 2
    x_pos = _scale(cx - half, cx + half, -1, 1)
    y_pos = _scale(cy + half, cy - half, -1, 1)
    drawn = False
    for trace in fig.data:
        series = list(_pairs(trace.x, trace.y))
        if trace.mode == "lines":
            if len(series) == 2 and all(series):
                (x1, y1), (x2, y2) = series
                canvas.line(x_pos(x1), y_pos(y1), x_pos(x2), y_pos(y2), trace.line.color, trace.line.width)
        elif any(series):
            _scatter_points(canvas, trace, series, x_pos, y_pos, labels=True)
            drawn = True
    return drawn


def _map_ring_paths(points):
    """Unwrap antimeridian crossings and return copies that overlap the map."""
    lon, lat = points[0]
    unwrapped = [(lon, -lat)]
    for next_lon, lat in points[1:]:
        lon += (next_lon - lon + 180) % 360 - 180
        unwrapped.append((lon, -lat))
    first_lon, last_lon = unwrapped[0][0], unwrapped[-1][0]
    if abs(last_lon - first_lon) > 180:
        # The Antarctica ring winds around the South Pole.
        unwrapped.extend([(last_lon, 90), (first_lon, 90)])
    left = min(x for x, _ in unwrapped)
    right = max(x for x, _ in unwrapped)
    return [
        _path((x + 360 * shift, y) for x, y in unwrapped) + " Z"
        for shift in range(math.ceil((-180 - right) / 360), math.floor((180 - left) / 360) + 1)
    ]


@cache
def _map_geometry():
    asset = Path(__file__).resolve().parents[1] / "assets" / "topojson" / "world_110m.json"
    topology = json.loads(asset.read_text(encoding="utf-8"))
    sx, sy = topology["transform"]["scale"]
    tx, ty = topology["transform"]["translate"]
    arcs = []
    for deltas in topology["arcs"]:
        x, y = 0, 0
        arc = []
        for dx, dy in deltas:
            x, y = x + dx, y + dy
            arc.append((tx + sx * x, ty + sy * y))
        arcs.append(arc)

    def ring(indices):
        return [point for index in indices for point in (arcs[index] if index >= 0 else reversed(arcs[~index]))]

    return {
        layer: [
            path
            for feature in topology["objects"][layer]["geometries"]
            for polygon in ([feature["arcs"]] if feature["type"] == "Polygon" else feature["arcs"])
            for indices in polygon
            if indices
            for path in _map_ring_paths(ring(indices))
        ]
        for layer in ("land", "countries")
    }


def _geo(canvas, fig):
    trace = fig.data[0]
    points = list(_pairs(trace.lon, trace.lat))
    if not any(point and abs(point[0]) <= 180 and abs(point[1]) <= 90 for point in points):
        return False
    scale = min((canvas.width - 24) / 360, (canvas.height - 65) / 180)
    cx, cy = canvas.width / 2, 40 + 90 * scale
    canvas.add("rect", x=cx - 180 * scale, y=40, width=360 * scale, height=180 * scale, fill="#111")
    geometry = _map_geometry()
    transform = f"translate({cx} {cy}) scale({scale})"
    clip = canvas.add("clipPath", id="report-world-map-clip")
    canvas.add("rect", parent=clip, x=-180, y=-90, width=360, height=180)
    layer = canvas.add("g", transform=transform, clip_path="url(#report-world-map-clip)")
    canvas.add("path", parent=layer, d=" ".join(geometry["land"]), fill="#222", fill_rule="evenodd")
    canvas.add("path", parent=layer, d=" ".join(geometry["countries"]), fill="none", stroke="#444", stroke_width=0.5)
    for i, point in enumerate(points):
        if point is None:
            continue
        lon, lat = point
        if abs(lon) <= 180 and abs(lat) <= 90:
            size = max(5, math.sqrt(max(0, _number(trace.marker.size[i]) or 0) * 5))
            canvas.marker(
                cx + lon * scale, cy - lat * scale, size, trace.marker.color[i], stroke="#333", stroke_width=1
            )
    canvas.legend([("Locations", severity_color("clean"))], cx - 180 * scale, cy + 90 * scale + 18)
    return True


def figure_to_svg(fig, *, alt: str, width: int, height: int) -> str:
    """Return accessible SVG markup for a report figure, or empty text if it has no drawable data."""
    if fig is None or not fig.data:
        return ""
    canvas = _Canvas(width, height, alt)
    if title := fig.layout.title.text:
        canvas.text(20, 23, title, size=17)
    trace = fig.data[0]
    if trace.type == "pie":
        drawn = _pie(canvas, trace, fig.layout)
    elif trace.type == "bar":
        drawn = _bar(canvas, trace, fig.layout)
    elif trace.type == "scattergeo":
        drawn = _geo(canvas, fig)
    elif fig.layout.yaxis.scaleanchor == "x":
        drawn = _network(canvas, fig)
    else:
        drawn = _timeline(canvas, fig)
    return tostring(canvas.root, encoding="unicode") if drawn else ""
