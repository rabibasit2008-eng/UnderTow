// Hand-built SVG charts. Redraw on resize; hover shows a readout.
import { esc } from "./format.js";

let uid = 0;

function niceMax(v) {
  if (!(v > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  const n = v / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * p;
}

/**
 * Area chart.
 * opts: points [{x, y}], color, height, yFormat(v), xFormat(x), tip(point) -> html,
 *       bands [{x0, x1, label}], markers [{x, color, title}], onMarker(marker),
 *       series2 {points [{x, y}], color}: an optional second line drawn on the same axes
 */
export function areaChart(el, opts) {
  const id = `g${++uid}`;
  const height = opts.height || 260;
  el.classList.add("chart");
  el.style.height = `${height}px`;
  el.innerHTML = `<svg role="img" aria-label="${esc(opts.label || "chart")}"></svg><div class="tooltip"></div>`;
  const svg = el.querySelector("svg");
  const tip = el.querySelector(".tooltip");
  const pts = opts.points || [];
  const yFmt = opts.yFormat || ((v) => v);
  const xFmt = opts.xFormat || ((v) => v);
  const pad = { l: 52, r: 8, t: 18, b: 28 };
  let geom = null;

  function draw() {
    const W = Math.max(el.clientWidth, 200);
    const H = height;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    if (!pts.length) {
      svg.innerHTML = `<text class="axis" x="${W / 2}" y="${H / 2}" text-anchor="middle">No data yet</text>`;
      geom = null;
      return;
    }
    const xs = pts.map((p) => p.x);
    let x0 = Math.min(...xs);
    let x1 = Math.max(...xs);
    if (opts.xDomain) [x0, x1] = opts.xDomain;
    if (x1 === x0) x1 = x0 + 1;
    const pts2 = opts.series2?.points || [];
    const yMax = niceMax(Math.max(...pts.map((p) => p.y), ...pts2.map((p) => p.y), opts.yMin || 0));
    const sx = (x) => pad.l + ((x - x0) / (x1 - x0)) * (W - pad.l - pad.r);
    const sy = (y) => pad.t + (1 - y / yMax) * (H - pad.t - pad.b);
    geom = { sx, sy, x0, x1, W, H };

    const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => f * yMax);
    const grid = ticks
      .map((t) => `<line class="grid-line" x1="${pad.l}" x2="${W - pad.r}" y1="${sy(t)}" y2="${sy(t)}"/>
        <text class="axis" x="${pad.l - 10}" y="${sy(t) + 3.5}" text-anchor="end">${esc(yFmt(t))}</text>`)
      .join("");
    const nX = Math.max(2, Math.min(6, Math.floor((W - pad.l) / 130)));
    const xticks = Array.from({ length: nX + 1 }, (_, i) => x0 + ((x1 - x0) * i) / nX)
      .map((t, i) => `<text class="axis" x="${sx(t)}" y="${H - 8}" text-anchor="${i === 0 ? "start" : i === nX ? "end" : "middle"}">${esc(xFmt(t))}</text>`)
      .join("");

    const bands = (opts.bands || [])
      .filter((b) => b.x1 >= x0 && b.x0 <= x1)
      .map((b) => {
        const a = sx(Math.max(b.x0, x0));
        const z = Math.max(sx(Math.min(b.x1, x1)), a + 2);
        return `<rect class="band" x="${a}" y="${pad.t}" width="${z - a}" height="${H - pad.t - pad.b}"/>
          <line class="band-edge" x1="${a}" x2="${a}" y1="${pad.t}" y2="${H - pad.b}"/>
          <text class="band-label" x="${a + 4}" y="${pad.t + 10}">${esc(b.label || "")}</text>`;
      })
      .join("");

    const line = pts.map((p, i) => `${i ? "L" : "M"}${sx(p.x).toFixed(1)},${sy(p.y).toFixed(1)}`).join("");
    const area = `${line}L${sx(pts[pts.length - 1].x).toFixed(1)},${sy(0)}L${sx(pts[0].x).toFixed(1)},${sy(0)}Z`;
    const color = opts.color || "var(--bone)";
    const color2 = opts.series2?.color || "var(--tide)";
    const line2 = pts2.length ? pts2.map((p, i) => `${i ? "L" : "M"}${sx(p.x).toFixed(1)},${sy(p.y).toFixed(1)}`).join("") : "";
    const area2 = line2 ? `${line2}L${sx(pts2[pts2.length - 1].x).toFixed(1)},${sy(0)}L${sx(pts2[0].x).toFixed(1)},${sy(0)}Z` : "";

    const markers = (opts.markers || [])
      .filter((m) => m.x >= x0 && m.x <= x1)
      .map((m, i) => `<g class="marker" data-i="${i}" style="cursor:${opts.onMarker ? "pointer" : "default"}">
          <line x1="${sx(m.x)}" x2="${sx(m.x)}" y1="${pad.t}" y2="${H - pad.b}" stroke="${m.color}" stroke-width="1" opacity=".55"/>
          <circle cx="${sx(m.x)}" cy="${pad.t - 2}" r="4.5" fill="${m.color}"><title>${esc(m.title || "")}</title></circle>
        </g>`)
      .join("");

    svg.innerHTML = `
      <defs><linearGradient id="${id}" x1="0" x2="0" y1="0" y2="1">
        <stop offset="0" stop-color="${color}" stop-opacity=".32"/>
        <stop offset="1" stop-color="${color}" stop-opacity="0"/>
      </linearGradient><linearGradient id="${id}b" x1="0" x2="0" y1="0" y2="1">
        <stop offset="0" stop-color="${color2}" stop-opacity=".26"/>
        <stop offset="1" stop-color="${color2}" stop-opacity="0"/>
      </linearGradient></defs>
      ${grid}${bands}
      ${line2 ? `<path class="area" d="${area2}" fill="url(#${id}b)"/>` : ""}
      <path class="area" d="${area}" fill="url(#${id})"/>
      <path class="line" d="${line}" stroke="${color}"/>
      ${line2 ? `<path class="line" d="${line2}" stroke="${color2}" stroke-dasharray="5 4"/>` : ""}
      ${markers}
      <line class="cross" y1="${pad.t}" y2="${H - pad.b}" x1="-10" x2="-10"/>
      <circle class="dot" r="3.5" cx="-10" cy="-10" fill="${color}"/>
      ${xticks}`;

    if (opts.onMarker) {
      const shown = (opts.markers || []).filter((m) => m.x >= x0 && m.x <= x1);
      svg.querySelectorAll(".marker").forEach((g) =>
        g.addEventListener("click", () => opts.onMarker(shown[Number(g.dataset.i)])));
    }
  }

  function move(ev) {
    if (!geom || !pts.length) return;
    const r = svg.getBoundingClientRect();
    const px = ((ev.clientX - r.left) / r.width) * geom.W;
    const xv = geom.x0 + ((px - pad.l) / (geom.W - pad.l - pad.r)) * (geom.x1 - geom.x0);
    let lo = 0;
    let hi = pts.length - 1;
    while (hi - lo > 1) {
      const mid = (lo + hi) >> 1;
      if (pts[mid].x < xv) lo = mid; else hi = mid;
    }
    const p = Math.abs(pts[lo].x - xv) <= Math.abs(pts[hi].x - xv) ? pts[lo] : pts[hi];
    const cx = geom.sx(p.x);
    const cy = geom.sy(p.y);
    const cross = svg.querySelector(".cross");
    const dot = svg.querySelector(".dot");
    cross.setAttribute("x1", cx);
    cross.setAttribute("x2", cx);
    dot.setAttribute("cx", cx);
    dot.setAttribute("cy", cy);
    tip.innerHTML = opts.tip ? opts.tip(p) : `${esc(xFmt(p.x))} · ${esc(yFmt(p.y))}`;
    tip.style.left = `${(cx / geom.W) * 100}%`;
    tip.style.top = `${(cy / geom.H) * 100}%`;
    tip.classList.add("on");
    el.classList.add("hovering");
  }
  function leave() {
    tip.classList.remove("on");
    el.classList.remove("hovering");
    const cross = svg.querySelector(".cross");
    if (cross) { cross.setAttribute("x1", -10); cross.setAttribute("x2", -10); }
    const dot = svg.querySelector(".dot");
    if (dot) dot.setAttribute("cx", -10);
  }

  svg.addEventListener("mousemove", move);
  svg.addEventListener("mouseleave", leave);
  const ro = new ResizeObserver(() => draw());
  ro.observe(el);
  draw();
  return { destroy: () => ro.disconnect() };
}

/** Tiny line, no axes. */
export function sparkline(values, { width = 120, height = 34, color = "var(--bone-2)" } = {}) {
  if (!values.length) return `<svg width="${width}" height="${height}"></svg>`;
  const max = Math.max(...values, 1);
  const step = values.length > 1 ? width / (values.length - 1) : width;
  const d = values.map((v, i) => `${i ? "L" : "M"}${(i * step).toFixed(1)},${(height - 2 - (v / max) * (height - 4)).toFixed(1)}`).join("");
  return `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" aria-hidden="true">
    <path d="${d}" fill="none" stroke="${color}" stroke-width="1.4" stroke-linejoin="round"/></svg>`;
}

/** Horizontal bars: rows [{label, value, display, color}] */
export function bars(rows) {
  if (!rows.length) return `<div class="dim">Nothing recorded.</div>`;
  const max = Math.max(...rows.map((r) => r.value), 1);
  return `<div class="bars">${rows
    .map((r) => `<div class="bar-row">
        <span title="${esc(r.label)}" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(r.label)}</span>
        <span class="track"><span class="fill" style="width:${((r.value / max) * 100).toFixed(1)}%;${r.color ? `background:${r.color}` : ""}"></span></span>
        <span class="v">${esc(r.display ?? r.value)}</span>
      </div>`)
    .join("")}</div>`;
}
