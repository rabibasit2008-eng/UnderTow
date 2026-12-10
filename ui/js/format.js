// Formatting and small DOM helpers. Everything inserted as HTML goes through esc().

const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = (v) => (v === null || v === undefined ? "" : String(v).replace(/[&<>"']/g, (c) => ESC[c]));

export function num(n, digits = 0) {
  if (n === null || n === undefined || Number.isNaN(n)) return "—";
  return Number(n).toLocaleString("en-GB", { maximumFractionDigits: digits, minimumFractionDigits: 0 });
}

export function compact(n) {
  if (n === null || n === undefined) return "—";
  const a = Math.abs(n);
  if (a >= 1e9) return `${(n / 1e9).toFixed(a >= 1e10 ? 0 : 1)}B`;
  if (a >= 1e6) return `${(n / 1e6).toFixed(a >= 1e7 ? 0 : 1)}M`;
  if (a >= 1e4) return `${(n / 1e3).toFixed(a >= 1e5 ? 0 : 1)}k`;
  return num(n, a < 10 && n % 1 ? 1 : 0);
}

export function bytes(n, digits = 1) {
  if (n === null || n === undefined) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = Number(n);
  while (Math.abs(v) >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  return `${i === 0 ? Math.round(v) : v.toFixed(digits)} ${units[i]}`;
}

export const bits = (bps) => {
  if (bps === null || bps === undefined) return "—";
  const units = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"];
  let i = 0;
  let v = Number(bps);
  while (Math.abs(v) >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  return `${v.toFixed(v < 10 && i ? 2 : 1)} ${units[i]}`;
};

const pad = (n, w = 2) => String(n).padStart(w, "0");

export function clock(ts, ms = false) {
  if (ts === null || ts === undefined) return "—";
  const d = new Date(ts * 1000);
  const base = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return ms ? `${base}.${pad(d.getMilliseconds(), 3)}` : base;
}

export function date(ts) {
  if (ts === null || ts === undefined) return "—";
  return new Date(ts * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
}

export function dateTime(ts) {
  if (ts === null || ts === undefined) return "—";
  return `${date(ts)}, ${clock(ts)}`;
}

export function duration(s) {
  if (s === null || s === undefined || Number.isNaN(s)) return "—";
  if (s < 1) return `${Math.round(s * 1000)} ms`;
  if (s < 60) return `${s < 10 ? s.toFixed(1) : Math.round(s)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${pad(Math.round(s % 60))} s`;
  return `${Math.floor(m / 60)} h ${pad(m % 60)} min`;
}

export function ago(ts) {
  if (!ts) return "—";
  const s = Date.now() / 1000 - ts;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return date(ts);
}

// "experiments/smoke-run1/results" -> "smoke-run1": a database's own filename is often generic
const GENERIC = new Set(["results", "result", "live", "capture", "analysis", "run", "db"]);
export function runTitle(name) {
  // drop the time stamp results get in their file name: "synth-bulk-20261210-200450" -> "synth-bulk"
  const parts = String(name || "").split("/").filter(Boolean)
    .map((p) => p.replace(/-\d{8}-\d{6}(-\d+)?$/, "") || p);
  if (parts.length > 1 && GENERIC.has(parts[parts.length - 1].toLowerCase())) return parts[parts.length - 2];
  return parts[parts.length - 1] || "run";
}

export const pct = (x, digits = 0) => (x === null || x === undefined ? "—" : `${(x * 100).toFixed(digits)}%`);

export const RULES = {
  connection_burst: "Connection burst",
  failed_connections: "Failed connections",
  high_volume: "High volume",
  statistical_anomaly: "Statistical anomaly",
};
export const ruleName = (r) => RULES[r] || r;

export const sevTag = (sev) => `<span class="tag ${esc(sev)}"><i></i>${esc(sev)}</span>`;

export const STATE_TONE = {
  ESTABLISHED: "ok", CLOSED: "ok", CLOSING: "ok", ACTIVE: "info", MIDSTREAM: "info",
  SYN_SENT: "medium", REJECTED: "high", RESET: "medium", TIMEOUT: "high",
};
export const stateTag = (st) => `<span class="tag ${STATE_TONE[st] || ""}">${esc(st)}</span>`;

export const endpoint = (ip, port) => (port === null || port === undefined ? esc(ip) : `${esc(ip)}<span class="dim">:</span>${esc(port)}`);

// wavy / dashed underline used under display words (a nod to hand-drawn editorial marks)
export function underline(word, kind = "") {
  const path = kind.includes("dash")
    ? "M0 6 L100 6"
    : "M0 6 Q 6.25 0 12.5 6 T 25 6 T 37.5 6 T 50 6 T 62.5 6 T 75 6 T 87.5 6 T 100 6";
  return `<span class="u ${kind}">${word}<svg viewBox="0 0 100 12" preserveAspectRatio="none" aria-hidden="true"><path d="${path}"/></svg></span>`;
}

// a short-lived glass notice in the corner
let toastTimer = null;
export function toast(message, isError = false) {
  document.querySelector(".toast")?.remove();
  clearTimeout(toastTimer);
  const t = document.createElement("div");
  t.className = `toast glass tight${isError ? " err" : ""}`;
  t.setAttribute("role", isError ? "alert" : "status");
  t.textContent = message;
  document.body.appendChild(t);
  toastTimer = setTimeout(() => t.remove(), 4200);
}

export function h(html) {
  const t = document.createElement("template");
  t.innerHTML = html.trim();
  return t.content;
}
