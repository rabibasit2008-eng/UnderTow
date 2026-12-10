// One Server-Sent Events connection for the whole app. Views subscribe to changes.
import { api } from "./api.js";

const listeners = new Set();
export const live = {
  status: { state: "idle", session: null },
  alerts: [],          // newest first, current session only
  connected: false,
  fresh: new Set(),    // keys of alerts that just arrived (for the highlight)
};

const key = (a) => `${a.session ?? ""}:${a.id}`;
const emit = (why) => listeners.forEach((fn) => fn(why));

export function onLive(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function setStatus(st) {
  const prev = live.status;
  live.status = st;
  if (st.session !== prev.session) {
    live.alerts = (st.snapshot?.recent_alerts || []).map((a) => ({ ...a, session: st.session })).reverse();
    live.fresh.clear();
  }
}

function upsertAlert(a) {
  const i = live.alerts.findIndex((x) => key(x) === key(a));
  if (i >= 0) live.alerts[i] = { ...live.alerts[i], ...a };
  else {
    live.alerts.unshift(a);
    live.fresh.add(key(a));
    setTimeout(() => live.fresh.delete(key(a)), 1800);
  }
  if (live.alerts.length > 200) live.alerts.length = 200;
}

export function isFresh(a) {
  return live.fresh.has(key(a));
}

let source = null;
export function connectLive() {
  if (source) return;
  api.get("/live").then((st) => { setStatus(st); emit("status"); }).catch(() => {});
  source = new EventSource("/api/live/events");
  source.addEventListener("open", () => { live.connected = true; emit("connection"); });
  source.addEventListener("error", () => { live.connected = false; emit("connection"); });
  source.addEventListener("status", (ev) => {
    live.connected = true;
    setStatus(JSON.parse(ev.data));
    emit("status");
  });
  source.addEventListener("alert", (ev) => {
    upsertAlert(JSON.parse(ev.data));
    emit("alert");
  });
}

export const isRunning = () => ["starting", "running", "stopping"].includes(live.status.state);
