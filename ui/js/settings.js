// Detector thresholds: what each one means, and the custom values the next capture starts with.
// Custom values live in this browser (localStorage) and are sent with each start as "set" overrides;
// every run records the settings it actually used.

const KEY = "undertow.overrides";

// [path, label, explanation, unit, kind]   kind: "int" | "float" | "bool"
export const DETECTORS = [
  {
    id: "connection_burst", name: "Connection burst", family: "rule",
    blurb: "Someone opening loads of connections, or poking at lots of ports on one machine, in a short time. That's usually a port scan.",
    settings: [
      ["rules.connection_burst.enabled", "On", "Turn this detector on or off.", "", "bool"],
      ["rules.connection_burst.window", "Window", "How far back it counts.", "s", "float"],
      ["rules.connection_burst.max_attempts", "Attempts limit", "How many new connections one machine can open in that time.", "attempts", "int"],
      ["rules.connection_burst.max_distinct_ports", "Ports limit", "How many different ports it can try on one machine in that time.", "ports", "int"],
      ["rules.connection_burst.cooldown", "Cooldown", "How long to wait before alerting about the same machine again.", "s", "float"],
    ],
  },
  {
    id: "failed_connections", name: "Failed connections", family: "rule",
    blurb: "Someone keeps trying to connect to the same machine and keeps getting turned away. Think password guessing, or scanning closed ports.",
    settings: [
      ["rules.failed_connections.enabled", "On", "Turn this detector on or off.", "", "bool"],
      ["rules.failed_connections.window", "Window", "How far back it counts failures.", "s", "float"],
      ["rules.failed_connections.max_failures", "Failures limit", "How many failed tries are allowed in that time.", "failures", "int"],
      ["flows.syn_timeout", "Unanswered after", "A SYN with no reply for this long counts as a failure.", "s", "float"],
      ["rules.failed_connections.cooldown", "Cooldown", "How long to wait before alerting about the same pair again.", "s", "float"],
    ],
  },
  {
    id: "high_volume", name: "High volume", family: "rule",
    blurb: "A machine sending or receiving way more data than normal for several seconds straight. Floods and big data grabs.",
    settings: [
      ["rules.high_volume.enabled", "On", "Turn this detector on or off.", "", "bool"],
      ["rules.high_volume.bytes_per_sec", "Bytes limit", "Bytes per second, either way, before it counts as too much.", "B/s", "int"],
      ["rules.high_volume.packets_per_sec", "Packets limit", "Packets per second before it counts as too much.", "pkt/s", "int"],
      ["rules.high_volume.sustain_seconds", "Sustained for", "How many seconds in a row it has to stay over before we alert.", "s", "int"],
    ],
  },
  {
    id: "statistical", name: "Statistical anomaly", family: "stat",
    blurb: "Learns what's normal for each machine and speaks up when something is way off, without any fixed limits.",
    settings: [
      ["statistical.enabled", "On", "Turn this detector on or off.", "", "bool"],
      ["statistical.z_threshold", "Sensitivity (z)", "How far from normal something has to be before it counts. Lower means jumpier.", "σ", "float"],
      ["statistical.interval", "Interval", "How long each chunk of time it looks at is.", "s", "float"],
      ["statistical.alpha", "Memory (α)", "How fast it updates its idea of normal. Higher forgets old stuff quicker.", "", "float"],
      ["statistical.host_warmup", "Host warm-up", "How long it watches a new machine before trusting what it learned.", "intervals", "int"],
      ["statistical.global_warmup", "Network warm-up", "How much it needs to see of the whole network before it alerts at all.", "samples", "int"],
    ],
  },
];

export const SETTINGS = Object.fromEntries(DETECTORS.flatMap((d) =>
  d.settings.map(([path, label, help, unit, kind]) => [path, { path, label, help, unit, kind, detector: d }])));

export function lookup(cfg, path) {
  return path.split(".").reduce((node, k) => (node && typeof node === "object" ? node[k] : undefined), cfg);
}

export function getOverrides() {
  try {
    const o = JSON.parse(localStorage.getItem(KEY) || "{}");
    return o && typeof o === "object" && !Array.isArray(o) ? o : {};
  } catch {
    return {};
  }
}

export function setOverrides(o) {
  const clean = Object.fromEntries(Object.entries(o).filter(([p, v]) => SETTINGS[p] && v !== undefined && v !== null));
  localStorage.setItem(KEY, JSON.stringify(clean));
  window.dispatchEvent(new CustomEvent("undertow:overrides"));
  return clean;
}

// overrides that differ from the server's defaults, as the API's "set" list
export function overrideList(cfg) {
  return Object.entries(getOverrides())
    .filter(([p, v]) => !cfg || lookup(cfg, p) !== v)
    .map(([p, v]) => `${p}=${JSON.stringify(v)}`);
}

export function parseValue(kind, raw) {
  if (kind === "bool") return Boolean(raw);
  const text = String(raw).trim();
  if (text === "") return undefined;
  const n = Number(text);
  if (!Number.isFinite(n) || n < 0) throw new Error("That needs to be a positive number.");
  if (kind === "int" && !Number.isInteger(n)) throw new Error("That needs to be a whole number.");
  return n;
}

let cached = null;
export async function serverConfig(api) {
  if (!cached) cached = api.get("/config").catch((err) => { cached = null; throw err; });
  return cached;
}
