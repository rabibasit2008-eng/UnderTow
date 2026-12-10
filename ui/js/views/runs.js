import { api } from "../api.js";
import { esc, num, compact, dateTime, duration, underline, runTitle } from "../format.js";
import { navigate } from "../app.js";

// Short, human description of a capture source ("replay:C:\...\smoke-run1\capture.pcap x2" -> "Replay · smoke-run1/capture.pcap · 2×")
export function prettySource(src) {
  if (!src) return "—";
  if (src.startsWith("replay:")) {
    const m = src.slice(7).match(/^(.*?)( x[\d.]+)?( loop)?$/);
    const parts = m[1].split(/[\\/]/).filter(Boolean);
    return `Replay · ${parts.slice(-2).join("/")}${m[2] ? ` · ${m[2].trim().slice(1)}×` : ""}${m[3] ? " · looping" : ""}`;
  }
  if (src.startsWith("pcap:")) return `File · ${src.slice(5).split(/[\\/]/).slice(-2).join("/")}`;
  return sourceLabel(src);
}

export function sourceLabel(src) {
  if (!src) return "—";
  if (src.startsWith("wsl:")) {
    const [, distro, iface] = src.split(" ")[0].split(":");
    return `WSL lab · ${iface}${distro && distro !== "default" ? ` (${distro})` : ""}`;
  }
  if (src.startsWith("replay:")) return "Replay";
  if (src.startsWith("live:")) return `Interface · ${src.slice(5).split(" ")[0]}`;
  if (src.startsWith("pcap:")) return "Capture file";
  return src;
}

export async function renderRuns(el) {
  el.innerHTML = `
    <section class="hero">
      <div class="kicker">Archive</div>
      <h1 class="display">Everything you've <em>${underline("caught.", "dash")}</em></h1>
      <p class="lede">Every capture you've run ends up here, whether it came from the lab, your own Wi-Fi or a replay.
        Click one to see its alerts, its flows, and how well the detectors did.</p>
    </section>
    <div class="glass card" id="list"><div class="skeleton" style="width:40%"></div></div>`;

  const { runs } = await api.get("/runs");
  const list = el.querySelector("#list");
  if (!runs.length) {
    list.innerHTML = `<div class="empty">Nothing here yet.<small>Run <span class="mono">python -m analyzer analyze --pcap …</span>
      in a terminal, or start a capture from the Capture page.</small></div>`;
    return;
  }
  list.innerHTML = `
    <div class="card-label" style="margin-bottom:22px"><span>${runs.length} run${runs.length === 1 ? "" : "s"}</span><span>Newest at the top</span></div>
    <div class="wrap-table"><table class="ledger">
      <thead><tr><th>No.</th><th>Run</th><th>Source</th><th>Captured</th><th class="r">Length</th>
        <th class="r">Packets</th><th class="r">Alerts</th><th>Labels</th></tr></thead>
      <tbody>${runs.map((r, i) => {
        const len = r.first_ts && r.last_ts ? r.last_ts - r.first_ts : null;
        return `<tr class="link" data-id="${esc(r.id)}">
          <td class="mono faint">${String(runs.length - i).padStart(2, "0")}</td>
          <td><div style="font:400 24px/1 var(--serif);letter-spacing:-.015em">${esc(runTitle(r.name))}</div>
            ${r.error ? `<div class="error-line" style="font-size:12px">${esc(r.error)}</div>` : ""}</td>
          <td class="dim">${r.active ? `<span class="tag high"><i></i>Live now</span>` : esc(sourceLabel(r.source))}</td>
          <td class="dim mono">${esc(dateTime(r.started_at || r.modified))}</td>
          <td class="r mono">${esc(duration(len))}</td>
          <td class="r mono">${esc(r.packets !== null && r.packets !== undefined ? compact(r.packets) : "—")}</td>
          <td class="r" style="font:400 22px/1 var(--serif);letter-spacing:-.015em">${esc(num(r.alerts ?? 0))}</td>
          <td>${r.labels ? `<span class="tag ok">Labelled</span>` : `<span class="faint">—</span>`}</td>
        </tr>`;
      }).join("")}</tbody>
    </table></div>`;
  list.querySelectorAll("tr.link").forEach((tr) => tr.addEventListener("click", () => navigate(`#/run/${tr.dataset.id}`)));
}
