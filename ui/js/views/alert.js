import { api } from "../api.js";
import { esc, num, bytes, clock, dateTime, duration, ruleName, sevTag, runTitle } from "../format.js";
import { navigate } from "../app.js";

const FAMILY = { rule: "Rule", stat: "Statistical (our extra)" };

// What the measured value means for each rule, so the meter can be labelled in words.
function valueLabel(a) {
  const d = a.details || {};
  switch (a.rule) {
    case "connection_burst":
      return d.metric === "distinct_ports" ? "distinct ports tried" : "connection attempts";
    case "failed_connections": return "failed attempts";
    case "high_volume": return d.metric === "packets_per_sec" ? "packets / s, average" : "bytes / s, average";
    case "statistical_anomaly": return "standard deviations above normal";
    default: return "measured value";
  }
}

function detailRows(a) {
  const d = a.details || {};
  const rows = [];
  if (d.outcomes) rows.push(["Outcomes", Object.entries(d.outcomes).map(([k, v]) => `${num(v)} ${k}`).join(" · ")]);
  if (d.reasons) rows.push(["Failure reasons", Object.entries(d.reasons).map(([k, v]) => `${num(v)} ${k}`).join(" · ")]);
  if (d.targets) rows.push(["Targets", Object.entries(d.targets).map(([k, v]) => `${k} (${num(v)})`).join(", ")]);
  if (d.ports && typeof d.ports === "object") {
    const ports = Object.entries(d.ports).sort((x, y) => y[1] - x[1]);
    rows.push(["Ports", ports.slice(0, 12).map(([p, c]) => `${p} (${num(c)})`).join(", ") + (ports.length > 12 ? ` … ${ports.length - 12} more` : "")]);
  }
  if (d.attempts_per_sec !== undefined) rows.push(["Attempt rate", `${num(d.attempts_per_sec, 1)} per second`]);
  if (d.failures_per_sec !== undefined) rows.push(["Failure rate", `${num(d.failures_per_sec, 1)} per second`]);
  if (d.direction) rows.push(["Direction", d.direction === "out" ? `sent by ${d.host}` : `received by ${d.host}`]);
  if (d.peak_bytes_per_sec !== undefined) rows.push(["Peak", `${bytes(d.peak_bytes_per_sec)}/s · ${num(d.peak_packets_per_sec)} pkt/s`]);
  if (d.seconds !== undefined) rows.push(["Sustained", `${num(d.seconds)} s in a row`]);
  if (d.peers !== undefined) rows.push(["Peers", num(d.peers)]);
  if (d.duration !== undefined) rows.push(["Lasted", duration(d.duration)]);
  if (d.baseline) rows.push(["Baseline", d.baseline === "global" ? "the whole network (this host is new)" : "what this host usually does"]);
  return rows;
}

export async function renderAlert(el, [runId, alertId]) {
  const [a, run] = await Promise.all([api.get(`/runs/${runId}/alerts/${alertId}`), api.get(`/runs/${runId}`)]);
  const ratio = a.threshold > 0 ? a.value / a.threshold : 1;
  const scaleMax = Math.max(ratio * 1.08, 1.6);
  const fillPct = Math.min((ratio / scaleMax) * 100, 100);
  const limitPct = (1 / scaleMax) * 100;
  const anomalies = a.details?.anomalies || [];
  const extra = detailRows(a);

  el.innerHTML = `
    <div class="crumbs"><a href="#/runs">Archive</a><span>/</span><a href="#/run/${esc(runId)}">${esc(runTitle(run.name))}</a>
      <span>/</span><span>Alert ${esc(a.id)}</span></div>
    <div style="display:flex;gap:10px;align-items:center;margin-top:30px;flex-wrap:wrap">
      ${sevTag(a.severity)}<span class="tag">${esc(ruleName(a.rule))}</span><span class="tag info">${esc(FAMILY[a.family] || a.family)}</span></div>
    <h1 class="headline">${esc(a.summary)}</h1>
    <dl class="facts">
      <div class="fact"><dt>Source</dt><dd class="mono">${esc(a.src || "—")}</dd></div>
      <div class="fact"><dt>Target</dt><dd class="mono">${esc(a.dst || "many hosts")}</dd></div>
      <div class="fact"><dt>First seen</dt><dd>${esc(dateTime(a.first_ts))}</dd></div>
      <div class="fact"><dt>Last seen</dt><dd>${esc(clock(a.last_ts))} <span class="dim">(+${esc(duration(a.last_ts - a.first_ts))})</span></dd></div>
      <div class="fact"><dt>Detections merged</dt><dd>${esc(num(a.hits))}</dd></div>
      <div class="fact"><dt>Window</dt><dd>${esc(duration(a.window_sec))}</dd></div>
    </dl>

    <section class="section">
      <header class="section-head"><div class="num">01</div><h2 class="section-title">Why it fired</h2>
        <p class="section-note">Which rule it broke, what we measured, and how far over the limit it went.</p></header>
      <div>
        <div class="glass card">
          <div class="card-label"><span>Measured</span><span>limit ${esc(num(a.threshold, 2))}</span></div>
          <div class="figure">${esc(num(a.value, a.value < 100 ? 1 : 0))}<small>${esc(valueLabel(a))}</small></div>
          <div class="figure-sub">${ratio >= 1 ? `${esc(num(ratio, ratio < 10 ? 1 : 0))}× the limit` : "below the limit (kept for context)"}</div>
          <div class="meter"><div class="meter-track">
            <div class="meter-fill" style="width:${fillPct.toFixed(1)}%"></div>
            <div class="meter-limit" style="left:${limitPct.toFixed(1)}%" data-label="limit"></div></div>
            <div class="meter-scale"><span>0</span><span>${esc(num(a.threshold * scaleMax, 0))}</span></div></div>
        </div>
        <ol class="reasons" style="margin-top:22px">${(a.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ol>
        ${extra.length ? `<dl class="facts" style="margin-top:26px">${extra.map(([k, v]) =>
          `<div class="fact"><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join("")}</dl>` : ""}
        ${(a.details?.top_flows || []).length ? `<div class="glass card" style="margin-top:22px">
          <div class="card-label"><span>Largest flows</span><span>bytes in window</span></div>
          <div style="margin-top:10px">${a.details.top_flows.map((f) => `<a class="stat-line" href="#/run/${esc(runId)}/flow/${esc(f.flow_id)}">
            <span class="mono" style="color:var(--bone)">${esc(f.flow)}</span><b style="font-size:20px">${esc(bytes(f.bytes))}</b></a>`).join("")}</div></div>` : ""}
        ${anomalies.length ? `<div class="glass card" style="margin-top:22px">
          <div class="card-label"><span>Anomalous features</span><span>z-score</span></div>
          <div class="wrap-table" style="margin-top:14px"><table class="ledger">
            <thead><tr><th>Feature</th><th class="r">Value</th><th class="r">Normal</th><th class="r">Std. dev.</th><th class="r">z</th></tr></thead>
            <tbody>${anomalies.map((x) => `<tr><td>${esc(x.feature.replace(/_/g, " "))}</td>
              <td class="r mono">${esc(num(x.value, 1))}</td><td class="r mono">${esc(num(x.mean, 2))}</td>
              <td class="r mono">${esc(num(x.std, 2))}</td>
              <td class="r" style="font:400 22px/1 var(--serif);letter-spacing:-.015em;color:var(--vermilion)">${esc(num(x.z, 1))}</td></tr>`).join("")}</tbody></table></div></div>` : ""}
      </div>
    </section>

    <section class="section">
      <header class="section-head"><div class="num">02</div><h2 class="section-title">The proof</h2>
        <p class="section-note">The actual packets, up to 100 of them. Download them if you want to open them in Wireshark.</p>
        <p style="margin-top:22px"><a class="pill solid" href="${api.pcapUrl(runId, a.id)}" download>Download .pcap <span class="arrow">↓</span></a></p></header>
      <div class="glass card">
        <div class="card-label"><span>${esc(num(a.evidence.length))} packets</span><span>time · length · summary</span></div>
        ${a.evidence.length ? `<div class="wrap-table" style="margin-top:14px"><table class="ledger">
          <thead><tr><th>No.</th><th>Time</th><th class="r">Bytes</th><th>Packet</th></tr></thead>
          <tbody>${a.evidence.map((p) => `<tr><td class="mono faint">${esc(p.packet_id)}</td>
            <td class="mono dim">${esc(clock(p.ts, true))}</td><td class="r mono">${esc(p.length)}</td>
            <td class="mono">${colorPacket(p.info)}</td></tr>`).join("")}</tbody></table></div>`
          : `<div class="empty">No packets saved for this one.<small>Statistical alerts look at stretches of time, not single packets.</small></div>`}
      </div>
    </section>

    <div style="display:flex;justify-content:space-between;gap:12px;margin-top:64px;flex-wrap:wrap">
      <a class="pill" href="#/run/${esc(runId)}">← Back to ${esc(runTitle(run.name))}</a>
      <span style="display:flex;gap:10px;flex-wrap:wrap">
      ${a.src && a.dst ? `<a class="pill" href="#/run/${esc(runId)}/pair/${encodeURIComponent(a.src)}/${encodeURIComponent(a.dst)}">Everything between ${esc(a.src)} and ${esc(a.dst)} <span class="arrow">→</span></a>`
        : a.src ? `<a class="pill" href="#/run/${esc(runId)}/pair/${encodeURIComponent(a.src)}">Pick who ${esc(a.src)} talked to <span class="arrow">→</span></a>` : ""}
      ${a.src ? `<button class="pill" id="host-flows">Flows of ${esc(a.src)} <span class="arrow">→</span></button>` : ""}
      </span>
    </div>`;

  el.querySelector("#host-flows")?.addEventListener("click", () => {
    sessionStorage.setItem("flow-host", a.src);
    navigate(`#/run/${runId}`);
  });
}

// Highlight TCP flags inside packet summaries: [S] [RA] etc.
export function colorPacket(info) {
  return esc(info).replace(/\[([A-Z]+)\]/g, (m, f) => {
    const tone = f.includes("R") ? "var(--vermilion)" : f === "S" ? "var(--sodium)" : f.includes("F") ? "var(--tide)" : "var(--moss)";
    return `<span style="color:${tone}">[${f}]</span>`;
  });
}
