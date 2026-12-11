// Two hosts: everything that passed between A and B in one run, split by direction.
// While the run is still capturing, the page refreshes itself every few seconds.
import { api } from "../api.js";
import {
  esc, num, compact, bytes, clock, dateTime, duration, ruleName, sevTag, stateTag, endpoint, runTitle,
} from "../format.js";
import { areaChart, bars } from "../charts.js";
import { navigate } from "../app.js";

const AB = "var(--vermilion)";      // A -> B
const BA = "var(--tide)";           // B -> A
const REFRESH_MS = 3000;
const FAILED = ["REJECTED", "TIMEOUT", "RESET"];
const OUTCOME = {
  CLOSED: "finished normally", ESTABLISHED: "still open", CLOSING: "closing", REJECTED: "turned away",
  TIMEOUT: "never answered", RESET: "cut off", SYN_SENT: "waiting for an answer", MIDSTREAM: "already going",
  ACTIVE: "UDP / ICMP",
};
const METRICS = {
  packets: { label: "Packets / s", fmt: (v) => compact(v) },
  bytes: { label: "Bytes / s", fmt: (v) => bytes(v, 0) },
};

const pairHash = (runId, a, b) =>
  `#/run/${runId}/pair${a ? `/${encodeURIComponent(a)}` : ""}${b ? `/${encodeURIComponent(b)}` : ""}`;

export async function renderPair(el, [runId, a, b], ctx) {
  const [run, ov] = await Promise.all([api.get(`/runs/${runId}`), api.get(`/runs/${runId}/overview`, { top: 100 })]);
  if (!ctx.isCurrent()) return;
  const ready = Boolean(a && b);
  let metric = "packets";
  let chart = null;
  let timer = null;
  let data = null;
  let lastJson = "";

  el.innerHTML = `
    <div class="crumbs"><a href="#/runs">Archive</a><span>/</span><a href="#/run/${esc(runId)}">${esc(runTitle(run.name))}</a>
      <span>/</span><span>Two hosts</span></div>
    <div class="kicker" style="margin-top:30px" id="kicker">Between two hosts</div>
    <h1 class="headline mono pair-title">${ready
      ? `<span style="color:${AB}">${esc(a)}</span> <span class="faint">⇄</span> <span style="color:${BA}">${esc(b)}</span>`
      : "Pick two hosts"}</h1>
    <p class="lede" id="story" style="margin-top:18px">${ready ? "" : a
      ? `Now pick who ${esc(a)} was talking to. The list only shows hosts it actually exchanged traffic with.`
      : "Choose any two machines from this run to see everything that went between them, in both directions."}</p>

    <form class="glass card tight pair-picker" id="picker">
      <div class="field"><label for="pa">Host A</label><select class="select mono" id="pa"></select></div>
      <button type="button" class="pill small swap" id="swap" title="Swap A and B" aria-label="Swap A and B">⇄</button>
      <div class="field"><label for="pb">Host B</label><select class="select mono" id="pb"></select></div>
      <button class="pill hot" type="submit" id="go">Show <span class="arrow">→</span></button>
    </form>

    <div id="body"></div>
    <div style="margin-top:64px"><a class="pill" href="#/run/${esc(runId)}">← Back to ${esc(runTitle(run.name))}</a></div>`;

  // ---------------------------------------------------------------- picker
  const selA = el.querySelector("#pa");
  const selB = el.querySelector("#pb");
  selA.innerHTML = `<option value="">Choose a host</option>` + ov.top_talkers.map((t) =>
    `<option value="${esc(t.host)}">${esc(t.host)} · ${esc(bytes(t.bytes_sent + t.bytes_received))}</option>`).join("")
    + (a && !ov.top_talkers.some((t) => t.host === a) ? `<option value="${esc(a)}">${esc(a)}</option>` : "");
  selA.value = a || "";

  async function fillPeers(host, keep) {
    if (!host) { selB.innerHTML = `<option value="">Pick host A first</option>`; selB.disabled = true; return; }
    selB.disabled = true;
    selB.innerHTML = `<option value="">Loading…</option>`;
    const { peers } = await api.get(`/runs/${runId}/peers`, { host, limit: 200 });
    if (!ctx.isCurrent()) return;
    selB.innerHTML = peers.length
      ? `<option value="">Choose who it talked to</option>` + peers.map((p) =>
        `<option value="${esc(p.peer)}">${esc(p.peer)} · ${esc(num(p.flows))} conversation${p.flows === 1 ? "" : "s"} · ${esc(bytes(p.bytes))}</option>`).join("")
      : `<option value="">Nobody talked to this host</option>`;
    if (keep && !peers.some((p) => p.peer === keep)) selB.add(new Option(keep, keep));
    selB.value = keep || (peers.length === 1 ? peers[0].peer : "");
    selB.disabled = !peers.length && !keep;
  }
  selA.addEventListener("change", () => fillPeers(selA.value, ""));
  el.querySelector("#swap").addEventListener("click", () => {
    if (selA.value && selB.value) navigate(pairHash(runId, selB.value, selA.value));
  });
  el.querySelector("#picker").addEventListener("submit", (e) => {
    e.preventDefault();
    if (selA.value && selB.value) navigate(pairHash(runId, selA.value, selB.value));
    else (selA.value ? selB : selA).focus();
  });
  fillPeers(a, b);
  if (!ready) return () => {};

  // ---------------------------------------------------------------- the conversation
  const body = el.querySelector("#body");
  body.innerHTML = `
    <dl class="facts" id="facts"></dl>

    <section class="section">
      <header class="section-head"><div class="num">01</div><h2 class="section-title">Back and forth</h2>
        <p class="section-note">Traffic each way, second by second. Dots are alerts about these two, click one to open it.</p></header>
      <div class="glass card">
        <div class="toolbar" style="justify-content:space-between;align-items:center">
          <div class="seg" id="metric">${Object.entries(METRICS).map(([k, m]) =>
            `<button type="button" data-k="${k}" class="${k === metric ? "on" : ""}">${m.label}</button>`).join("")}</div>
          <div class="legend"><span><i style="background:${AB}"></i>${esc(a)} → ${esc(b)}</span>
            <span><i style="background:repeating-linear-gradient(90deg,${BA} 0 4px,transparent 4px 7px)"></i>${esc(b)} → ${esc(a)} (dashed)</span></div>
        </div>
        <div id="chart"></div>
        <p class="hint" id="chart-note" style="margin:14px 0 0" hidden></p>
      </div>
    </section>

    <section class="section">
      <header class="section-head"><div class="num">02</div><h2 class="section-title">How it went</h2>
        <p class="section-note">What they used to talk, which ports, and whether the connections got through.</p></header>
      <div class="grid g2" id="shape"></div>
    </section>

    <section class="section">
      <header class="section-head"><div class="num">03</div><h2 class="section-title">Alerts</h2>
        <p class="section-note">Alerts between these two, plus alerts one of them caused without a single target, like a scan across many machines.</p></header>
      <div class="glass card"><div class="feed" id="alerts"></div></div>
    </section>

    <section class="section">
      <header class="section-head"><div class="num">04</div><h2 class="section-title">Every conversation</h2>
        <p class="section-note">Each connection between them, oldest first. Click one to see its packets.</p></header>
      <div class="glass card" id="flows"></div>
    </section>`;

  body.querySelector("#metric").addEventListener("click", (e) => {
    const k = e.target.closest("[data-k]")?.dataset.k;
    if (!k || k === metric) return;
    metric = k;
    body.querySelectorAll("#metric [data-k]").forEach((x) => x.classList.toggle("on", x.dataset.k === k));
    paintChart();
  });

  function story(d, active) {
    if (!d.flows && active) return `Nothing saved for these two yet. During a capture, conversations are saved a few seconds after they finish, so this fills in as it goes.`;
    if (!d.flows) return `${a} and ${b} didn't talk to each other in this run.`;
    const n = d.flows;
    const conv = (k) => `${num(k)} conversation${k === 1 ? "" : "s"}`;
    const who = d.started_by_a && d.started_by_b
      ? `They talked both ways: ${a} started ${conv(d.started_by_a)} and ${b} started ${conv(d.started_by_b)}`
      : `${d.started_by_b ? b : a} started ${conv(n)} with ${d.started_by_b ? a : b}`;
    const failed = FAILED.reduce((t, s) => t + (d.states[s] || 0), 0);
    const how = !failed ? "All of them got through."
      : failed / n > 0.5 ? `${num(failed)} of them were turned away or never answered, which is what a scan or password guessing looks like.`
      : `${num(failed)} of them didn't get through.`;
    const alerts = d.alerts.length ? ` We raised ${num(d.alerts.length)} alert${d.alerts.length === 1 ? "" : "s"} about them.` : "";
    return `${who} over ${duration(d.duration)}. ${how} ${a} sent ${bytes(d.bytes_ab)} and ${b} sent ${bytes(d.bytes_ba)} back.${alerts}`;
  }

  function paintFacts(d) {
    const fact = (k, v, mono) => `<div class="fact"><dt>${k}</dt><dd${mono ? ' class="mono"' : ""}>${v}</dd></div>`;
    body.querySelector("#facts").innerHTML = d.flows ? [
      fact("First seen", esc(dateTime(d.first_ts))),
      fact("Lasted", esc(duration(d.duration))),
      fact("Conversations", esc(num(d.flows))),
      fact(`${esc(a)} → ${esc(b)}`, `${esc(compact(d.packets_ab))} pkt · ${esc(bytes(d.bytes_ab))}`),
      fact(`${esc(b)} → ${esc(a)}`, `${esc(compact(d.packets_ba))} pkt · ${esc(bytes(d.bytes_ba))}`),
    ].join("") : "";
  }

  function paintChart() {
    if (chart) { chart.destroy(); chart = null; }
    const box = body.querySelector("#chart");
    const note = body.querySelector("#chart-note");
    const d = data;
    note.hidden = d.packets_stored;
    note.textContent = "Packets weren't saved for this run, so there's no second-by-second view. The totals above still come from the flows.";
    // Fill quiet seconds with zeros so the lines drop to the floor between bursts.
    const rows = new Map(d.series.map((r) => [r.second, r]));
    const first = d.series.length ? d.series[0].second : 0;
    const last = d.series.length ? d.series[d.series.length - 1].second : -1;
    const secs = last - first <= 7200
      ? Array.from({ length: last - first + 1 }, (_, i) => first + i)
      : d.series.map((r) => r.second);
    const zero = { packets_ab: 0, packets_ba: 0, bytes_ab: 0, bytes_ba: 0 };
    const at = (s) => rows.get(s) || { second: s, ...zero };
    const m = METRICS[metric];
    chart = areaChart(box, {
      points: secs.map((s) => ({ x: s, y: at(s)[`${metric}_ab`], r: at(s) })),
      series2: { points: secs.map((s) => ({ x: s, y: at(s)[`${metric}_ba`] })), color: BA },
      color: AB, height: 280, label: `${m.label} between ${a} and ${b}`,
      yFormat: m.fmt, xFormat: (x) => clock(x),
      tip: (p) => `<div class="dim">${esc(clock(p.x))}</div>
        <div><span style="color:${AB}">→</span> ${esc(m.fmt(p.r[`${metric}_ab`]))} · <span style="color:${BA}">←</span> ${esc(m.fmt(p.r[`${metric}_ba`]))}</div>`,
      markers: d.alerts.map((x) => ({
        x: x.first_ts, id: x.id, title: `#${x.id} ${ruleName(x.rule)}: ${x.summary}`,
        color: x.severity === "high" ? "var(--vermilion)" : x.severity === "medium" ? "var(--sodium)" : "var(--moss)",
      })),
      onMarker: (mk) => navigate(`#/run/${runId}/alert/${mk.id}`),
    });
  }

  function paintShape(d) {
    const box = body.querySelector("#shape");
    if (!d.flows) { box.innerHTML = ""; return; }
    const protos = d.protocols.slice(0, 8).map((p) => ({
      label: p.app_proto || "unknown", value: p.bytes || 0, display: `${bytes(p.bytes)} · ${num(p.flows)}` }));
    const outcomes = Object.entries(d.states).map(([k, v]) => ({
      label: OUTCOME[k] || k, value: v, display: num(v), color: FAILED.includes(k) ? "var(--vermilion)" : undefined }));
    box.innerHTML = `
      <div class="glass card"><div class="card-label"><span>Protocols</span><span>bytes · conversations</span></div>
        <div style="margin-top:24px">${bars(protos)}</div></div>
      <div class="glass card"><div class="card-label"><span>Did they get through?</span><span>conversations</span></div>
        <div style="margin-top:24px">${bars(outcomes)}</div></div>
      <div class="glass card" style="grid-column:1/-1"><div class="card-label"><span>Ports</span>
        <span>${d.ports.length >= 30 ? "busiest 30" : `${num(d.ports.length)} in use`}</span></div>
        <div class="wrap-table" style="margin-top:16px"><table class="ledger">
          <thead><tr><th>Port</th><th>On</th><th class="r">Conversations</th><th class="r">Didn't get through</th><th class="r">Bytes</th></tr></thead>
          <tbody>${d.ports.map((p) => `<tr>
            <td class="mono">${esc(p.port)} <span class="faint">${esc(p.proto)}</span></td>
            <td class="mono" style="color:${p.host === a ? AB : BA}">${esc(p.host)}</td>
            <td class="r mono">${esc(num(p.flows))}</td>
            <td class="r mono ${p.failed ? "warn" : ""}">${esc(num(p.failed))}</td>
            <td class="r mono">${esc(bytes(p.bytes))}</td></tr>`).join("")}</tbody></table></div></div>`;
  }

  function paintAlerts(d) {
    const box = body.querySelector("#alerts");
    if (!d.alerts.length) {
      box.innerHTML = `<div class="empty">No alerts about these two.<small>Nothing they did crossed a limit.</small></div>`;
      return;
    }
    box.innerHTML = d.alerts.map((x) => `
      <div class="alert-row" data-id="${x.id}" role="link" tabindex="0">
        <div class="when">${esc(clock(x.first_ts))}<br><span class="faint">#${x.id}</span></div>
        <div><div class="what">${esc(x.summary)}</div>
          <div class="meta">${sevTag(x.severity)}<span>${esc(ruleName(x.rule))}</span><span class="faint">·</span>
            <span class="mono">${esc(x.src || "?")} → ${esc(x.dst || "many")}</span>
            ${x.direct ? "" : `<span class="tag info">one of them, no single target</span>`}</div></div>
        <div class="go">→</div></div>`).join("");
    box.querySelectorAll(".alert-row").forEach((row) => {
      const go = () => navigate(`#/run/${runId}/alert/${row.dataset.id}`);
      row.addEventListener("click", go);
      row.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    });
  }

  function paintFlows(d) {
    const box = body.querySelector("#flows");
    if (!d.flows) {
      box.innerHTML = `<div class="empty">No conversations.<small>Try another pair from the picker above.</small></div>`;
      return;
    }
    box.innerHTML = `<div class="card-label"><span>${d.conversations.length < d.flows
      ? `First ${esc(num(d.conversations.length))} of ${esc(num(d.flows))}` : `${esc(num(d.flows))} conversation${d.flows === 1 ? "" : "s"}`}</span>
      <span>oldest first</span></div>
      <div class="wrap-table" style="margin-top:16px"><table class="ledger">
      <thead><tr><th>No.</th><th>Who started it</th><th>Protocol</th><th>State</th>
        <th class="r">Packets</th><th class="r">Bytes</th><th class="r">Length</th><th>Started</th></tr></thead>
      <tbody>${d.conversations.map((f) => `<tr class="link" data-id="${f.id}">
        <td class="mono faint">${f.id}</td>
        <td class="mono"><span style="color:${f.client_ip === a ? AB : BA}">${endpoint(f.client_ip, f.client_port)}</span>
          <span class="faint">→</span> ${endpoint(f.server_ip, f.server_port)}</td>
        <td>${esc(f.app_proto || f.proto)} <span class="faint mono">${esc(f.proto)}</span></td>
        <td>${stateTag(f.state)}</td>
        <td class="r mono">${esc(num(f.pkts_c2s + f.pkts_s2c))}</td>
        <td class="r mono">${esc(bytes(f.bytes_c2s + f.bytes_s2c))}</td>
        <td class="r mono">${esc(duration(f.last_ts - f.first_ts))}</td>
        <td class="mono dim">${esc(clock(f.first_ts, true))}</td></tr>`).join("")}</tbody></table></div>`;
    box.querySelectorAll("tr.link").forEach((tr) =>
      tr.addEventListener("click", () => navigate(`#/run/${runId}/flow/${tr.dataset.id}`)));
  }

  async function load() {
    const [d, info] = await Promise.all([api.get(`/runs/${runId}/pair`, { a, b }), api.get(`/runs/${runId}`)]);
    if (!ctx.isCurrent()) return;
    el.querySelector("#kicker").textContent = info.active ? "Between two hosts · updating live" : "Between two hosts";
    // Live refresh: only repaint when something changed, and without replaying the entrance animations.
    const json = JSON.stringify(d);
    if (json !== lastJson) {
      if (lastJson) body.classList.add("no-anim");
      lastJson = json;
      data = d;
      el.querySelector("#story").textContent = story(data, info.active);
      paintFacts(data);
      paintChart();
      paintShape(data);
      paintAlerts(data);
      paintFlows(data);
    }
    clearTimeout(timer);
    if (info.active) timer = setTimeout(() => load().catch(() => {}), REFRESH_MS);
  }
  await load();
  return () => { clearTimeout(timer); if (chart) chart.destroy(); };
}
