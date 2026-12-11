import { api, ApiError } from "../api.js";
import {
  esc, num, compact, bytes, clock, dateTime, duration, pct, ruleName, sevTag, stateTag, endpoint, underline, runTitle,
} from "../format.js";
import { areaChart, bars } from "../charts.js";
import { navigate } from "../app.js";
import { sourceLabel } from "./runs.js";
import { SETTINGS, lookup, serverConfig } from "../settings.js";

const SEV_COLOR = { high: "var(--vermilion)", medium: "var(--sodium)", low: "var(--moss)" };
const METRICS = {
  packets: { label: "Packets / s", color: "var(--bone)", fmt: (v) => compact(v) },
  bytes: { label: "Bytes / s", color: "var(--tide)", fmt: (v) => bytes(v, 0) },
  new_flows: { label: "New flows / s", color: "var(--sodium)", fmt: (v) => compact(v) },
};
const PROTO_COLORS = ["var(--bone-2)", "var(--tide)", "var(--sodium)", "var(--moss)", "var(--clay)", "var(--vermilion)"];
const SECTIONS = [["pulse", "Pulse"], ["alerts", "Alerts"], ["shape", "Composition"], ["flows", "Flows"], ["verdict", "Verdict"]];

export async function renderRun(el, [runId], ctx) {
  const run = await api.get(`/runs/${runId}`);
  const defaults = await serverConfig(api).catch(() => null);
  // thresholds this run was recorded with that differ from today's defaults
  const runCfg = run.meta?.config && typeof run.meta.config === "object" ? run.meta.config : null;
  const custom = runCfg && defaults ? Object.values(SETTINGS).filter((s) => {
    const v = lookup(runCfg, s.path);
    return v !== undefined && v !== lookup(defaults, s.path);
  }).map((s) => `${s.detector.name} · ${s.label}: ${lookup(runCfg, s.path)}${s.unit && s.kind !== "bool" ? ` ${s.unit}` : ""} (default ${lookup(defaults, s.path)})`) : [];
  const state = {
    metric: "packets", family: "", labels: "", evaluation: null,
    flows: { host: "", app: "", state: "", order: "last_ts", offset: 0, limit: 50 },
  };
  const charts = [];
  const timers = [];
  const len = run.first_ts && run.last_ts ? run.last_ts - run.first_ts : null;

  el.innerHTML = `
    <nav class="index-dots" aria-label="Sections">${SECTIONS.map(([id, label]) =>
      `<a href="#" data-to="${id}" data-label="${label}" aria-label="${label}"></a>`).join("")}</nav>
    <div class="crumbs"><a href="#/runs">Archive</a><span>/</span><span>${esc(runTitle(run.name))}</span></div>
    <section class="hero" style="padding-top:34px">
      <div class="kicker">${esc(sourceLabel(run.source))}${run.active ? ` · <span style="color:var(--vermilion)">capturing now</span>` : ""}</div>
      <h1 class="display" style="font-size:clamp(46px,7vw,104px)">${esc(runTitle(run.name))}</h1>
      <dl class="facts" id="facts"></dl>
    </section>

    <section class="section" id="pulse">
      <header class="section-head"><div class="num">01</div><h2 class="section-title">Pulse</h2>
        <p class="section-note">Traffic over time. The shaded bits are the real attacks, the dots are our alerts. Click a dot to open it.</p></header>
      <div class="glass card">
        <div class="toolbar" style="justify-content:space-between;align-items:center">
          <div class="seg" id="metric">${Object.entries(METRICS).map(([k, m]) =>
            `<button data-k="${k}" class="${k === state.metric ? "on" : ""}">${m.label}</button>`).join("")}</div>
          <div class="legend"><span><i style="background:var(--vermilion)"></i>High</span>
            <span><i style="background:var(--sodium)"></i>Medium</span>
            <span><i style="background:rgba(255,91,58,.45);height:8px"></i>Labelled attack</span></div>
        </div>
        <div id="chart"></div>
      </div>
    </section>

    <section class="section" id="alerts">
      <header class="section-head"><div class="num">02</div><h2 class="section-title">Alerts</h2>
        <p class="section-note">Everything that got flagged, in order. The rules came first; the statistical detector is the extra we added.</p></header>
      <div class="glass card">
        <div class="toolbar"><div class="seg" id="family">
          <button data-f="" class="on">All</button><button data-f="rule">Rules</button><button data-f="stat">Statistical</button></div></div>
        <div id="alert-list"></div>
      </div>
    </section>

    <section class="section" id="shape">
      <header class="section-head"><div class="num">03</div><h2 class="section-title">What's in it</h2>
        <p class="section-note">Which protocols took up the most data, who talked the most, and how the connections ended.</p></header>
      <div class="grid g2" id="composition"></div>
    </section>

    <section class="section" id="flows">
      <header class="section-head"><div class="num">04</div><h2 class="section-title">Flows</h2>
        <p class="section-note">Every conversation, with both sides on one line. Click one to see its packets.</p></header>
      <div class="glass card">
        <form class="toolbar" id="flow-filter">
          <div class="field"><label for="f-host">Host</label><input class="input" id="f-host" placeholder="e.g. 10.10.0.66"></div>
          <div class="field"><label for="f-app">Protocol</label><select class="select" id="f-app"><option value="">Any</option></select></div>
          <div class="field"><label for="f-state">State</label><select class="select" id="f-state"><option value="">Any</option></select></div>
          <div class="field"><label for="f-order">Order</label><select class="select" id="f-order">
            <option value="last_ts">Most recent</option><option value="first_ts">Oldest first</option>
            <option value="bytes">Most bytes</option><option value="packets">Most packets</option></select></div>
          <button class="pill small solid" type="submit">Filter</button>
        </form>
        <div id="flow-table"></div>
      </div>
    </section>

    <section class="section" id="verdict">
      <header class="section-head"><div class="num">05</div><h2 class="section-title">How we did</h2>
        <p class="section-note">We compare the alerts with the attacks we know happened: how many we caught, how many we got wrong, and how fast.</p></header>
      <div id="evaluation"></div>
    </section>`;

  // ------------------------------------------------------------ data
  async function loadMain() {
    const [overview, series, alerts] = await Promise.all([
      api.get(`/runs/${runId}/overview`, { top: 8 }),
      api.get(`/runs/${runId}/timeseries`, { limit: 7200 }),
      api.get(`/runs/${runId}/alerts`, { family: state.family, limit: 2000 }),
    ]);
    if (!ctx.isCurrent()) return;
    paintFacts(overview);
    state.series = series.series;
    state.alerts = alerts.alerts;
    paintChart();
    paintAlerts();
    paintComposition(overview);
    fillFilterOptions(overview);
  }

  function paintFacts(ov) {
    const facts = [
      ["Captured", dateTime(run.started_at || ov.start)],
      ["Length", duration(ov.duration || len)],
      ["Packets", num(ov.packets)],
      ["Volume", bytes(ov.bytes)],
      ["Flows", num(ov.flows)],
      ["Alerts", num(Object.values(ov.alerts_by_rule).reduce((a, b) => a + b, 0))],
    ];
    el.querySelector("#facts").innerHTML = facts.map(([k, v]) =>
      `<div class="fact"><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join("")
      + (runCfg ? `<div class="fact"><dt>Thresholds</dt><dd>${custom.length
        ? `<span class="custom-flag" tabindex="0" title="${esc(custom.join(" · "))}">${custom.length} custom</span>`
        : "Default"}</dd></div>` : "");
  }

  function paintChart() {
    charts.forEach((c) => c.destroy());
    charts.length = 0;
    const m = METRICS[state.metric];
    const pts = (state.series || []).map((s) => ({ x: s.second, y: s[state.metric], s }));
    const bands = (state.evaluation?.labels || []).map((lb) => ({ x0: lb.start, x1: Math.max(lb.end, lb.start + 1), label: lb.type.replace(/_/g, " ") }));
    const markers = (state.alerts || []).map((a) => ({
      x: a.first_ts, color: SEV_COLOR[a.severity] || "var(--bone-2)", title: `#${a.id} ${ruleName(a.rule)}: ${a.summary}`, id: a.id,
    }));
    charts.push(areaChart(el.querySelector("#chart"), {
      points: pts, color: m.color, height: 300, label: m.label, bands, markers,
      yFormat: m.fmt, xFormat: (x) => clock(x),
      tip: (p) => `<div class="dim">${esc(clock(p.x))}</div>
        <div>${esc(num(p.s.packets))} pkt · ${esc(bytes(p.s.bytes))} · ${esc(num(p.s.new_flows))} new flows</div>
        <div class="faint">TCP ${esc(num(p.s.tcp_packets))} · UDP ${esc(num(p.s.udp_packets))} · ICMP ${esc(num(p.s.icmp_packets))}</div>`,
      onMarker: (mk) => navigate(`#/run/${runId}/alert/${mk.id}`),
    }));
  }

  function paintAlerts() {
    const box = el.querySelector("#alert-list");
    const list = state.alerts || [];
    if (!list.length) {
      box.innerHTML = `<div class="empty">All quiet.<small>No ${state.family === "stat" ? "statistical " : state.family === "rule" ? "rule " : ""}alerts in this run.</small></div>`;
      return;
    }
    box.innerHTML = list.map((a) => `
      <div class="alert-row" data-id="${a.id}" role="link" tabindex="0">
        <div class="when">${esc(clock(a.first_ts))}<br><span class="faint">#${a.id}</span></div>
        <div><div class="what">${esc(a.summary)}</div>
          <div class="meta">${sevTag(a.severity)}<span>${esc(ruleName(a.rule))}</span><span class="faint">·</span>
            <span class="mono">${esc(a.src || "?")} → ${esc(a.dst || "many")}</span><span class="faint">·</span>
            <span>${esc(num(a.hits))} detection${a.hits === 1 ? "" : "s"}</span></div></div>
        <div class="go">→</div>
      </div>`).join("");
    box.querySelectorAll(".alert-row").forEach((row) => {
      const go = () => navigate(`#/run/${runId}/alert/${row.dataset.id}`);
      row.addEventListener("click", go);
      row.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    });
  }

  function paintComposition(ov) {
    const protos = ov.protocols.map((p, i) => ({
      label: p.app_proto || "unknown", value: p.bytes || 0, display: `${bytes(p.bytes)} · ${num(p.flows)}`,
      color: PROTO_COLORS[i % PROTO_COLORS.length],
    }));
    const states = Object.entries(ov.flow_states).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({
      label: k, value: v, display: num(v),
      color: { REJECTED: "var(--vermilion)", TIMEOUT: "var(--vermilion)", RESET: "var(--sodium)", SYN_SENT: "var(--sodium)" }[k] || "var(--moss)",
    }));
    el.querySelector("#composition").innerHTML = `
      <div class="glass card"><div class="card-label"><span>Protocols</span><span>bytes · flows</span></div>
        <div style="margin-top:24px">${bars(protos)}</div></div>
      <div class="glass card"><div class="card-label"><span>Flow outcomes</span><span>flows</span></div>
        <div style="margin-top:24px">${bars(states)}</div></div>
      <div class="glass card" style="grid-column:1/-1"><div class="card-label"><span>Top talkers</span><span>by total bytes</span></div>
        <div class="wrap-table" style="margin-top:16px"><table class="ledger">
          <thead><tr><th>Host</th><th class="r">Sent</th><th class="r">Received</th><th style="width:36%">Share</th><th></th></tr></thead>
          <tbody>${(() => {
            const max = Math.max(...ov.top_talkers.map((t) => t.bytes_sent + t.bytes_received), 1);
            return ov.top_talkers.map((t) => `<tr class="link" data-host="${esc(t.host)}">
              <td class="mono">${esc(t.host)}</td><td class="r mono">${esc(bytes(t.bytes_sent))}</td>
              <td class="r mono">${esc(bytes(t.bytes_received))}</td>
              <td><div class="bar-row" style="grid-template-columns:1fr"><span class="track">
                <span class="fill" style="width:${(((t.bytes_sent + t.bytes_received) / max) * 100).toFixed(1)}%"></span></span></div></td>
              <td class="r"><a class="pill small pair-link" href="#/run/${esc(runId)}/pair/${encodeURIComponent(t.host)}">Who it talked to →</a></td></tr>`).join("");
          })()}</tbody></table></div>
        <p class="hint" style="margin:14px 0 0">Click a host to only show its flows below, or “Who it talked to” to look at one pair of hosts.
          <a href="#/run/${esc(runId)}/pair">Pick any two hosts →</a></p></div>`;
    el.querySelectorAll("#composition tr.link").forEach((tr) => tr.addEventListener("click", (e) => {
      if (e.target.closest(".pair-link")) return;
      el.querySelector("#f-host").value = tr.dataset.host;
      state.flows.host = tr.dataset.host;
      state.flows.offset = 0;
      loadFlows();
      el.querySelector("#flows").scrollIntoView({ behavior: "smooth" });
    }));
  }

  function fillFilterOptions(ov) {
    const app = el.querySelector("#f-app");
    const st = el.querySelector("#f-state");
    if (app.options.length === 1) {
      ov.protocols.forEach((p) => app.add(new Option(p.app_proto, p.app_proto)));
      Object.keys(ov.flow_states).sort().forEach((s) => st.add(new Option(s, s)));
    }
  }

  async function loadFlows() {
    const box = el.querySelector("#flow-table");
    const f = state.flows;
    const data = await api.get(`/runs/${runId}/flows`, f);
    if (!ctx.isCurrent()) return;
    if (!data.flows.length) {
      box.innerHTML = `<div class="empty">Nothing matches.<small>Try clearing a filter.</small></div>`;
      return;
    }
    box.innerHTML = `<div class="wrap-table"><table class="ledger">
      <thead><tr><th>No.</th><th>Client → Server</th><th>Protocol</th><th>State</th>
        <th class="r">Packets</th><th class="r">Bytes</th><th class="r">Length</th><th>Started</th></tr></thead>
      <tbody>${data.flows.map((fl) => `<tr class="link" data-id="${fl.id}">
        <td class="mono faint">${fl.id}</td>
        <td class="mono">${endpoint(fl.client_ip, fl.client_port)} <span class="faint">→</span> ${endpoint(fl.server_ip, fl.server_port)}</td>
        <td><span style="font-weight:400">${esc(fl.app_proto)}</span> <span class="faint mono">${esc(fl.proto)}</span></td>
        <td>${stateTag(fl.state)}</td>
        <td class="r mono">${esc(num(fl.pkts_c2s + fl.pkts_s2c))}</td>
        <td class="r mono">${esc(bytes(fl.bytes_c2s + fl.bytes_s2c))}</td>
        <td class="r mono">${esc(duration(fl.last_ts - fl.first_ts))}</td>
        <td class="mono dim">${esc(clock(fl.first_ts, true))}</td></tr>`).join("")}</tbody></table></div>
      <div class="pager"><span>${esc(num(f.offset + 1))}–${esc(num(f.offset + data.flows.length))} of ${esc(num(data.total))}</span>
        <span style="display:flex;gap:8px">
          <button class="pill small" id="prev" ${f.offset === 0 ? "disabled" : ""}>← Newer</button>
          <button class="pill small" id="next" ${f.offset + data.flows.length >= data.total ? "disabled" : ""}>Older →</button></span></div>`;
    box.querySelectorAll("tr.link").forEach((tr) => tr.addEventListener("click", () => navigate(`#/run/${runId}/flow/${tr.dataset.id}`)));
    box.querySelector("#prev").addEventListener("click", () => { f.offset = Math.max(0, f.offset - f.limit); loadFlows(); });
    box.querySelector("#next").addEventListener("click", () => { f.offset += f.limit; loadFlows(); });
  }

  async function loadEvaluation() {
    const box = el.querySelector("#evaluation");
    try {
      state.evaluation = await api.get(`/runs/${runId}/evaluation`, { labels: state.labels });
    } catch (err) {
      if (!(err instanceof ApiError) || ![404, 400, 409].includes(err.status)) throw err;
      state.evaluation = null;
      box.innerHTML = `<div class="glass card">
        <div class="empty" style="padding-top:8px">We don't know which attacks really happened here.
          <small>To score this run we need the labels file the lab wrote. Tell us where it is:</small></div>
        <form class="toolbar" id="label-form" style="margin:0">
          <div class="field" style="flex:4"><label for="labels">Labels file</label>
            <input class="input" id="labels" placeholder="data/experiments/&lt;name&gt;/labels.jsonl" value="${esc(state.labels)}"></div>
          <button class="pill small solid" type="submit">Score it</button></form>
        ${state.labels ? `<p class="error-line">${esc(err.message)}</p>` : ""}</div>`;
      box.querySelector("#label-form").addEventListener("submit", (e) => {
        e.preventDefault();
        state.labels = box.querySelector("#labels").value.trim();
        loadEvaluation().then(paintChart);
      });
      return;
    }
    if (!ctx.isCurrent()) return;
    const ev = state.evaluation;
    const fam = Object.fromEntries(ev.results.map((r) => [r.family, r]));
    const col = (r, title, sub) => !r ? "" : `<div>
      <div class="card-label"><span>${sub}</span></div>
      <h4 style="margin-top:14px">${title}</h4>
      <div class="figure" style="font-size:clamp(56px,6vw,88px)">${esc(pct(r.detection_rate))}<small>caught</small></div>
      <div style="margin-top:20px">
        <div class="stat-line"><span>Events caught</span><b>${esc(r.detected)}<span class="faint" style="font-size:.6em"> / ${esc(r.events)}</span></b></div>
        <div class="stat-line"><span>False alarms</span><b style="color:${r.false_alarms ? "var(--vermilion)" : "var(--moss)"}">${esc(r.false_alarms)}</b></div>
        <div class="stat-line"><span>Normal traffic flagged</span><b>${esc(pct(r.window_fpr, 1))}</b></div>
        <div class="stat-line"><span>Precision</span><b>${esc(pct(r.precision))}</b></div>
        <div class="stat-line"><span>Average time to alert</span><b>${esc(r.delay?.mean !== null && r.delay?.mean !== undefined ? `${r.delay.mean.toFixed(2)} s` : "—")}</b></div>
      </div></div>`;
    const events = (fam.rule || ev.results[0]).event_results;
    const statEvents = Object.fromEntries((fam.stat?.event_results || []).map((e) => [e.id, e]));
    box.innerHTML = `
      <div class="glass versus">${col(fam.rule, "Rules", "The basics")}${col(fam.stat, "Statistical", "Our extra")}</div>
      <div class="glass card" style="margin-top:16px">
        <div class="card-label"><span>The real attacks</span><span>${esc(ev.labels_path)}</span></div>
        <div class="wrap-table" style="margin-top:16px"><table class="ledger">
          <thead><tr><th>Event</th><th>Attacker → target</th><th>Window</th><th>Rules</th><th>Statistical</th></tr></thead>
          <tbody>${events.map((e) => {
            const lb = ev.labels.find((l) => l.id === e.id) || {};
            const s = statEvents[e.id];
            const cell = (x) => !x ? `<span class="faint">—</span>` : x.detected
              ? `<span class="tag ok">caught${x.delay !== null ? ` · ${x.delay.toFixed(2)} s` : ""}</span>`
              : `<span class="tag high">missed</span>`;
            return `<tr><td><div style="font:400 18px/1.2 var(--serif);letter-spacing:-.015em">${esc(e.type.replace(/_/g, " "))}</div><div class="mono faint">${esc(e.id)}</div></td>
              <td class="mono">${esc(lb.attacker)} → ${esc(lb.target || "any")}</td>
              <td class="mono dim">${esc(clock(lb.start))} – ${esc(clock(lb.end))}</td>
              <td>${cell(e)}</td><td>${cell(s)}</td></tr>`;
          }).join("")}</tbody></table></div></div>`;
  }

  // ------------------------------------------------------------ interactions
  el.querySelector("#metric").addEventListener("click", (e) => {
    const k = e.target.closest("button")?.dataset.k;
    if (!k) return;
    state.metric = k;
    el.querySelectorAll("#metric button").forEach((b) => b.classList.toggle("on", b.dataset.k === k));
    paintChart();
  });
  el.querySelector("#family").addEventListener("click", async (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    state.family = b.dataset.f;
    el.querySelectorAll("#family button").forEach((x) => x.classList.toggle("on", x === b));
    state.alerts = (await api.get(`/runs/${runId}/alerts`, { family: state.family, limit: 2000 })).alerts;
    paintAlerts();
    paintChart();
  });
  el.querySelector("#flow-filter").addEventListener("submit", (e) => {
    e.preventDefault();
    Object.assign(state.flows, {
      host: el.querySelector("#f-host").value.trim(), app: el.querySelector("#f-app").value,
      state: el.querySelector("#f-state").value, order: el.querySelector("#f-order").value, offset: 0,
    });
    loadFlows();
  });
  el.querySelectorAll(".index-dots a").forEach((a) => a.addEventListener("click", (e) => {
    e.preventDefault();
    el.querySelector(`#${a.dataset.to}`).scrollIntoView({ behavior: "smooth" });
  }));
  // the section whose top has passed 40% of the screen is current; at the very bottom, the last one
  function markSection() {
    const line = window.innerHeight * 0.4;
    const atEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4;
    let current = null;
    SECTIONS.forEach(([id]) => {
      const sec = el.querySelector(`#${id}`);
      if (sec && sec.getBoundingClientRect().top <= line) current = id;
    });
    if (atEnd) current = SECTIONS[SECTIONS.length - 1][0];
    el.querySelectorAll(".index-dots a").forEach((a) => a.classList.toggle("on", a.dataset.to === current));
  }
  window.addEventListener("scroll", markSection, { passive: true });
  markSection();

  // ------------------------------------------------------------ go
  const handoff = sessionStorage.getItem("flow-host");          // "Flows of <host>" from an alert page
  if (handoff) {
    sessionStorage.removeItem("flow-host");
    state.flows.host = handoff;
    el.querySelector("#f-host").value = handoff;
  }
  await loadMain();
  await Promise.all([loadFlows(), loadEvaluation()]);
  paintChart();                       // again, now with the labelled bands
  if (handoff && ctx.isCurrent()) el.querySelector("#flows").scrollIntoView();
  if (run.active) {
    timers.push(setInterval(() => { loadMain().catch(() => {}); }, 4000));
  }
  return () => {
    charts.forEach((c) => c.destroy());
    timers.forEach(clearInterval);
    window.removeEventListener("scroll", markSection);
  };
}
