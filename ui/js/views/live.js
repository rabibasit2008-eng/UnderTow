import { api } from "../api.js";
import {
  esc, num, compact, bytes, bits, clock, duration, ruleName, sevTag, underline,
} from "../format.js";
import { areaChart, sparkline, bars } from "../charts.js";
import { live, onLive, isRunning, isFresh } from "../live.js";
import { navigate } from "../app.js";
import { prettySource } from "./runs.js";
import { overrideList, serverConfig } from "../settings.js";

// key, name, what it does, what it is good for
const SOURCES = [
  ["wsl", "WSL lab", "Listens to the Ubuntu lab. Fire off an attack there and watch it show up here.", "Great for demos"],
  ["local", "This computer", "Listens to your own Wi-Fi or Ethernet. Your actual everyday traffic.", "The real thing"],
  ["replay", "Replay a recording", "Plays an old capture back at normal speed, like it's happening right now.", "Live, without the lab"],
  ["file", "Analyse a file", "Chews through a saved capture in seconds and tells you how well we did.", "Quickest"],
];

// What to do, in order, for each source (shown under "Set it up")
const STEPS = {
  wsl: ["In Ubuntu, start the lab: <span class=\"mono\">sudo python3 lab/netlab.py up</span>",
    "Hit “Start capture” below.",
    "Then, in Ubuntu, send some traffic: <span class=\"mono\">sudo python3 lab/run_experiment.py scenarios/smoke.json --live</span>"],
  local: ["Pick a network card. The one at the top is the one you're using right now.",
    "Hit “Start capture” and use your computer like normal. Don't expect many alerts, it's just everyday traffic."],
  replay: ["Pick a recording. Leave it at 1× if you want realistic speeds.",
    "Hit “Start capture”. Alerts pop up as the recording hits each attack."],
  file: ["Pick a capture. If it says “labelled”, we'll score it for you too.",
    "Hit “Analyse now”. We'll open the results when it's done."],
};

function badge(mode) {
  // textLength = the ring's circumference (2·π·52), so the phrase closes on itself with no overlap
  const text = {
    running: "Capturing live traffic · capturing live traffic · ",
    file: "Reading the capture · reading the capture · ",
    idle: "Waiting for you · press start · waiting for you · ",
  }[mode];
  const core = { running: "Live", file: "Reading", idle: "Idle" }[mode];
  return `<div class="badge-spin ${mode === "idle" ? "idle" : ""}" aria-hidden="true">
    <svg viewBox="0 0 132 132"><defs><path id="ring" d="M66,66 m-52,0 a52,52 0 1,1 104,0 a52,52 0 1,1 -104,0"/></defs>
      <text><textPath href="#ring" textLength="326" lengthAdjust="spacing">${text}</textPath></text></svg>
    <div class="core">${core}</div></div>`;
}

export async function renderLive(el, _params, ctx) {
  const form = { source: "wsl", iface: "labbr", distro: "", bpf: "", path: "", speed: 1, duration: "", localIface: "" };
  let mode = null;
  let chart = null;
  let busy = false;
  let captures = null;
  let interfaces = null;
  let ifaceError = null;
  let openWhenDone = null;      // session number of a file analysis started here: open its run when it ends
  let cfg = null;
  serverConfig(api).then((c) => { cfg = c; paintCustom(); }).catch(() => {});

  el.innerHTML = `
    <section class="hero hero-split">
      <div>
        <div class="kicker" id="kicker">Capture</div>
        <h1 class="display">Capture ${underline("<em>traffic.</em>", "hot")}</h1>
        <p class="lede" id="capture-lede">Pick where the traffic comes from, set it up, and hit start.
          Alerts show up as soon as something looks off.</p>
      </div>
      <div id="badge"></div>
    </section>
    <div id="body"></div>`;

  const body = el.querySelector("#body");

  // ---------------------------------------------------------------- idle: the start form
  async function idleLayout() {
    body.innerHTML = `
      <div id="last"></div>
      <form id="start-form">
      <section class="section">
        <header class="section-head"><div class="num">01</div><h2 class="section-title">Pick a source</h2>
          <p class="section-note">Where the traffic comes from. Whichever you pick, it gets checked the same way.</p></header>
        <div class="sources" id="src" role="radiogroup" aria-label="Source">${SOURCES.map(([k, name, text, use]) => `
          <button type="button" class="glass source-card" data-k="${k}" role="radio">
            <span class="source-use">${esc(use)}</span>
            <span class="source-name">${esc(name)}</span>
            <span class="source-text">${esc(text)}</span></button>`).join("")}</div>
      </section>
      <section class="section">
        <header class="section-head"><div class="num">02</div><h2 class="section-title">Set it up</h2>
          <p class="section-note" id="setup-note"></p></header>
        <div class="glass card">
          <ol class="todo" id="todo"></ol>
          <div id="fields" style="margin-top:26px"></div>
          <div class="form-row" style="margin-top:18px" id="duration-row">
            <div class="field"><label for="duration">Stop after (seconds)</label>
              <input class="input" id="duration" inputmode="decimal" placeholder="Leave empty to run until you stop it"></div>
          </div>
        </div>
      </section>
      <section class="section">
        <header class="section-head"><div class="num">03</div><h2 class="section-title">Go</h2>
          <p class="section-note">Feel free to look around while it runs. The top bar keeps track and Home links back here.</p></header>
        <div class="glass card">
          <p class="hint custom-note" id="custom-note" style="margin-top:0"></p>
          <p class="error-line" id="start-error" hidden></p>
          <div style="display:flex;gap:12px;align-items:center;margin-top:18px;flex-wrap:wrap">
            <button class="pill hot" type="submit" id="start">Start capture <span class="arrow">→</span></button>
            <span class="hint" id="start-hint"></span></div>
        </div>
      </section>
      </form>`;
    body.querySelector("#src").addEventListener("click", (e) => {
      const k = e.target.closest("[data-k]")?.dataset.k;
      if (k) { form.source = k; paintFields(); }
    });
    body.querySelector("#start-form").addEventListener("submit", start);
    body.querySelector("#duration").value = form.duration;
    paintFields();
    paintLast();
    paintCustom();
  }

  function paintCustom() {
    const box = body.querySelector("#custom-note");
    if (!box || !cfg) return;
    const n = overrideList(cfg).length;
    box.innerHTML = n
      ? `You've changed ${n} setting${n === 1 ? "" : "s"}. <a href="#/tuning">Have a look</a>`
      : `Using the default settings. <a href="#/tuning">Change them</a>`;
  }

  async function paintFields() {
    body.querySelectorAll("#src [data-k]").forEach((b) => {
      b.classList.toggle("on", b.dataset.k === form.source);
      b.setAttribute("aria-checked", String(b.dataset.k === form.source));
    });
    const chosen = SOURCES.find(([k]) => k === form.source);
    body.querySelector("#setup-note").textContent = `${chosen[1]}: ${chosen[2]}`;
    body.querySelector("#todo").innerHTML = STEPS[form.source].map((t) => `<li><span>${t}</span></li>`).join("");
    const box = body.querySelector("#fields");
    const hint = body.querySelector("#start-hint");
    body.querySelector("#duration-row").hidden = form.source === "file";
    body.querySelector("#start").innerHTML = form.source === "file"
      ? `Analyse now <span class="arrow">→</span>` : `Start capture <span class="arrow">→</span>`;
    if (form.source === "wsl") {
      box.innerHTML = `<div class="form-row">
        <div class="field"><label for="iface">Interface in WSL</label><input class="input" id="iface" value="${esc(form.iface)}"></div>
        <div class="field"><label for="distro">Distribution</label><input class="input" id="distro" placeholder="Default" value="${esc(form.distro)}"></div>
        <div class="field"><label for="bpf">Capture filter</label><input class="input" id="bpf" placeholder="Everything" value="${esc(form.bpf)}"></div></div>`;
      hint.textContent = "tcpdump runs inside WSL and sends the packets over here.";
    } else if (form.source === "replay" || form.source === "file") {
      const file = form.source === "file";
      box.innerHTML = file ? `<div class="form-row">
          <div class="field" style="grid-column:1/-1"><label for="path">Capture file</label><select class="select" id="path"><option>Loading…</option></select></div></div>` : `<div class="form-row">
          <div class="field" style="grid-column:span 2"><label for="path">Capture file</label><select class="select" id="path"><option>Loading…</option></select></div>
          <div class="field"><label for="speed">Speed</label><select class="select" id="speed">
            ${[1, 2, 5, 10].map((s) => `<option value="${s}" ${Number(form.speed) === s ? "selected" : ""}>${s}× ${s === 1 ? "(real time)" : ""}</option>`).join("")}</select></div></div>
        <p class="hint" style="margin:16px 0 0">Heads up: anything faster than 1× squashes the gaps between packets, so normal traffic can start to look like an attack.</p>`;
      hint.textContent = file ? "No waiting around, it reads as fast as it can." : "Timestamps get moved to right now.";
      if (!captures) {
        try { captures = (await api.get("/captures")).captures; } catch (err) { captures = []; }
      }
      const sel = box.querySelector("#path");
      if (!sel) return;
      sel.innerHTML = captures.length
        ? captures.map((c) => `<option value="${esc(c.path)}" ${c.path === form.path ? "selected" : ""}>${esc(c.path)} · ${esc(bytes(c.size))}${file && c.labels ? " · labelled" : ""}</option>`).join("")
        : `<option value="">Couldn't find any .pcap files in data/ or results/</option>`;
      if (!form.path && captures.length) form.path = captures[0].path;
    } else {
      box.innerHTML = `<div class="form-row">
        <div class="field" style="grid-column:span 2"><label for="local">Interface</label><select class="select" id="local"><option>Loading…</option></select></div>
        <div class="field"><label for="bpf">Capture filter</label><input class="input" id="bpf" placeholder="Everything" value="${esc(form.bpf)}"></div></div>
        <p class="hint" id="iface-note" style="margin:16px 0 0">This uses Npcap to listen to your network card.</p>`;
      hint.textContent = "Only your own computer's traffic.";
      if (!interfaces && !ifaceError) {
        try { interfaces = (await api.get("/interfaces")).interfaces; } catch (err) { ifaceError = err.message; interfaces = []; }
      }
      const sel = box.querySelector("#local");
      if (!sel) return;
      if (!form.localIface && interfaces.length) form.localIface = interfaces[0].name;
      sel.innerHTML = interfaces.length
        ? interfaces.map((i) => `<option value="${esc(i.name)}" ${i.name === form.localIface ? "selected" : ""}>${esc(i.name)}${i.ip ? ` · ${esc(i.ip)}` : ""}${i.default ? " · in use" : i.connected ? "" : " · not connected"}</option>`).join("")
        : `<option value="">No network cards found</option>`;
      if (ifaceError) box.querySelector("#iface-note").innerHTML = `<span class="error-line">${esc(ifaceError)}</span>`;
    }
  }

  function readForm() {
    const v = (id) => body.querySelector(`#${id}`)?.value.trim() ?? "";
    const body_ = { source: form.source };
    if (form.source === "wsl") {
      form.iface = v("iface"); form.distro = v("distro"); form.bpf = v("bpf");
      Object.assign(body_, { iface: form.iface, distro: form.distro || undefined, bpf: form.bpf || undefined });
    } else if (form.source === "replay") {
      form.path = v("path"); form.speed = Number(v("speed")) || 1;
      Object.assign(body_, { path: form.path, speed: form.speed });
    } else if (form.source === "file") {
      form.path = v("path");
      body_.path = form.path;
    } else {
      form.localIface = v("local"); form.bpf = v("bpf");
      Object.assign(body_, { iface: form.localIface, bpf: form.bpf || undefined });
    }
    form.duration = v("duration");
    if (cfg) {
      const set = overrideList(cfg);
      if (set.length) body_.set = set;
    }
    if (form.source === "file") return body_;
    if (form.duration) {
      const d = Number(form.duration);
      if (!(d > 0)) throw new Error("“Stop after” needs to be a number of seconds, more than zero.");
      body_.duration = d;
    }
    return body_;
  }

  async function start(e) {
    e.preventDefault();
    if (busy) return;
    const err = body.querySelector("#start-error");
    err.hidden = true;
    let payload;
    try { payload = readForm(); } catch (x) { err.textContent = x.message; err.hidden = false; return; }
    busy = true;
    body.querySelector("#start").disabled = true;
    try {
      if (!cfg) cfg = await serverConfig(api).catch(() => null);
      if (cfg && !payload.set && overrideList(cfg).length) payload.set = overrideList(cfg);
      const st = await api.post("/live/start", payload);
      if (payload.source === "file") {
        openWhenDone = st.session;
        paint("status");            // a small file can finish before this reply arrives
      }
    } catch (x) {
      err.textContent = x.message;
      err.hidden = false;
    } finally {
      busy = false;
      const b = body.querySelector("#start");
      if (b) b.disabled = false;
    }
  }

  function paintLast() {
    const box = body.querySelector("#last");
    if (!box) return;
    const st = live.status;
    if (st.state === "finished" || st.state === "error") {
      const s = st.snapshot || {};
      box.innerHTML = `<div class="glass card" style="display:flex;justify-content:space-between;gap:24px;align-items:center;flex-wrap:wrap">
        <div><div class="card-label"><span>Session ${esc(st.session)} · ${st.state === "error" ? "stopped with an error" : "done"}</span></div>
          <div style="font:400 28px/1.2 var(--serif);letter-spacing:-.015em;margin-top:12px">${st.state === "error"
            ? esc(st.error)
            : `${esc(num(s.packets))} packets, ${esc(num(s.total_flows))} flows and ${esc(num(s.alerts))} alert${s.alerts === 1 ? "" : "s"} in ${esc(duration(st.elapsed))}.`}</div></div>
        ${st.run_id ? `<a class="pill" href="#/run/${esc(st.run_id)}">See the results <span class="arrow">→</span></a>` : ""}</div>`;
    } else box.innerHTML = "";
  }

  // ---------------------------------------------------------------- running
  function runningLayout() {
    body.innerHTML = `
      <div class="glass card" style="display:flex;justify-content:space-between;align-items:center;gap:20px;flex-wrap:wrap">
        <div><div class="card-label"><span id="src-line"></span></div>
          <div style="font:400 30px/1.1 var(--serif);letter-spacing:-.015em;margin-top:10px" id="elapsed">0 s</div></div>
        <div style="display:flex;gap:10px;flex-wrap:wrap">
          <a class="pill" id="open-run" href="#/runs">Watch the full results build up <span class="arrow">→</span></a>
          <a class="pill" id="open-pair" href="#/runs">Watch two hosts <span class="arrow">→</span></a>
          <button class="pill solid" id="stop">Stop capture</button></div>
      </div>
      <section class="section">
        <header class="section-head"><div class="num">01</div><h2 class="section-title">Right now</h2>
          <p class="section-note">Updates every second. The rates are averaged over the last minute.</p></header>
        <div>
          <div class="grid g4" id="figures"></div>
          <div class="glass card" style="margin-top:16px">
            <div class="card-label"><span>Packets per second</span><span>last 60 s</span></div>
            <div id="live-chart" style="margin-top:18px"></div></div>
        </div>
      </section>
      <section class="section">
        <header class="section-head"><div class="num">02</div><h2 class="section-title">As they land</h2>
          <p class="section-note">New alerts show up here straight away, and keep updating while the attack carries on.</p></header>
        <div class="glass card"><div class="feed" id="feed"></div></div>
      </section>
      <section class="section">
        <header class="section-head"><div class="num">03</div><h2 class="section-title">Who's talking</h2>
          <p class="section-note">Who's sending and receiving the most in the last ten seconds, and over what.</p></header>
        <div class="grid g3" id="talk"></div>
      </section>`;
    body.querySelector("#stop").addEventListener("click", async (e) => {
      e.target.disabled = true;
      e.target.textContent = "Stopping…";
      try { await api.post("/live/stop"); } catch (x) { e.target.textContent = x.message; }
    });
  }

  function paintRunning() {
    const st = live.status;
    const s = st.snapshot || {};
    const r = s.rates || {};
    const series = r.series || [];
    body.querySelector("#src-line").textContent = `Session ${st.session} · ${prettySource(st.source)}${st.duration ? ` · stops after ${duration(st.duration)}` : ""}`;
    body.querySelector("#elapsed").textContent = `${duration(st.elapsed)} ${st.state === "stopping" ? "· stopping" : "elapsed"}`;
    if (st.run_id) {
      body.querySelector("#open-run").href = `#/run/${st.run_id}`;
      body.querySelector("#open-pair").href = `#/run/${st.run_id}/pair`;
    }
    const pk = series.map((b) => b.packets);
    const by = series.map((b) => b.bytes);
    const nf = series.map((b) => b.new_flows);
    const fig = (label, value, unit, spark, color) => `<div class="glass card tight">
      <div class="card-label"><span>${label}</span></div>
      <div class="figure" style="font-size:clamp(36px,3.6vw,52px)">${value}<small>${unit}</small></div>
      <div style="margin-top:14px">${sparkline(spark.slice(-40), { width: 200, height: 30, color })}</div></div>`;
    body.querySelector("#figures").innerHTML = [
      fig("Packets", esc(compact(s.packets ?? 0)), `${esc(compact(r.avg_pps ?? 0))}/s`, pk, "var(--bone-2)"),
      fig("Throughput", esc(bits(r.avg_bps ?? 0).split(" ")[0]), esc(bits(r.avg_bps ?? 0).split(" ")[1] || ""), by, "var(--tide)"),
      fig("Active flows", esc(num(s.active_flows ?? 0)), `of ${esc(compact(s.total_flows ?? 0))}`, nf, "var(--sodium)"),
      fig("Alerts", esc(num(s.alerts ?? 0)), s.dropped ? `${esc(num(s.dropped))} dropped` : "raised", [], "var(--vermilion)"),
    ].join("");
    if (chart) chart.destroy();
    const now = Math.floor(Date.now() / 1000);
    chart = areaChart(body.querySelector("#live-chart"), {
      points: series.map((b) => ({ x: b.second, y: b.packets, b })),
      xDomain: series.length ? [Math.min(series[0].second, now - 60), Math.max(series[series.length - 1].second, now - 1)] : undefined,
      color: "var(--bone)", height: 220, yFormat: (v) => compact(v), xFormat: (x) => clock(x),
      tip: (p) => `<div class="dim">${esc(clock(p.x))}</div><div>${esc(num(p.b.packets))} pkt · ${esc(bytes(p.b.bytes))}</div>`,
      markers: live.alerts.map((a) => ({
        x: a.first_ts, color: a.severity === "high" ? "var(--vermilion)" : "var(--sodium)", title: a.summary })),
    });
    const talk = (list, title) => `<div class="glass card"><div class="card-label"><span>${title}</span><span>per second</span></div>
      <div style="margin-top:22px">${bars((list || []).map((t) => ({ label: t.host, value: t.bytes_per_sec, display: bytes(t.bytes_per_sec) })))}</div></div>`;
    const protos = Object.entries(r.app_bytes || {}).sort((a, b) => b[1] - a[1]).slice(0, 6);
    body.querySelector("#talk").innerHTML = talk(r.top_senders, "Senders") + talk(r.top_receivers, "Receivers")
      + `<div class="glass card"><div class="card-label"><span>Protocols</span><span>last minute</span></div>
        <div style="margin-top:22px">${bars(protos.map(([k, v]) => ({ label: k, value: v, display: bytes(v) })))}</div></div>`;
  }

  function paintFeed() {
    const box = body.querySelector("#feed");
    if (!box) return;
    const runId = live.status.run_id;
    if (!live.alerts.length) {
      box.innerHTML = `<div class="empty">All quiet so far.<small>If anyone starts scanning or flooding, you'll see it here within a few seconds.</small></div>`;
      return;
    }
    box.innerHTML = live.alerts.map((a) => `
      <div class="alert-row ${isFresh(a) ? "fresh" : ""}" data-id="${a.id}" role="link" tabindex="0">
        <div class="when">${esc(clock(a.first_ts))}<br><span class="faint">#${a.id}</span></div>
        <div><div class="what">${esc(a.summary)}</div>
          <div class="meta">${sevTag(a.severity)}<span>${esc(ruleName(a.rule))}</span><span class="faint">·</span>
            <span>${esc(num(a.hits))} detection${a.hits === 1 ? "" : "s"}</span>
            <span class="faint">·</span><span>${esc(num(a.evidence_count ?? 0))} evidence packets</span></div></div>
        <div class="go">→</div></div>`).join("");
    if (runId) box.querySelectorAll(".alert-row").forEach((row) => {
      const go = () => navigate(`#/run/${runId}/alert/${row.dataset.id}`);
      row.addEventListener("click", go);
      row.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    });
  }

  // ---------------------------------------------------------------- file analysis (no real time: progress)
  function fileLayout() {
    body.innerHTML = `
      <div class="glass card">
        <div class="card-label"><span>Analysing</span><span id="f-elapsed"></span></div>
        <div class="analysing-title" id="f-name"></div>
        <div class="progress big-progress"><i id="f-bar" style="width:2%"></i></div>
        <div class="grid g3" style="margin-top:26px" id="f-figs"></div>
        <div style="display:flex;gap:10px;margin-top:26px;flex-wrap:wrap">
          <button class="pill" id="stop">Cancel</button></div>
      </div>
      <section class="section">
        <header class="section-head"><div class="num">01</div><h2 class="section-title">As they land</h2>
          <p class="section-note">What we've found so far. The results open by themselves when it's done.</p></header>
        <div class="glass card"><div class="feed" id="feed"></div></div>
      </section>`;
    body.querySelector("#stop").addEventListener("click", async (e) => {
      e.target.disabled = true;
      openWhenDone = null;
      try { await api.post("/live/stop"); } catch (x) { e.target.textContent = x.message; }
    });
  }

  function paintFile() {
    const st = live.status;
    const s = st.snapshot || {};
    const p = s.progress;
    body.querySelector("#f-name").textContent = prettySource(st.source).replace(/^File · /, "");
    body.querySelector("#f-elapsed").textContent = `${p !== undefined && p !== null ? `${Math.round(p * 100)}% · ` : ""}${duration(st.elapsed)}`;
    body.querySelector("#f-bar").style.width = `${Math.max(2, (p || 0) * 100)}%`;
    const fig = (label, value) => `<div><div class="card-label"><span>${label}</span></div><div class="figure" style="font-size:clamp(34px,3.2vw,46px)">${value}</div></div>`;
    body.querySelector("#f-figs").innerHTML = fig("Packets", esc(compact(s.packets ?? 0)))
      + fig("Flows", esc(compact(s.total_flows ?? 0))) + fig("Alerts", esc(num(s.alerts ?? 0)));
  }

  // ---------------------------------------------------------------- dispatch
  function paint(why) {
    if (!ctx.isCurrent()) return;
    const running = isRunning();
    const st = live.status;
    const want = running ? (st.kind === "file" ? "file" : "running") : "idle";
    if (!running && openWhenDone !== null && st.session === openWhenDone) {
      openWhenDone = null;
      if (st.state === "finished" && st.run_id) { navigate(`#/run/${st.run_id}`); return; }
    }
    el.querySelector("#kicker").textContent = want === "file"
      ? "Capture · analysing a file"
      : running ? `Capture · live · session ${st.session}`
      : live.connected ? "Capture · ready" : "Capture · can't reach the server";
    el.querySelector("#capture-lede").textContent = want === "file"
      ? "Going through the file as fast as we can. The results open by themselves when it's done."
      : running ? "Packets are coming in now. If anything looks off, it shows up below straight away."
      : "Pick where the traffic comes from, set it up, and hit start. Alerts show up as soon as something looks off.";
    if (want !== mode) {
      mode = want;
      el.querySelector("#badge").innerHTML = badge(want);
      if (chart) { chart.destroy(); chart = null; }
      if (want === "running") runningLayout(); else if (want === "file") fileLayout(); else idleLayout();
    }
    if (want === "file") {
      if (why !== "alert") paintFile();
      paintFeed();
    } else if (running) {
      if (why !== "alert") paintRunning();
      paintFeed();
    } else {
      paintLast();
    }
  }

  const off = onLive(paint);
  paint("status");
  return () => { off(); if (chart) chart.destroy(); };
}
