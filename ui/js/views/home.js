import { api } from "../api.js";
import { esc, num, compact, dateTime, underline, runTitle } from "../format.js";
import { live, onLive, isRunning } from "../live.js";
import { sourceLabel, prettySource } from "./runs.js";
import { getOverrides } from "../settings.js";

const STEPS = [
  ["Packets", "We grab them from a saved file, the WSL lab, or straight off your network card."],
  ["Flows", "Packets get grouped into conversations, so you can see who talked to who and how it went."],
  ["Detectors", "A few simple rules look for scans, floods and repeated failed logins. A second detector learns what normal looks like and flags anything odd."],
  ["Alerts", "When something trips, you get the rule, the limit, what we actually saw, and the packets to back it up."],
];

export async function renderHome(el, _params, ctx) {
  const custom = Object.keys(getOverrides()).length;
  el.innerHTML = `
    <section class="hero hero-home">
      <div>
        <div class="kicker">Network traffic analyzer</div>
        <h1 class="display">Alerts that show<br><em class="marker"><span>their</span> <span>working.</span></em></h1>
      </div>
      <div>
        <p class="lede">Point Undertow at live or recorded network traffic. It keeps an eye on every connection, picks up
          things like port scans, floods and password guessing, and for every alert it shows you which rule tripped,
          what it measured, and the packets behind it.</p>
        <div class="hero-actions">
          <a class="pill hot" href="#/capture">Start a capture <span class="arrow">→</span></a>
          <a class="pill" href="#/runs">Open the archive</a>
        </div>
      </div>
    </section>

    <div id="now"></div>
    <div class="kpis" id="kpis">${["Saved runs", "Packets seen", "Alerts", "Runs with labels"].map((k) => `
      <div class="glass tight kpi"><div class="card-label"><span>${k}</span></div>
        <div class="figure">—</div><div class="figure-sub">&nbsp;</div></div>`).join("")}</div>

    <section class="section">
      <header class="section-head"><div class="num">01</div><h2 class="section-title">How it works</h2>
        <p class="section-note">From raw packets to an alert you can actually check.</p></header>
      <ol class="steps">${STEPS.map(([title, text], i) => `
        <li class="glass card tight step"><span class="step-n">${String(i + 1).padStart(2, "0")}</span>
          <h3>${esc(title)}</h3><p>${esc(text)}</p></li>`).join("")}</ol>
    </section>

    <section class="section">
      <header class="section-head"><div class="num">02</div><h2 class="section-title">Jump in</h2>
        <p class="section-note">Pick where you want to start.</p></header>
      <div class="grid g3">
        <a class="glass card door" href="#/capture">
          <div class="card-label"><span>Capture</span><span class="arrow">→</span></div>
          <h3>Catch some traffic</h3>
          <p>Listen live on the lab or your own machine, replay an old recording, or just drop in a file.</p></a>
        <a class="glass card door" href="#/runs">
          <div class="card-label"><span>Archive</span><span class="arrow">→</span></div>
          <h3>Look back</h3>
          <p id="door-runs">Every capture gets saved here with its alerts and flows.</p></a>
        <a class="glass card door" href="#/tuning">
          <div class="card-label"><span>Tuning</span><span class="arrow">→</span></div>
          <h3>Tweak the limits</h3>
          <p>${custom ? `${custom} custom value${custom === 1 ? "" : "s"} in use. ` : ""}Make the detectors stricter or calmer, then test the change on a real capture.</p></a>
      </div>
    </section>

    <section class="section">
      <header class="section-head"><div class="num">03</div><h2 class="section-title">Recent runs</h2>
        <p class="section-note">Your last few captures. Click one to see what it caught.</p>
        <p style="margin-top:22px"><a class="pill small" href="#/runs">See all <span class="arrow">→</span></a></p></header>
      <div class="glass card" id="recent"><div class="skeleton" style="width:40%"></div></div>
    </section>`;

  // ---- dashboard tiles: totals across every saved run; the numbers count up on arrival
  function paintKpis(runs) {
    const sum = (k) => runs.reduce((t, r) => t + (Number(r[k]) || 0), 0);
    const labelled = runs.filter((r) => r.labels).length;
    const newest = runs[0];
    const tiles = [
      [runs.length, newest ? `last one: ${runTitle(newest.name)}` : "nothing yet"],
      [sum("packets"), "across all your captures"],
      [sum("alerts"), `from ${runs.filter((r) => r.alerts).length} of your runs`],
      [labelled, "so we can score how we did"],
    ];
    el.querySelectorAll("#kpis .kpi").forEach((card, i) => {
      const [value, sub] = tiles[i];
      card.querySelector(".figure-sub").textContent = sub;
      countUp(card.querySelector(".figure"), value);
    });
  }
  function countUp(node, target) {
    const start = performance.now();
    const dur = 1100;
    const step = (t) => {
      if (!ctx.isCurrent()) return;
      const k = Math.min((t - start) / dur, 1);
      const eased = 1 - Math.pow(1 - k, 3);
      node.textContent = compact(Math.round(target * eased));
      if (k < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  // ---- a running capture gets a banner, so it is never lost when you leave the Capture page
  function paintNow() {
    if (!ctx.isCurrent()) return;
    const box = el.querySelector("#now");
    if (!isRunning()) { box.innerHTML = ""; return; }
    const st = live.status;
    const s = st.snapshot || {};
    const file = st.kind === "file";
    box.innerHTML = `<a class="glass card now-banner" href="#/capture">
      <span class="tag high"><i></i>${file ? "Analysing" : "Live"}</span>
      <span class="now-text">${esc(prettySource(st.source))} · ${esc(compact(s.packets ?? 0))} packets · ${esc(num(s.alerts ?? 0))} alert${s.alerts === 1 ? "" : "s"}</span>
      <span class="pill small">Go watch <span class="arrow">→</span></span></a>`;
  }
  const off = onLive((why) => { if (why !== "alert") paintNow(); });
  paintNow();

  try {
    const { runs } = await api.get("/runs");
    if (!ctx.isCurrent()) return off;
    paintKpis(runs);
    el.querySelector("#door-runs").textContent =
      `${runs.length} capture${runs.length === 1 ? "" : "s"} saved so far, alerts and flows included.`;
    const box = el.querySelector("#recent");
    box.innerHTML = runs.length
      ? runs.slice(0, 4).map((r) => `<a class="recent-row" href="#/run/${esc(r.id)}">
          <div><div class="recent-name">${esc(runTitle(r.name))}</div>
            <div class="dim recent-meta">${esc(sourceLabel(r.source))} · ${esc(dateTime(r.started_at || r.modified))}</div></div>
          <div class="recent-alerts"><b>${esc(num(r.alerts ?? 0))}</b><span>alert${r.alerts === 1 ? "" : "s"}</span></div></a>`).join("")
      : `<div class="empty">Nothing here yet.<small>Head to Capture to record your first run.</small></div>`;
  } catch (err) {
    if (ctx.isCurrent()) el.querySelector("#recent").innerHTML = `<div class="error-line">${esc(err.message)}</div>`;
  }
  return off;
}
