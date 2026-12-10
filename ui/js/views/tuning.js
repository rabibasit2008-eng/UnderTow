// Tuning: the detectors' thresholds (custom values for the next capture) and threshold sweeps
// (replay a labelled capture under many settings and score each one).
import { api } from "../api.js";
import { esc, num, pct, bytes, duration, dateTime, ago, underline, toast } from "../format.js";
import {
  DETECTORS, SETTINGS, lookup, getOverrides, setOverrides, parseValue, serverConfig, overrideList,
} from "../settings.js";

const RUNNING = ["parsing", "running"];
const FACTORS = { int: [0.25, 0.5, 1, 2, 4], float: [0.5, 0.75, 1, 1.5, 2] };

function shortName(path) {
  const s = SETTINGS[path];
  return s ? `${s.label}` : path.split(".").pop();
}
function fmtValue(path, v) {
  const s = SETTINGS[path];
  if (v === null || v === undefined) return "—";
  if (s?.kind === "bool") return v ? "On" : "Off";
  if (s?.unit === "B/s") return `${bytes(v)}/s`;
  return `${num(v, 3)}${s?.unit && s.unit !== "B/s" ? ` ${s.unit}` : ""}`;
}
function suggest(path, def) {
  const kind = SETTINGS[path]?.kind || "float";
  const vals = FACTORS[kind].map((f) => (kind === "int" ? Math.max(1, Math.round(def * f)) : Math.round(def * f * 1000) / 1000));
  return [...new Set(vals)].join(", ");
}
function parseList(text, kind) {
  const parts = String(text).split(/[\s,;]+/).filter(Boolean);
  if (!parts.length) throw new Error("Add at least one value to try.");
  return [...new Set(parts.map((p) => {
    const v = parseValue(kind, p);
    if (v === undefined) throw new Error("Add at least one value to try.");
    return v;
  }))].sort((a, b) => a - b);
}

export async function renderTuning(el, _params, ctx) {
  const [cfg, caps, sweepsData] = await Promise.all([
    serverConfig(api), api.get("/captures"), api.get("/sweeps"),
  ]);
  if (!ctx.isCurrent()) return;
  const captures = caps.captures;
  let sweeps = sweepsData.sweeps;
  let job = sweepsData.job;
  let shown = null;            // the sweep document on screen
  let timer = null;
  let resizeObs = null;
  const form = {
    family: "rule", path: (captures.find((c) => c.labels) || {}).path || "",
    a: "rules.connection_burst.max_distinct_ports", av: "", b: "", bv: "",
  };
  // the value a setting has right now: the custom one if set, else the server's
  const effective = (path) => {
    const o = getOverrides();
    return Object.prototype.hasOwnProperty.call(o, path) ? o[path] : lookup(cfg, path);
  };
  form.av = suggest(form.a, effective(form.a));
  // thresholds changed: the sweep form shows current values, so repaint it (keeping what was typed)
  const thresholdsChanged = () => {
    paintThresholds();
    if (el.querySelector("#sw-a")) readSweepForm();
    paintForm();
  };

  el.innerHTML = `
    <section class="hero">
      <div class="kicker">Tuning</div>
      <h1 class="display">How touchy <em>${underline("should it be?", "hot")}</em></h1>
      <p class="lede">Every alert comes down to a limit. Change them here, or run a sweep: we'll replay a capture with
        lots of different settings and show you which ones catch the attacks without too many false alarms.</p>
    </section>

    <section class="section" id="thresholds">
      <header class="section-head"><div class="num">01</div><h2 class="section-title">Limits</h2>
        <p class="section-note">Changes kick in from your next capture. Older runs keep whatever settings they were recorded with.</p></header>
      <div>
        <div class="glass card tight custom-bar" id="custom-bar"></div>
        <div class="grid g2" id="detectors" style="margin-top:16px"></div>
      </div>
    </section>

    <section class="section" id="sweep">
      <header class="section-head"><div class="num">02</div><h2 class="section-title">Sweep</h2>
        <p class="section-note">Pick one or two settings and a few values to try. We read the capture once, replay it for every combination, and score each one.</p></header>
      <form class="glass card" id="sweep-form"></form>
    </section>

    <section class="section" id="results">
      <header class="section-head"><div class="num">03</div><h2 class="section-title">Results</h2>
        <p class="section-note">Detection rate is how many of the real attacks we caught. False alarms are alerts where nothing was actually happening.</p></header>
      <div>
        <div id="result"></div>
        <div class="glass card" style="margin-top:16px" id="history"></div>
      </div>
    </section>`;

  // ------------------------------------------------------------------ 01 thresholds
  function paintThresholds() {
    const o = getOverrides();
    const custom = Object.entries(o).filter(([p, v]) => lookup(cfg, p) !== v);
    el.querySelector("#custom-bar").innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap">
        <div style="font:400 22px/1.2 var(--serif);letter-spacing:-.015em">${custom.length
          ? `${custom.length} custom value${custom.length === 1 ? "" : "s"} <span class="dim">· used by the next capture</span>`
          : `Default settings <span class="dim">· you haven't changed anything</span>`}</div>
        ${custom.length ? `<button class="pill small" type="button" id="reset-all">Reset everything</button>` : ""}</div>`;
    el.querySelector("#reset-all")?.addEventListener("click", () => { setOverrides({}); thresholdsChanged(); });

    el.querySelector("#detectors").innerHTML = DETECTORS.map((d) => {
      const rows = d.settings.map(([path, label, help, unit, kind]) => {
        const def = lookup(cfg, path);
        const has = Object.prototype.hasOwnProperty.call(o, path) && o[path] !== def;
        const val = has ? o[path] : def;
        const control = kind === "bool"
          ? `<button type="button" class="switch ${val ? "on" : ""}" data-path="${esc(path)}" role="switch" aria-checked="${val ? "true" : "false"}" aria-label="${esc(d.name)}: ${esc(label)}"><i></i></button>`
          : `<label class="num-input ${has ? "changed" : ""}"><input class="input" data-path="${esc(path)}" data-kind="${kind}" inputmode="decimal" value="${esc(val)}" aria-label="${esc(d.name)}: ${esc(label)}"><span>${esc(unit)}</span></label>`;
        return `<div class="setting ${has ? "changed" : ""}">
          <div><div class="setting-name">${esc(label)}${has ? ` <span class="was">was ${esc(fmtValue(path, def))}</span>` : ""}</div>
            <div class="setting-help">${esc(help)}</div></div>
          ${control}</div>`;
      }).join("");
      const on = (Object.prototype.hasOwnProperty.call(o, d.settings[0][0]) ? o[d.settings[0][0]] : lookup(cfg, d.settings[0][0]));
      return `<div class="glass card detector ${on ? "" : "off"}">
        <div class="card-label"><span>${d.family === "stat" ? "Statistical" : "Rule"}</span>
          <button type="button" class="linkish" data-reset="${esc(d.id)}">Reset</button></div>
        <h3 class="detector-name">${esc(d.name)}</h3>
        <p class="detector-blurb">${esc(d.blurb)}</p>
        <div class="settings">${rows}</div></div>`;
    }).join("");
  }

  el.querySelector("#detectors").addEventListener("click", (e) => {
    const sw = e.target.closest(".switch");
    if (sw) {
      const p = sw.dataset.path;
      const o = getOverrides();
      const cur = Object.prototype.hasOwnProperty.call(o, p) ? o[p] : lookup(cfg, p);
      o[p] = !cur;
      if (o[p] === lookup(cfg, p)) delete o[p];
      setOverrides(o);
      thresholdsChanged();
      return;
    }
    const reset = e.target.closest("[data-reset]");
    if (reset) {
      const d = DETECTORS.find((x) => x.id === reset.dataset.reset);
      const o = getOverrides();
      d.settings.forEach(([p]) => delete o[p]);
      setOverrides(o);
      thresholdsChanged();
    }
  });
  el.querySelector("#detectors").addEventListener("change", async (e) => {
    const input = e.target.closest("input[data-path]");
    if (!input) return;
    const p = input.dataset.path;
    const o = getOverrides();
    try {
      const v = parseValue(input.dataset.kind, input.value);
      // the server knows each setting's allowed range (e.g. an interval must be above 0)
      if (v !== undefined) {
        try {
          await api.post("/config/check", { set: [`${p}=${JSON.stringify(v)}`] });
        } catch (err) {
          if (err.status === 400) throw new Error(err.message.replace(/^Config key \S+ /, ""));
        }
      }
      if (v === undefined || v === lookup(cfg, p)) delete o[p];
      else o[p] = v;
      setOverrides(o);
      // repaint after the focus has moved on (Tab), then put it back where the user went
      setTimeout(() => {
        const next = document.activeElement?.dataset?.path;
        thresholdsChanged();
        if (next) el.querySelector(`[data-path="${next}"]`)?.focus();
      });
    } catch (err) {
      toast(`${SETTINGS[p].label}: ${err.message}`, true);
      input.value = Object.prototype.hasOwnProperty.call(o, p) ? o[p] : lookup(cfg, p);
    }
  });

  // ------------------------------------------------------------------ 02 sweep form
  function sweepable(family) {
    return Object.values(SETTINGS).filter((s) => s.kind !== "bool"
      && s.path.startsWith(family === "stat" ? "statistical." : "rules."));
  }

  function paintForm() {
    const box = el.querySelector("#sweep-form");
    const options = (sel, allowNone) => (allowNone ? `<option value="">None</option>` : "")
      + DETECTORS.filter((d) => d.family === form.family).map((d) => `<optgroup label="${esc(d.name)}">${
        sweepable(form.family).filter((s) => s.detector === d).map((s) =>
          `<option value="${esc(s.path)}" ${s.path === sel ? "selected" : ""}>${esc(s.label)} (now ${esc(fmtValue(s.path, effective(s.path)))})</option>`).join("")}</optgroup>`).join("");
    const busy = job && RUNNING.includes(job.state);
    box.innerHTML = `
      <div class="seg" id="family"><button type="button" data-f="rule">Rule-based</button><button type="button" data-f="stat">Statistical</button></div>
      <div class="form-row" style="margin-top:26px">
        <div class="field" style="grid-column:1/-1"><label for="sw-path">Labelled capture</label>
          <select class="select" id="sw-path">${captures.length ? captures.map((c) =>
            `<option value="${esc(c.path)}" ${c.labels ? "" : "disabled"} ${c.path === form.path ? "selected" : ""}>${esc(c.path)} · ${esc(bytes(c.size))}${c.labels ? "" : " · no labels"}</option>`).join("")
            : `<option value="">No captures found</option>`}</select></div></div>
      <div class="form-row sweep-axis" style="margin-top:14px">
        <div class="field"><label for="sw-a">Setting</label><select class="select" id="sw-a">${options(form.a, false)}</select></div>
        <div class="field"><label for="sw-av">Values to try</label><input class="input" id="sw-av" value="${esc(form.av)}" placeholder="e.g. 5, 10, 20"></div></div>
      <div class="form-row sweep-axis" style="margin-top:14px">
        <div class="field"><label for="sw-b">Second setting (optional)</label><select class="select" id="sw-b">${options(form.b, true)}</select></div>
        <div class="field"><label for="sw-bv">Values to try</label><input class="input" id="sw-bv" value="${esc(form.bv)}" ${form.b ? "" : "disabled"} placeholder="—"></div></div>
      <p class="hint" id="sw-count" style="margin:16px 0 0"></p>
      <p class="error-line" id="sw-error" hidden></p>
      <div id="sw-progress"></div>
      <div style="display:flex;gap:12px;align-items:center;margin-top:24px;flex-wrap:wrap">
        <button class="pill hot" type="submit" id="sw-run" ${busy ? "disabled" : ""}>Run sweep <span class="arrow">→</span></button>
        ${busy ? `<button class="pill" type="button" id="sw-cancel">Cancel</button>` : ""}
        <span class="hint">${overrideList(cfg).length ? "Uses your changed settings as the starting point." : "Uses the default settings as the starting point."}</span></div>`;
    box.querySelectorAll("#family button").forEach((b) => b.classList.toggle("on", b.dataset.f === form.family));
    paintCount();
    paintProgress();
  }

  function readSweepForm() {
    const v = (id) => el.querySelector(`#${id}`)?.value ?? "";
    form.path = v("sw-path"); form.a = v("sw-a"); form.av = v("sw-av"); form.b = v("sw-b"); form.bv = v("sw-bv");
  }

  function grid() {
    const g = {};
    g[form.a] = parseList(form.av, SETTINGS[form.a].kind);
    if (form.b) {
      if (form.b === form.a) throw new Error("Those are the same setting, pick two different ones.");
      g[form.b] = parseList(form.bv, SETTINGS[form.b].kind);
    }
    return g;
  }

  function paintCount() {
    const out = el.querySelector("#sw-count");
    if (!out) return;
    try {
      const n = Object.values(grid()).reduce((m, v) => m * v.length, 1);
      out.textContent = `${n} combination${n === 1 ? "" : "s"}${n > 60 ? ", but the limit is 60" : ""}.`;
    } catch (err) {
      out.textContent = err.message;
    }
  }

  const sweepForm = el.querySelector("#sweep-form");
  sweepForm.addEventListener("click", (e) => {
    const f = e.target.closest("#family button")?.dataset.f;
    if (f && f !== form.family) {
      readSweepForm();
      form.family = f;
      form.a = sweepable(f)[f === "stat" ? 0 : 2].path;
      form.av = suggest(form.a, effective(form.a));
      form.b = ""; form.bv = "";
      paintForm();
    }
    if (e.target.closest("#sw-cancel")) {
      e.target.disabled = true;
      api.post("/sweeps/cancel").catch((err) => toast(err.message, true));
    }
  });
  sweepForm.addEventListener("change", (e) => {
    const id = e.target.id;
    readSweepForm();
    if (id === "sw-a") form.av = suggest(form.a, effective(form.a));
    if (id === "sw-b") form.bv = form.b ? suggest(form.b, effective(form.b)) : "";
    if (id === "sw-a" || id === "sw-b") paintForm(); else paintCount();
  });
  sweepForm.addEventListener("input", () => { readSweepForm(); paintCount(); });
  sweepForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    readSweepForm();
    const err = el.querySelector("#sw-error");
    err.hidden = true;
    try {
      if (!form.path) throw new Error("Pick a capture that has a labels file, so we can score it.");
      const body = { path: form.path, family: form.family, grid: grid(), set: overrideList(cfg) };
      el.querySelector("#sw-run").disabled = true;
      job = await api.post("/sweeps", body);
      paintForm();
      poll();
    } catch (x) {
      err.textContent = x.message;
      err.hidden = false;
      const b = el.querySelector("#sw-run");
      if (b) b.disabled = false;
    }
  });

  function paintProgress() {
    const box = el.querySelector("#sw-progress");
    if (!box) return;
    if (!job || !RUNNING.includes(job.state)) {
      box.innerHTML = job && job.state === "error"
        ? `<p class="error-line" style="margin-top:16px">The last sweep failed: ${esc(job.error)}</p>` : "";
      return;
    }
    const frac = job.total ? job.done / job.total : 0;
    box.innerHTML = `<div class="progress-block">
      <div class="card-label"><span>${job.state === "parsing" ? "Reading the capture" : `Replaying ${num(job.done)} of ${num(job.total)}`}</span><span>${esc(duration(job.elapsed))}</span></div>
      <div class="progress"><i style="width:${(job.state === "parsing" ? 0.03 : Math.max(0.03, frac)) * 100}%"></i></div></div>`;
  }

  async function poll() {
    clearTimeout(timer);
    if (!ctx.isCurrent()) return;
    let data;
    try { data = await api.get("/sweeps"); } catch { timer = setTimeout(poll, 2000); return; }
    if (!ctx.isCurrent()) return;
    const was = job;
    job = data.job;
    sweeps = data.sweeps;
    if (job && RUNNING.includes(job.state)) {
      paintProgress();
      timer = setTimeout(poll, 600);
      return;
    }
    paintForm();
    paintHistory();
    if (job && job.state === "finished" && job.sweep_id && (!was || was.sweep_id !== job.sweep_id)) {
      await show(job.sweep_id);
      el.querySelector("#results").scrollIntoView({ behavior: "smooth", block: "start" });
    } else if (job && job.state === "cancelled") toast("Sweep stopped.");
  }

  // ------------------------------------------------------------------ 03 results
  async function show(id) {
    const box = el.querySelector("#result");
    box.innerHTML = `<div class="glass card"><div class="skeleton" style="width:40%"></div></div>`;
    try {
      shown = await api.get(`/sweeps/${encodeURIComponent(id)}`);
    } catch (err) {
      box.innerHTML = `<div class="glass card"><p class="error-line">${esc(err.message)}</p></div>`;
      return;
    }
    if (!ctx.isCurrent()) return;
    paintResult();
    paintHistory();
  }

  // Most attacks caught, then fewest false alarms. On a tie, the combination closest to the
  // current settings wins (so a clean capture doesn't push every limit to its most trigger-happy
  // value), and only then the quickest alerts.
  function bestRow(rows, baseline = {}) {
    const paths = Object.keys(baseline).filter((p) => rows.some((r) => p in r));
    const distance = (x) => paths.reduce((t, p) => {
      const b = Number(baseline[p]); const v = Number(x[p]);
      return t + (Number.isFinite(b) && Number.isFinite(v) ? Math.abs(v - b) / (Math.abs(b) || 1) : 0);
    }, 0);
    return rows.reduce((best, r) => {
      if (!best) return r;
      const k = (x) => [x.detection_rate ?? 0, -(x.false_alarms ?? 0), -distance(x), -(x.mean_delay ?? 0)];
      const a = k(r); const b = k(best);
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] > b[i] ? r : best;
      return best;
    }, null);
  }

  function paintResult() {
    const box = el.querySelector("#result");
    if (!shown) {
      box.innerHTML = `<div class="glass card"><div class="empty">No sweeps yet.<small>Try one above. On the sample captures it only takes a few seconds.</small></div></div>`;
      return;
    }
    const doc = shown;
    const paths = Object.keys(doc.grid);
    const best = bestRow(doc.rows, doc.baseline);
    const isBase = (r) => paths.every((p) => r[p] === doc.baseline[p]);
    const base = doc.rows.find(isBase);
    box.innerHTML = `
      <div class="glass card">
        <div class="card-label"><span>${esc(doc.family === "stat" ? "Statistical detector" : "The rules")}</span><span>${esc(dateTime(doc.created))}</span></div>
        <h3 class="result-title">${paths.map((p) => esc(shortName(p))).join(" <em>×</em> ")}</h3>
        <dl class="facts" style="margin-top:22px">
          <div class="fact wide"><dt>Capture</dt><dd class="mono" title="${esc(doc.pcap)}">${esc(doc.pcap.split("/").slice(-2).join("/"))}</dd></div>
          <div class="fact"><dt>Packets</dt><dd>${esc(num(doc.packets))}</dd></div>
          <div class="fact"><dt>Combinations</dt><dd>${esc(num(doc.rows.length))}</dd></div>
          <div class="fact"><dt>Took</dt><dd>${esc(duration(doc.took))}</dd></div></dl>
        <div class="verdict-line">${verdict(doc, best, base, paths)}</div>
        <div id="sweep-viz" style="margin-top:28px"></div>
      </div>
      <div class="glass card" style="margin-top:16px">
        <div class="card-label"><span>Every combination</span><span>${esc(doc.label_count ?? "")} labelled attacks</span></div>
        <div class="wrap-table" style="margin-top:18px"><table class="ledger"><thead><tr>
          ${paths.map((p) => `<th>${esc(shortName(p))}</th>`).join("")}
          <th class="r">Detected</th><th class="r">False alarms</th><th class="r">Precision</th><th class="r">Mean delay</th><th class="r">Alerts</th><th></th></tr></thead>
          <tbody>${doc.rows.map((r, i) => `<tr class="${r === best ? "best-row" : ""}">
            ${paths.map((p) => `<td class="mono">${esc(fmtValue(p, r[p]))}</td>`).join("")}
            <td class="r">${esc(pct(r.detection_rate))}</td>
            <td class="r ${r.false_alarms ? "warn" : ""}">${esc(num(r.false_alarms))}</td>
            <td class="r">${esc(pct(r.precision))}</td>
            <td class="r">${r.mean_delay === null || r.mean_delay === undefined ? "—" : esc(duration(r.mean_delay))}</td>
            <td class="r">${esc(num(r.alerts))}</td>
            <td class="r">${isBase(r) ? `<span class="tag">current</span>` : ""}${r === best ? ` <span class="tag ok">best</span>` : ""}
              <button type="button" class="pill small use" data-row="${i}">Use</button></td></tr>`).join("")}</tbody></table></div>
      </div>`;
    box.querySelectorAll(".use").forEach((b) => b.addEventListener("click", () => {
      const r = doc.rows[Number(b.dataset.row)];
      const o = getOverrides();
      paths.forEach((p) => { if (r[p] === lookup(cfg, p)) delete o[p]; else o[p] = r[p]; });
      setOverrides(o);
      thresholdsChanged();
      toast(`Done. Your next capture will use ${paths.map((p) => `${shortName(p).toLowerCase()} ${fmtValue(p, r[p])}`).join(" and ")}.`);
    }));
    drawViz();
  }

  function verdict(doc, best, base, paths) {
    if (!best) return "";
    const at = paths.map((p) => `${esc(shortName(p).toLowerCase())} at ${esc(fmtValue(p, best[p]))}`).join(", ");
    const line = `Best result: ${at}. It catches ${esc(pct(best.detection_rate))} of the attacks with ${esc(num(best.false_alarms))} false alarm${best.false_alarms === 1 ? "" : "s"}.`;
    if (!base) return line;
    if (base === best || (base.detection_rate === best.detection_rate && base.false_alarms === best.false_alarms))
      return `${line} <span class="dim">Your current settings do just as well.</span>`;
    return `${line} <span class="dim">Your current settings catch ${esc(pct(base.detection_rate))} with ${esc(num(base.false_alarms))} false alarm${base.false_alarms === 1 ? "" : "s"}.</span>`;
  }

  function drawViz() {
    const host = el.querySelector("#sweep-viz");
    if (!host || !shown) return;
    const paths = Object.keys(shown.grid);
    host.innerHTML = paths.length === 1 ? curve(shown, paths[0], host.clientWidth || 700) : heat(shown, paths);
  }

  function curve(doc, p, W) {
    const vals = doc.grid[p];
    const rows = vals.map((v) => doc.rows.find((r) => r[p] === v));
    const L = 46; const R = 14; const top = 52; const h1 = 150; const gap = 52; const h2 = 70; const H = top + h1 + gap + h2 + 50;
    const step = (W - L - R) / vals.length;
    const x = (i) => L + step * (i + 0.5);
    const y1 = (d) => top + h1 - (d ?? 0) * h1;
    const maxFa = Math.max(1, ...rows.map((r) => r?.false_alarms || 0));
    const y2top = top + h1 + gap;
    const baseI = vals.indexOf(doc.baseline[p]);
    const best = bestRow(doc.rows, doc.baseline);
    const pts = rows.map((r, i) => `${x(i)},${y1(r?.detection_rate)}`).join(" ");
    return `<svg class="sweep-svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Detection rate and false alarms for each value of ${esc(shortName(p))}">
      ${[0, 0.5, 1].map((t) => `<line class="grid-line" x1="${L}" x2="${W - R}" y1="${y1(t)}" y2="${y1(t)}"/><text class="axis" x="${L - 10}" y="${y1(t) + 4}" text-anchor="end">${t * 100}%</text>`).join("")}
      <text class="axis cap" x="0" y="12">Detection rate</text>
      ${baseI >= 0 ? `<line class="now-line" x1="${x(baseI)}" x2="${x(baseI)}" y1="${top - 30}" y2="${y2top + h2}"/><text class="axis now" x="${x(baseI)}" y="${H - 4}" text-anchor="middle">current</text>` : ""}
      <polyline class="det-line" points="${pts}"/>
      ${rows.map((r, i) => `<circle class="det-dot ${r === best ? "best" : ""}" cx="${x(i)}" cy="${y1(r?.detection_rate)}" r="${r === best ? 6 : 4}"><title>${esc(fmtValue(p, vals[i]))}: ${esc(pct(r?.detection_rate))} detected</title></circle>
        <text class="axis val" x="${x(i)}" y="${y1(r?.detection_rate) - 12}" text-anchor="middle">${esc(pct(r?.detection_rate))}</text>`).join("")}
      <text class="axis cap" x="0" y="${y2top - 26}">False alarms</text>
      <line class="grid-line" x1="${L}" x2="${W - R}" y1="${y2top + h2}" y2="${y2top + h2}"/>
      ${rows.map((r, i) => {
        const fa = r?.false_alarms || 0;
        const bh = fa ? Math.max(3, (fa / maxFa) * h2) : 0;
        const bw = Math.min(46, step * 0.5);
        return `${fa ? `<rect class="fa-bar" x="${x(i) - bw / 2}" y="${y2top + h2 - bh}" width="${bw}" height="${bh}" rx="3"/>` : `<line class="fa-zero" x1="${x(i) - 8}" x2="${x(i) + 8}" y1="${y2top + h2 - 1}" y2="${y2top + h2 - 1}"/>`}
          <text class="axis val" x="${x(i)}" y="${y2top + h2 - bh - 8}" text-anchor="middle">${esc(num(fa))}</text>
          <text class="axis ${i === baseI ? "val" : ""}" x="${x(i)}" y="${H - 22}" text-anchor="middle">${esc(fmtValue(p, vals[i]))}</text>`;
      }).join("")}
    </svg>`;
  }

  function heat(doc, [pa, pb]) {
    const best = bestRow(doc.rows, doc.baseline);
    const cell = (va, vb) => {
      const r = doc.rows.find((x) => x[pa] === va && x[pb] === vb);
      if (!r) return `<td></td>`;
      const isBase = va === doc.baseline[pa] && vb === doc.baseline[pb];
      const d = r.detection_rate ?? 0;
      return `<td class="heat-cell ${isBase ? "base" : ""} ${r === best ? "best" : ""}" style="--d:${d}" title="${esc(fmtValue(pa, va))} · ${esc(fmtValue(pb, vb))}">
        <b>${esc(pct(r.detection_rate))}</b><span>${esc(num(r.false_alarms))} false</span></td>`;
    };
    return `<div class="heat-wrap"><table class="heat">
      <thead><tr><th class="corner"><span>${esc(shortName(pa))} ↓</span><span>${esc(shortName(pb))} →</span></th>
        ${doc.grid[pb].map((v) => `<th>${esc(fmtValue(pb, v))}</th>`).join("")}</tr></thead>
      <tbody>${doc.grid[pa].map((va) => `<tr><th>${esc(fmtValue(pa, va))}</th>${doc.grid[pb].map((vb) => cell(va, vb)).join("")}</tr>`).join("")}</tbody>
    </table></div>
    <div class="legend" style="margin-top:16px"><span><i style="background:var(--vermilion);height:10px;width:10px;border-radius:3px"></i>Brighter = more attacks caught</span>
      <span><i style="border:1px solid var(--bone);height:10px;width:10px;border-radius:3px;background:none"></i>Current settings</span>
      <span><i style="background:var(--moss);height:10px;width:10px;border-radius:3px"></i>Best</span></div>`;
  }

  function paintHistory() {
    const box = el.querySelector("#history");
    if (!sweeps.length) {
      box.innerHTML = `<div class="card-label"><span>Earlier sweeps</span></div><p class="hint" style="margin:16px 0 0">Your past sweeps will show up here.</p>`;
      return;
    }
    box.innerHTML = `<div class="card-label"><span>Earlier sweeps</span><span>${esc(num(sweeps.length))}</span></div>
      <div class="wrap-table" style="margin-top:14px"><table class="ledger"><thead><tr><th>Settings</th><th>Capture</th><th class="r">Tried</th><th class="r">Best caught</th><th class="r">When</th></tr></thead>
      <tbody>${sweeps.map((s) => `<tr class="link ${shown && shown.id === s.id ? "current-row" : ""}" data-id="${esc(s.id)}" tabindex="0">
        <td>${Object.keys(s.grid || {}).map((p) => esc(shortName(p))).join(" × ")}</td>
        <td class="mono">${esc(s.pcap)}</td><td class="r">${esc(num(s.combinations))}</td>
        <td class="r">${esc(pct(s.best?.detection_rate))}</td><td class="r dim">${esc(ago(s.created))}</td></tr>`).join("")}</tbody></table></div>`;
    box.querySelectorAll("tr[data-id]").forEach((tr) => {
      const go = () => show(tr.dataset.id);
      tr.addEventListener("click", go);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    });
  }

  paintThresholds();
  paintForm();
  paintHistory();
  if (job && job.state === "finished" && job.sweep_id) await show(job.sweep_id);
  else if (sweeps.length) await show(sweeps[0].id);
  else paintResult();
  if (job && RUNNING.includes(job.state)) poll();

  let lastW = 0;
  resizeObs = new ResizeObserver(() => {
    const w = el.querySelector("#sweep-viz")?.clientWidth || 0;
    if (Math.abs(w - lastW) > 4) { lastW = w; drawViz(); }
  });
  resizeObs.observe(el);
  return () => {
    clearTimeout(timer);
    resizeObs.disconnect();
  };
}
