git // Router and shell. Routes:
//   #/                         home
//   #/capture                  capture (live, replay, file)
//   #/runs                     archive
//   #/run/<id>                 run dossier
//   #/run/<id>/alert/<n>       alert explanation
//   #/run/<id>/flow/<n>        flow detail
//   #/run/<id>/pair/<a>/<b>    everything between two hosts (a or b may be left out to pick them)
//   #/tuning                   thresholds and sweeps
import { esc, compact } from "./format.js";
import { connectLive, onLive, live, isRunning } from "./live.js";
import { renderHome } from "./views/home.js";
import { renderLive } from "./views/live.js";
import { renderRuns } from "./views/runs.js";
import { renderRun } from "./views/run.js";
import { renderAlert } from "./views/alert.js";
import { renderFlow } from "./views/flow.js";
import { renderPair } from "./views/pair.js";
import { renderTuning } from "./views/tuning.js";

const view = document.getElementById("view");
let cleanup = null;
let renderToken = 0;

const routes = [
  [/^\/?$/, "home", () => renderHome],
  [/^\/capture\/?$/, "capture", () => renderLive],
  [/^\/runs\/?$/, "runs", () => renderRuns],
  [/^\/tuning\/?$/, "tuning", () => renderTuning],
  [/^\/run\/([\w-]+)\/alert\/(\d+)\/?$/, "runs", () => renderAlert],
  [/^\/run\/([\w-]+)\/flow\/(\d+)\/?$/, "runs", () => renderFlow],
  [/^\/run\/([\w-]+)\/pair(?:\/([^/]+))?(?:\/([^/]+))?\/?$/, "runs", () => renderPair],
  [/^\/run\/([\w-]+)\/?$/, "runs", () => renderRun],
];

export function navigate(hash) {
  if (location.hash === hash) route();
  else location.hash = hash;
}

async function route() {
  const path = decodeURIComponent(location.hash.replace(/^#/, "") || "/");
  const token = ++renderToken;
  if (cleanup) { try { cleanup(); } catch { /* ignore */ } cleanup = null; }
  const match = routes.map(([re, nav, fn]) => [path.match(re), nav, fn]).find(([m]) => m);
  document.querySelectorAll("[data-nav]").forEach((a) =>
    a.classList.toggle("on", match ? a.dataset.nav === match[1] : false));
  moveIndicator();
  view.innerHTML = "";
  window.scrollTo({ top: 0 });
  if (!match) {
    view.innerHTML = notFound("There's nothing at this address. Maybe the link is old?");
    return;
  }
  const [m, , fn] = match;
  const container = document.createElement("div");
  container.className = "view";
  view.appendChild(container);
  try {
    const result = await fn()(container, m.slice(1), { isCurrent: () => token === renderToken });
    if (token === renderToken) cleanup = typeof result === "function" ? result : null;
    else if (typeof result === "function") result();
  } catch (err) {
    if (token !== renderToken) return;
    console.error(err);
    container.innerHTML = notFound(err.message || String(err), err.status);
  }
}

function notFound(message, status) {
  return `<section class="hero">
    <div class="kicker">${status ? `Error ${esc(status)}` : "Nothing here"}</div>
    <h1 class="display" style="font-size:clamp(44px,6vw,88px)">Hmm, <em>nothing here.</em></h1>
    <p class="lede">${esc(message)}</p>
    <p style="margin-top:28px"><a class="pill" href="#/">Back to home <span class="arrow">→</span></a></p>
  </section>`;
}

// ---------------------------------------------------------------- top-bar pulse
const pulse = document.getElementById("pulse");
function paintPulse() {
  const label = pulse.querySelector("span");
  pulse.className = "pulse";
  if (!live.connected) {
    pulse.classList.add("down");
    label.textContent = "Server offline";
  } else if (isRunning() && live.status.kind === "file") {
    pulse.classList.add("live");
    const p = live.status.snapshot?.progress;
    label.textContent = p !== undefined && p !== null ? `Analysing · ${Math.round(p * 100)}%` : "Analysing";
  } else if (isRunning()) {
    pulse.classList.add("live");
    const pps = live.status.snapshot?.rates?.avg_pps;
    label.textContent = pps !== undefined ? `Live · ${compact(pps)} pkt/s` : "Live";
  } else {
    label.textContent = "Idle";
  }
}
onLive(paintPulse);

// A soft gradient pill slides under the current page's link
const indicator = document.querySelector(".nav-ind");
function moveIndicator() {
  const on = document.querySelector(".nav a.on");
  if (!indicator) return;
  if (!on) { indicator.classList.remove("ready"); return; }
  indicator.style.width = `${on.offsetWidth}px`;
  indicator.style.transform = `translateX(${on.offsetLeft}px)`;
  requestAnimationFrame(() => indicator.classList.add("ready"));
}
window.addEventListener("resize", moveIndicator);
document.fonts?.ready.then(moveIndicator);

// The bar firms up once the page scrolls
const bar = document.querySelector(".bar");
const compact_ = () => bar.classList.toggle("compact", window.scrollY > 40);
window.addEventListener("scroll", compact_, { passive: true });
compact_();

window.addEventListener("hashchange", route);
connectLive();
paintPulse();
route();
