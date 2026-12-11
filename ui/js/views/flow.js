import { api } from "../api.js";
import { esc, num, bytes, clock, dateTime, duration, stateTag, endpoint, runTitle } from "../format.js";
import { colorPacket } from "./alert.js";

const STATE_TEXT = {
  ESTABLISHED: "They shook hands and the connection is still open.",
  CLOSED: "Connected, did its thing, and closed normally.",
  CLOSING: "One side has started hanging up.",
  SYN_SENT: "The client knocked, but hadn't heard back yet.",
  REJECTED: "The server said no.",
  TIMEOUT: "The client knocked and nobody ever answered.",
  RESET: "The connection got cut off with a reset.",
  MIDSTREAM: "This connection was already going before we started listening.",
  ACTIVE: "UDP or ICMP traffic, so there's no proper connection to track.",
};

export async function renderFlow(el, [runId, flowId]) {
  const [f, run] = await Promise.all([
    api.get(`/runs/${runId}/flows/${flowId}`, { packets: 1000 }),
    api.get(`/runs/${runId}`),
  ]);
  const total = f.bytes_c2s + f.bytes_s2c;
  const share = total ? (f.bytes_c2s / total) * 100 : 50;
  const why = f.failure_reason ? ` Reason: ${f.failure_reason}.` : "";

  el.innerHTML = `
    <div class="crumbs"><a href="#/runs">Archive</a><span>/</span><a href="#/run/${esc(runId)}">${esc(runTitle(run.name))}</a>
      <span>/</span><span>Flow ${esc(f.id)}</span></div>
    <div style="display:flex;gap:10px;align-items:center;margin-top:30px;flex-wrap:wrap">
      ${stateTag(f.state)}<span class="tag">${esc(f.proto)}</span><span class="tag info">${esc(f.app_proto)}</span></div>
    <h1 class="headline mono" style="font-family:var(--mono);font-size:clamp(22px,2.8vw,38px);letter-spacing:-.01em">
      ${endpoint(f.client_ip, f.client_port)} <span class="faint">→</span> ${endpoint(f.server_ip, f.server_port)}</h1>
    <p class="lede" style="margin-top:18px">${esc((STATE_TEXT[f.state] || "") + why)}</p>
    <dl class="facts">
      <div class="fact"><dt>Started</dt><dd>${esc(dateTime(f.first_ts))}</dd></div>
      <div class="fact"><dt>Lasted</dt><dd>${esc(duration(f.last_ts - f.first_ts))}</dd></div>
      <div class="fact"><dt>Packets</dt><dd>${esc(num(f.pkts_c2s))} → · ← ${esc(num(f.pkts_s2c))}</dd></div>
      <div class="fact"><dt>Bytes</dt><dd>${esc(bytes(f.bytes_c2s))} → · ← ${esc(bytes(f.bytes_s2c))}</dd></div>
      <div class="fact"><dt>Handshake</dt><dd>${f.handshake_rtt !== null && f.handshake_rtt !== undefined ? esc(duration(f.handshake_rtt)) : "—"}</dd></div>
      <div class="fact"><dt>Between</dt><dd><a class="mono" href="#/run/${esc(runId)}/pair/${encodeURIComponent(f.client_ip)}/${encodeURIComponent(f.server_ip)}">see all their traffic →</a></dd></div>
      <div class="fact"><dt>SYN · SYN-ACK · RST</dt><dd class="mono">${esc(f.syn_count ?? 0)} · ${esc(f.synack_count ?? 0)} · ${esc(f.rst_count ?? 0)}</dd></div>
    </dl>

    <section class="section">
      <header class="section-head"><div class="num">01</div><h2 class="section-title">What it is</h2>
        <p class="section-note">How we worked out the protocol, and which way the data went.</p></header>
      <div class="grid g2">
        <div class="glass card"><div class="card-label"><span>Classification</span><span>${esc(f.app_method)}</span></div>
          <div class="figure">${esc(f.app_proto)}</div>
          <div class="figure-sub">${esc(f.app_reason || "")}</div></div>
        <div class="glass card"><div class="card-label"><span>Direction</span><span>client · server</span></div>
          <div class="figure">${esc(share.toFixed(0))}<small>% from the client</small></div>
          <div class="meter"><div class="meter-track"><div class="meter-fill" style="width:${share.toFixed(1)}%;background:var(--tide)"></div></div>
            <div class="meter-scale"><span>${esc(f.client_ip)}</span><span>${esc(f.server_ip)}</span></div></div></div>
      </div>
    </section>

    <section class="section">
      <header class="section-head"><div class="num">02</div><h2 class="section-title">Packets</h2>
        <p class="section-note">Every packet in this conversation, in order. The arrows show who sent it.</p></header>
      <div class="glass card">
        <div class="card-label"><span>${esc(num(f.packets.length))} packets${f.packets.length >= 1000 ? " (first 1,000)" : ""}</span><span>+ time since first packet</span></div>
        ${f.packets.length ? `<div class="wrap-table" style="margin-top:14px"><table class="ledger">
          <thead><tr><th>No.</th><th>Time</th><th class="r">+</th><th></th><th class="r">Bytes</th><th>Packet</th></tr></thead>
          <tbody>${f.packets.map((p) => {
            const out = p.src === f.client_ip && (f.client_port === null || p.sport === f.client_port);
            return `<tr><td class="mono faint">${esc(p.id)}</td><td class="mono dim">${esc(clock(p.ts, true))}</td>
              <td class="r mono dim">${esc((p.ts - f.first_ts).toFixed(4))}</td>
              <td class="mono" style="color:${out ? "var(--tide)" : "var(--sodium)"}">${out ? "→" : "←"}</td>
              <td class="r mono">${esc(p.length)}</td><td class="mono">${colorPacket(p.info)}</td></tr>`;
          }).join("")}</tbody></table></div>`
          : `<div class="empty">No packets saved for this one.<small>Saving packets might be switched off in the config.</small></div>`}
      </div>
    </section>
    <div style="display:flex;justify-content:space-between;gap:12px;margin-top:64px;flex-wrap:wrap">
      <a class="pill" href="#/run/${esc(runId)}">← Back to ${esc(runTitle(run.name))}</a>
      <a class="pill" href="#/run/${esc(runId)}/pair/${encodeURIComponent(f.client_ip)}/${encodeURIComponent(f.server_ip)}">Everything between these two <span class="arrow">→</span></a></div>`;
}
