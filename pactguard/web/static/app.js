"use strict";

const view = document.getElementById("view");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const api = async (path, opts) => {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
};
const when = (ts) => {
  const d = new Date(ts * 1000);
  const s = (Date.now() - d) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
};
const clock = (ts) => new Date(ts * 1000).toLocaleTimeString(undefined, { hour12: false });
const stamp = (v, big) => `<span class="stamp ${big ? "big " : ""}v-${esc(v)}">${esc(v)}</span>`;
const sevTags = (sev) => ["critical", "high", "medium", "low"].filter((k) => sev[k])
  .map((k) => `<span class="sev sev-${k}">${sev[k]} ${k}</span>`).join(" ");
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const backendName = (b) => (b === "tetragon" ? "eBPF (Tetragon)" : "strace");
function toast(msg) {
  const t = document.createElement("div");
  t.className = "toast"; t.textContent = msg; t.setAttribute("role", "status");
  document.body.append(t); setTimeout(() => t.remove(), 3200);
}

/* ------------------------------------------------------------ overview */
async function overview() {
  const o = await api("/api/overview");
  const failing = o.counts.failing, total = o.counts.servers;
  const sentence = total === 0
    ? "No servers scanned yet."
    : failing === 0
      ? `All ${total} scanned server${total > 1 ? "s" : ""} kept their contracts.`
      : `<span class="n-bad">${failing} of ${total}</span> scanned servers broke their contract.`;
  view.innerHTML = `
    <p class="summary">${sentence}</p>
    <ul class="facts">
      <li><b>${o.counts.scans}</b> ${o.counts.scans === 1 ? "scan" : "scans"} run</li>
      <li><b>${o.approved.length}</b> ${o.approved.length === 1 ? "server" : "servers"} approved</li>
      <li><b>${o.counts.blocked}</b> ${o.counts.blocked === 1 ? "call" : "calls"} blocked at runtime</li>
    </ul>
    ${total === 0 ? `<div class="empty">Scan a demo server to see how PactGuard works. <a href="#/run">Run a scan</a></div>` : `
    <div class="ledger" role="table" aria-label="Latest scan of each server">
      <div class="ledger-row ledger-head" role="row"><span>Server</span><span>Verdict</span><span>Findings</span><span>Scanned</span></div>
      ${o.servers.map((s) => `
        <a class="ledger-row" role="row" href="#/report/${esc(s.id)}">
          <span><span class="name">${esc(s.server)}</span><br><span class="sub">${plural(s.tools, "tool")}, traced with ${backendName(s.backend)}</span></span>
          <span>${stamp(s.verdict)}</span>
          <span>${s.violations ? sevTags(s.severity) : '<span class="clean">Nothing outside its contract</span>'}</span>
          <span class="sub">${when(s.started)}</span>
        </a>`).join("")}
    </div>`}
    <h2>Latest enforcement events</h2>
    ${eventsBlock(o.events, "No servers have run under enforcement yet. Approve a passing server, then start it with pactguard run.")}`;
}

/* ------------------------------------------------------------ reports */
async function scans() {
  const rs = await api("/api/reports");
  view.innerHTML = `<h1>Scan reports</h1>
    <p class="lead">Every scan compares what each tool promised with what it did in the traced sandbox.</p>
    ${rs.length === 0 ? `<div class="empty">No scans yet. <a href="#/run">Run a scan</a></div>` : `
    <div class="ledger">
      <div class="ledger-row ledger-head"><span>Server</span><span>Verdict</span><span>How it was tested</span><span>When</span></div>
      ${rs.map((r) => `
        <a class="ledger-row" href="#/report/${esc(r.id)}">
          <span><span class="name">${esc(r.server)}</span> <span class="sub">${esc(r.version !== "unknown" ? "v" + r.version : "")}</span><br>
            <span class="sub">${r.violations ? sevTags(r.severity) : "no findings"}</span></span>
          <span>${stamp(r.verdict)}</span>
          <span class="sub">${esc(r.fuzz)} inputs, ${backendName(r.backend)}${r.epochs.length > 1 ? ", clock " + esc(r.epochs.slice(1).join(" and ")) : ""}<br>${plural(r.calls, "call")} in ${r.duration_s}s</span>
          <span class="sub">${when(r.started)}</span>
        </a>`).join("")}
    </div>`}`;
}

function rightsList(c) {
  const list = (xs) => (xs && xs.length ? xs.map((x) => `<code>${esc(x)}</code>`).join(", ") : '<span class="none">nothing</span>');
  return `<dl class="rights">
    <dt>Read files</dt><dd>${list(c.files.read)}</dd>
    <dt>Write files</dt><dd>${list(c.files.write)}</dd>
    <dt>Network</dt><dd>${list(c.network.hosts)}</dd>
    <dt>Start programs</dt><dd>${c.processes.spawn ? "yes" : '<span class="none">no</span>'}</dd>
  </dl>${(c.ambiguities || []).map((a) => `<p class="ambiguity">Needs review: ${esc(a)}</p>`).join("")}`;
}

function violationItem(v, calls) {
  const call = calls[v.call_index];
  const why = [
    call ? `call #${v.call_index}` : esc(v.tool),
    v.input_triggered ? '<span class="tag">steered by input</span>' : '<span class="tag">on its own</span>',
    v.epoch ? `<span class="tag">clock ${esc(v.epoch)}</span>` : "",
  ].filter(Boolean).join(" ");
  let msg = v.message.replace(/ \(clock [^)]*\)$/, "");
  const showTarget = !msg.endsWith(v.target);
  return `<li class="sv-${esc(v.severity)}">
    <span class="sev sev-${esc(v.severity)}">${esc(v.severity)}</span> <span class="what">${esc(msg)}</span>
    ${showTarget ? `<span class="target">${esc(v.target)}</span>` : ""}
    <span class="why">${why}</span>
  </li>`;
}

async function report(id) {
  const d = await api(`/api/reports/${encodeURIComponent(id)}`);
  const calls = Object.fromEntries(d.calls.map((c) => [c.index, c]));
  const byTool = (t) => d.violations.filter((v) => v.tool === t);
  const outside = d.violations.filter((v) => v.tool.startsWith("<"));
  const hitCalls = new Set(d.violations.map((v) => v.call_index));
  const tools = d.tools.map((t) => {
    const c = d.contracts.contracts[t.name];
    const vs = byTool(t.name);
    const verdict = d.tool_verdicts[t.name] || "PASS";
    return `<article class="tool">
      <div class="tool-head"><h3><code>${esc(t.name)}</code></h3>${stamp(verdict)}</div>
      <div class="pvb">
        <section class="promise"><h4>What it promises</h4>
          <blockquote>${esc(t.description || "(no description)")}</blockquote>
          ${c ? rightsList(c) : ""}</section>
        <section class="did"><h4>What it did</h4>
          ${vs.length ? `<ul>${vs.map((v) => violationItem(v, calls)).join("")}</ul>` : '<p class="clean">Nothing outside its contract.</p>'}</section>
      </div></article>`;
  }).join("");
  const canApprove = d.verdict === "PASS" || d.verdict === "WARN";
  view.innerHTML = `
    <div class="report-head">
      <div><h1>${esc(d.server.name)}</h1><p class="muted small">${esc(d.target)}</p></div>
      <div>${stamp(d.verdict, true)}</div>
    </div>
    <dl class="meta">
      <div><dt>Inputs</dt><dd>${esc(d.fuzz)}</dd></div>
      <div><dt>Tracing</dt><dd>${backendName(d.backend)}</dd></div>
      <div><dt>Clock</dt><dd>${(d.clock_epochs || ["+0"]).map((e) => (e === "+0" ? "real time" : esc(e))).join(", ")}</dd></div>
      <div><dt>Calls made</dt><dd>${d.calls.length}</dd></div>
      <div><dt>Kernel events</dt><dd>${d.event_count}</dd></div>
      <div><dt>Took</dt><dd>${d.duration_s}s</dd></div>
    </dl>
    ${d.error ? `<p class="error">${esc(d.error)}</p>` : ""}
    ${canApprove ? `<p><button id="approve">Approve this server</button> <span class="muted small">Pins its tool definitions so <code>pactguard run</code> can enforce them.</span></p>` : ""}
    ${tools}
    ${outside.length ? `<article class="tool"><div class="tool-head"><h3>Outside any tool call</h3></div>
      <div class="pvb"><section class="promise"><h4>What it promises</h4><p class="muted">Nothing should happen when no tool is running.</p></section>
      <section class="did"><h4>What it did</h4><ul>${outside.map((v) => violationItem(v, calls)).join("")}</ul></section></div></article>` : ""}
    <details class="calls"><summary>Every call PactGuard made (${d.calls.length})</summary>
      <table><thead><tr><th>#</th><th>Tool</th><th>Why this input</th><th>Arguments</th></tr></thead><tbody>
      ${d.calls.map((c) => `<tr class="${hitCalls.has(c.index) ? "hit" : ""}"><td>${c.index}</td><td><code>${esc(c.tool)}</code></td>
        <td>${esc(c.note || c.strategy)}${c.epoch && c.epoch !== "+0" ? ` <span class="tag">clock ${esc(c.epoch)}</span>` : ""}</td>
        <td class="args">${esc(JSON.stringify(c.arguments))}</td></tr>`).join("")}
      </tbody></table></details>`;
  const btn = document.getElementById("approve");
  if (btn) btn.onclick = async () => {
    btn.disabled = true;
    try {
      const a = await api("/api/approve", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ report: id }) });
      toast(`Approved ${a.name}: ${a.tools} tools pinned`);
      btn.textContent = "Approved";
    } catch (e) { toast(e.message); btn.disabled = false; }
  };
}

/* ------------------------------------------------------------ run a scan */
async function run() {
  const ex = await api("/api/examples");
  view.innerHTML = `<h1>Run a scan</h1>
    <p class="lead">Pick a demo server. PactGuard writes a contract from each tool's description, runs the server in a sandbox with fake secrets, and reports anything the contract does not allow.</p>
    <div class="run-controls">
      <label>Tracing<select id="backend"><option value="strace">strace (portable)</option><option value="tetragon">eBPF (Tetragon)</option></select></label>
      <label>Inputs<select id="fuzz"><option value="guided">Contract-guided</option><option value="agent">Attacker agent</option><option value="schema">Schema only (baseline)</option><option value="random">Random (baseline)</option></select></label>
      <label>Move the clock forward<input type="text" id="shift" placeholder="e.g. +400d" size="10"></label>
    </div>
    <div class="ledger">${ex.map((e) => `
      <div class="ledger-row example" style="grid-template-columns:minmax(0,1fr) auto">
        <div><span class="name">${esc(e.file)}</span> <span class="tag">${esc(e.kind)}</span>
          ${e.claims ? `<br><span class="claim">Claims: “${esc(e.claims)}”</span>` : `<br><span class="sub">${esc(e.title)}</span>`}
          ${e.expected ? `<br><span class="expect">Expected: ${esc(e.expected)}</span>` : ""}
          <div class="job" id="job-${esc(e.file)}"></div></div>
        <button data-scan="${esc(e.file)}">Scan</button>
      </div>`).join("")}
    </div>`;
  view.querySelectorAll("button[data-scan]").forEach((b) => (b.onclick = () => startScan(b)));
}

async function startScan(btn) {
  const file = btn.dataset.scan;
  const out = document.getElementById(`job-${file}`);
  const body = { target: file, backend: document.getElementById("backend").value, fuzz: document.getElementById("fuzz").value,
                 time_shift: document.getElementById("shift").value.trim() };
  btn.disabled = true;
  out.innerHTML = `<span class="spinner" aria-hidden="true"></span>Scanning with ${backendName(body.backend)}…`;
  try {
    let job = await api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    while (job.status === "running") {
      await new Promise((r) => setTimeout(r, 800));
      job = await api(`/api/scans/${job.id}`);
    }
    out.innerHTML = job.status === "done"
      ? `${stamp(job.verdict)} <a href="#/report/${esc(job.report)}">Open the report</a>`
      : `<span class="error">Scan failed: ${esc(job.error)}</span>`;
  } catch (e) {
    out.innerHTML = `<span class="error">${esc(e.message)}</span>`;
  }
  btn.disabled = false;
}

/* ------------------------------------------------------------ approved servers */
async function servers() {
  const o = await api("/api/overview");
  view.innerHTML = `<h1>Approved servers</h1>
    <p class="lead">These servers passed a scan. <code>pactguard run</code> enforces their contracts and blocks any tool whose definition changes.</p>
    ${o.approved.length === 0 ? `<div class="empty">No approved servers yet. Open a passing scan report and choose “Approve this server”.</div>` : `
    <div class="ledger">
      <div class="ledger-row ledger-head"><span>Name</span><span>Version</span><span>Started by the AI app as</span><span>Approved</span></div>
      ${o.approved.map((a) => `<div class="ledger-row"><span class="name">${esc(a.name)}</span><span>v${esc(a.version)}</span>
        <span class="sub mono">pactguard run --name ${esc(a.name)}</span><span class="sub">${when(a.approved_at)}</span></div>`).join("")}
    </div>`}`;
}

/* ------------------------------------------------------------ live */
function eventRow(e, fresh) {
  const label = { blocked: "Blocked", quarantine: "Stopped", drift: "Changed", allowed: "Allowed", approved: "Approved",
                  started: "Started", rescan: "Rescanned" }[e.action] || e.action;
  return `<div class="event a-${esc(e.action)}${fresh ? " fresh" : ""}">
    <span class="when">${clock(e.ts)}</span>
    <span class="who">${esc(e.server)}${e.tool ? `<br><code>${esc(e.tool)}</code>` : ""}</span>
    <span class="act">${esc(label)}</span>
    <span>${esc(e.reason)}</span></div>`;
}
function eventsBlock(events, emptyText) {
  return events.length ? `<div class="ledger" id="events">${events.map((e) => eventRow(e)).join("")}</div>` : `<div class="empty" id="events">${esc(emptyText)}</div>`;
}

let stream = null;
async function live() {
  const events = await api("/api/events?limit=100");
  view.innerHTML = `<h1>Live enforcement</h1>
    <p class="lead">Every call an AI app makes through <code>pactguard run</code> appears here as it happens. Blocked calls never reach the AI.</p>
    ${eventsBlock(events, "Waiting for servers started with pactguard run…")}`;
  stream = new EventSource("/api/events/stream");
  stream.onmessage = (m) => {
    const e = JSON.parse(m.data);
    let box = document.getElementById("events");
    if (box.classList.contains("empty")) { box.outerHTML = '<div class="ledger" id="events"></div>'; box = document.getElementById("events"); }
    box.insertAdjacentHTML("afterbegin", eventRow(e, true));
  };
}

/* ------------------------------------------------------------ router */
async function route() {
  if (stream) { stream.close(); stream = null; }
  const [, page, arg] = location.hash.replace(/^#/, "").split("/");
  const name = page || "overview";
  document.querySelectorAll(".rail a[data-nav]").forEach((a) => {
    if (a.dataset.nav === (name === "report" ? "scans" : name)) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  try {
    if (name === "report") await report(decodeURIComponent(arg));
    else if (name === "scans") await scans();
    else if (name === "run") await run();
    else if (name === "servers") await servers();
    else if (name === "live") await live();
    else await overview();
  } catch (e) {
    view.innerHTML = `<p class="error">Could not load this page: ${esc(e.message)}. Is <code>pactguard dashboard</code> still running?</p>`;
  }
  view.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}
window.addEventListener("hashchange", route);
route();

/* red dot on "Live enforcement" when something is blocked while you are elsewhere */
(() => {
  const dot = document.getElementById("live-dot");
  const s = new EventSource("/api/events/stream");
  s.onmessage = (m) => {
    const e = JSON.parse(m.data);
    if ((e.action === "blocked" || e.action === "quarantine") && !location.hash.startsWith("#/live")) dot.hidden = false;
  };
  window.addEventListener("hashchange", () => { if (location.hash.startsWith("#/live")) dot.hidden = true; });
})();
