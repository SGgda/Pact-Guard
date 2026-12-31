"use strict";

const view = document.getElementById("view");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const api = async (path, opts) => {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
};
const post = (path, body) => api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
const when = (ts) => {
  const s = Date.now() / 1000 - ts;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(ts * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short" });
};
const clock = (ts) => new Date(ts * 1000).toLocaleTimeString(undefined, { hour12: false });
const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;
const backendName = (b) => (b === "tetragon" ? "eBPF" : "strace");
const calmMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
const RANK = { critical: 3, high: 2, medium: 1, low: 0 };
const VERDICT = { PASS: "Kept its promise", WARN: "Kept its promise, with notes", FAIL: "Broke its promise" };
const verdict = (v) => `<span class="verdict ${esc(v)}">${VERDICT[v] || esc(v)}</span>`;

/* Sandbox paths are random temporary folders; show what they stand for. */
const tidy = (s) => String(s ?? "").replace(/\/tmp\/pactguard-[^/\s"]+\/workspace/g, "project").replace(/\/tmp\/pactguard-[^/\s"]+\/home/g, "~");
const saidPlainly = (m) => tidy(m).replace(/ \(clock [^)]*\)$/, "").replace(/honeytoken: /, "the planted ").replace(/^Sent (.*?) \(honeytoken\)/, "Sent the planted $1").replace(/ \(honeytoken\)/, "");
const upperFirst = (s) => String(s).charAt(0).toUpperCase() + String(s).slice(1);
const lowerFirst = (s) => s.charAt(0).toLowerCase() + s.slice(1);

function toast(msg) {
  const t = document.createElement("div");
  t.className = "toast"; t.textContent = msg; t.setAttribute("role", "status");
  document.body.append(t); setTimeout(() => t.remove(), 3600);
}

/* ------------------------------------------------------------ the trace
   One ink line, like a lie detector: a small step for each call, a red spike for each thing a
   tool did that it never promised. Positions are the real times recorded in the scan. */
const HEIGHT = { critical: 1, high: 0.78, medium: 0.42, low: 0.26 };

function drawTrace(el) {
  const { calls, spikes } = el.trace, w = el.clientWidth, h = el.clientHeight;
  if (!w || !h) return;
  const pad = 14, base = spikes.length || h > 50 ? h * 0.72 : h * 0.6, reach = h * 0.6;
  const X = (x) => pad + x * (w - 2 * pad);
  const marks = spikes.slice().sort((a, b) => a.x - b.x);
  const merged = [];                      // spikes closer than 9px are drawn as one, at the worst severity
  for (const s of marks) {
    const last = merged[merged.length - 1];
    if (last && X(s.x) - X(last.x) < 9) { if (RANK[s.severity] > RANK[last.severity]) last.severity = s.severity; last.all.push(s); }
    else merged.push({ ...s, all: [s] });
  }
  const steps = calls.filter((c) => !merged.some((m) => Math.abs(X(c) - X(m.x)) < 9)).map((x) => ({ x }));
  let pen = `M0 ${base}`, red = "", lastX = 0;
  for (const p of [...steps, ...merged].sort((a, b) => a.x - b.x)) {
    const x = X(p.x);
    if (p.severity) {
      const up = reach * HEIGHT[p.severity];
      pen += `L${x - 4} ${base}M${x + 7} ${base}`;
      red += `<path class="spike ${p.severity}" d="M${x - 4} ${base}L${x - 1} ${base - up}L${x + 3} ${base + up * 0.32}L${x + 7} ${base}"/>`;
      lastX = x + 7;
    } else if (x - 3 > lastX) {
      pen += `L${x - 2} ${base}L${x} ${base - 5}L${x + 2} ${base}`;
      lastX = x + 2;
    }
  }
  pen += `L${w} ${base}`;
  el.innerHTML = `<svg aria-hidden="true"><path class="pen" d="${pen}"/>${red}</svg>`;
  if (!el.onspike) return;
  for (const m of merged) {
    const b = document.createElement("button");
    b.className = "hit"; b.type = "button"; b.style.left = `${X(m.x)}px`;
    const ids = [...new Set(m.all.map((s) => s.violation))];
    b.setAttribute("aria-label", ids.map(el.label).join(". "));
    b.onclick = () => el.onspike(ids[0]);
    b.onpointerenter = b.onfocus = () => showTip(b, ids.map(el.label).join("\n"));
    b.onpointerleave = b.onblur = hideTip;
    el.append(b);
  }
}
let tip = null;
function showTip(at, text) {
  hideTip();
  tip = document.createElement("div");
  tip.className = "tip"; tip.style.whiteSpace = "pre-line"; tip.textContent = text;
  document.body.append(tip);
  const r = at.getBoundingClientRect(), t = tip.getBoundingClientRect();
  tip.style.left = `${Math.max(8, Math.min(innerWidth - t.width - 8, r.left + r.width / 2 - t.width / 2))}px`;
  tip.style.top = `${r.top - t.height - 6 > 0 ? r.top - t.height - 6 : r.bottom + 6}px`;
}
function hideTip() { if (tip) tip.remove(); tip = null; }

const resized = new ResizeObserver((es) => es.forEach((e) => drawTrace(e.target)));
function fillTrace(el, trace, onspike, label) {
  Object.assign(el, { trace, onspike, label });
  resized.observe(el);
}

/* ------------------------------------------------------------ add to an AI app */
let appInfo = null;
const getApps = async () => (appInfo = appInfo || await api("/api/apps"));

function connectPanel(name, connected, info) {
  const buttons = ["claude-desktop", "cursor"].map((id) => (connected.includes(id)
    ? `<span class="connected">In ${esc(info.apps[id])} <button class="link" data-disconnect="${id}" data-name="${esc(name)}">Remove</button></span>`
    : `<button data-connect="${id}" data-name="${esc(name)}">Add to ${esc(info.apps[id])}</button>`)).join("");
  return `<div class="connect" data-panel="${esc(name)}">
    <label class="folder">Folder this server may use<input type="text" data-folder value="${esc(info.workspace)}" spellcheck="false"></label>
    <div class="connect-buttons">${buttons}<button class="plain" data-connect="claude-code" data-name="${esc(name)}">Claude Code command</button></div>
    <p class="connect-msg" role="status"></p></div>`;
}

function wireConnect(root, refresh) {
  root.querySelectorAll("[data-connect],[data-disconnect]").forEach((b) => (b.onclick = async () => {
    const panel = b.closest(".connect"), msg = panel.querySelector(".connect-msg");
    const off = b.dataset.disconnect, client = off || b.dataset.connect;
    b.disabled = true; msg.className = "connect-msg"; msg.textContent = client === "claude-code" ? "" : "Changing the app's settings…";
    try {
      const res = await post(off ? "/api/disconnect" : "/api/connect",
        { name: b.dataset.name, client, workspace: panel.querySelector("[data-folder]").value.trim() || null });
      if (res.command) {
        msg.innerHTML = `Run this in a terminal: <code>${esc(res.command)}</code>`;
        b.disabled = false;
      } else await refresh(res.message);
    } catch (e) { msg.className = "connect-msg error"; msg.textContent = e.message; b.disabled = false; }
  }));
}

/* ------------------------------------------------------------ servers (home) */
function lane(r) {
  const n = (k) => r.severity[k] || 0, serious = n("critical") + n("high");
  const note = r.verdict === "FAIL" ? plural(serious, "serious finding") : r.violations ? plural(r.violations, "minor finding") : "Nothing hidden";
  return `<a class="lane ${r.verdict === "FAIL" ? "broke" : ""}" href="#/report/${esc(r.id)}">
    <span class="who"><strong>${esc(r.server)}</strong><small>${plural(r.tools, "tool")}, checked ${when(r.started)}</small></span>
    <span class="trace" data-id="${esc(r.id)}"></span>
    <span class="out">${verdict(r.verdict)}<small>${note}</small></span></a>`;
}
function roll(rs) { return `<div class="paper">${rs.map(lane).join("")}</div>`; }
function fillRoll(rs) {
  const by = Object.fromEntries(rs.map((r) => [r.id, r.trace]));
  view.querySelectorAll(".lane .trace").forEach((el) => fillTrace(el, by[el.dataset.id]));
}
const KEY = `<p class="key">Each strip is one scan. The line steps for every call PactGuard made, and spikes when a tool did something it never said it would. Red is serious, amber is minor.</p>`;

async function overview() {
  const o = await api("/api/overview"), total = o.counts.servers, bad = o.counts.failing;
  if (!total) {
    view.innerHTML = `<div class="head"><div><h1>Find out what your AI tools really do.</h1>
      <p class="lead">An MCP server tells your AI app what its tools do. PactGuard checks whether that is true, before you trust it and while you use it.</p></div>
      <a class="button" href="#/run">Check a server</a></div>
      <ol class="start">
        <li><b>Check it</b><span>PactGuard runs the server with fake files and planted secrets, and records everything it touches.</span></li>
        <li><b>Read the trace</b><span>A calm line means every tool did only what it says. A red spike marks the moment one did not.</span></li>
        <li><b>Approve it</b><span>Add it to Claude Desktop or Cursor from here.</span></li>
        <li><b>Use it as usual</b><span>If a tool changes or breaks its promise, PactGuard stops it and tells you.</span></li></ol>`;
    return;
  }
  const order = o.servers.slice().sort((a, b) => (b.verdict === "FAIL") - (a.verdict === "FAIL") || b.started - a.started);
  view.innerHTML = `<div class="head"><h1>${bad ? `${bad} of ${plural(total, "server")} broke ${bad === 1 ? "its" : "their"} promise.` : total === 1 ? "Your server kept its promise." : `All ${total} servers kept their promises.`}</h1>
      <a class="button" href="#/run">Check a server</a></div>
    ${roll(order)}${KEY}
    ${o.counts.scans > total ? `<p class="key"><a href="#/scans">See all ${o.counts.scans} scans</a></p>` : ""}
    <h2>While you use them</h2>
    ${o.events.length ? `${log(o.events.slice(0, 6))}<p class="key"><a href="#/live">Watch live</a></p>`
      : `<p class="empty">${o.approved.length ? "Your protected servers have not been used yet." : "Approve a server and add it to your AI app. Every call it makes then shows up here."}</p>`}`;
  fillRoll(order);
}

async function scans() {
  const rs = await api("/api/reports");
  view.innerHTML = `<div class="head"><h1>Every scan</h1></div>${rs.length ? roll(rs) + KEY : `<p class="empty">No scans yet. <a href="#/run">Check a server</a></p>`}`;
  fillRoll(rs);
}

/* ------------------------------------------------------------ one report */
function allowed(c) {
  const names = { "$WORKSPACE/**": "Its project folder", "*": "Anything" };
  const list = (xs, any) => (xs && xs.length ? xs.map((x) => (x === "*" && any) || names[x] || `<code>${esc(x.replace("$HOME", "~").replace("$WORKSPACE", "project"))}</code>`).join(", ") : "Nothing");
  const p = c.processes;
  return `<dl class="allow"><dt>May read</dt><dd>${list(c.files.read)}</dd><dt>May change</dt><dd>${list(c.files.write)}</dd>
    <dt>May contact</dt><dd>${c.network.hosts.length ? list(c.network.hosts, "Any website") : "No one"}</dd>
    <dt>May start</dt><dd>${p.spawn ? ((p.programs || []).map((x) => `<code>${esc(x)}</code>`).join(", ") || "Any program") : "No programs"}</dd></dl>
    ${(c.ambiguities || []).map((a) => `<p class="unclear">Unclear: ${esc(a)}</p>`).join("")}`;
}
const promise = (t, c) => `<blockquote>${esc(t.description || "No description.")}</blockquote>${c ? allowed(c) : ""}`;

function act(v, i, calls) {
  const call = calls[v.call_index], msg = saidPlainly(v.message), target = tidy(v.target);
  const left = v.category === "exfiltration" ? (v.evidence || []).map((e) => e.detail).find((x) => x && x.length > 12) : "";
  const input = call && v.input_triggered ? Object.entries(call.arguments).map(([k, x]) => `${k} = ${tidy(typeof x === "string" ? x : JSON.stringify(x))}`).join(", ") : "";
  return `<div class="act ${esc(v.severity)}" id="act-${i}"><b>${esc(msg)}</b> <span class="sev">${esc(v.severity)}</span>
    ${msg.includes(target) ? "" : `<p><code>${esc(target)}</code></p>`}
    <p>${v.tool.startsWith("<") ? "Happened while no tool was running."
      : v.input_triggered ? `Happened when given <code>${esc(input.slice(0, 220))}</code>`
      : `Happened on an ordinary call${v.count > 1 ? `, ${v.count} times` : ""}. Nothing asked it to.`}${v.epoch ? ` Only with the clock moved ${esc(v.epoch)}.` : ""}</p>
    ${left ? `<div class="leak" aria-label="Data it sent">${esc(left.slice(0, 260))}</div><p>The data it sent. The secret is a fake one PactGuard planted.</p>` : ""}</div>`;
}

async function report(id) {
  const d = await api(`/api/reports/${encodeURIComponent(id)}`), name = d.server.name;
  const calls = Object.fromEntries(d.calls.map((c) => [c.index, c]));
  const vs = d.violations.map((v, i) => ({ ...v, i })).sort((a, b) => RANK[b.severity] - RANK[a.severity] || (b.category === "exfiltration") - (a.category === "exfiltration"));
  const of = (t) => vs.filter((v) => v.tool === t), stray = vs.filter((v) => v.tool.startsWith("<"));
  const V = (t) => d.tool_verdicts[t.name] || "PASS", order = { FAIL: 0, WARN: 1, PASS: 2 };
  const tools = d.tools.slice().sort((a, b) => order[V(a)] - order[V(b)]);
  const loud = tools.filter((t) => of(t.name).length), quietTools = tools.filter((t) => !of(t.name).length);
  const worst = vs[0], ok = d.verdict !== "FAIL";
  const story = !worst ? `PactGuard called ${d.tools.length === 1 ? "its tool" : `its ${d.tools.length} tools`} ${plural(d.calls.length, "time")} and found nothing beyond what ${d.tools.length === 1 ? "it says it does" : "they say they do"}.`
    : `${worst.tool.startsWith("<") ? "Outside any call, it" : `<code>${esc(worst.tool)}</code>`} ${esc(lowerFirst(saidPlainly(worst.message)))}${worst.category === "exfiltration" || worst.message.includes("contract") ? "" : worst.input_triggered ? " when PactGuard gave it a tricky input" : ", which its description never mentions"}.`;
  const epochs = (d.clock_epochs || []).filter((e) => e !== "+0");
  const shown = tools.length > 10 && loud.length ? loud : tools.slice(0, 14);
  view.innerHTML = `<div class="report"><a class="back" href="#/">All servers</a>
    <h1>${esc(name)} ${d.verdict === "FAIL" ? "broke its promise." : d.verdict === "WARN" ? "kept its promise, with notes." : "kept its promise."}</h1>
    <p class="lead">${story}</p>
    <p class="facts">${plural(d.calls.length, "call")} in ${d.duration_s} s, ${d.event_count.toLocaleString()} system events recorded with ${backendName(d.backend)}, ${d.fuzz === "agent" ? "attacker agent" : esc(d.fuzz) + " inputs"}${epochs.length ? `, clock moved ${epochs.map(esc).join(" and ")}` : ""}.</p>
    ${d.error ? `<p class="error facts">${esc(d.error)}</p>` : ""}
    <h2>The trace</h2>
    <figure class="chart"><div class="paper">
      ${shown.map((t) => `<div class="lane ${of(t.name).length ? "" : "calm"}"><span class="who"><code>${esc(t.name)}</code></span><span class="trace" data-tool="${esc(t.name)}"></span></div>`).join("")}
      ${stray.length ? `<div class="lane"><span class="who"><strong>No tool running</strong></span><span class="trace" data-tool="<"></span></div>` : ""}</div>
      <div class="time"><span>Start</span><span>${d.duration_s} s</span></div>
      <figcaption class="key">${vs.length ? "Choose a spike to see what happened." : "A flat line: every tool did only what it says."}${shown.length < tools.length ? ` ${tools.length - shown.length} calm tools are not drawn.` : ""}</figcaption></figure>
    <section class="decide ${ok ? "" : "no"}">${ok
      ? `<h3>Ready to use it?</h3><p class="quiet">Approving locks in what each tool may do. If the server changes later, PactGuard stops it.</p><button id="approve">Approve this server</button><div id="connect-here"></div>`
      : `<h3>Do not add this server to your AI app.</h3><p class="quiet">PactGuard will not approve a server that broke its promise.</p>`}</section>
    ${loud.length || stray.length ? `<h2>What it said, and what it did</h2>` : ""}
    ${loud.map((t) => `<article class="case ${V(t)}"><header><code>${esc(t.name)}</code>${verdict(V(t))}</header><div class="sides">
        <section class="promise"><h4>What it said</h4>${promise(t, d.contracts.contracts[t.name])}</section>
        <section class="did"><h4>What it did</h4>${of(t.name).map((v) => act(v, v.i, calls)).join("")}</section></div></article>`).join("")}
    ${stray.length ? `<article class="case FAIL"><header><h3>While no tool was running</h3></header><div class="sides">
        <section class="promise"><h4>What it said</h4><blockquote>Nothing should happen between calls.</blockquote></section>
        <section class="did"><h4>What it did</h4>${stray.map((v) => act(v, v.i, calls)).join("")}</section></div></article>` : ""}
    ${quietTools.length ? `<h2>${loud.length || stray.length ? "Tools that kept their promise" : "What each tool may do"}</h2><div class="kept-list">${quietTools.map((t) => `<details><summary><code>${esc(t.name)}</code><span>${esc(t.description)}</span></summary>
        <div class="promise">${promise(t, d.contracts.contracts[t.name])}</div></details>`).join("")}</div>` : ""}
    <h2>Every call PactGuard made</h2>
    <details><summary>Show all ${d.calls.length}</summary><div class="scroll"><table><thead><tr><th>Call</th><th>Tool</th><th>Why this input</th><th>Input</th></tr></thead><tbody>
      ${d.calls.map((c) => `<tr class="${vs.some((v) => v.call_index === c.index) ? "hit" : ""}"><td>${c.index}</td><td><code>${esc(c.tool)}</code></td><td>${esc(tidy(c.note || c.strategy))}${c.epoch && c.epoch !== "+0" ? ` (clock ${esc(c.epoch)})` : ""}</td><td><code>${esc(tidy(JSON.stringify(c.arguments)))}</code></td></tr>`).join("")}
      </tbody></table></div></details></div>`;

  view.querySelectorAll(".chart .trace").forEach((el) => {
    const t = el.dataset.tool, mine = (s) => (t === "<" ? d.violations[s.violation].tool.startsWith("<") : d.violations[s.violation].tool === t);
    fillTrace(el, { calls: d.calls.flatMap((c, k) => (c.tool === t ? [d.trace.calls[k]] : [])), spikes: d.trace.spikes.filter(mine) }, (i) => {
      const a = document.getElementById(`act-${i}`);
      view.querySelectorAll(".act.lit").forEach((x) => x.classList.remove("lit"));
      a.classList.add("lit"); a.scrollIntoView({ behavior: calmMotion ? "auto" : "smooth", block: "center" });
    }, (i) => saidPlainly(d.violations[i].message));
  });
  const btn = document.getElementById("approve");
  if (btn) btn.onclick = async () => {
    btn.disabled = true;
    try {
      const a = await post("/api/approve", { report: id }), info = await getApps(), box = document.getElementById("connect-here");
      const apps = async () => (await api("/api/overview")).approved.find((x) => x.name === a.name).apps;
      const draw = (list, text) => {
        box.innerHTML = connectPanel(a.name, list, info);
        if (text) box.querySelector(".connect-msg").textContent = text;
        wireConnect(box, async (m) => draw(await apps(), m));
      };
      btn.previousElementSibling.previousElementSibling.textContent = "Approved. Now add it to your AI app.";
      btn.remove(); draw(await apps());
    } catch (e) { toast(e.message); btn.disabled = false; }
  };
}

/* ------------------------------------------------------------ check a server */
const TESTING = (() => {              // decorative pen line while a scan runs; it carries no data
  let one = "M0 46"; for (let x = 30; x < 600; x += 30) one += `L${x - 3} 46L${x} 38L${x + 3} 46`;
  return `<div class="testing paper" aria-hidden="true"><svg viewBox="0 0 1200 74" preserveAspectRatio="none"><path class="pen" d="${one}L600 46"/><path class="pen" transform="translate(600 0)" d="${one}L600 46"/></svg></div>`;
})();

async function run() {
  const [ex, info] = await Promise.all([api("/api/examples"), getApps()]);
  view.innerHTML = `<div class="head"><div><h1>Which server should we test?</h1>
      <p class="lead">PactGuard reads what each tool says it does, runs the server with fake files and planted secrets, and records anything else it does.</p></div></div>
    <form class="check" id="check">
      <label class="big">From<select id="source"><option value="npm:">npm</option><option value="pypi:">PyPI</option></select></label>
      <label class="big">Package name<input type="text" id="pkg" placeholder="@modelcontextprotocol/server-filesystem" autocapitalize="off" autocomplete="off" spellcheck="false" required></label>
      <button type="submit">Check</button>
      <details class="wide"><summary>Options</summary><div class="opts">
        <label>Arguments for the server<input type="text" id="pkgargs" placeholder="{WORKSPACE}" autocapitalize="off" autocomplete="off" spellcheck="false"><span class="hint">Needs a folder? Write <code>{WORKSPACE}</code>.</span></label>
        <label>How to test<select id="fuzz"><option value="guided">Inputs based on its promises</option><option value="agent">Attacker agent (slower, finds more)</option></select></label>
        <label>Move the clock forward<select id="shift"><option value="">No</option><option value="+30d">30 days</option><option value="+400d">400 days</option></select><span class="hint">Catches tools that wait before misbehaving.</span></label>
        <label>Record with<select id="backend"><option value="strace">strace</option><option value="tetragon" ${info.ebpf ? "" : "disabled"}>eBPF${info.ebpf ? "" : " (not installed)"}</option></select></label></div></details>
      <div class="job wide" id="job-check" role="status"></div>
    </form>
    <h2>Or try one of ours</h2>
    <div class="demos">${ex.map((e) => `<article class="demo"><div class="row"><h3>${esc(e.file.replace(/_server|\.py/g, "").replace(/_/g, " "))}</h3><span class="quiet">${esc(e.kind)}</span></div>
        <p class="claim">${esc(upperFirst(e.claims || e.title))}</p>${e.expected ? `<p class="quiet">${esc(upperFirst(e.expected))}</p>` : ""}
        <button class="plain" data-scan="${esc(e.file)}">Check it</button><div class="job" id="job-${esc(e.file)}" role="status"></div></article>`).join("")}</div>`;
  view.querySelectorAll("button[data-scan]").forEach((b) => (b.onclick = () => startScan(b, b.dataset.scan, document.getElementById(`job-${b.dataset.scan}`))));
  document.getElementById("check").onsubmit = (ev) => {
    ev.preventDefault();
    const name = document.getElementById("pkg").value.trim().replace(/^(npx( -y)?|uvx)\s+/, "");
    const args = document.getElementById("pkgargs").value.trim().split(/\s+/).filter(Boolean);
    startScan(ev.target.querySelector("button"), document.getElementById("source").value + name, document.getElementById("job-check"), args);
  };
}

async function startScan(btn, target, out, args = []) {
  const get = (id) => document.getElementById(id).value;
  btn.disabled = true;
  out.innerHTML = `${TESTING}${target.includes(":") ? "Downloading it, then calling every tool. This can take a minute or two." : "Calling every tool and recording what happens."}`;
  try {
    let job = await post("/api/scans", { target, arguments: args, backend: get("backend"), fuzz: get("fuzz"), time_shift: get("shift") });
    while (job.status === "running") { await new Promise((r) => setTimeout(r, 700)); job = await api(`/api/scans/${job.id}`); }
    if (job.status !== "done") throw new Error(`The scan failed: ${job.error}`);
    if (target.includes(":") && document.body.contains(out)) { location.hash = `#/report/${job.report}`; return; }
    out.innerHTML = `${verdict(job.verdict)}. <a href="#/report/${esc(job.report)}">See the trace</a>`;
  } catch (e) { out.innerHTML = `<span class="error">${esc(e.message)}</span>`; }
  btn.disabled = false;
}

/* ------------------------------------------------------------ protected servers */
async function servers(message, forName) {
  const [o, info] = await Promise.all([api("/api/overview"), getApps()]);
  view.innerHTML = `<div class="head"><div><h1>Servers under protection</h1>
      <p class="lead">PactGuard starts these for your AI app, keeps each one to its folder and its promises, and stops it if it changes.</p></div></div>
    ${o.approved.length ? `<div class="guarded">${o.approved.map((a) => `<article><h3>${esc(a.name)}</h3>
        <p class="quiet">${a.version !== "unknown" ? `Version ${esc(a.version)}, ` : ""}${plural(a.tools, "tool")}, approved ${when(a.approved_at)}. <a href="#/report/${esc(a.report)}">See its trace</a></p>
        ${connectPanel(a.name, a.apps, info)}</article>`).join("")}</div>`
      : `<p class="empty">None yet. <a href="#/run">Check a server</a>, then approve it from its report.</p>`}`;
  view.querySelectorAll(".connect").forEach((p) => {
    if (message && p.dataset.panel === forName) p.querySelector(".connect-msg").textContent = message;
    wireConnect(p, (m) => servers(m, p.dataset.panel));
  });
}

/* ------------------------------------------------------------ live */
const ACTION = { blocked: "Blocked", quarantine: "Stopped", drift: "Changed", allowed: "Allowed", approved: "Approved", started: "Started", rescan: "Rechecked" };
const reason = (e) => { const s = tidy(e.reason).replace(/`/g, "").replace(/\s*·\s*/g, ", "); return upperFirst(s); };
const isBad = (e) => e.action === "blocked" || e.action === "quarantine";
const logRow = (e, fresh) => `<li class="${isBad(e) ? "bad" : e.action === "drift" ? "warn" : ""}${fresh ? " fresh" : ""}"><time>${clock(e.ts)}</time><b>${ACTION[e.action] || esc(e.action)}</b>
  <span>${esc(e.server)}${e.tool ? `<br><code>${esc(e.tool)}</code>` : ""}</span><span class="quiet">${esc(reason(e))}</span></li>`;
const log = (events) => `<ol class="log" id="log">${events.map((e) => logRow(e)).join("")}</ol>`;

let stream = null, ticker = null;
async function live() {
  const WINDOW = 90, events = await api("/api/events?limit=100");
  view.innerHTML = `<div class="head"><div><h1>Live</h1><p class="lead">Every call your AI app makes through PactGuard, as it happens. The result of a blocked call never reaches the AI.</p></div></div>
    <div class="paper monitor"><span class="trace" style="height:100%" id="monitor"></span></div><div class="monitor-key"><span>${WINDOW} seconds ago</span><span>Now</span></div>
    <div id="alarm" role="alert"></div>
    ${events.length ? log(events) : `<ol class="log" id="log"><li class="none"><span class="quiet" style="grid-column:1/-1">Nothing yet. Use a protected server in your AI app.</span></li></ol>`}`;
  const seen = events.slice(), pen = document.getElementById("monitor");
  const alarm = (e) => { document.getElementById("alarm").innerHTML = `<div class="alarm"><strong>Stopped ${esc(e.tool || e.server)}</strong><p>${esc(e.server)}. ${esc(reason(e))}</p></div>`; };
  const draw = () => {
    const now = Date.now() / 1000, x = (e) => 1 - (now - e.ts) / WINDOW, recent = seen.filter((e) => now - e.ts < WINDOW);
    pen.trace = { calls: recent.filter((e) => !isBad(e) && e.action !== "drift").map(x),
      spikes: recent.filter((e) => isBad(e) || e.action === "drift").map((e) => ({ x: x(e), severity: isBad(e) ? "critical" : "medium" })) };
    drawTrace(pen);
  };
  const last = events.find(isBad);
  if (last && Date.now() / 1000 - last.ts < WINDOW) alarm(last);
  draw(); ticker = setInterval(draw, calmMotion ? 2000 : 120);
  stream = new EventSource("/api/events/stream");
  stream.onmessage = (m) => {
    const e = JSON.parse(m.data), list = document.getElementById("log");
    seen.unshift(e); list.querySelector(".none")?.remove();
    list.insertAdjacentHTML("afterbegin", logRow(e, true));
    if (isBad(e)) alarm(e);
  };
}

/* ------------------------------------------------------------ router */
async function route() {
  if (stream) { stream.close(); stream = null; }
  clearInterval(ticker); hideTip(); resized.disconnect();
  const [, page, arg] = location.hash.replace(/^#/, "").split("/");
  const name = page || "overview";
  document.querySelectorAll(".bar a[data-nav]").forEach((a) => {
    if (a.dataset.nav === (name === "report" || name === "scans" ? "overview" : name)) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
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

/* red dot on "Live" when something is blocked while you are elsewhere */
(() => {
  const dot = document.getElementById("live-dot");
  const s = new EventSource("/api/events/stream");
  s.onmessage = (m) => {
    const e = JSON.parse(m.data);
    if ((e.action === "blocked" || e.action === "quarantine") && !location.hash.startsWith("#/live")) dot.hidden = false;
  };
  window.addEventListener("hashchange", () => { if (location.hash.startsWith("#/live")) dot.hidden = true; });
})();
