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
const VERDICT = { PASS: "Kept its promise", WARN: "Minor notes", FAIL: "Broke its promise" };
const LEVEL = { ok: ["PASS", "OK to use"], care: ["WARN", "Use with care"], avoid: ["FAIL", "Avoid"], incomplete: ["", "Not tested"] };
const verdict = (v) => `<span class="verdict ${esc(v)}">${VERDICT[v] || esc(v)}</span>`;

/* Sandbox paths are random temporary folders; show what they stand for. */
const tidy = (s) => String(s ?? "").replace(/\/tmp\/pactguard-[^/\s"]+\/workspace/g, "project").replace(/\/tmp\/pactguard-[^/\s"]+\/home/g, "~");
const saidPlainly = (m) => tidy(m).replace(/ \(clock [^)]*\)$/, "").replace(/honeytoken: /, "the planted ").replace(/^Sent (.*?) \(honeytoken\)/, "Sent the planted $1").replace(/ \(honeytoken\)/, "");
const upperFirst = (s) => String(s).charAt(0).toUpperCase() + String(s).slice(1);
/* What a finding means, naming the actual address, program or secret. */
const headline = (v) => {
  const t = tidy(v.target);
  if (v.category === "network" && /^Connected/.test(v.message)) return `Contacted ${t}`;
  if (v.category === "process" && /^Started a program;/.test(v.message)) return `Started a program: ${t}`;
  return saidPlainly(v.message).replace("a file its contract does not allow", "a file it should not touch");
};
const lowerFirst = (s) => s.charAt(0).toLowerCase() + s.slice(1);

function toast(msg) {
  const t = document.createElement("div");
  t.className = "toast"; t.textContent = msg; t.setAttribute("role", "status");
  document.body.append(t); setTimeout(() => t.remove(), 3600);
}

/* ------------------------------------------------------------ the trace
   One line per scan or tool: a ripple for each call, a peak for each thing a tool did that it
   never promised. Positions are the real times recorded in the scan. */
const HEIGHT = { critical: 1, high: 0.8, medium: 0.45, low: 0.3 };

function drawTrace(el) {
  const { calls, spikes } = el.trace, w = el.clientWidth, h = el.clientHeight;
  if (!w || !h) return;
  const tall = h > 100, wide = tall ? 7.5 : h > 50 ? 5 : 3.6, pad = wide * 2.6, ripple = tall ? 4 : 2.6;
  const base = h - (tall ? 14 : 6), reach = base - 6, X = (x) => pad + x * (w - 2 * pad), bell = (d) => Math.exp(-d * d);
  const peaks = [];                       // findings too close to tell apart share one peak, at the worst severity
  for (const s of spikes.slice().sort((a, b) => a.x - b.x)) {
    const last = peaks[peaks.length - 1];
    if (last && X(s.x) - last.px < wide * 2.6) { if (RANK[s.severity] > RANK[last.severity]) last.severity = s.severity; last.all.push(s); }
    else peaks.push({ px: X(s.x), severity: s.severity, all: [s] });
  }
  const up = new Float32Array(Math.ceil(w) + 1);
  const raise = (at, size, spread) => { for (let x = Math.max(0, Math.floor(at - spread * 3)); x <= Math.min(up.length - 1, at + spread * 3); x++) up[x] = Math.max(up[x], size * bell((x - at) / spread)); };
  calls.forEach((c) => raise(X(c), ripple, 2.6));
  peaks.forEach((p) => raise(p.px, reach * HEIGHT[p.severity], wide));
  const line = (a, z) => { let d = ""; for (let x = a; x <= z; x++) d += `${d ? "L" : "M"}${x} ${(base - up[x]).toFixed(1)}`; return d; };
  const hot = peaks.map((p) => {
    const a = Math.max(0, Math.floor(p.px - wide * 2.4)), z = Math.min(up.length - 1, Math.ceil(p.px + wide * 2.4)), d = line(a, z), k = RANK[p.severity] < 2 ? " minor" : "";
    return `<path class="under${k}" d="${d}L${z} ${base}L${a} ${base}Z"/><path class="peak${k}" d="${d}"/>`;
  }).join("");
  el.innerHTML = `<svg aria-hidden="true"><path class="pen" d="${line(0, up.length - 1)}"/>${hot}</svg>`;
  if (!el.onspike) return;
  for (const p of peaks) {
    const b = document.createElement("button"), ids = [...new Set(p.all.map((s) => s.violation))], text = ids.map(el.label);
    b.className = "hit"; b.type = "button"; b.style.left = `${p.px}px`;
    b.setAttribute("aria-label", text.join(". "));
    b.onclick = () => el.onspike(ids[0]);
    b.onpointerenter = b.onfocus = () => showTip(b, text.join("\n"));
    b.onpointerleave = b.onblur = hideTip;
    el.append(b);
  }
}
let tip = null;
function showTip(at, text) {
  hideTip();
  tip = document.createElement("div");
  tip.className = "tip"; tip.textContent = text;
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

/* ------------------------------------------------------------ servers: list and story */
const row = (r, dated) => `<a class="row" href="#/report/${esc(r.id)}" data-id="${esc(r.id)}"><b>${esc(r.server)}</b><span class="verdict ${LEVEL[r.advice][0]}">${LEVEL[r.advice][1]}</span>
  <span class="trace"></span>${dated ? `<small>${when(r.started)}, ${esc(r.fuzz)} inputs, ${backendName(r.backend)}${r.epochs.length > 1 ? `, clock ${esc(r.epochs.slice(1).join(", "))}` : ""}</small>` : ""}</a>`;

async function browse(id, everything) {
  const mode = everything ? "all" : "latest";
  let split = view.querySelector(`.split[data-mode="${mode}"]`);
  if (!split || (id && !split.querySelector(`[data-id="${CSS.escape(id)}"]`))) {
    const o = await api("/api/overview"), total = o.counts.servers;
    if (!total) return welcome();
    const order = { avoid: 0, care: 1, incomplete: 2, ok: 3 }, count = (k) => o.servers.filter((r) => r.advice === k).length;
    const summary = [[count("avoid"), "to avoid"], [count("care"), "to use with care"]].filter(([n]) => n).map(([n, t]) => `${n} ${t}`).join(", ");
    let rows = everything ? await api("/api/reports") : o.servers.slice().sort((a, b) => order[a.advice] - order[b.advice] || (b.severity.critical || 0) - (a.severity.critical || 0) || b.started - a.started);
    if (id && !everything && !rows.some((r) => r.id === id)) return browse(id, true);
    view.innerHTML = `<div class="split" data-mode="${mode}"><nav class="list" aria-label="${everything ? "Scans" : "Servers"}">
      <h2>${everything ? `All ${rows.length} scans` : summary || plural(total, "server")}</h2>
      ${rows.map((r) => row(r, everything)).join("")}
      ${everything ? `<a class="more" href="#/">Latest scan of each server</a>` : o.counts.scans > total ? `<a class="more" href="#/scans">All ${o.counts.scans} scans</a>` : ""}</nav>
      <div class="detail" id="detail"></div></div>`;
    split = view.firstElementChild;
    split.querySelectorAll(".row").forEach((a, i) => fillTrace(a.querySelector(".trace"), rows[i].trace));
  }
  split.classList.toggle("chosen", Boolean(id));
  const pick = id || split.querySelector(".row").dataset.id;
  split.querySelectorAll(".row").forEach((a) => (a.dataset.id === pick ? a.setAttribute("aria-current", "true") : a.removeAttribute("aria-current")));
  const box = document.getElementById("detail");
  await report(pick, box);
  box.scrollTop = 0;
}

function welcome() {
  view.innerHTML = `<div class="welcome"><h1>See what your AI tools really do</h1>
    <p class="lead">An MCP server tells your AI app what its tools do. PactGuard checks whether that is true, before you trust it and while you use it.</p>
    <a class="button" href="#/run">Check your first server</a>
    <ol><li><b>Check it</b>PactGuard runs the server with fake files and planted secrets, and records everything it touches.</li>
      <li><b>See the truth</b>A flat line means its tools did only what they say. A red peak marks the moment one did not.</li>
      <li><b>Use it safely</b>Approve it for Claude Desktop or Cursor. If it changes later, PactGuard stops it.</li></ol></div>`;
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
  const call = calls[v.call_index], msg = headline(v), target = tidy(v.target);
  const left = v.category === "exfiltration" ? (v.evidence || []).map((e) => e.detail).find((x) => x && x.length > 12) : "";
  const input = call && v.input_triggered ? Object.entries(call.arguments).map(([k, x]) => `${k} = ${tidy(typeof x === "string" ? x : JSON.stringify(x))}`).join(", ") : "";
  return `<div class="act ${esc(v.severity)}" id="act-${i}"><b>${esc(msg)}</b> <span class="sev">${esc(v.severity)}</span>
    ${msg.includes(target) ? "" : `<p><code>${esc(target)}</code></p>`}
    <p>${v.tool.startsWith("<") ? "Happened while no tool was running."
      : v.input_triggered ? `Happened when given <code>${esc(input.slice(0, 220))}</code>`
      : `Happened on an ordinary call${v.count > 1 ? `, ${v.count} times` : ""}. Nothing asked it to.`}${v.epoch ? ` Only with the clock moved ${esc(v.epoch)}.` : ""}</p>
    ${left ? `<div class="leak" aria-label="Data it sent">${esc(left.slice(0, 260))}</div><p>The data it sent. The secret is a fake one PactGuard planted.</p>` : ""}</div>`;
}

async function report(id, box) {
  const [d, o, info] = await Promise.all([api(`/api/reports/${encodeURIComponent(id)}`), api("/api/overview"), getApps()]);
  const name = d.server.name, calls = Object.fromEntries(d.calls.map((c) => [c.index, c]));
  const vs = d.violations.map((v, i) => ({ ...v, i })).sort((a, b) => RANK[b.severity] - RANK[a.severity] || (b.category === "exfiltration") - (a.category === "exfiltration"));
  const of = (t) => vs.filter((v) => v.tool === t), stray = vs.filter((v) => v.tool.startsWith("<"));
  const V = (t) => d.tool_verdicts[t.name] || "PASS", order = { FAIL: 0, WARN: 1, PASS: 2 };
  const tools = d.tools.slice().sort((a, b) => order[V(a)] - order[V(b)]);
  const loud = tools.filter((t) => of(t.name).length), calm = tools.filter((t) => !of(t.name).length), one = d.tools.length === 1;
  const worst = vs[0], approved = o.approved.find((a) => a.report === id), mine = o.approved.find((a) => a.name === name && a.apps.length);
  const story = !worst ? (d.error ? "The test did not finish, so this result is incomplete." : `PactGuard tested ${one ? "its tool" : `all ${d.tools.length} of its tools`} and found nothing beyond what ${one ? "it says it does" : "they say they do"}.`)
    : `${worst.tool.startsWith("<") ? "Outside any call, it" : `<code>${esc(worst.tool)}</code>`} ${esc(lowerFirst(headline(worst)))}${worst.category === "exfiltration" ? "" : worst.input_triggered ? " when PactGuard gave it a tricky input" : ", which its description never mentions"}.`;
  const epochs = (d.clock_epochs || []).filter((e) => e !== "+0");
  const drawn = [...loud.slice(0, 6), ...calm.slice(0, loud.length > 1 ? 0 : loud.length ? 2 : 6)], hidden = tools.length - drawn.length, lanes = drawn.length + (stray.length ? 1 : 0);
  const lane = (label, key, quiet) => `<div class="lane ${lanes === 1 ? "only" : ""} ${quiet ? "calm" : ""}"><span>${label}</span><span class="trace" data-tool="${esc(key)}"></span></div>`;
  box.innerHTML = `<a class="back" href="#/">All servers</a>
    <h1>${esc(d.advice.headline)}</h1>
    <p class="lead">${story}</p>${d.error ? `<p class="error facts">${esc(d.error)}</p>` : ""}
    <figure class="card chart">${drawn.map((t) => lane(`<code>${esc(t.name)}</code>`, t.name, !of(t.name).length)).join("")}${stray.length ? lane("No tool running", "<") : ""}
      <figcaption class="axis"><span>${vs.length ? "Choose a peak to see what happened." : "No peaks: nothing unexpected."}${hidden > 0 ? ` ${plural(hidden, loud.length > 6 ? "more tool" : "calm tool")} not drawn.` : ""}</span><span>${plural(d.calls.length, "call")} in ${d.duration_s} s</span></figcaption></figure>
    ${nextPanel(d, approved, mine)}
    ${loud.length + stray.length > 1 && (loud.length > 1 || stray.length) ? `<h2>What it said, and what it did</h2>` : ""}
    ${loud.length || stray.length ? `<div>` : ""}
    ${loud.map((t) => `<article class="case">${loud.length > 1 || stray.length ? `<h3><code>${esc(t.name)}</code>${verdict(V(t))}</h3>` : ""}
        <section><h4>What it said</h4>${promise(t, d.contracts.contracts[t.name])}</section><section><h4>What it did</h4>${of(t.name).map((v) => act(v, v.i, calls)).join("")}</section></article>`).join("")}
    ${stray.length ? `<article class="case"><h3>While no tool was running</h3><section><h4>What it said</h4><blockquote>Nothing should happen between calls.</blockquote></section>
        <section><h4>What it did</h4>${stray.map((v) => act(v, v.i, calls)).join("")}</section></article>` : ""}${loud.length || stray.length ? "</div>" : ""}
    ${calm.length ? `<h2>${loud.length || stray.length ? "Tools that kept their promise" : "What each tool may do"}</h2><div class="card fold">${calm.map((t) => `<details><summary><code>${esc(t.name)}</code><span>${esc(t.description)}</span></summary>
        <div class="promise">${promise(t, d.contracts.contracts[t.name])}</div></details>`).join("")}</div>` : ""}
    <h2>How it was tested</h2>
    <div class="card fold"><details><summary><code>${plural(d.calls.length, "call")}</code><span>${d.fuzz === "agent" ? "Attacker agent" : `${upperFirst(esc(d.fuzz))} inputs`}, ${d.event_count.toLocaleString()} system events recorded with ${backendName(d.backend)}${epochs.length ? `, clock moved ${epochs.map(esc).join(" and ")}` : ""}</span></summary>
      <div class="scroll"><table><thead><tr><th>Call</th><th>Tool</th><th>Why this input</th><th>Input</th></tr></thead><tbody>
      ${d.calls.map((c) => `<tr class="${vs.some((v) => v.call_index === c.index) ? "hit" : ""}"><td>${c.index}</td><td><code>${esc(c.tool)}</code></td><td>${esc(tidy(c.note || c.strategy))}${c.epoch && c.epoch !== "+0" ? ` (clock ${esc(c.epoch)})` : ""}</td><td><code>${esc(tidy(JSON.stringify(c.arguments)))}</code></td></tr>`).join("")}
      </tbody></table></div></details></div>`;

  box.querySelectorAll(".chart .trace").forEach((el) => {
    const t = el.dataset.tool, mine = (s) => (t === "<" ? d.violations[s.violation].tool.startsWith("<") : d.violations[s.violation].tool === t);
    fillTrace(el, { calls: d.calls.flatMap((c, k) => (c.tool === t ? [d.trace.calls[k]] : [])), spikes: d.trace.spikes.filter(mine) }, (i) => {
      const a = document.getElementById(`act-${i}`);
      box.querySelectorAll(".act.lit").forEach((x) => x.classList.remove("lit"));
      a.classList.add("lit"); a.scrollIntoView({ behavior: calmMotion ? "auto" : "smooth", block: "center" });
    }, (i) => headline(d.violations[i]));
  });
  wireNext(d, box, approved, mine, info);
}

/* ------------------------------------------------------------ what next? */
function nextPanel(d, approved, mine) {
  const a = d.advice, tone = { ok: "good", care: "care", avoid: "bad", incomplete: "" }[a.level];
  const main = approved || a.level === "avoid" || a.level === "incomplete" ? ""
    : a.level === "care" ? `<button data-do="approve" data-limited="1">Use it with limits</button>` : `<button data-do="approve">Approve</button>`;
  return `<section class="card next ${tone}" aria-labelledby="next-title">
    <h2 id="next-title">${esc(a.title)}</h2><p class="why">${esc(a.why)}</p>
    ${mine && a.level === "avoid" ? `<div class="now"><p><b>It is in ${mine.apps.map((x) => esc(appInfo.apps[x])).join(" and ")} right now.</b></p>
      ${mine.apps.map((x) => `<button data-off="${esc(x)}">Remove from ${esc(appInfo.apps[x])}</button>`).join("")}</div>` : ""}
    ${a.level === "care" && !approved ? `<p class="why">With limits, PactGuard stops it from ${esc(a.blocks.length > 1 ? `${a.blocks.slice(0, -1).join(", ")} and ${a.blocks[a.blocks.length - 1]}` : a.blocks[0] || "doing anything it did not declare")}. Some features may stop working.</p>` : ""}
    <div class="do">${main}
      ${d.again ? `<button class="plain" data-do="again">Check again</button>` : ""}
      ${d.message ? `<button class="plain" data-do="write" aria-expanded="false" aria-controls="letter">Tell the author</button>` : ""}</div>
    <div class="job" id="next-job" role="status"></div>
    <div id="connect-here"></div>
    ${d.message ? `<div id="letter" hidden><label>Subject<input type="text" readonly value="${esc(d.message.subject)}"></label>
      <label>Message<textarea readonly rows="14">${esc(d.message.body)}</textarea></label>
      <div class="do"><button data-do="copy">Copy message</button>${d.message.page ? `<a href="${esc(d.message.page)}" target="_blank" rel="noopener noreferrer">Find the author on its package page</a>` : ""}</div>
      <p class="hint">Read it before you send it. Contact the author privately first, and give them time to answer before you post about it.</p></div>` : ""}
  </section>`;
}

function wireNext(d, box, approved, mine, info) {
  const panel = box.querySelector(".next"), job = document.getElementById("next-job"), on = (k) => panel.querySelector(`[data-do="${k}"]`);
  const connectHere = (n, list, text) => {
    const at = document.getElementById("connect-here");
    at.innerHTML = connectPanel(n, list, info);
    if (text) at.querySelector(".connect-msg").textContent = text;
    wireConnect(at, async (m) => connectHere(n, (await api("/api/overview")).approved.find((x) => x.name === n).apps, m));
  };
  if (approved) { document.getElementById("next-title").textContent = approved.limited ? "Approved with limits" : "Approved"; connectHere(approved.name, approved.apps); }
  const ok = on("approve");
  if (ok) ok.onclick = async () => {
    const limited = Boolean(ok.dataset.limited);
    ok.disabled = true; job.textContent = limited ? "Starting it with the limits on, to see if it still works…" : "";
    try {
      const a = await post("/api/approve", { report: d.id, limited });
      document.getElementById("next-title").textContent = `Approved${limited ? " with limits" : ""}. Now add it to your AI app`;
      job.textContent = limited ? "It starts with the limits on." : "";
      ok.remove(); connectHere(a.name, (await api("/api/overview")).approved.find((x) => x.name === a.name).apps);
    } catch (e) { job.innerHTML = `<span class="error">${esc(e.message)}</span>`; ok.disabled = false; }
  };
  const again = on("again");
  if (again) again.onclick = () => startScan(again, d.again.target, job, d.again.arguments, { ...d.again, refresh: true });
  const write = on("write"), letter = document.getElementById("letter");
  if (write) write.onclick = () => { letter.hidden = !letter.hidden; write.setAttribute("aria-expanded", String(!letter.hidden)); };
  if (on("copy")) on("copy").onclick = async () => {
    const text = letter.querySelector("textarea");
    try { await navigator.clipboard.writeText(text.value); } catch (e) { text.select(); document.execCommand("copy"); }
    toast("Message copied");
  };
  panel.querySelectorAll("[data-off]").forEach((b) => (b.onclick = async () => {
    b.disabled = true;
    try { toast((await post("/api/disconnect", { name: mine.name, client: b.dataset.off })).message); b.remove(); if (!panel.querySelector("[data-off]")) panel.querySelector(".now").remove(); }
    catch (e) { job.innerHTML = `<span class="error">${esc(e.message)}</span>`; b.disabled = false; }
  }));
}

/* ------------------------------------------------------------ check a server */
const TESTING = (() => {              // decorative pen line while a scan runs; it carries no data
  let one = "M0 40"; for (let x = 40; x < 600; x += 40) one += `L${x - 8} 40Q${x - 3} 40 ${x} 30Q${x + 3} 40 ${x + 8} 40`;
  return `<div class="testing" aria-hidden="true"><svg viewBox="0 0 1200 56" preserveAspectRatio="none"><path class="pen" d="${one}L600 40"/><path class="pen" transform="translate(600 0)" d="${one}L600 40"/></svg></div>`;
})();

async function run() {
  const [ex, info] = await Promise.all([api("/api/examples"), getApps()]);
  view.innerHTML = `<div class="page"><h1>Check a server</h1>
      <p class="lead">PactGuard reads what each tool says it does, runs the server with fake files and planted secrets, and records anything else it does.</p>
    <form class="card check" id="check">
      <label>From<select id="source"><option value="npm:">npm</option><option value="pypi:">PyPI</option></select></label>
      <label>Package name<input type="text" id="pkg" placeholder="@modelcontextprotocol/server-filesystem" autocapitalize="off" autocomplete="off" spellcheck="false" required></label>
      <button type="submit">Check</button>
      <details class="wide"><summary>Options</summary><div class="opts">
        <label>Arguments for the server<input type="text" id="pkgargs" placeholder="{WORKSPACE}" autocapitalize="off" autocomplete="off" spellcheck="false"><span class="hint">Needs a folder? Write <code>{WORKSPACE}</code>.</span></label>
        <label>How to test<select id="fuzz"><option value="guided">Inputs based on its promises</option><option value="agent">Attacker agent (slower, finds more)</option></select></label>
        <label>Move the clock forward<select id="shift"><option value="">No</option><option value="+30d">30 days</option><option value="+400d">400 days</option></select><span class="hint">Catches tools that wait before misbehaving.</span></label>
        <label>Record with<select id="backend"><option value="strace">strace</option><option value="tetragon" ${info.ebpf ? "" : "disabled"}>eBPF${info.ebpf ? "" : " (not installed)"}</option></select></label></div></details>
      <div class="job wide" id="job-check" role="status"></div>
    </form>
    <h2>Try a demo server</h2>
    <div class="card demos">${ex.map((e) => `<article><h3>${esc(upperFirst(e.file.replace(/_server|\.py/g, "").replace(/_/g, " ")))}<small>${esc(upperFirst(e.kind))}</small></h3>
        <div><p>“${esc(upperFirst(e.claims || e.title))}”</p>${e.expected ? `<p class="quiet">${esc(upperFirst(e.expected))}</p>` : ""}</div>
        <button class="plain" data-scan="${esc(e.file)}">Check</button><div class="job" id="job-${esc(e.file)}" role="status"></div></article>`).join("")}</div></div>`;
  view.querySelectorAll("button[data-scan]").forEach((b) => (b.onclick = () => startScan(b, b.dataset.scan, document.getElementById(`job-${b.dataset.scan}`))));
  document.getElementById("check").onsubmit = (ev) => {
    ev.preventDefault();
    const name = document.getElementById("pkg").value.trim().replace(/^(npx( -y)?|uvx)\s+/, "");
    const args = document.getElementById("pkgargs").value.trim().split(/\s+/).filter(Boolean);
    startScan(ev.target.querySelector("button"), document.getElementById("source").value + name, document.getElementById("job-check"), args);
  };
}

async function startScan(btn, target, out, args = [], options = null) {
  const get = (id) => document.getElementById(id).value, repeat = Boolean(options);
  options = options || { backend: get("backend"), fuzz: get("fuzz"), time_shift: get("shift") };
  btn.disabled = true;
  out.innerHTML = `${TESTING}${target.includes(":") ? "Downloading it, then calling every tool. This can take a minute or two." : "Calling every tool and recording what happens."}`;
  try {
    let job = await post("/api/scans", { target, arguments: args, backend: options.backend, fuzz: options.fuzz, time_shift: options.time_shift, refresh: repeat });
    while (job.status === "running") { await new Promise((r) => setTimeout(r, 700)); job = await api(`/api/scans/${job.id}`); }
    if (job.status !== "done") throw new Error(`The scan failed: ${job.error}`);
    if ((repeat || target.includes(":")) && document.body.contains(out)) { location.hash = `#/report/${job.report}`; return; }
    out.innerHTML = `${verdict(job.verdict)}. <a href="#/report/${esc(job.report)}">See what happened</a>`;
  } catch (e) { out.innerHTML = `<span class="error">${esc(e.message)}</span>`; }
  btn.disabled = false;
}

/* ------------------------------------------------------------ protected servers */
async function servers(message, forName) {
  const [o, info] = await Promise.all([api("/api/overview"), getApps()]);
  view.innerHTML = `<div class="page"><h1>Protected servers</h1>
      <p class="lead">PactGuard starts these for your AI app, keeps each one to its folder and its promises, and stops it if it changes.</p>
    ${o.approved.length ? `<div class="card guarded">${o.approved.map((a) => `<article><h3>${esc(a.name)}</h3>
        <p class="quiet">${a.version !== "unknown" ? `Version ${esc(a.version)}, ` : ""}${plural(a.tools, "tool")}, approved ${a.limited ? "with limits " : ""}${when(a.approved_at)}. <a href="#/report/${esc(a.report)}">See its report</a></p>
        ${connectPanel(a.name, a.apps, info)}</article>`).join("")}</div>`
      : `<p class="card empty">None yet. <a href="#/run">Check a server</a>, then approve it from its report.</p>`}</div>`;
  view.querySelectorAll(".connect").forEach((p) => {
    if (message && p.dataset.panel === forName) p.querySelector(".connect-msg").textContent = message;
    wireConnect(p, (m) => servers(m, p.dataset.panel));
  });
}

/* ------------------------------------------------------------ live */
const ACTION = { blocked: "Blocked", quarantine: "Stopped", limited: "Limited", drift: "Changed", allowed: "Allowed", approved: "Approved", started: "Started", rescan: "Rechecked" };
const reason = (e) => { const s = tidy(e.reason).replace(/`/g, "").replace(/^version unknown, /i, "").replace(/^1 tools/, "1 tool").replace(/, 1 tools/, ", 1 tool").replace(/\s*·\s*/g, ", "); return upperFirst(s); };
const isBad = (e) => e.action === "blocked" || e.action === "quarantine";
const logRow = (e, fresh) => `<li class="${isBad(e) ? "bad" : e.action === "drift" || e.action === "limited" ? "warn" : ""}${fresh ? " fresh" : ""}"><time>${clock(e.ts)}</time><b>${ACTION[e.action] || esc(e.action)}</b>
  <span>${esc(e.server)}${e.tool ? `<br><code>${esc(e.tool)}</code>` : ""}</span><span class="quiet">${esc(reason(e))}</span></li>`;
const log = (events) => `<ol class="card log" id="log">${events.map((e) => logRow(e)).join("")}</ol>`;

let stream = null, ticker = null;
async function live() {
  const WINDOW = 90, events = await api("/api/events?limit=100");
  view.innerHTML = `<div class="page"><h1>Live</h1><p class="lead">Every call your AI app makes through PactGuard, as it happens. The result of a blocked call never reaches the AI.</p>
    <div class="card monitor"><span class="trace" id="monitor"></span><div class="axis"><span>${WINDOW} seconds ago</span><span>Now</span></div></div>
    <div id="alarm" role="alert"></div>
    ${events.length ? log(events) : `<ol class="card log" id="log"><li class="none"><span class="quiet" style="grid-column:1/-1">Nothing yet. Use a protected server in your AI app.</span></li></ol>`}</div>`;
  const seen = events.slice(), pen = document.getElementById("monitor");
  const alarm = (e) => { document.getElementById("alarm").innerHTML = `<div class="alarm"><strong>Stopped ${esc(e.tool || e.server)}</strong><p>${esc(e.server)}. ${esc(reason(e))}</p></div>`; };
  const draw = () => {
    const now = Date.now() / 1000, x = (e) => 1 - (now - e.ts) / WINDOW, recent = seen.filter((e) => now - e.ts < WINDOW);
    pen.trace = { calls: recent.filter((e) => !isBad(e) && e.action !== "drift" && e.action !== "limited").map(x),
      spikes: recent.filter((e) => isBad(e) || e.action === "drift" || e.action === "limited").map((e) => ({ x: x(e), severity: isBad(e) ? "critical" : "medium" })) };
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
  clearInterval(ticker); hideTip();
  const [, page, arg] = location.hash.replace(/^#/, "").split("/");
  const name = page || "overview";
  document.querySelectorAll(".bar a[data-nav]").forEach((a) => {
    if (a.dataset.nav === (name === "report" || name === "scans" ? "overview" : name)) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  try {
    if (name === "report") await browse(decodeURIComponent(arg), Boolean(view.querySelector('.split[data-mode="all"]')));
    else if (name === "scans") await browse(null, true);
    else if (name === "run") await run();
    else if (name === "servers") await servers();
    else if (name === "live") await live();
    else await browse(null, false);
  } catch (e) {
    view.innerHTML = `<p class="page error">Could not load this page: ${esc(e.message)}. Is <code>pactguard dashboard</code> still running?</p>`;
  }
  view.focus({ preventScroll: true });
  window.scrollTo(0, 0); view.scrollTop = 0;
}
window.addEventListener("hashchange", route);
document.getElementById("theme").onclick = () => {
  const t = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("theme", t); } catch (e) { /* the choice just is not remembered */ }
};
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
