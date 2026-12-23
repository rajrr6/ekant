// Ekant dashboard. Talks to the same /v1 API as any client, with the key
// kept for this browser tab only. All text from the server is inserted as
// text, never as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
let key = sessionStorage.getItem("ekant-key") || "";
let current = null;

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function button(label, onclick) {
  const b = el("button", label);
  b.type = "button";
  b.addEventListener("click", onclick);
  return b;
}

async function api(method, path, body, raw) {
  const opts = { method, headers: { authorization: `Bearer ${key}` } };
  if (body !== undefined) {
    opts.headers["content-type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  if (r.status === 401) {
    forget();
    throw new Error("The API key was refused.");
  }
  if (!r.ok) {
    let msg = r.statusText;
    try { msg = (await r.json()).error || msg; } catch { /* not JSON */ }
    throw new Error(msg);
  }
  if (r.status === 204) return null;
  return raw ? r.text() : r.json();
}

function show(err) { $("error").textContent = err ? String(err.message || err) : ""; }

function when(secs) {
  const left = secs - Date.now() / 1000;
  if (left <= 0) return "now";
  if (left < 120) return `in ${Math.round(left)} s`;
  if (left < 7200) return `in ${Math.round(left / 60)} min`;
  return `in ${Math.round(left / 3600)} h`;
}

function row(cells) {
  const tr = el("tr");
  for (const c of cells) {
    const td = el("td");
    if (c instanceof Node) td.append(c); else if (Array.isArray(c)) td.append(...c); else td.textContent = c ?? "";
    tr.append(td);
  }
  return tr;
}

async function refresh() {
  try {
    const [sb, tp] = await Promise.all([api("GET", "/v1/sandboxes"), api("GET", "/v1/templates")]);
    const body = $("sandboxes");
    body.replaceChildren();
    for (const s of sb.sandboxes) {
      const actions = [
        button("Open", () => open(s)),
        s.paused
          ? button("Resume", () => act("POST", `/v1/sandboxes/${s.id}/resume`))
          : button("Pause", () => act("POST", `/v1/sandboxes/${s.id}/pause`)),
        button("Fork", () => act("POST", `/v1/sandboxes/${s.id}/fork`, { count: 1 })),
        button("Delete", () => confirm(`Delete ${s.id}?`) && act("DELETE", `/v1/sandboxes/${s.id}`)),
      ];
      const state = s.paused ? "paused" : (s.forked_from ? `fork of ${s.forked_from}` : "running");
      body.append(row([el("code", s.id), s.node || "", `${s.cpus} CPU, ${s.memory_mb} MB`, when(s.expires_at), state, actions]));
    }
    if (!sb.sandboxes.length) body.append(row(["No sandboxes.", "", "", "", "", ""]));
    const tb = $("templates");
    tb.replaceChildren();
    for (const t of tp.templates) {
      tb.append(row([el("code", t.name), t.node || "", `${t.cpus} CPU, ${t.memory_mb} MB`, t.keeps_processes ? "yes" : "files only",
        button("Delete", () => confirm(`Delete template ${t.name}?`) && act("DELETE", `/v1/templates/${encodeURIComponent(t.name)}`))]));
    }
    if (!tp.templates.length) tb.append(row(["No templates.", "", "", "", ""]));
    await refreshNodes();
    if (current) await openCalls(current);
    show();
  } catch (e) { show(e); }
}

async function refreshNodes() {
  const health = await fetch("/healthz").then((r) => r.json());
  $("where").textContent = health.role === "coordinator"
    ? `coordinator, ${health.healthy_nodes} of ${health.nodes} nodes healthy`
    : `${health.backend} backend, version ${health.version}`;
  $("nodes-section").hidden = health.role !== "coordinator";
  if (health.role !== "coordinator") return;
  const list = await api("GET", "/v1/nodes");
  const nb = $("nodes");
  nb.replaceChildren();
  for (const n of list.nodes) {
    nb.append(row([n.name, n.url, el("span", n.healthy ? "healthy" : (n.error || "down"), n.healthy ? "ok" : "bad"),
      `${n.sandboxes} of ${n.max_sandboxes}`]));
  }
}

async function act(method, path, body) {
  try { await api(method, path, body); if (method === "DELETE" && current && path.endsWith(current)) close(); await refresh(); }
  catch (e) { show(e); }
}

async function open(s) {
  current = s.id;
  $("detail").hidden = false;
  $("d-title").textContent = s.id;
  $("out").textContent = "";
  try {
    const rules = await api("GET", `/v1/sandboxes/${s.id}/network`);
    $("rules").value = JSON.stringify(rules, null, 2);
  } catch (e) {
    $("rules").value = "";
    $("rules").placeholder = e.message;
  }
  await openCalls(s.id);
}

async function openCalls(id) {
  const cb = $("calls");
  try {
    const log = await api("GET", `/v1/sandboxes/${id}/network/log`);
    cb.replaceChildren();
    for (const c of log.calls.slice().reverse()) {
      const result = c.allowed ? `${c.status ?? "failed"}${c.reason ? ": " + c.reason : ""}` : `refused: ${c.reason}`;
      cb.append(row([new Date(c.time_ms).toLocaleTimeString(), el("code", `${c.method} ${c.host}:${c.port}${c.path}`),
        el("span", result, c.allowed ? "ok" : "bad")]));
    }
    if (!log.calls.length) cb.append(row(["No outbound calls.", "", ""]));
  } catch (e) {
    cb.replaceChildren(row([e.message, "", ""]));
  }
}

function close() { current = null; $("detail").hidden = true; }

function forget() {
  key = "";
  sessionStorage.removeItem("ekant-key");
  $("app").hidden = true;
  $("login").hidden = false;
  $("logout").hidden = true;
}

async function start() {
  $("login").hidden = true;
  $("logout").hidden = false;
  $("app").hidden = false;
  await refresh();
}

$("login").addEventListener("submit", (ev) => {
  ev.preventDefault();
  key = $("key").value.trim();
  $("key").value = "";
  sessionStorage.setItem("ekant-key", key);
  start();
});
$("logout").addEventListener("click", forget);
$("d-close").addEventListener("click", close);
$("create").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const body = {};
  if ($("c-template").value.trim()) body.template = $("c-template").value.trim();
  if ($("c-ttl").value) body.ttl_secs = Number($("c-ttl").value);
  await act("POST", "/v1/sandboxes", body);
});
$("run").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!current) return;
  const cmd = $("cmd").value;
  $("out").textContent = `$ ${cmd}\n…`;
  try {
    const r = await api("POST", `/v1/sandboxes/${current}/exec`, { cmd });
    const status = r.timed_out ? "timed out" : (r.exit_code === null ? `signal ${r.signal}` : `exit ${r.exit_code}`);
    $("out").textContent = `$ ${cmd}\n${r.stdout}${r.stderr}\n[${status}, ${r.duration_ms} ms]`;
    await openCalls(current);
  } catch (e) { $("out").textContent = `$ ${cmd}\n${e.message}`; }
});
$("save-rules").addEventListener("click", async () => {
  try {
    const rules = JSON.parse($("rules").value || "{}");
    const saved = await api("PUT", `/v1/sandboxes/${current}/network`, rules);
    $("rules").value = JSON.stringify(saved, null, 2);
    show();
  } catch (e) { show(e); }
});

if (key) start(); else forget();
setInterval(() => { if (key && !document.hidden) refresh(); }, 5000);
