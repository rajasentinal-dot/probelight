"use strict";
// Probelight console. No build step: plain ES modules-free JavaScript.
const token = new URLSearchParams(location.search).get("token") || "";
const E = (t, a = {}, ...c) => {
  const el = document.createElement(t);
  for (const [k, v] of Object.entries(a)) {
    if (k === "class") el.className = v;
    else if (k === "html") el.innerHTML = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined) el.setAttribute(k, v);
  }
  for (const x of c) el.append(x instanceof Node ? x : document.createTextNode(x));
  return el;
};
const $ = (s, r = document) => r.querySelector(s);
const esc = s => (s ?? "").toString();

async function api(path, opts = {}) {
  const h = Object.assign({ "X-Probelight-Token": token }, opts.headers || {});
  if (opts.body && typeof opts.body !== "string") { opts.body = JSON.stringify(opts.body); h["Content-Type"] = "application/json"; }
  const r = await fetch("/api" + path, Object.assign({}, opts, { headers: h }));
  const ct = r.headers.get("content-type") || "";
  if (!ct.includes("json")) { if (!r.ok) throw new Error(await r.text()); return r; }
  const j = await r.json();
  if (!r.ok || j.error) throw new Error(j.error || ("HTTP " + r.status));
  return j;
}
function toast(msg, err) {
  const t = E("div", { class: "toast" + (err ? " err" : "") }, msg);
  document.body.append(t); setTimeout(() => t.remove(), err ? 6000 : 2500);
}

// ---- live events ----
const listeners = {};
function on(kind, fn) { (listeners[kind] = listeners[kind] || []).push(fn); }
function connectEvents() {
  const es = new EventSource("/api/events?token=" + encodeURIComponent(token));
  es.onopen = () => { $("#livedot").classList.add("live"); $("#livetxt").textContent = "live"; };
  es.onerror = () => { $("#livedot").classList.remove("live"); $("#livetxt").textContent = "reconnecting…"; };
  es.onmessage = e => {
    let m; try { m = JSON.parse(e.data); } catch { return; }
    (listeners[m.kind] || []).forEach(fn => fn(m.v));
  };
}

// ---- navigation ----
const views = {};
let current = null;
function register(id, label, render) { views[id] = { label, render }; }
function go(id) {
  current = id;
  for (const b of $("#navbtns").children) b.classList.toggle("on", b.dataset.id === id);
  const main = $("#main"); main.innerHTML = "";
  views[id].render(main);
  history.replaceState(null, "", "#" + id);
}
function badge(id, n) {
  const b = [...$("#navbtns").children].find(x => x.dataset.id === id);
  if (!b) return;
  let el = b.querySelector(".badge");
  if (!n) { if (el) el.remove(); return; }
  if (!el) { el = E("span", { class: "badge" }); b.append(el); }
  el.textContent = n > 99 ? "99+" : n;
}

// severity + confidence chips
const sevChip = s => E("span", { class: "sev " + s }, s);

// ============ Dashboard ============
register("dashboard", "Dashboard", async main => {
  const wrap = E("div"); main.append(E("h2", {}, "Dashboard"), wrap);
  async function refresh() {
    const { issues, summary } = await api("/issues");
    wrap.innerHTML = "";
    const g = E("div", { class: "grid4" });
    for (const s of ["high", "medium", "low", "info"])
      g.append(E("div", { class: "kpi " + s }, E("b", {}, summary[s] || 0), s[0].toUpperCase() + s.slice(1)));
    wrap.append(g);
    const card = E("div", { class: "card" });
    card.append(E("div", { class: "row spread" }, E("strong", {}, "Latest findings"),
      E("div", { class: "row" },
        E("a", { href: "/api/report?format=html&token=" + encodeURIComponent(token), target: "_blank" }, "HTML report"),
        E("span", {}, " · "),
        E("a", { href: "/api/report?format=md&token=" + encodeURIComponent(token) }, "Markdown"),
        E("span", {}, " · "),
        E("a", { href: "/api/report?format=csv&token=" + encodeURIComponent(token) }, "CSV"))));
    const tbl = issueTable(issues.slice(0, 25));
    card.append(tbl); wrap.append(card);
  }
  on("issue", refresh); on("scan", () => {});
  refresh().catch(e => wrap.append(E("p", { class: "hint" }, e.message)));
});

function issueTable(issues) {
  const w = E("div", { class: "tablewrap" });
  const t = E("table");
  t.append(E("thead", {}, E("tr", {}, ...["Severity", "Confidence", "Issue", "Location", "Param"].map(h => E("th", {}, h)))));
  const tb = E("tbody");
  for (const i of issues) {
    tb.append(E("tr", { onclick: () => showIssue(i.id) },
      E("td", {}, sevChip(i.severity)), E("td", {}, i.confidence),
      E("td", {}, i.name), E("td", { class: "mono" }, (i.origin || "") + (i.path || "")), E("td", {}, i.param || "")));
  }
  if (!issues.length) tb.append(E("tr", {}, E("td", { colspan: 5, class: "hint" }, "No issues yet. Run a scan or browse through the proxy.")));
  t.append(tb); w.append(t); return w;
}
async function showIssue(id) {
  const { issue, req, resp } = await api("/issue/" + id);
  const m = modal(issue.name);
  m.body.append(
    E("div", { class: "row" }, sevChip(issue.severity), E("span", { class: "pill" }, issue.confidence + " confidence"), issue.cwe ? E("span", { class: "pill" }, "CWE-" + issue.cwe) : ""),
    E("p", { class: "mono" }, issue.method + " " + issue.origin + issue.path + (issue.param ? "  ·  " + issue.param : "")),
    E("p", {}, issue.detail),
    issue.evidence ? E("div", {}, E("b", {}, "Evidence"), E("pre", { class: "msg", style: "height:auto;max-height:12vh" }, issue.evidence)) : "",
    issue.remediation ? E("p", {}, E("b", {}, "Remediation "), issue.remediation) : "",
    E("div", { class: "split" },
      E("div", {}, E("b", {}, "Request"), E("div", { class: "msg" }, req || "")),
      E("div", {}, E("b", {}, "Response"), E("div", { class: "msg" }, resp || ""))),
    E("div", { class: "row", style: "margin-top:.6rem" },
      E("button", { onclick: () => sendToRepeater(issue.origin, req) }, "Send to Repeater"),
      E("button", { onclick: async () => { await api("/issue/" + id + "/status", { method: "POST", body: { status: "false_positive" } }); toast("Marked false positive"); m.close(); } }, "Mark false positive")));
}

// ============ Proxy ============
register("proxy", "Proxy", proxyView);
function proxyView(main) {
  main.append(E("h2", {}, "Proxy"));
  // Intercept controls
  const ctr = E("div", { class: "card" });
  const state = E("div", { class: "row" });
  ctr.append(state);
  const held = E("div");
  ctr.append(held);
  main.append(ctr);
  let cfg = {};
  async function loadCfg() { cfg = (await api("/proxy/config")).config; renderState(); }
  function renderState() {
    state.innerHTML = "";
    const tog = (key, label) => E("button", { class: cfg[key] ? "primary" : "", onclick: async () => { cfg[key] = !cfg[key]; await api("/proxy/config", { method: "POST", body: cfg }); renderState(); } }, (cfg[key] ? "◉ " : "○ ") + label);
    state.append(tog("intercept", "Intercept requests"), tog("interceptResponse", "Intercept responses"), tog("scopeOnly", "In-scope only"),
      E("span", { class: "hint" }, "  Set your browser proxy to this host, then open http://probelight.local/ to trust the CA."));
  }
  async function renderHeld() {
    const { held: items } = await api("/proxy/held");
    badge("proxy", items.length);
    held.innerHTML = "";
    if (!items.length) { held.append(E("p", { class: "hint" }, "Nothing intercepted. Toggle Intercept and browse.")); return; }
    for (const h of items) {
      const ta = E("textarea", { rows: 12 }, h.raw);
      held.append(E("div", { class: "card" },
        E("div", { class: "row spread" }, E("b", {}, h.kind + " · " + h.url), E("span", { class: "pill" }, "#" + h.id)),
        ta,
        E("div", { class: "row" },
          E("button", { class: "primary", onclick: async () => { await api("/proxy/resolve", { method: "POST", body: { id: h.id, raw: ta.value } }); renderHeld(); } }, "Forward"),
          E("button", { onclick: async () => { await api("/proxy/resolve", { method: "POST", body: { id: h.id, drop: true } }); renderHeld(); } }, "Drop"))));
    }
  }
  on("held", renderHeld); on("released", renderHeld);
  loadCfg(); renderHeld();

  // History
  const hist = E("div", { class: "card" });
  main.append(hist);
  const q = E("input", { placeholder: "filter: text in URL, headers or body", style: "flex:1" });
  const statusSel = E("select", {}, ...["", "2", "3", "4", "5"].map(v => E("option", { value: v }, v ? v + "xx" : "any status")));
  hist.append(E("div", { class: "row", style: "margin-bottom:.5rem" }, E("strong", {}, "HTTP history"), q, statusSel, E("button", { onclick: load }, "Search")));
  const wrap = E("div", { class: "tablewrap" }); hist.append(wrap);
  const detail = E("div", { class: "split", style: "margin-top:.75rem" });
  main.append(detail);
  let rows = [];
  async function load() {
    const p = new URLSearchParams({ source: "proxy" });
    if (q.value) p.set("q", q.value);
    if (statusSel.value) p.set("status", statusSel.value);
    const { flows } = await api("/history?" + p);
    rows = flows; renderRows();
  }
  function renderRows() {
    wrap.innerHTML = "";
    const t = E("table");
    t.append(E("thead", {}, E("tr", {}, ...["#", "Method", "Host", "Path", "Status", "Type", "Len", "ms"].map(h => E("th", {}, h)))));
    const tb = E("tbody");
    for (const f of rows)
      tb.append(E("tr", { onclick: () => openFlow(f.id) },
        E("td", {}, f.id), E("td", {}, f.method), E("td", { class: "mono" }, f.host), E("td", { class: "mono" }, f.path + (f.query ? "?" + f.query : "")),
        E("td", {}, f.status || (f.error ? "err" : "")), E("td", {}, f.mime), E("td", {}, f.length), E("td", {}, f.ms)));
    t.append(tb); wrap.append(t);
  }
  async function openFlow(id) {
    const d = await api("/flow/" + id);
    detail.innerHTML = "";
    detail.append(
      E("div", {}, E("div", { class: "row spread" }, E("b", {}, "Request"),
        E("div", { class: "row" },
          E("button", { onclick: () => sendToRepeater(d.flow.origin || (d.target.tls ? "https://" : "http://") + d.flow.host, d.req, d.target) }, "→ Repeater"),
          E("button", { onclick: () => sendToIntruder(d.target, d.req) }, "→ Intruder"))),
        E("div", { class: "msg" }, d.req)),
      E("div", {}, E("b", {}, "Response"), E("div", { class: "msg" }, d.resp || "(no response)")));
  }
  let newCount = 0;
  on("flow", () => { newCount++; if (current === "proxy") { /* keep list fresh but not jumpy */ } });
  load();
}

// ============ Repeater ============
let repeaterReq = { origin: "", raw: "", target: null };
function sendToRepeater(origin, raw, target) {
  repeaterReq = { origin, raw, target: target || guessTarget(origin) };
  go("repeater");
}
function guessTarget(origin) {
  try { const u = new URL(origin); return { host: u.hostname, port: +(u.port || (u.protocol === "https:" ? 443 : 80)), tls: u.protocol === "https:" }; }
  catch { return { host: "", port: 443, tls: true }; }
}
register("repeater", "Repeater", main => {
  main.append(E("h2", {}, "Repeater"));
  const t = repeaterReq.target || { host: "", port: 443, tls: true };
  const host = E("input", { value: t.host, placeholder: "host", style: "width:16rem" });
  const port = E("input", { value: t.port, type: "number", style: "width:6rem" });
  const tls = E("input", { type: "checkbox" }); tls.checked = t.tls;
  const fix = E("input", { type: "checkbox" }); fix.checked = true;
  const req = E("textarea", { rows: 20 }, repeaterReq.raw);
  const resp = E("div", { class: "msg", style: "height:auto;min-height:40vh" }, "");
  const meta = E("span", { class: "hint" });
  main.append(E("div", { class: "card" },
    E("div", { class: "row" }, E("label", { class: "field" }, "Host", host), E("label", { class: "field" }, "Port", port),
      E("label", { class: "row", style: "gap:.3rem;margin-top:1rem" }, tls, "TLS"),
      E("label", { class: "row", style: "gap:.3rem;margin-top:1rem" }, fix, "Fix Content-Length"),
      E("button", { class: "primary", style: "margin-top:.8rem", onclick: send }, "Send ▶")),
    E("div", { class: "split", style: "margin-top:.6rem" },
      E("div", {}, E("b", {}, "Request"), req),
      E("div", {}, E("div", { class: "row spread" }, E("b", {}, "Response"), meta), resp))));
  async function send() {
    meta.textContent = "sending…"; resp.textContent = "";
    try {
      const r = await api("/repeater", { method: "POST", body: { target: { host: host.value, port: +port.value, tls: tls.checked }, raw: req.value, fixLength: fix.checked } });
      if (r.error) { meta.textContent = r.error; return; }
      resp.textContent = r.resp || "";
      meta.textContent = `${r.status} · ${r.length} bytes · ${r.ms} ms` + (r.truncated ? " · truncated" : "");
    } catch (e) { meta.textContent = e.message; }
  }
});

// ============ Intruder ============
let intruderReq = null;
function sendToIntruder(target, raw) { intruderReq = { target, raw }; go("intruder"); }
register("intruder", "Intruder", main => {
  main.append(E("h2", {}, "Intruder"),
    E("p", { class: "hint" }, "Mark payload positions with § on both sides, e.g. id=§1§. Modes: sniper, ram, pitchfork, cluster bomb."));
  const t = (intruderReq && intruderReq.target) || { host: "", port: 443, tls: true };
  const host = E("input", { value: t.host, style: "width:16rem" });
  const port = E("input", { value: t.port, type: "number", style: "width:6rem" });
  const tls = E("input", { type: "checkbox" }); tls.checked = t.tls;
  const mode = E("select", {}, ...[["sniper", "Sniper"], ["ram", "Battering ram"], ["pitchfork", "Pitchfork"], ["cluster", "Cluster bomb"]].map(([v, l]) => E("option", { value: v }, l)));
  const tmpl = E("textarea", { rows: 12 }, (intruderReq && intruderReq.raw) || "");
  const payloads = E("textarea", { rows: 8, placeholder: "one payload per line" });
  const conc = E("input", { type: "number", value: 10, style: "width:5rem" });
  const grep = E("input", { placeholder: "flag responses containing…", style: "width:16rem" });
  const run = E("button", { class: "primary", onclick: start }, "Start attack ▶");
  const stop = E("button", { onclick: () => { if (ctrl) ctrl.abort(); }, disabled: true }, "Stop");
  const prog = E("span", { class: "hint" });
  main.append(E("div", { class: "card" },
    E("div", { class: "row" }, E("label", { class: "field" }, "Host", host), E("label", { class: "field" }, "Port", port),
      E("label", { class: "row", style: "gap:.3rem;margin-top:1rem" }, tls, "TLS"),
      E("label", { class: "field" }, "Attack mode", mode), E("label", { class: "field" }, "Concurrency", conc)),
    E("div", { class: "split", style: "margin-top:.5rem" },
      E("label", { class: "field" }, "Request template", tmpl),
      E("label", { class: "field" }, "Payloads (set 1)", payloads)),
    E("div", { class: "row", style: "margin-top:.5rem" }, E("label", { class: "field", style: "flex:1" }, "Grep match", grep), run, stop, prog)));
  const wrap = E("div", { class: "tablewrap" }); main.append(wrap);
  let ctrl = null;
  async function start() {
    const list = payloads.value.split("\n").filter(x => x.length);
    const attack = { target: { host: host.value, port: +port.value, tls: tls.checked }, template: tmpl.value, mode: mode.value,
      sets: [{ kind: "list", list }], concurrency: +conc.value, match: grep.value ? [grep.value] : [] };
    wrap.innerHTML = ""; const tbl = E("table");
    tbl.append(E("thead", {}, E("tr", {}, ...["#", "Payload", "Status", "Length", "Words", "ms", "Match"].map(h => E("th", {}, h)))));
    const tb = E("tbody"); tbl.append(tb); wrap.append(tbl);
    ctrl = new AbortController(); run.disabled = true; stop.disabled = false;
    let total = 0, done = 0;
    try {
      const r = await fetch("/api/intruder", { method: "POST", signal: ctrl.signal, headers: { "X-Probelight-Token": token, "Content-Type": "application/json" }, body: JSON.stringify(attack) });
      if (!r.ok) { prog.textContent = (await r.json()).error; run.disabled = false; stop.disabled = true; return; }
      const reader = r.body.getReader(); let buf = "";
      for (;;) {
        const { value, done: fin } = await reader.read(); if (fin) break;
        buf += new TextDecoder().decode(value);
        let nl; while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl); buf = buf.slice(nl + 1); if (!line.trim()) continue;
          const o = JSON.parse(line);
          if (o.total !== undefined) { total = o.total; prog.textContent = "0 / " + total; continue; }
          done++; if (done % 1 === 0) prog.textContent = done + " / " + total;
          tb.append(E("tr", {},
            E("td", {}, o.n), E("td", { class: "mono" }, (o.payloads || []).join(", ")), E("td", {}, o.error ? "err" : o.status),
            E("td", {}, o.length ?? ""), E("td", {}, o.words ?? ""), E("td", {}, o.ms ?? ""), E("td", {}, (o.matches || []).some(x => x) ? "✓" : (o.error || ""))));
        }
      }
      prog.textContent = "done: " + done + " / " + total;
    } catch (e) { if (e.name !== "AbortError") prog.textContent = e.message; else prog.textContent += " (stopped)"; }
    run.disabled = false; stop.disabled = true;
  }
});

// ============ Scanner ============
register("scanner", "Scanner", main => {
  main.append(E("h2", {}, "Scanner"));
  const url = E("input", { placeholder: "https://target.example/app/", style: "flex:1" });
  const crawl = chk(true), passive = chk(true), active = chk(true);
  const maxPages = E("input", { type: "number", value: 300, style: "width:6rem" });
  const signed = chk(false);
  const signIn = signInCard(() => url.value, on => { signed.checked = on; });
  const start = E("button", { class: "primary", onclick: begin }, "Start scan ▶");
  const stop = E("button", { onclick: () => api("/scan/stop", { method: "POST" }) }, "Stop");
  const prog = E("div", { class: "hint" });
  main.append(E("div", { class: "card" },
    E("div", { class: "row" }, E("label", { class: "field", style: "flex:1" }, "Target URL (must be in scope)", url)),
    E("div", { class: "row" },
      lbl(crawl, "Crawl"), lbl(passive, "Passive checks"), lbl(active, "Active checks"), lbl(signed, "Signed in"),
      E("label", { class: "field" }, "Max pages", maxPages), start, stop),
    prog));
  main.append(signIn);
  const issuesCard = E("div", { class: "card" });
  main.append(issuesCard);
  async function begin() {
    try {
      await api("/scan/start", { method: "POST", body: { url: url.value, options: { crawl: crawl.checked, passive: passive.checked, active: active.checked, signIn: signed.checked, maxPages: +maxPages.value } } });
      toast("Scan started");
    } catch (e) { toast(e.message, true); }
  }
  function showProgress(p) {
    const ses = p.signIns ? ` · signed in${p.signIns > 1 ? " (" + p.signIns + " times)" : ""}` : "";
    prog.textContent = p.running
      ? `${p.phase}${ses} · pages ${p.pages} · audited ${p.audited}/${p.queued} · issues ${p.issues}`
      : (p.phase === "stopped" ? "stopped" : (p.phase === "done" ? "finished" : p.phase === "failed" ? "failed: " + p.message : "idle")) + (p.phase ? ses : "") + ` · issues ${p.issues}`;
    if (p.skipped && p.skipped.length)
      prog.append(E("details", {}, E("summary", {}, p.skipped.length + " request(s) skipped to protect the session"), ...p.skipped.map(x => E("div", { class: "mono" }, x))));
    start.disabled = p.running;
  }
  async function refresh() { const { issues } = await api("/issues"); issuesCard.innerHTML = ""; issuesCard.append(E("strong", {}, "Findings"), issueTable(issues)); }
  on("scan", showProgress); on("issue", refresh);
  api("/scan/progress").then(showProgress).catch(() => {});
  refresh().catch(() => {});
});
// Sign-in settings. Secrets are sent to the local server and never read back.
function signInCard(target, onState) {
  const card = E("div", { class: "card" });
  const inp = (ph, w) => E("input", { placeholder: ph || "", style: w ? "width:" + w : "width:100%" });
  const fld = (label, el, flex) => E("label", { class: "field", style: flex ? "flex:1;min-width:14rem" : "" }, label, el);
  const mode = E("select", {}, ...[["form", "Login form"], ["request", "Login API (JSON or form body)"], ["manual", "Session from my browser"]].map(([v, l]) => E("option", { value: v }, l)));
  const f = {
    loginUrl: inp("https://target.example/login"), username: inp("test account"), password: inp(),
    userField: inp("automatic"), passField: inp("automatic"),
    body: E("textarea", { rows: 2, placeholder: '{"username":"{{username}}","password":"{{password}}"}' }), tokenField: inp("automatic, e.g. data.token"),
    cookie: inp("sessionid=…; other=…"), headers: E("textarea", { rows: 2, placeholder: "Authorization: Bearer …" }),
    checkUrl: inp("automatic, e.g. https://target.example/account"), inText: inp("automatic"), outText: inp("automatic"),
    avoid: E("textarea", { rows: 2, placeholder: "/admin/reset\n/billing" }),
  };
  f.password.type = "password"; f.password.autocomplete = "new-password";
  f.cookie.type = "password"; f.cookie.autocomplete = "off";
  const login = fld("Login URL", f.loginUrl, true);
  const creds = E("div", { class: "row" }, fld("Username", f.username, true), fld("Password", f.password, true));
  const forForm = E("div", { class: "row" }, fld("Username field name", f.userField, true), fld("Password field name", f.passField, true));
  const forApi = E("div", { class: "row" }, fld("Request body", f.body, true), fld("Token field in the reply", f.tokenField, true));
  const forManual = E("div", { class: "row" }, fld("Cookie", f.cookie, true), fld("Headers, one per line", f.headers, true));
  const status = E("div", { class: "hint", role: "status" });
  const toggle = (el, on) => { el.style.display = on ? "" : "none"; };
  function show() {
    const m = mode.value;
    login.firstChild.textContent = m === "manual" ? "Site the session is for" : "Login URL";
    toggle(creds, m !== "manual"); toggle(forForm, m === "form"); toggle(forApi, m === "request"); toggle(forManual, m === "manual");
  }
  mode.onchange = show;
  const test = E("button", { class: "primary", onclick: () => save(true) }, "Save and test sign-in");
  function fill(r) {
    const c = r.config;
    if (c.mode) mode.value = c.mode;
    for (const k in f) if (!["password", "cookie", "headers"].includes(k)) f[k].value = c[k] || "";
    f.password.value = f.cookie.value = f.headers.value = "";
    f.password.placeholder = r.hasPassword ? "kept in memory" : "";
    f.cookie.placeholder = r.hasSession ? "kept in memory" : "sessionid=…; other=…";
    show();
  }
  async function save(andTest) {
    const body = { enabled: true, mode: mode.value };
    for (const k in f) body[k] = f[k].value;
    test.disabled = true; status.textContent = andTest ? "signing in…" : "";
    try {
      fill(await api("/signin", { method: "POST", body })); onState(true);
      if (!andTest) { status.textContent = "Saved."; return; }
      const r = await api("/signin/test", { method: "POST", body: { url: target() || body.loginUrl } });
      status.textContent = "✓ Signed in. Recognised by " + r.how + ", checked at " + r.checkUrl;
    } catch (e) { status.textContent = "✗ " + e.message; }
    finally { test.disabled = false; }
  }
  card.append(E("details", {}, E("summary", {}, E("strong", {}, "Sign-in"), " for pages behind a login"),
    E("p", { class: "hint" }, "Use a test account you can afford to change: a signed-in scan submits forms as that user. Sign-out, password and account-closing requests are skipped. What you enter here is kept in memory only, but recorded requests in the project file do contain session cookies."),
    E("div", { class: "row" }, fld("How to sign in", mode), login), creds, forForm, forApi, forManual,
    E("details", {}, E("summary", { class: "hint" }, "Recognising the session, and pages to avoid"),
      E("div", { class: "row" }, fld("Check page (needs a login)", f.checkUrl, true), fld("Text shown only when signed in", f.inText, true), fld("Text shown only when signed out", f.outText, true)),
      fld("Never request addresses containing (one per line)", f.avoid)),
    E("div", { class: "row", style: "margin-top:.5rem" }, test, E("button", { onclick: () => save(false) }, "Save")), status));
  show();
  api("/signin").then(r => { fill(r); onState(!!r.config.enabled); }).catch(() => {});
  return card;
}
function chk(v) { const c = E("input", { type: "checkbox" }); c.checked = v; return c; }
function lbl(c, t) { return E("label", { class: "row", style: "gap:.3rem" }, c, t); }

// ============ Decoder ============
register("decoder", "Decoder", main => {
  main.append(E("h2", {}, "Decoder"));
  const input = E("textarea", { rows: 5, placeholder: "paste data here" });
  const chain = E("div", { class: "row" });
  const ops = ["url-decode", "url-encode", "base64-decode", "base64-encode", "hex-decode", "hex-encode", "html-decode", "html-encode", "unicode-decode", "gunzip", "jwt-decode", "json-pretty", "md5", "sha256", "sha1", "sha512"];
  const steps = E("div");
  let pipeline = [];
  function redo() {
    chain.innerHTML = "";
    pipeline.forEach((op, i) => chain.append(E("span", { class: "tag" }, op + " ", E("a", { href: "#", onclick: e => { e.preventDefault(); pipeline.splice(i, 1); run(); } }, "×"))));
    const sel = E("select", {}, E("option", { value: "" }, "+ add step"), ...ops.map(o => E("option", { value: o }, o)));
    sel.addEventListener("change", () => { if (sel.value) { pipeline.push(sel.value); run(); } });
    chain.append(sel, E("button", { onclick: smart }, "Smart decode"), E("button", { onclick: () => { pipeline = []; run(); } }, "Clear"));
  }
  async function run() {
    redo();
    const r = await api("/decoder", { method: "POST", body: { input: input.value, ops: pipeline } });
    steps.innerHTML = "";
    (r.steps || []).forEach(s => steps.append(E("div", { class: "card" }, E("div", { class: "hint" }, s.op), E("div", { class: "msg", style: "height:auto;max-height:16vh" }, s.out))));
    if (r.error) steps.append(E("p", { class: "hint" }, r.error));
  }
  async function smart() {
    const r = await api("/decoder", { method: "POST", body: { input: input.value, smart: true } });
    pipeline = r.ops || []; run();
    if (!pipeline.length) toast("No encoding detected");
  }
  input.addEventListener("input", () => { if (pipeline.length) run(); });
  main.append(E("div", { class: "card" }, input, chain), steps);
  redo();
});

// ============ Comparer ============
register("comparer", "Comparer", main => {
  main.append(E("h2", {}, "Comparer"));
  const a = E("textarea", { rows: 10, placeholder: "first item" });
  const b = E("textarea", { rows: 10, placeholder: "second item" });
  const words = chk(true);
  const out = E("div", { class: "msg", style: "height:auto;min-height:30vh" });
  main.append(E("div", { class: "card" }, E("div", { class: "split" }, a, b),
    E("div", { class: "row", style: "margin-top:.5rem" }, lbl(words, "Compare by words (off = by lines)"), E("button", { class: "primary", onclick: run }, "Compare"))), out);
  async function run() {
    const r = await api("/compare", { method: "POST", body: { a: a.value, b: b.value, words: words.checked } });
    out.innerHTML = "";
    for (const p of r.parts) out.append(E("span", { class: p.op }, p.text));
  }
});

// ============ Sequencer ============
register("sequencer", "Sequencer", main => {
  main.append(E("h2", {}, "Sequencer"), E("p", { class: "hint" }, "Paste captured tokens, one per line (100 minimum; 1,000+ recommended). Estimates effective entropy."));
  const ta = E("textarea", { rows: 10, placeholder: "token1\ntoken2\n…" });
  const out = E("div");
  main.append(E("div", { class: "card" }, ta, E("button", { class: "primary", style: "margin-top:.5rem", onclick: run }, "Analyze")), out);
  async function run() {
    const tokens = ta.value.split("\n").map(x => x.trim()).filter(Boolean);
    try {
      const r = await api("/sequencer", { method: "POST", body: { tokens } });
      out.innerHTML = "";
      out.append(E("div", { class: "card" },
        E("div", { class: "grid4" },
          E("div", { class: "kpi" }, E("b", {}, r.entropyBits.toFixed(1)), "bits of entropy"),
          E("div", { class: "kpi" }, E("b", {}, r.tokens), "tokens"),
          E("div", { class: "kpi" }, E("b", {}, r.unique), "unique"),
          E("div", { class: "kpi" }, E("b", {}, r.minLen + "–" + r.maxLen), "length")),
        E("p", {}, E("b", {}, "Verdict: "), r.verdict), E("p", { class: "hint" }, "Sample reliability: " + r.reliability),
        r.correlated.length ? E("div", {}, E("b", {}, "Correlations found"), E("ul", {}, ...r.correlated.map(c => E("li", {}, c)))) : ""));
    } catch (e) { out.innerHTML = ""; out.append(E("p", { class: "hint" }, e.message)); }
  }
});

// ============ Scope & settings ============
register("scope", "Scope & setup", main => {
  main.append(E("h2", {}, "Scope & setup"),
    E("p", { class: "hint" }, "Active scanning and the Intruder's own target checks respect this scope. Use example.com for one host or *.example.com for a domain and its subdomains. An excluded rule wins."));
  const tbody = E("tbody");
  const tbl = E("table"); tbl.append(E("thead", {}, E("tr", {}, ...["Host", "Port (0=any)", "Path prefix", "Exclude", ""].map(h => E("th", {}, h)))), tbody);
  main.append(E("div", { class: "card" }, tbl, E("button", { style: "margin-top:.5rem", onclick: () => addRow({ host: "", port: 0, path: "", exclude: false }) }, "+ Add rule"),
    E("button", { class: "primary", style: "margin-left:.5rem", onclick: save }, "Save scope")));
  let rows = [];
  function addRow(r) { rows.push(r); render(); }
  function render() {
    tbody.innerHTML = "";
    rows.forEach((r, i) => {
      const host = E("input", { value: r.host, style: "width:14rem" }); const port = E("input", { type: "number", value: r.port, style: "width:6rem" });
      const path = E("input", { value: r.path, style: "width:12rem" }); const ex = chk(r.exclude);
      host.oninput = () => r.host = host.value; port.oninput = () => r.port = +port.value; path.oninput = () => r.path = path.value; ex.onchange = () => r.exclude = ex.checked;
      tbody.append(E("tr", {}, E("td", {}, host), E("td", {}, port), E("td", {}, path), E("td", {}, ex), E("td", {}, E("button", { onclick: () => { rows.splice(i, 1); render(); } }, "remove"))));
    });
    if (!rows.length) tbody.append(E("tr", {}, E("td", { colspan: 5, class: "hint" }, "No scope set — active scanning is disabled until you add a host.")));
  }
  async function save() { try { await api("/scope", { method: "POST", body: { scope: rows } }); toast("Scope saved"); refreshScopeStatus(); } catch (e) { toast(e.message, true); } }
  api("/scope").then(r => { rows = r.scope || []; render(); });

  // OAST
  const oastCard = E("div", { class: "card" });
  main.append(E("h2", {}, "Out-of-band (OAST) server"), E("p", { class: "hint" }, "Confirms blind command injection and SSRF when the target can reach a server you control. Set the public address a target can reach."));
  main.append(oastCard);
  async function loadOast() {
    const { config, hits } = await api("/oast");
    oastCard.innerHTML = "";
    const en = chk(config.enabled); const http = E("input", { value: config.http || "0.0.0.0:8088", style: "width:12rem" });
    const pub = E("input", { value: config.public || "", placeholder: "e.g. 203.0.113.5:8088", style: "width:14rem" });
    const dns = E("input", { value: config.dns || "", placeholder: "optional 0.0.0.0:53", style: "width:12rem" });
    const dom = E("input", { value: config.domain || "", placeholder: "optional oast.example", style: "width:12rem" });
    oastCard.append(E("div", { class: "row" }, lbl(en, "Enabled"), E("label", { class: "field" }, "Listen (HTTP)", http), E("label", { class: "field" }, "Public address", pub)),
      E("div", { class: "row" }, E("label", { class: "field" }, "Listen (DNS)", dns), E("label", { class: "field" }, "Delegated domain", dom),
        E("button", { class: "primary", style: "margin-top:1rem", onclick: async () => { try { await api("/oast", { method: "POST", body: { enabled: en.checked, http: http.value, public: pub.value, dns: dns.value, domain: dom.value } }); toast("OAST updated"); loadOast(); } catch (e) { toast(e.message, true); } } }, "Save")));
    const tb = E("tbody");
    (hits || []).slice(-50).reverse().forEach(h => tb.append(E("tr", {}, E("td", {}, h.kind), E("td", {}, h.label), E("td", { class: "mono" }, h.from))));
    oastCard.append(E("div", { class: "tablewrap", style: "margin-top:.6rem" }, E("table", {}, E("thead", {}, E("tr", {}, E("th", {}, "Kind"), E("th", {}, "Label"), E("th", {}, "From"))), tb)));
  }
  on("oast", loadOast); loadOast();
});

async function refreshScopeStatus() {
  try { const { scope } = await api("/scope"); $("#scopetxt").textContent = scope && scope.length ? "scope: " + scope.map(s => s.host).join(", ") : "scope: none (scanning off)"; }
  catch { }
}

// ---- modal ----
function modal(title) {
  const body = E("div", { class: "scroll" });
  const box = E("div", { class: "card", style: "max-width:60rem;width:92%;margin:0" }, E("div", { class: "row spread" }, E("h2", { style: "margin:0" }, title), E("button", { onclick: close }, "Close")), body);
  const back = E("div", { style: "position:fixed;inset:0;background:#000a;display:flex;align-items:center;justify-content:center;z-index:50;padding:2rem" }, box);
  back.addEventListener("click", e => { if (e.target === back) close(); });
  document.body.append(back);
  function close() { back.remove(); }
  return { body, close };
}

// ---- boot ----
const navItems = [["dashboard"], ["proxy"], ["repeater"], ["intruder"], ["scanner"], ["decoder"], ["comparer"], ["sequencer"], ["scope"]];
for (const [id] of navItems)
  $("#navbtns").append(E("button", { "data-id": id, onclick: () => go(id) }, views[id].label));
connectEvents();
refreshScopeStatus();
go(location.hash.slice(1) in views ? location.hash.slice(1) : "dashboard");
