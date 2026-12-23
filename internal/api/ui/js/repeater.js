import { h, fill, api, post, register, btn, iconBtn, icon, guard, toast, split, debounce, originOf, parseOrigin, ask, empty, size, go, menu, check, toText, on } from "./core.js";
import { messageView, inspector, splitMessage, header } from "./message.js";
import { flowMenu, status } from "./flows.js";

let tabs = [], cur = null, nextID = 1, root = null, ready;
const strip = h("div", { class: "tabs", role: "tablist", "aria-label": "Repeater tabs" });
const stage = h("div", { class: "fill" });
const save = debounce(() => {
  tabs.forEach(sync);
  post("/ui?key=repeater", { cur: tabs.indexOf(cur), tabs: tabs.map(t => ({ name: t.name, target: t.target, raw: t.raw, flow: t.flow || 0, fix: t.fix })) }).catch(e => toast("Repeater tabs could not be saved: " + e.message, "err"));
}, 800);
const sync = t => { if (t.ui) t.raw = t.ui.rq.get(); };

function restore() {
  return ready ||= (async () => {
    const v = (await api("/ui?key=repeater")).value;
    for (const t of v?.tabs || []) tabs.push({ id: nextID++, history: [], at: -1, ...t });
    if (tabs.length) cur = tabs[v.cur] || tabs[0];
  })();
}
function nameFor(raw) {
  const p = (raw.split(/\r?\n/)[0].split(" ")[1] || "/").split("?")[0], last = p.split("/").filter(Boolean).at(-1);
  return (last || "/").slice(0, 24);
}
export async function openTab(target, raw, show = false) {
  await restore();
  const t = { id: nextID++, name: nameFor(raw), target, raw, flow: 0, fix: true, history: [], at: -1 };
  tabs.push(t);
  if (show || tabs.length === 1) cur = t;
  drawStrip(); if (root) open(show ? t : cur || t);
  if (!show) { cur = t; if (root) open(t); }
  save();
  return t;
}
const blankTab = () => openTab({ host: "example.com", port: 443, tls: true }, "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", true).then(t => { t.ui.host.focus(); t.ui.host.select(); });

function close(t) {
  const i = tabs.indexOf(t);
  tabs.splice(i, 1);
  if (cur === t) cur = tabs[Math.min(i, tabs.length - 1)] || null;
  drawStrip(); open(cur); save();
}
const rename = guard(async t => { const n = await ask("Rename tab", "Name", t.name); if (n) { t.name = n; drawStrip(); save(); } });
function drawStrip() {
  fill(strip, tabs.map((t, i) => h("div", { class: "tab" + (t === cur ? " on" : ""), onauxclick: e => { if (e.button === 1) close(t); }, oncontextmenu: e => { e.preventDefault(); menu(e.clientX, e.clientY, [["Rename…", () => rename(t)], ["Duplicate", () => { sync(t); return openTab({ ...t.target }, t.raw, true); }], null, ["Close", () => close(t)], tabs.length > 1 && ["Close other tabs", () => { tabs = [t]; cur = t; drawStrip(); open(t); save(); }]].filter(x => x !== false)); } },
    h("button", { type: "button", role: "tab", "aria-selected": t === cur, title: originOf(t.target) + " (double-click to rename)", onclick: () => { if (t !== cur) open(t); }, ondblclick: () => rename(t) }, h("span", { class: "tn" }, i + 1), t.name),
    iconBtn("close", "Close tab", () => close(t)))), iconBtn("plus", "New tab", guard(blankTab)));
}
function open(t) {
  if (cur && cur !== t) sync(cur);
  cur = t; drawStrip();
  if (!t) { fill(stage, empty("No open requests", "Send a request here from HTTP history, the site map or a finding, or start from a blank one.", btn("New request", guard(blankTab), { class: "primary", icon: "plus" }), btn("HTTP history", () => go("proxy", "history")))); return; }
  if (!t.ui) build(t);
  fill(stage, t.ui.el);
  save();
}

function build(t) {
  let ctrl = null, last = null;
  const host = h("input", { class: "mono grow", value: originOf(t.target), "aria-label": "Target", spellcheck: "false" });
  host.addEventListener("change", () => {
    try {
      const was = originOf(t.target).replace(/^https?:\/\//, ""), n = parseOrigin(host.value);
      if (!n.host) throw 0;
      t.target = n; host.value = originOf(n);
      // Keep the Host header in step while it still names the old target.
      const now = originOf(n).replace(/^https?:\/\//, ""), a = rq.area.value;
      const b = a.replace(/^(host:[ \t]*)(.*)$/im, (m, k, v) => v.trim() === was ? k + now : m);
      if (a !== b) { rq.area.value = b; rq.area.dispatchEvent(new Event("input")); }
      drawStrip(); save();
    } catch { toast("Enter a target such as https://example.com:8443", "err"); host.value = originOf(t.target); }
  });
  host.addEventListener("keydown", e => { if (e.key === "Enter") { host.blur(); send(); } });
  const go1 = btn("Send", () => send(), { class: "primary", icon: "play", title: "Send (Ctrl+Enter)" });
  const stop = btn("Cancel", () => ctrl?.abort(), { disabled: true });
  const back = iconBtn("left", "Previous exchange", () => step(-1)), fwd = iconBtn("right", "Next exchange", () => step(1));
  const pos = h("span", { class: "dim nowrap" });
  const follow = btn("Follow redirect", () => redirect(), {}); follow.hidden = true;
  const fix = check("Update Content-Length", t.fix !== false, v => { t.fix = v; save(); });
  const items = () => flowMenu({ target: t.target, raw: rq.get(), resp: last?.resp }).filter(i => !i || i[0] !== "Send to Repeater");
  const rq = messageView({ kind: "request", title: "Request", edit: true, onedit: () => { save(); insp(); }, onmenu: items });
  const rs = messageView({ kind: "response", title: "Response", onmenu: items, placeholder: "Send the request to see the response." });
  const ins = inspector(), insp = debounce(() => ins.set(rq.get(), last?.resp), 250);
  rq.set(t.raw); ins.set(t.raw);
  function show(r) {
    last = r;
    if (!r) { rs.set("", { blank: "Send the request to see the response." }); follow.hidden = true; return; }
    if (r.error) { rs.set("", { blank: "No response: " + r.error }); follow.hidden = true; }
    else {
      rs.set(r.resp, { decoded: r.decoded, info: [status(r.status), h("span", {}, size(r.length)), h("span", {}, r.ms + " ms"), r.truncated && h("span", { class: "chip" }, "cut off at 10 MB")] });
      follow.hidden = !(r.status >= 300 && r.status < 400 && header(splitMessage(r.resp).head, "location"));
    }
    ins.set(rq.get(), r.resp);
  }
  function nav() { back.disabled = t.at <= 0; fwd.disabled = t.at >= t.history.length - 1; pos.textContent = t.history.length > 1 ? t.at + 1 + " of " + t.history.length : ""; }
  function step(d) {
    const x = t.history[t.at + d]; if (!x) return;
    t.at += d; t.target = x.target; host.value = originOf(x.target); rq.set(x.raw); show(x.r); nav(); save();
  }
  async function send() {
    if (ctrl) return;
    const raw = rq.get(), target = { ...t.target };
    if (!raw.trim()) { toast("Write a request first", "err"); return; }
    ctrl = new AbortController(); go1.disabled = true; stop.disabled = false; rs.info("Sending…");
    try {
      const r = await post("/repeater", { target, raw, fixLength: t.fix !== false }, { signal: ctrl.signal, softError: true });
      t.history = t.history.slice(0, t.at + 1).concat({ target, raw, r }).slice(-50); t.at = t.history.length - 1; t.flow = r.flow;
      show(r); nav(); save();
    } catch (e) { rs.info(e.name === "AbortError" ? "Cancelled" : h("span", { class: "st5" }, e.message)); }
    ctrl = null; go1.disabled = false; stop.disabled = true;
  }
  function redirect() {
    const loc = header(splitMessage(last.resp).head, "location"), first = rq.get().split(/\r?\n/)[0].split(" ");
    let u; try { u = new URL(loc, originOf(t.target) + (first[1] || "/")); } catch { toast("The Location header is not a valid address", "err"); return; }
    if (!/^https?:$/.test(u.protocol)) { toast("The redirect leaves HTTP: " + u.href, "err"); return; }
    const n = parseOrigin(u.origin), same = originOf(n) === originOf(t.target), keep = last.status === 307 || last.status === 308;
    const m = splitMessage(rq.get());
    let lines = m.head.split(/\r?\n/).slice(1).filter(l => !/^host:/i.test(l));
    // Cookies and credentials belong to the first site only.
    if (!same) lines = lines.filter(l => !/^(cookie|authorization):/i.test(l));
    else {
      const set = splitMessage(last.resp).head.split(/\r?\n/).filter(l => /^set-cookie:/i.test(l)).map(l => l.slice(11).trim().split(";")[0]);
      if (set.length) {
        const jar = new Map(lines.filter(l => /^cookie:/i.test(l)).flatMap(l => l.slice(7).split(";")).concat(set).map(c => c.trim()).filter(Boolean).map(c => [c.split("=")[0], c]));
        lines = lines.filter(l => !/^cookie:/i.test(l)).concat("Cookie: " + [...jar.values()].join("; "));
      }
    }
    if (!keep) lines = lines.filter(l => !/^content-(length|type):|^transfer-encoding:/i.test(l));
    t.target = n; host.value = originOf(n);
    const method = keep || first[0] === "HEAD" ? first[0] : "GET";
    rq.set([`${method} ${u.pathname}${u.search} HTTP/1.1`, "Host: " + u.host, ...lines, "", keep ? m.body : ""].join("\r\n"));
    send();
  }
  const el = h("div", { class: "fillcol" }, h("div", { class: "bar" }, go1, stop, back, fwd, pos, host, follow, fix), split("row", "repeater", [rq.el, rs.el, ins.el], [5, 5, 2.4]));
  el.addEventListener("keydown", e => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); send(); } });
  t.ui = { el, rq, rs, host, send };
  nav();
  if (t.flow) api("/flow/" + t.flow).then(d => { if (!last) { show(d.flow.error ? { error: d.flow.error } : { resp: d.resp, decoded: d.decoded, status: d.flow.status, length: d.flow.length, ms: d.flow.ms }); } }).catch(() => {});
}

register({ id: "repeater", label: "Repeater", icon: "repeater", async mount(r) { root = r; fill(r, strip, stage); await restore(); drawStrip(); open(cur); }, keys: { "ctrl+enter": () => cur?.ui.send() } });
