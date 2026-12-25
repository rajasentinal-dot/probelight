// Requests as every tool sees them: the shared actions, the list and the detail.
import { h, fill, add, api, post, on, toast, copy, dialog, ask, guard, go, menuAt, iconBtn, btn, select, debounce, throttle, split, size, clock, originOf, empty, field, icon, toText } from "./core.js";
import { grid } from "./grid.js";
import { messageView, inspector } from "./message.js";

// ---- scope ----
export let scope = [];
export async function loadScope() { scope = (await api("/scope")).scope || []; scopeChanged(); return scope; }
export async function saveScope(rules) { scope = (await post("/scope", { scope: rules })).scope || []; scopeChanged(); }
const scopeWatch = [];
export const onScope = f => { scopeWatch.push(f); f(scope); };
function scopeChanged() { for (const f of scopeWatch) f(scope); }
// inScope repeats the server's rule, for display only. The server decides.
export function inScope(t, path) {
  let ok = false;
  for (const r of scope) {
    const a = t.host.toLowerCase(), b = r.host.toLowerCase(), d = b.startsWith("*.") && b.slice(2);
    if ((d ? a === d || a.endsWith("." + d) : a === b) && (!r.port || r.port === t.port) && (path || "/").startsWith(r.path || "")) {
      if (r.exclude) return false;
      ok = true;
    }
  }
  return ok;
}
export async function addToScope(t, exclude = false) {
  if (scope.some(r => r.host === t.host && !r.path && !!r.exclude === exclude && (!r.port || r.port === t.port))) { toast(t.host + " is already in the list"); return; }
  await saveScope([...scope, { host: t.host, port: 0, path: "", exclude }]);
  toast(exclude ? t.host + " is excluded from scope" : t.host + " is in scope");
}
// needScope makes sure a target may be attacked, asking once in plain words.
export async function needScope(t, path) {
  if (inScope(t, path)) return true;
  if (scope.some(r => r.exclude && r.host === t.host)) { toast(t.host + " is excluded from scope. Change that under Target, Scope.", "err"); return false; }
  const ok = await dialog("Add " + t.host + " to scope?", [
    h("p", {}, "Probelight sends attack traffic only to hosts in scope. ", h("b", {}, t.host), " is not in scope yet."),
    h("p", { class: "dim" }, "Go on only if you own this system or have written permission to test it."),
  ], [{ label: "Cancel" }, { label: "I am authorized, add it", primary: true }]);
  if (!ok) return false;
  await saveScope([...scope, { host: t.host, port: 0, path: "", exclude: false }]);
  return inScope(t, path);
}

// ---- actions on one request ----
// A request reference is {target, raw} or {id}, which is loaded when needed.
async function load(x) { if (x.raw !== undefined) return x; const d = await api("/flow/" + x.id); return { target: d.target, raw: d.req, resp: d.resp, url: d.url }; }
const lazy = m => import("./" + m + ".js");
export const act = {
  repeater: async x => { const r = await load(x); (await lazy("repeater")).openTab(r.target, r.raw); toast("Sent to Repeater"); },
  intruder: async x => { const r = await load(x); await (await lazy("intruder")).setAttack(r.target, r.raw); go("intruder", "setup"); },
  sequencer: async x => { const r = await load(x); (await lazy("tools")).toSequencer(r.target, r.raw); },
  compare: async (x, what) => { const r = await load(x); (await lazy("tools")).toComparer(toText(what === "response" ? r.resp || "" : r.raw).text, (what === "response" ? "Response" : "Request") + (x.id ? " #" + x.id : "")); },
  curl: async x => { const r = await load(x); copy((await post("/tools/curl", { origin: originOf(r.target), raw: r.raw })).curl, "Copied as a curl command"); },
  csrf: async x => {
    const r = await load(x), { html } = await post("/tools/csrf", { origin: originOf(r.target), raw: r.raw });
    if (await dialog("CSRF proof of concept", [h("p", { class: "dim" }, "A page that repeats this request from another site. Open it in a browser that is signed in to the target."), h("textarea", { class: "mono", rows: 14, readonly: true, value: html })], [{ label: "Close" }, { label: "Copy", primary: true }])) copy(html);
  },
};
export function flowMenu(x) {
  const t = x.target || { host: x.host, port: x.port, tls: x.tls };
  return [
    ["Send to Repeater", () => act.repeater(x), "R"], ["Send to Intruder", () => act.intruder(x), "I"], ["Send to Sequencer", () => act.sequencer(x)],
    ["Send request to Comparer", () => act.compare(x, "request")], (x.status || x.resp) && ["Send response to Comparer", () => act.compare(x, "response")], null,
    ["Scan this host…", async () => (await lazy("scanner")).newScan(originOf(t) + "/")],
    inScope(t, x.path) ? ["Exclude host from scope", () => addToScope(t, true)] : ["Add host to scope", () => addToScope(t)], null,
    ["Copy URL", async () => copy(x.path ? originOf(t) + x.path + (x.query ? "?" + x.query : "") : originOf(t) + (x.raw?.split(" ")[1] || "/"))],
    ["Copy as curl", () => act.curl(x)], ["Make CSRF proof of concept", () => act.csrf(x)],
    x.id && null, x.id && [x.note ? "Edit note…" : "Add note…", () => editNote(x), "N"],
  ].filter(i => i !== undefined && i !== false && i !== "" && i !== 0);
}
const noteWatch = [];
async function editNote(f) {
  const v = await ask("Note on request #" + f.id, "Note", f.note, { placeholder: "For example: reflects the q parameter" });
  if (v === null) return;
  await post("/note", { id: f.id, note: v });
  f.note = v; noteWatch.forEach(w => w());
}

// ---- detail ----
export function flowDetail(key) {
  let cur = null;
  const ref = () => cur && { id: cur.flow.id, ...cur.flow, target: cur.target, raw: cur.req, resp: cur.resp };
  const actions = h("span", { class: "row tight" }, btn("Repeater", guard(() => cur && act.repeater(ref())), { class: "small", title: "Send to Repeater" }), btn("Intruder", guard(() => cur && act.intruder(ref())), { class: "small", title: "Send to Intruder" }), iconBtn("more", "More actions", e => cur && menuAt(e.currentTarget, flowMenu(ref()))));
  const rq = messageView({ kind: "request", title: "Request", extra: actions, onmenu: () => cur ? flowMenu(ref()) : [], placeholder: "Select a request to see it here." });
  const rs = messageView({ kind: "response", title: "Response", onmenu: () => cur ? flowMenu(ref()) : [] });
  const ins = inspector(); ins.set("");
  const el = split("row", key + "-detail", [rq.el, rs.el, ins.el], [5, 5, 2.4]);
  let want = 0;
  return {
    el,
    show: guard(async id => {
      const n = ++want, d = await api("/flow/" + id);
      if (n !== want) return;
      cur = d;
      rq.set(d.req); rs.set(d.resp, { decoded: d.decoded, info: d.flow.edited && h("span", { class: "chip", title: "Changed by you or by a rewrite rule" }, "edited"), blank: d.flow.error ? "No response: " + d.flow.error : "No response." });
      ins.set(d.req, d.resp);
    }),
    clear() { want++; cur = null; rq.set(""); rs.set("", { blank: "" }); ins.set(""); },
  };
}

// ---- list ----
export const typeOf = m => /html/.test(m) ? "html" : /json|xml/.test(m) && !/svg/.test(m) ? "data" : /javascript|ecmascript/.test(m) ? "script" : /^text\/css/.test(m) ? "css" : /^image\//.test(m) ? "image" : /font|^audio\/|^video\//.test(m) ? "media" : "other";
const types = [["html", "HTML"], ["data", "JSON / XML"], ["script", "Script"], ["css", "CSS"], ["image", "Images"], ["media", "Media"], ["other", "Other"]];
const statuses = [["2", "2xx"], ["3", "3xx"], ["4", "4xx"], ["5", "5xx"], ["0", "None"]];
export const status = s => h("span", { class: "st" + String(s || 0)[0] }, s || "–");
const cols = [
  { key: "id", label: "#", w: 58, num: true },
  { key: "method", label: "Method", w: 72, cell: f => h("span", { class: "meth " + f.method }, f.method) },
  { key: "host", label: "Host", w: 190, get: originOf, cell: f => h("span", { title: originOf(f) }, h("i", { class: "scopedot" + (inScope(f, f.path) ? " in" : ""), title: inScope(f, f.path) ? "In scope" : "Not in scope" }), f.host + (f.port === (f.tls ? 443 : 80) ? "" : ":" + f.port)) },
  { key: "path", label: "Path", w: "3fr", get: f => f.path + (f.query ? "?" + f.query : "") },
  { key: "status", label: "Status", w: 62, num: true, cell: f => f.error && !f.status ? h("span", { class: "st5", title: f.error }, "error") : status(f.status) },
  { key: "mime", label: "Type", w: 120, get: f => f.mime.split(";")[0] },
  { key: "length", label: "Size", w: 78, num: true, cell: f => f.status ? size(f.length) : "" },
  { key: "ms", label: "Time", w: 70, num: true, cell: f => f.ms + " ms" },
  { key: "note", label: "Note", w: "1fr" },
  { key: "ts", label: "Sent", w: 76, cell: f => clock(f.ts) },
];

// flowList is a filterable, live list of saved requests with its detail below.
export function flowList({ key, source, sources, blank, fixed }) {
  const f = { q: "", scope: false, noted: false, status: new Set(), type: new Set(), source };
  let extra = {}, done = false, busy = false, seq = 0;
  const filtered = () => f.q || f.scope || f.noted || f.status.size || f.type.size;
  const detail = flowDetail(key);
  const g = grid({
    key, cols: sources ? [cols[0], { key: "source", label: "Tool", w: 78 }, ...cols.slice(1)] : cols, sort: ["id", -1],
    onselect: r => detail.show(r.id), onopen: guard(r => act.repeater(r)), onmenu: flowMenu, onend: () => more(),
    onkey: (k, r) => { const a = { r: () => act.repeater(r), i: () => act.intruder(r), n: () => editNote(r) }[k]; if (a) guard(a)(); return !!a; },
    empty: () => filtered() ? empty("No request matches this filter", "", btn("Clear filter", clear)) : blank(),
  });
  noteWatch.push(() => g.redraw()); onScope(() => g.redraw());
  const query = before => {
    const p = new URLSearchParams({ limit: 1000, ...extra });
    if (f.source) p.set("source", f.source);
    if (f.q) p.set("q", f.q);
    if (f.scope) p.set("scope", 1);
    if (f.noted) p.set("noted", 1);
    if (f.status.size) p.set("status", [...f.status]);
    if (f.type.size) p.set("type", [...f.type]);
    if (before) p.set("before", before);
    return "/history?" + p;
  };
  const load = guard(async () => {
    const n = ++seq; busy = true;
    try { const { flows } = await api(query()); if (n !== seq) return; done = flows.length < 1000; g.set(flows); tally(); }
    finally { if (n === seq) busy = false; }
  });
  const more = guard(async () => {
    if (done || busy || !g.rows.length) return;
    busy = true; const n = seq;
    try { const { flows } = await api(query(Math.min(...g.rows.map(r => r.id)))); if (n === seq) { done = flows.length < 1000; g.append(flows); tally(); } }
    finally { busy = false; }
  });
  const count = h("span", { class: "dim nowrap" });
  const tally = () => { count.textContent = g.rows.length.toLocaleString() + (done ? "" : "+") + (g.rows.length === 1 && done ? " request" : " requests"); };
  const soon = throttle(load, 1200);
  let fresh = [];
  on("flow", r => {
    if (f.source && !f.source.split(",").includes(r.source)) return;
    if (f.q || f.scope || Object.keys(extra).length) { soon(); return; }
    if (f.noted || f.status.size && !f.status.has(String(Math.floor(r.status / 100))) || f.type.size && !f.type.has(typeOf(r.mime))) return;
    if (!fresh.length) setTimeout(() => { const ids = new Set(g.rows.slice(0, 500).map(x => x.id)); const add = fresh.filter(x => !ids.has(x.id)).sort((a, b) => b.id - a.id); fresh = []; g.prepend(add); tally(); }, 120);
    fresh.push(r);
  });
  on("resync", load);
  const q = h("input", { type: "search", placeholder: "Search URLs, headers, bodies and notes", class: "grow", "aria-label": "Search requests" });
  q.addEventListener("input", debounce(() => { f.q = q.value.trim(); load(); }, 250));
  const chips = (list, set) => h("div", { class: "chips" }, list.map(([v, l]) => {
    const b = h("button", { type: "button", "aria-pressed": "false", onclick: () => { set.has(v) ? set.delete(v) : set.add(v); b.setAttribute("aria-pressed", set.has(v)); load(); } }, l);
    return b;
  }));
  const flag = (label, k) => { const b = h("button", { type: "button", "aria-pressed": "false", onclick: () => { f[k] = !f[k]; b.setAttribute("aria-pressed", f[k]); load(); } }, label); return b; };
  const src = sources && select(sources, source, v => { f.source = v; load(); });
  const bar = h("div", { class: "bar" });
  function drawBar() { fill(bar, src, q, h("div", { class: "chips" }, flag("In scope", "scope"), flag("Noted", "noted")), chips(statuses, f.status), !fixed && chips(types, f.type), count, iconBtn("refresh", "Reload", load)); }
  function clear() { f.q = q.value = ""; f.scope = f.noted = false; f.status.clear(); f.type.clear(); drawBar(); load(); }
  drawBar();
  return {
    el: h("div", { class: "fillcol" }, bar, split("col", key, [g.el, detail.el], [1, 1])),
    load, grid: g, detail, focusSearch: () => q.focus(),
    where(o) { extra = o; detail.clear(); g.clear(); load(); },
  };
}
