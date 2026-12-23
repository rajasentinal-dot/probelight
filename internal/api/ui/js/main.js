import { h, fill, add, icon, btn, iconBtn, views, nav, go, on, connect, api, guard, toggle, closeMenu, plural, num, token, toast } from "./core.js";
import { loadScope, onScope } from "./flows.js";
import { loadConfig, onConfig, setIntercept, openBrowser } from "./proxy.js";
import { loadStatus, onStatus, setTheme } from "./home.js";
import { startScanner, onProgress, phases, openIssues, onIssues, stopScan } from "./scanner.js";
import "./target.js"; import "./repeater.js"; import "./intruder.js"; import "./tools.js";

const $ = id => document.getElementById(id);
const order = ["dashboard", "target", "proxy", "repeater", "intruder", "scanner", "oast", "sequencer", "decoder", "comparer", "settings"];
setTheme(localStorage.getItem("theme") || "dark");
matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => setTheme(localStorage.getItem("theme") || "dark"));

// ---- navigation: each view is built once and keeps its state ----
let cur = null;
const items = new Map(), subs = {};
for (const id of order) {
  const v = views.get(id), badge = h("span", { class: "badge", hidden: true });
  const b = h("button", { type: "button", class: "navitem" + (v.bottom ? " bottom" : ""), title: v.label, onclick: () => go(id) }, icon(v.icon, 17), h("span", {}, v.label), badge);
  b.badge = (n, cls) => { badge.hidden = !n; badge.textContent = n > 99 ? "99+" : n; badge.className = "badge " + (cls || ""); };
  items.set(id, b); $("navitems").append(b);
}
function ensure(v, sub) {
  const key = v.id + (sub ? "/" + sub.id : "");
  if (!subs[key]) { subs[key] = h("div", { class: "view", "data-view": key }); $("main").append(subs[key]); (sub || v).mount(subs[key]); }
  return subs[key];
}
nav.go = (id, subID) => {
  const v = views.get(id); if (!v) return;
  const sub = v.subs && (v.subs.find(s => s.id === (subID || v.last)) || v.subs[0]);
  if (sub) v.last = sub.id;
  if (v.eager) v.subs.forEach(s => ensure(v, s));
  const el = ensure(v, sub);
  for (const e of $("main").children) e.hidden = e !== el;
  for (const [k, b] of items) b.setAttribute("aria-current", k === id ? "page" : "false");
  cur = { v, sub }; drawTop();
  history.replaceState(null, "", "#" + id + (sub ? "/" + sub.id : ""));
};
const sw = toggle("Intercept", false, setIntercept);
const launch = btn("Open browser", () => openBrowser(), { icon: "browser", title: "Open a browser that is already set up for Probelight" });
const find = btn("", () => palette(), { icon: "search", title: "Go to… (Ctrl+K)", kbd: "Ctrl K" });
const subTabs = h("div", { class: "subtabs", role: "tablist" });
fill($("top"), subTabs, h("span", { class: "grow" }), find, sw, launch);
function drawTop() { fill(subTabs, cur.v.subs ? cur.v.subs.map(s => h("button", { type: "button", role: "tab", "aria-selected": s === cur.sub, onclick: () => go(cur.v.id, s.id) }, s.label, s.count?.())) : h("h1", {}, cur.v.label)); }
onConfig(c => sw.set(c.intercept));
on("heldcount", n => items.get("proxy").badge(n));
onIssues(() => { const n = openIssues().filter(i => i.severity === "high").length; items.get("scanner").badge(n, "high"); });

// ---- sidebar ----
const collapse = v => { $("app").classList.toggle("narrow", v); localStorage.setItem("narrow", v ? 1 : ""); fill($("collapse"), icon("panel", 17), h("span", {}, "Collapse")); $("collapse").title = v ? "Expand the sidebar" : "Collapse the sidebar"; };
$("collapse").onclick = () => collapse(!$("app").classList.contains("narrow"));
collapse(!!localStorage.getItem("narrow"));

// ---- status bar ----
const st = { live: h("span"), proxy: h("button", { type: "button", onclick: () => go("settings") }), scope: h("button", { type: "button", onclick: () => go("target", "scope") }), scan: h("button", { type: "button", onclick: () => go("scanner", "scan") }), n: h("span"), ver: h("span") };
fill($("status"), st.live, st.proxy, st.scope, st.scan, h("span", { class: "grow" }), st.n, st.ver);
const live = v => fill(st.live, h("i", { class: "dot " + (v ? "on" : "bad") }), v ? "Connected" : "Not connected. Is Probelight still running?");
live(true); on("online", live);
onStatus(s => { fill(st.proxy, "Proxy ", h("b", {}, s.info.proxy || "")); fill(st.n, plural(s.flows, "request")); fill(st.ver, s.info.version || ""); launch.title = s.info.browser ? "Open " + s.info.browser + ", already set up for Probelight" : "No Chrome or Edge was found"; });
onScope(l => { const i = l.filter(r => !r.exclude); fill(st.scope, "Scope ", h("b", {}, !i.length ? "nothing yet" : i.length > 2 ? plural(i.length, "rule") : i.map(r => r.host).join(", "))); });
onProgress(p => { st.scan.hidden = !p.running; fill(st.scan, h("i", { class: "dot busy" }), phases[p.phase], p.phase === "audit" ? ` ${num(p.audited)} / ${num(p.queued)}` : ""); });

// ---- palette and shortcuts ----
function palette() {
  if (document.querySelector("dialog[open]")) return;
  const all = order.flatMap(id => { const v = views.get(id); return v.subs ? v.subs.map(s => [v.label + ": " + s.label, () => go(id, s.id)]) : [[v.label, () => go(id)]]; })
    .concat([["Open browser", () => openBrowser()], ["Turn Intercept on or off", () => setIntercept(!sw.on)], ["Stop the running scan", stopScan], ["Show keyboard shortcuts", help], ["Switch between dark and light", () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark")]]);
  let hits = all, i = 0;
  const list = h("div", { class: "plist", role: "listbox" }), q = h("input", { placeholder: "Go to a tool or run a command", "aria-label": "Command" });
  const d = h("dialog", { class: "palette", "aria-label": "Commands" }, q, list);
  const shut = () => { d.close(); d.remove(); };
  const draw = () => fill(list, hits.map((x, k) => h("button", { type: "button", role: "option", "aria-selected": k === i, onclick: () => { shut(); x[1](); } }, x[0])), !hits.length && h("p", { class: "dim pad" }, "No match"));
  q.oninput = () => { const w = q.value.toLowerCase().split(/\s+/); hits = all.filter(x => w.every(y => x[0].toLowerCase().includes(y))); i = 0; draw(); };
  d.onkeydown = e => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { i = (i + (e.key === "ArrowDown" ? 1 : -1) + hits.length) % (hits.length || 1); draw(); list.children[i]?.scrollIntoView({ block: "nearest" }); }
    else if (e.key === "Enter") { const x = hits[i]; shut(); x?.[1](); }
    else return;
    e.preventDefault();
  };
  d.addEventListener("close", () => d.remove());
  d.addEventListener("click", e => { if (e.target === d) shut(); });
  document.body.append(d); draw(); d.showModal(); q.focus();
}
async function help() {
  const { dialog } = await import("./core.js");
  dialog("Keyboard shortcuts", h("table", { class: "table keys" }, h("tbody", {}, [["Ctrl K", "Go to a tool or run a command"], ["Alt 1 to Alt 9", "Switch tool"], ["Ctrl Enter", "Send in Repeater, forward in Intercept, start in Intruder"], ["↑ ↓", "Move through a list"], ["R", "Send the selected request to Repeater"], ["I", "Send the selected request to Intruder"], ["N", "Write a note on the selected request"], ["?", "Show this list"]].map(([k, t]) => h("tr", {}, h("td", {}, h("kbd", {}, k)), h("td", {}, t))))), [{ label: "Close", primary: true }]);
}
addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); palette(); }
  else if (e.altKey && !e.ctrlKey && /^[1-9]$/.test(e.key)) { e.preventDefault(); go(order[e.key - 1]); }
  else if (e.key === "?" && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName) && !document.querySelector("dialog[open]")) help();
});
addEventListener("error", e => toast("Something went wrong in the console: " + e.message, "err"));

// ---- start ----
const [id, sub] = location.hash.slice(1).split("/");
if (!token) fill($("main"), h("div", { class: "empty" }, h("b", {}, "Open the console from Probelight"), h("p", {}, "This page needs the address that Probelight printed when it started.")));
else {
  go(views.has(id) ? id : "dashboard", sub);
  connect();
  guard(() => Promise.all([loadScope(), loadConfig(), loadStatus(), startScanner()]))();
}
