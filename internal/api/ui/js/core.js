// Shared building blocks: elements, API, events, dialogs, menus.

const params = new URLSearchParams(location.search);
export const token = params.get("token") || sessionStorage.getItem("token") || "";
if (params.has("token")) {
  // Keep the token out of the address bar and the browser history.
  sessionStorage.setItem("token", token);
  history.replaceState(null, "", location.pathname + location.hash);
}

export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false && !k.startsWith("aria-")) continue;
    if (k === "class") el.className = v;
    else if (k === "style" && typeof v === "object") Object.assign(el.style, v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked" || k === "disabled" || k === "hidden") el[k] = v;
    else el.setAttribute(k, v === true && !k.startsWith("aria-") ? "" : v);
  }
  add(el, children);
  return el;
}
export function add(el, children) {
  for (const c of children.flat(Infinity)) if (c !== null && c !== undefined && c !== false && c !== "") el.append(c);
  return el;
}
export const fill = (el, ...children) => { el.replaceChildren(); return add(el, children); };

const paths = {
  dashboard: "M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z",
  target: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 1v4M12 19v4M1 12h4M19 12h4",
  proxy: "M4 8h13l-3.5-3.5M20 16H7l3.5 3.5",
  repeater: "M17 2l4 4-4 4M3 11V9a3 3 0 0 1 3-3h15M7 22l-4-4 4-4M21 13v2a3 3 0 0 1-3 3H3",
  intruder: "M13 2 4 14h7l-1 8 9-12h-7z",
  scanner: "M3 8V5a2 2 0 0 1 2-2h3M16 3h3a2 2 0 0 1 2 2v3M21 16v3a2 2 0 0 1-2 2h-3M8 21H5a2 2 0 0 1-2-2v-3M7 12h10",
  oast: "M5 12a7 7 0 0 1 14 0M8.5 12a3.5 3.5 0 0 1 7 0M12 12v9M2 12a10 10 0 0 1 20 0",
  sequencer: "M4 20V10M9 20V4M14 20v-7M19 20V7",
  decoder: "M8 6l-6 6 6 6M16 6l6 6-6 6",
  comparer: "M4 4h6v16H4zM14 4h6v16h-6z",
  settings: "M4 6h10M18 6h2M4 12h2M10 12h10M4 18h8M16 18h4M16 4v4M8 10v4M14 16v4",
  browser: "M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM3 9h18M6.5 6h.01M9.5 6h.01",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-5-5",
  plus: "M12 5v14M5 12h14", close: "M6 6l12 12M18 6L6 18", play: "M7 4l13 8-13 8z", stop: "M6 6h12v12H6z",
  left: "M15 5l-7 7 7 7", right: "M9 5l7 7-7 7", down: "M5 9l7 7 7-7", copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  refresh: "M20 11a8 8 0 1 0-2 6M20 4v7h-7", check: "M5 12l5 5L20 7", more: "M5 12h.01M12 12h.01M19 12h.01",
  panel: "M3 4h18v16H3zM9 4v16", download: "M12 4v11M7 11l5 5 5-5M4 20h16", trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13",
  wrap: "M4 6h16M4 12h13a3 3 0 0 1 0 6h-5M14 15l-3 3 3 3M4 18h3",
};
export function icon(name, size = 16) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", width: size, height: size, "aria-hidden": "true", class: "ico" })) s.setAttribute(k, v);
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", paths[name]);
  s.append(p);
  return s;
}
export function btn(label, onclick, o = {}) {
  return h("button", { type: "button", class: "btn " + (o.class || ""), title: o.title, disabled: o.disabled, "aria-label": label ? null : o.title, onclick },
    o.icon && icon(o.icon, 14), label && h("span", {}, label), o.kbd && h("kbd", {}, o.kbd));
}
export const iconBtn = (name, title, onclick, o = {}) => btn("", onclick, { icon: name, title, class: "bare " + (o.class || ""), disabled: o.disabled });

export function field(label, control, o = {}) {
  return h("label", { class: "field " + (o.class || "") }, h("span", { class: "lbl" }, label), control, o.hint && h("span", { class: "fhint" }, o.hint));
}
export function check(label, value, onchange) {
  const c = h("input", { type: "checkbox", checked: !!value, onchange: () => onchange && onchange(c.checked) });
  const l = h("label", { class: "check" }, c, h("span", {}, label));
  l.input = c;
  return l;
}
export function toggle(label, value, onchange) {
  const b = h("button", { type: "button", role: "switch", class: "switch", onclick: () => { b.set(!b.on); onchange(b.on); } }, h("i"), h("span", {}, label));
  b.set = v => { b.on = !!v; b.setAttribute("aria-checked", b.on); };
  b.set(value);
  return b;
}
export function select(options, value, onchange) {
  const s = h("select", { onchange: () => onchange && onchange(s.value) }, options.map(([v, l]) => h("option", { value: v }, l)));
  if (value !== undefined) s.value = value;
  return s;
}

// ---- API ----
export async function api(path, opts = {}) {
  const headers = { "X-Probelight-Token": token };
  if (opts.body !== undefined) { headers["Content-Type"] = "application/json"; opts = { method: "POST", ...opts, body: JSON.stringify(opts.body) }; }
  let r;
  try { r = await fetch("/api" + path, { ...opts, headers }); }
  catch (e) {
    if (e.name === "AbortError") throw e;
    throw new Error("Probelight is not running any more. Start it again and reopen the console.");
  }
  if (r.status === 401) throw new Error("This console link has expired. Use the address that Probelight printed when it last started.");
  const j = await r.json();
  if (!r.ok || j.error && !opts.softError) { const e = new Error(j.error || "HTTP " + r.status); e.code = j.code; e.status = r.status; throw e; }
  return j;
}
export const post = (path, body = {}, o = {}) => api(path, { ...o, body });
export async function download(path, fallback) {
  const r = await fetch("/api" + path, { headers: { "X-Probelight-Token": token } });
  if (!r.ok) throw new Error(await r.text());
  const name = /filename="?([^";]+)/.exec(r.headers.get("content-disposition") || "")?.[1] || fallback;
  save(await r.blob(), name);
}
export function save(blob, name) {
  const a = h("a", { href: URL.createObjectURL(blob), download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
// guard runs an action and shows a failure instead of losing it.
export const guard = fn => async (...a) => { try { return await fn(...a); } catch (e) { if (e.name !== "AbortError") toast(e.message, "err"); } };

// ---- events ----
const listeners = {};
export const on = (kind, fn) => { (listeners[kind] ||= []).push(fn); };
export const emit = (kind, v) => { for (const f of listeners[kind] || []) f(v); };
export function connect() {
  let lost = false;
  const es = new EventSource("/api/events?token=" + encodeURIComponent(token));
  es.onopen = () => { emit("online", true); if (lost) emit("resync"); lost = false; };
  es.onerror = () => { lost = true; emit("online", false); };
  es.onmessage = e => { const m = JSON.parse(e.data); emit(m.kind, m.v); };
}
export function throttle(fn, ms) {
  let t = null, again = false;
  return function run() {
    if (t) { again = true; return; }
    fn();
    t = setTimeout(() => { t = null; if (again) { again = false; run(); } }, ms);
  };
}
export function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

// ---- text ----
// Messages travel as one character per byte. Most are UTF-8, so show them as
// that when they are valid, and turn edits back into the same bytes.
const strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
export function toText(bytes) {
  if (!/[\x80-\xff]/.test(bytes)) return { text: bytes, utf8: true };
  try {
    const u = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) u[i] = bytes.charCodeAt(i);
    return { text: strict.decode(u), utf8: true };
  } catch { return { text: bytes, utf8: false }; }
}
export function fromText(text, utf8 = true) {
  if (!utf8 || !/[^\x00-\x7f]/.test(text)) return text;
  const u = new TextEncoder().encode(text);
  let s = "";
  for (let i = 0; i < u.length; i += 8192) s += String.fromCharCode(...u.subarray(i, i + 8192));
  return s;
}
export const size = n => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB";
export const num = n => n.toLocaleString();
export const plural = (n, w) => num(n) + " " + w + (n === 1 ? "" : "s");
export const clock = ts => new Date(ts).toLocaleTimeString([], { hour12: false });
export const cap = s => s ? s[0].toUpperCase() + s.slice(1) : s;
export const originOf = t => (t.tls ? "https://" : "http://") + (t.host.includes(":") ? "[" + t.host + "]" : t.host) + (t.port === (t.tls ? 443 : 80) ? "" : ":" + t.port);
export function parseOrigin(s) {
  s = s.trim();
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  const u = new URL(s);
  return { host: u.hostname.replace(/^\[|\]$/g, ""), port: +(u.port || (u.protocol === "https:" ? 443 : 80)), tls: u.protocol === "https:" };
}
export async function copy(text, what = "Copied") {
  try { await navigator.clipboard.writeText(text); toast(what); }
  catch { toast("The browser refused access to the clipboard", "err"); }
}

// ---- toasts, dialogs, menus ----
export function toast(msg, kind) {
  const t = h("div", { class: "toast " + (kind || "") }, h("span", {}, msg), iconBtn("close", "Dismiss", () => t.remove()));
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), kind === "err" ? 9000 : 2600);
}
export function dialog(title, content, buttons, o = {}) {
  return new Promise(done => {
    const d = h("dialog", { class: "dlg " + (o.class || ""), "aria-label": title });
    const close = v => { if (d.isConnected) { d.close(); d.remove(); done(v); } };
    d.addEventListener("cancel", e => { e.preventDefault(); close(null); });
    const form = h("form", { onsubmit: e => { e.preventDefault(); const p = buttons.find(b => b.primary); if (p) close(p.value ? p.value() : true); } },
      h("header", {}, h("h2", {}, title), iconBtn("close", "Close", () => close(null))),
      h("div", { class: "dlgbody" }, content),
      buttons.length && h("footer", {}, buttons.map(b => b.primary
        ? h("button", { class: "btn primary" + (b.danger ? " danger" : ""), type: "submit" }, b.label)
        : btn(b.label, () => close(b.value ? b.value() : null)))));
    d.append(form);
    document.body.append(d);
    d.showModal();
    (d.querySelector("[autofocus]") || d.querySelector(".dlgbody input,.dlgbody textarea,.btn.primary"))?.focus();
  });
}
export const confirmBox = (title, text, action, danger) => dialog(title, h("p", {}, text), [{ label: "Cancel" }, { label: action, primary: true, danger }]);
export function ask(title, label, value = "", o = {}) {
  const i = h(o.multiline ? "textarea" : "input", { value, rows: 4, placeholder: o.placeholder || "", autofocus: true });
  return dialog(title, [field(label, i, { hint: o.hint })], [{ label: "Cancel" }, { label: o.action || "Save", primary: true, value: () => i.value }]);
}

let openMenu = null;
export function closeMenu() { openMenu?.(); }
// menu shows a list of [label, action, hint] rows; null is a divider.
export function menu(x, y, items) {
  closeMenu();
  const back = document.activeElement;
  const m = h("div", { class: "menu", role: "menu" }, items.map(it => it
    ? h("button", { type: "button", role: "menuitem", class: it[3] || "", onclick: () => { shut(); guard(it[1])(); } }, h("span", {}, it[0]), it[2] && h("kbd", {}, it[2]))
    : h("hr")));
  function shut() { m.remove(); openMenu = null; removeEventListener("pointerdown", away, true); removeEventListener("blur", shut); if (back?.isConnected) back.focus({ preventScroll: true }); }
  const away = e => { if (!m.contains(e.target)) shut(); };
  m.addEventListener("keydown", e => {
    const b = [...m.querySelectorAll("button")], i = b.indexOf(document.activeElement);
    if (e.key === "Escape") shut();
    else if (e.key === "ArrowDown") b[(i + 1) % b.length].focus();
    else if (e.key === "ArrowUp") b[(i - 1 + b.length) % b.length].focus();
    else return;
    e.preventDefault(); e.stopPropagation();
  });
  document.body.append(m);
  const r = m.getBoundingClientRect();
  m.style.left = Math.max(4, Math.min(x, innerWidth - r.width - 6)) + "px";
  m.style.top = Math.max(4, Math.min(y, innerHeight - r.height - 6)) + "px";
  m.querySelector("button")?.focus();
  addEventListener("pointerdown", away, true);
  addEventListener("blur", shut);
  openMenu = shut;
}
export const menuAt = (el, items) => { const r = el.getBoundingClientRect(); menu(r.left, r.bottom + 4, items); };

// ---- layout ----
// split puts panes side by side ("row") or stacked ("col") with draggable
// dividers. Sizes are remembered per key.
export function split(dir, key, panes, sizes) {
  const saved = JSON.parse(localStorage.getItem("split:" + key) || "null");
  let w = saved?.length === panes.length ? saved : sizes || panes.map(() => 1);
  const el = h("div", { class: "split " + dir });
  const apply = () => panes.forEach((p, i) => { p.style.flex = w[i] + " 1 0"; });
  panes.forEach((p, i) => {
    p.classList.add("pane");
    if (i) {
      const move = d => {
        const tot = w[i - 1] + w[i], min = tot * 0.08;
        const a = Math.min(tot - min, Math.max(min, w[i - 1] + d));
        w = w.slice(); w[i] = tot - a; w[i - 1] = a; apply();
        localStorage.setItem("split:" + key, JSON.stringify(w));
      };
      const g = h("div", { class: "gutter", role: "separator", tabindex: 0, "aria-label": "Resize", "aria-orientation": dir === "row" ? "vertical" : "horizontal" });
      const total = () => w.reduce((a, b) => a + b, 0) / (dir === "row" ? el.clientWidth : el.clientHeight);
      g.addEventListener("pointerdown", e => {
        g.setPointerCapture(e.pointerId);
        let last = dir === "row" ? e.clientX : e.clientY;
        g.onpointermove = m => { const now = dir === "row" ? m.clientX : m.clientY; move((now - last) * total()); last = now; };
        g.onpointerup = g.onpointercancel = () => { g.onpointermove = null; };
      });
      g.addEventListener("keydown", e => {
        const s = { ArrowLeft: -20, ArrowUp: -20, ArrowRight: 20, ArrowDown: 20 }[e.key];
        if (s) { move(s * total()); e.preventDefault(); }
      });
      el.append(g);
    }
    el.append(p);
  });
  apply();
  return el;
}
export const empty = (title, text, ...actions) => h("div", { class: "empty" }, h("b", {}, title), text && h("p", {}, text), actions.length > 0 && h("div", { class: "row" }, actions));
export const sev = s => h("span", { class: "sev " + s }, h("i"), cap(s));

// ---- navigation ----
export const views = new Map();
export const register = v => views.set(v.id, v);
export const nav = { go: null }; // set by main.js
export const go = (id, sub, arg) => nav.go(id, sub, arg);
