import { h, fill, api, post, on, emit, register, btn, iconBtn, toggle, check, select, empty, guard, toast, split, clock, size, copy, toText, dialog, field, icon, go, throttle, confirmBox } from "./core.js";
import { grid } from "./grid.js";
import { flowList, flowMenu, act } from "./flows.js";
import { messageView } from "./message.js";

export let cfg = { intercept: false, interceptResponse: false, scopeOnly: false, keepBackground: false, rules: [], passthrough: [] };
const watch = [];
export const onConfig = f => { watch.push(f); f(cfg); };
export async function loadConfig() { cfg = (await api("/proxy/config")).config; watch.forEach(f => f(cfg)); }
export async function saveConfig(change) {
  try { cfg = (await post("/proxy/config", { ...cfg, ...change })).config; }
  finally { watch.forEach(f => f(cfg)); }
}
export const setIntercept = guard(v => saveConfig({ intercept: v }));

export const openBrowser = guard(async (url = "") => {
  await post("/browser", { url });
  toast("Opening a browser that is already set up for Probelight");
});

// ---- intercept ----
function intercept(root) {
  let held = [], cur = null;
  const sw = toggle("Intercept requests", false, setIntercept);
  const swr = toggle("Intercept responses", false, guard(v => saveConfig({ interceptResponse: v })));
  const sco = check("Only hosts in scope", false, guard(v => saveConfig({ scopeOnly: v })));
  const fwd = btn("Forward", () => resolve(false), { class: "primary", icon: "right", title: "Forward (Ctrl+Enter)" });
  const drop = btn("Drop", () => resolve(true), { icon: "trash", title: "Drop this message" });
  const all = btn("Forward all", guard(async () => { for (const m of held.slice()) await post("/proxy/resolve", { id: m.id }).catch(() => {}); }));
  const list = grid({
    key: "held", id: r => r.id, onselect: m => { if (cur?.id !== m.id) open(m); },
    cols: [{ key: "id", label: "#", w: 50, num: true }, { key: "kind", label: "Kind", w: 80 }, { key: "url", label: "URL", w: "1fr" }],
    empty: () => h("span"),
  });
  const rq = messageView({ kind: "request", title: "Request", edit: true, onmenu: menuItems });
  const rs = messageView({ kind: "response", title: "Response", edit: true, onmenu: menuItems });
  const editor = h("div", { class: "fill" });
  const work = split("col", "intercept", [list.el, editor], [1, 4]);
  const place = h("div", { class: "fill" });
  function menuItems() { return cur ? flowMenu({ target: cur.target, raw: ed().get() }).filter(i => i) : []; }
  const ed = () => cur.kind === "request" ? rq : rs;
  function open(m) { cur = m; ed().set(m.raw); fill(editor, ed().el); }
  async function resolve(d) {
    if (!cur) return;
    const m = cur, now = ed().get(), changed = now !== m.raw;
    try { await post("/proxy/resolve", { id: m.id, drop: d, raw: d || !changed ? "" : now }); }
    catch (e) { toast(e.message, "err"); }
    await load();
  }
  const load = guard(async () => {
    held = (await api("/proxy/held")).held;
    emit("heldcount", held.length);
    if (cur && !held.some(m => m.id === cur.id)) cur = null;
    list.set(held);
    if (!cur && held.length) list.select(held[0].id);
    draw();
  });
  function draw() {
    fwd.disabled = drop.disabled = all.disabled = !held.length;
    if (held.length) { if (!work.isConnected) fill(place, work); return; }
    fill(place, cfg.intercept || cfg.interceptResponse
      ? empty("Waiting for traffic", "The next " + (cfg.intercept ? "request" : "response") + " that goes through the proxy stops here, so you can read it, change it, forward it or drop it.", btn("Open browser", () => openBrowser(), { icon: "browser" }))
      : empty("Intercept is off", "Traffic flows straight through and is saved in HTTP history. Turn on Intercept to stop each request before it leaves.", btn("Intercept requests", () => setIntercept(true), { class: "primary" }), btn("Open browser", () => openBrowser(), { icon: "browser" })));
  }
  onConfig(c => { sw.set(c.intercept); swr.set(c.interceptResponse); sco.input.checked = c.scopeOnly; draw(); });
  on("held", load); on("released", load); on("resync", load);
  root.addEventListener("keydown", e => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); resolve(false); } });
  fill(root, h("div", { class: "bar" }, sw, swr, sco, h("span", { class: "grow" }), all, drop, fwd), place);
  load();
}

// ---- WebSockets ----
const ops = { 1: "Text", 2: "Binary", 8: "Close", 9: "Ping", 10: "Pong" };
function sockets(root) {
  const text = messageView({ kind: "message", title: "Message", placeholder: "Select a message to see it here." });
  const g = grid({
    key: "ws", sort: ["id", -1],
    cols: [{ key: "id", label: "#", w: 60, num: true }, { key: "dir", label: "Direction", w: 110, cell: m => h("span", { class: m.dir === "out" ? "st3" : "st2" }, m.dir === "out" ? "→ to server" : "← to client") }, { key: "url", label: "URL", w: "1fr" }, { key: "op", label: "Kind", w: 70, get: m => ops[m.op] || m.op }, { key: "len", label: "Size", w: 80, num: true, get: m => m.data.length, cell: m => size(m.data.length) }, { key: "data", label: "Message", w: "2fr", mono: true, get: m => toText(m.data.slice(0, 300)).text }, { key: "ts", label: "Time", w: 76, cell: m => clock(m.ts) }],
    onselect: m => text.set(m.data),
    onmenu: m => [["Copy message", () => copy(toText(m.data).text)], ["Open the handshake in Repeater", () => act.repeater({ id: m.flow })]],
    empty: () => empty("No WebSocket messages yet", "Messages from pages that keep a live connection, such as chats and dashboards, appear here."),
  });
  const load = guard(async () => g.set((await api("/ws?limit=2000")).messages));
  on("ws", throttle(load, 700)); on("resync", load);
  fill(root, split("col", "ws", [g.el, text.el], [1, 1]));
  load();
}

// ---- match and replace ----
const parts = [["request-head", "Request head"], ["request-body", "Request body"], ["response-head", "Response head"], ["response-body", "Response body"]];
const presets = [
  ["Pretend to be a phone", { part: "request-head", match: "(?mi)^User-Agent:.*$", replace: "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", regex: true }],
  ["Remove the Content-Security-Policy", { part: "response-head", match: "(?mi)^Content-Security-Policy:.*\\r?\\n?", replace: "", regex: true }],
  ["Remove If-Modified-Since, to always get full pages", { part: "request-head", match: "(?mi)^If-(Modified-Since|None-Match):.*\\r?\\n?", replace: "", regex: true }],
];
function rules(root) {
  const edit = guard(async (r, i) => {
    const part = select(parts, r.part || "request-head"), match = h("input", { class: "mono", value: r.match || "", autofocus: true }), rep = h("input", { class: "mono", value: r.replace || "" });
    const re = check("The match is a regular expression", r.regex), note = h("input", { value: r.comment || "", placeholder: "Optional" });
    const v = await dialog(i === undefined ? "New rule" : "Edit rule", [field("Apply to", part), field("Match", match), re, field("Replace with", rep, { hint: "Leave empty to delete the match. With a regular expression, ${1} is the first group." }), field("Comment", note)],
      [{ label: "Cancel" }, { label: "Save rule", primary: true, value: () => ({ enabled: r.enabled ?? true, part: part.value, match: match.value, replace: rep.value, regex: re.input.checked, comment: note.value }) }]);
    if (!v) return;
    const list = cfg.rules.slice();
    if (i === undefined) list.push(v); else list[i] = v;
    await saveConfig({ rules: list });
  });
  const body = h("div", { class: "fill scroll" });
  onConfig(c => {
    if (!c.rules.length) { fill(body, empty("No rules yet", "Rules change requests or responses automatically as they pass through the proxy.", btn("New rule", () => edit({}), { class: "primary", icon: "plus" }))); return; }
    fill(body, h("table", { class: "table" }, h("thead", {}, h("tr", {}, ["On", "Applies to", "Match", "Replace with", "Comment", ""].map(x => h("th", {}, x)))),
      h("tbody", {}, c.rules.map((r, i) => h("tr", {},
        h("td", {}, h("input", { type: "checkbox", "aria-label": "Rule is on", checked: r.enabled, onchange: guard(e => saveConfig({ rules: cfg.rules.map((x, k) => k === i ? { ...x, enabled: e.target.checked } : x) })) })),
        h("td", {}, parts.find(p => p[0] === r.part)?.[1]), h("td", { class: "mono" }, r.match, r.regex && h("span", { class: "chip" }, "regex")), h("td", { class: "mono" }, r.replace || h("span", { class: "dim" }, "(deleted)")), h("td", {}, r.comment),
        h("td", { class: "row tight end" }, btn("Edit", () => edit(r, i), { class: "small" }), iconBtn("trash", "Delete rule", guard(() => saveConfig({ rules: cfg.rules.filter((_, k) => k !== i) })))))))));
  });
  fill(root, h("div", { class: "bar" }, h("span", { class: "dim grow" }, "Rules run in order, before Intercept, and are saved with the project."), h("span", { class: "row tight" }, select([["", "Add a ready-made rule…"], ...presets.map((p, i) => [String(i), p[0]])], "", guard(async v => { if (v !== "") await saveConfig({ rules: [...cfg.rules, { enabled: true, comment: presets[v][0], ...presets[v][1] }] }); root.querySelector(".bar select").value = ""; })), btn("New rule", () => edit({}), { icon: "plus" }))), body);
}

let hist;
register({
  id: "proxy", label: "Proxy", icon: "proxy",
  subs: [
    { id: "intercept", label: "Intercept", mount: intercept },
    { id: "history", label: "HTTP history", mount(root) {
      hist = flowList({ key: "history", source: "proxy", blank: () => empty("No traffic yet", "Open the browser and visit the site you are testing. Each request and response is saved here.", btn("Open browser", () => openBrowser(), { class: "primary", icon: "browser" }), btn("Use my own browser", () => go("settings"))) });
      fill(root, hist.el); hist.load();
    } },
    { id: "ws", label: "WebSockets", mount: sockets },
    { id: "rules", label: "Match and replace", mount: rules },
    { id: "log", label: "All traffic", mount(root) {
      const l = flowList({ key: "log", source: "", sources: [["", "All tools"], ["proxy", "Proxy"], ["repeater", "Repeater"], ["crawler,signed-in", "Scanner crawl"]], blank: () => empty("Nothing sent yet", "Requests from the proxy, Repeater and the scanner's crawl are listed here.") });
      fill(root, l.el); l.load();
    } },
  ],
});
