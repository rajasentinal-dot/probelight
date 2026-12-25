// Dashboard and settings.
import { h, fill, api, on, register, btn, check, iconBtn, field, select, guard, toast, sev, cap, num, plural, go, clock, download, copy, split, empty, throttle } from "./core.js";
import { onIssues, openIssues, order, sure, openIssue, reportMenu, progressCard, onProgress, newScan } from "./scanner.js";
import { scope, onScope } from "./flows.js";
import { cfg, onConfig, saveConfig, openBrowser } from "./proxy.js";

export let status = { info: {}, flows: 0, ws: 0 };
const sw = [];
export const onStatus = f => { sw.push(f); f(status); };
export const loadStatus = guard(async () => { status = await api("/status"); sw.forEach(f => f(status)); });
const soon = throttle(loadStatus, 2500);
on("flow", soon); on("scan", soon); on("resync", loadStatus);

const log = []; const logWatch = [];
function note(kind, text) { log.unshift({ ts: Date.now(), kind, text }); log.length = Math.min(log.length, 200); logWatch.forEach(f => f()); }
on("tls-error", v => note("error", "The browser refused the HTTPS connection to " + v + ". It may not trust the Probelight certificate yet."));
on("online", v => { if (!v) note("error", "Lost the connection to Probelight"); });
on("oast", v => note("info", "Out-of-band " + v.kind.toUpperCase() + " interaction from " + v.from));

let last = "";
onProgress(p => { const k = p.phase + p.startedAt; if (p.phase && k !== last) { if (last || p.running) note(p.phase === "failed" ? "error" : "info", { "sign-in": "Scan started: signing in", crawl: "Scan: finding pages", audit: "Scan: testing " + plural(p.queued, "request"), done: "Scan finished", stopped: "Scan stopped", failed: "Scan failed: " + p.message }[p.phase]); last = k; } });

register({ id: "dashboard", label: "Dashboard", icon: "dashboard", mount(root) {
  const start = h("section", { class: "panel" }), matrix = h("section", { class: "panel" }), latest = h("section", { class: "panel grow" }), events = h("section", { class: "panel" });
  let hadTraffic = false;
  const drawStart = () => {
    const has = status.flows > 0, inScope = scope.some(r => !r.exclude);
    const step = (done, title, text, b) => h("li", { class: done ? "done" : "" }, h("i", {}, done ? "✓" : ""), h("div", { class: "grow" }, h("b", {}, title), h("p", {}, text)), b);
    start.hidden = has && inScope && status.scanned;
    fill(start, h("header", {}, h("h2", {}, "Get started")), h("ol", { class: "steps" },
      step(has, "Browse the site you are testing", "Opens a browser that already sends its traffic here. Nothing to configure.", btn("Open browser", () => openBrowser(), { class: has ? "" : "primary", icon: "browser" })),
      step(inScope, "Say what you may test", "Attack traffic goes only to hosts in scope.", btn("Set scope", () => go("target", "scope"))),
      step(status.scanned, "Scan it", "Finds pages, then checks them for flaws.", btn("New scan", () => newScan("")))));
  };
  onScope(drawStart); onStatus(drawStart);
  const scan = h("section", { class: "panel" }, h("header", {}, h("h2", {}, "Scan"), btn("New scan", () => go("scanner", "scan"), { icon: "plus", class: "small" })), progressCard());
  onIssues(() => {
    drawStart();
    const l = openIssues(), n = (s, c) => l.filter(i => i.severity === s && (!c || i.confidence === c)).length;
    fill(matrix, h("header", {}, h("h2", {}, "Open findings"), btn("Report", e => reportMenu(e.currentTarget), { icon: "download", class: "small", disabled: !l.length })),
      h("table", { class: "matrix" }, h("thead", {}, h("tr", {}, h("th", {}, ""), sure.map(c => h("th", {}, cap(c))), h("th", {}, "Total"))), h("tbody", {}, order.map(s => h("tr", { class: s }, h("th", {}, sev(s)), sure.map(c => { const k = n(s, c); return h("td", { class: k ? "has" : "" }, k || "–"); }), h("td", { class: "tot" + (n(s) ? " has" : "") }, n(s)))))));
    fill(latest, h("header", {}, h("h2", {}, "Most serious"), btn("All findings", () => go("scanner", "findings"), { class: "small" })),
      l.length ? h("ul", { class: "rows" }, groups(l).slice(0, 12).map(g => h("li", {}, h("button", { type: "button", onclick: () => openIssue(g[0].id) }, sev(g[0].severity), h("b", {}, g[0].name), h("span", { class: "mono dim" }, g.length > 1 ? "in " + num(g.length) + " places" : g[0].origin + g[0].path + (g[0].param ? "  (" + g[0].param + ")" : "")))))) : h("p", { class: "dim" }, "Nothing found so far."));
  });
  const drawLog = () => fill(events, h("header", {}, h("h2", {}, "Event log")), log.length ? h("ul", { class: "log" }, log.slice(0, 60).map(e => h("li", { class: e.kind }, h("time", {}, clock(e.ts)), e.text))) : h("p", { class: "dim" }, "Connection problems and other events appear here."));
  logWatch.push(drawLog); drawLog();
  fill(root, h("div", { class: "dash scroll" }, h("div", { class: "col" }, start, latest), h("div", { class: "col" }, matrix, scan, events)));
} });

// groups gathers findings of one kind, keeping the order by severity.
function groups(l) {
  const m = new Map();
  for (const i of l) { const k = i.severity + i.name; m.has(k) ? m.get(k).push(i) : m.set(k, [i]); }
  return [...m.values()];
}

export function setTheme(v) {
  localStorage.setItem("theme", v);
  document.documentElement.dataset.theme = v === "system" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : v;
}
register({ id: "settings", label: "Settings", icon: "settings", bottom: true, mount(root) {
  const pass = h("textarea", { class: "mono", rows: 4, placeholder: "*.bank.example\nupdates.example.com" });
  const bg = check("Save the browser's own background traffic", false, guard(v => saveConfig({ keepBackground: v })));
  onConfig(c => { bg.input.checked = c.keepBackground; if (document.activeElement !== pass) pass.value = c.passthrough.join("\n"); });
  const row = (k, v, c) => h("div", { class: "kvline" }, h("span", { class: "dim" }, k), h("span", { class: "mono" }, v), c && iconBtn("copy", "Copy", () => copy(v)));
  const about = h("div"), proxy = h("div");
  onStatus(s => {
    fill(proxy, row("Proxy address", s.info.proxy || "", true), row("Certificate valid until", s.caExpires ? new Date(s.caExpires).toLocaleDateString() : ""), row("Ready-made browser", s.info.browser || "None found"));
    fill(about, row("Version", s.info.version || ""), row("Project file", s.info.project || "", true), row("Saved", plural(s.flows, "request") + ", " + plural(s.ws, "WebSocket message")));
  });
  const section = (t, ...x) => h("section", { class: "set" }, h("h2", {}, t), h("div", { class: "col" }, x));
  fill(root, h("div", { class: "scroll fill" }, h("div", { class: "page narrow" },
    section("Proxy", proxy, h("div", { class: "row" }, btn("Open browser", () => openBrowser(), { class: "primary", icon: "browser" }), btn("Download certificate", guard(() => download("/ca", "probelight-ca.crt")), { icon: "download" })),
      h("details", {}, h("summary", {}, "Use my own browser instead"), h("ol", {}, h("li", {}, "Set its HTTP and HTTPS proxy to the proxy address above."), h("li", {}, "Download the certificate and add it to that browser as a trusted authority for websites."), h("li", {}, "Remove the certificate when you finish testing.")))),
    section("Leave these hosts alone", h("p", { class: "dim" }, "Their HTTPS traffic passes through without being decrypted or saved. Use this for apps that refuse the Probelight certificate."), pass, h("div", { class: "row" }, btn("Save", guard(async () => { await saveConfig({ passthrough: pass.value.split("\n").map(x => x.trim()).filter(Boolean) }); toast("Saved"); })))),
    section("Browser background traffic", h("p", { class: "dim" }, "Chrome, Edge and Brave contact their makers for updates, suggestions and safety checks. That traffic still works, but it is left out of the history and the findings unless its host is in scope."), bg),
    section("Appearance", field("Theme", select([["dark", "Dark"], ["light", "Light"], ["system", "Same as this computer"]], localStorage.getItem("theme") || "dark", setTheme))),
    section("About", about, h("p", { class: "dim" }, "To work in a separate project, start Probelight with -project and a file name.")))));
} });
