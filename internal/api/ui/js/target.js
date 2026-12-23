import { h, fill, api, on, register, btn, iconBtn, empty, guard, toast, split, throttle, menu, plural, icon, field, check, copy, go } from "./core.js";
import { flowList, scope, onScope, saveScope, addToScope, inScope, needScope } from "./flows.js";
import { newScan } from "./scanner.js";
import { openBrowser } from "./proxy.js";
import { parseOrigin } from "./core.js";

// The site map is a tree of path segments per origin.
function build(entries) {
  const sites = new Map();
  for (const e of entries) {
    let s = sites.get(e.origin);
    if (!s) sites.set(e.origin, s = { name: e.origin, origin: e.origin, path: "", kids: new Map(), n: 0, host: true });
    s.n += e.count;
    let node = s, at = "";
    const seg = e.path.split("/").slice(1);
    seg.forEach((p, i) => {
      const leaf = i === seg.length - 1;
      at += "/" + p;
      const name = leaf ? p || "/" : p, k = name + (leaf ? "" : "/");
      let x = node.kids.get(k);
      if (!x) node.kids.set(k, x = { name, origin: e.origin, path: leaf ? at : at + "/", kids: new Map(), n: 0, leaf });
      x.n += e.count; if (leaf) { x.status = e.status; x.methods = e.methods; }
      node = x;
    });
  }
  return [...sites.values()].sort((a, b) => a.name.localeCompare(b.name));
}
function siteMap(root) {
  const open = new Set(); let sites = [], sel = null, only = false;
  const tree = h("div", { class: "tree", role: "tree", "aria-label": "Sites", tabindex: 0 });
  const list = flowList({ key: "sitemap", source: "proxy,crawler,signed-in,import", fixed: true, blank: () => empty("Nothing here", "Select a site or a folder on the left.") });
  const id = n => n.origin + n.path + (n.leaf ? "" : "|");
  const target = n => parseOrigin(n.origin);
  function pick(n) { sel = id(n); draw(); list.where({ origin: n.origin, prefix: n.path || "/" }); }
  function rows(n, d, out) {
    const k = id(n), has = n.kids.size > 0, isOpen = open.has(k), t = target(n);
    out.push(h("div", { class: "node" + (k === sel ? " sel" : "") + (n.leaf ? " leaf" : ""), role: "treeitem", "aria-level": d + 1, "aria-expanded": has ? isOpen : null, "aria-selected": k === sel, style: { paddingLeft: 8 + d * 14 + "px" },
      onclick: e => { if (has && (e.target.closest(".tw") || k === sel || !isOpen)) { isOpen && (e.target.closest(".tw") || k === sel) ? open.delete(k) : open.add(k); } pick(n); },
      oncontextmenu: e => { e.preventDefault(); pick(n); menu(e.clientX, e.clientY, [["Scan from here…", () => newScan(n.origin + (n.path || "/"))], inScope(t, n.path) ? ["Exclude host from scope", () => addToScope(t, true)] : ["Add host to scope", () => addToScope(t)], null, ["Copy URL", () => copy(n.origin + n.path)], ["Open in browser", () => openBrowser(n.origin + (n.path || "/"))]]); } },
      h("span", { class: "tw" + (isOpen ? " open" : "") }, has && icon("right", 11)), n.host && h("i", { class: "scopedot" + (inScope(t, "/") ? " in" : "") }), h("span", { class: "nm" }, n.name), n.leaf && n.methods && n.methods !== "GET" && h("span", { class: "chip" }, n.methods.replace(/,/g, " ")), h("span", { class: "n" }, n.n)));
    if (isOpen) [...n.kids.values()].sort((a, b) => a.leaf - b.leaf || a.name.localeCompare(b.name)).forEach(c => rows(c, d + 1, out));
  }
  let flat = [];
  function draw() {
    const shown = only ? sites.filter(s => inScope(target(s), "/")) : sites, out = [];
    shown.forEach(s => rows(s, 0, out));
    fill(tree, out.length ? out : empty(only ? "No site in scope yet" : "No sites yet", only ? "" : "Browse through the proxy or run a scan. Sites and folders build up here."));
    flat = [...tree.querySelectorAll(".node")];
  }
  tree.addEventListener("keydown", e => {
    const i = flat.findIndex(n => n.classList.contains("sel"));
    if (e.key === "ArrowDown") flat[Math.min(flat.length - 1, i + 1)]?.click();
    else if (e.key === "ArrowUp") flat[Math.max(0, i - 1)]?.click();
    else if (e.key === "ArrowRight" && flat[i]?.getAttribute("aria-expanded") === "false" || e.key === "ArrowLeft" && flat[i]?.getAttribute("aria-expanded") === "true") flat[i].querySelector(".tw").click();
    else return;
    e.preventDefault(); tree.querySelector(".sel")?.scrollIntoView({ block: "nearest" });
  });
  const load = guard(async () => { sites = build((await api("/sitemap")).entries); if (sites.length === 1 && !open.size) open.add(id(sites[0])); draw(); });
  const soon = throttle(load, 1500);
  on("flow", soon); on("scan", soon); on("resync", load); onScope(draw);
  fill(root, split("row", "sitemap", [h("div", { class: "fillcol" }, h("div", { class: "bar" }, h("b", { class: "grow" }, "Sites"), check("In scope only", false, v => { only = v; draw(); })), tree), list.el], [1, 3.4]));
  load();
}

function scopeView(root) {
  let rules = [], dirty = false;
  const body = h("tbody"), foot = h("div", { class: "row" });
  const paint = () => fill(foot, btn("Add rule", () => { rules.push({ host: "", port: 0, path: "", exclude: false }); dirty = true; draw(); body.lastChild.querySelector("input").focus(); }, { icon: "plus" }), h("span", { class: "grow" }), dirty && h("span", { class: "dim" }, "Not saved yet"), dirty && btn("Discard", () => { dirty = false; load(scope); }), btn("Save scope", save, { class: "primary", disabled: !dirty }));
  const change = (r, k, v) => { r[k] = v; if (!dirty) { dirty = true; paint(); } };
  const save = guard(async () => {
    // People paste whole addresses; take them apart rather than complain.
    for (const r of rules) if (/^https?:\/\//i.test(r.host)) { const u = new URL(r.host); r.host = u.hostname; if (u.port) r.port = +u.port; if (u.pathname !== "/" && !r.path) r.path = u.pathname; }
    dirty = false;
    try { await saveScope(rules.map(r => ({ ...r, host: r.host.trim() })).filter((r, i, all) => r.host && all.findIndex(x => JSON.stringify(x) === JSON.stringify(r)) === i)); toast("Scope saved"); }
    catch (e) { dirty = true; draw(); throw e; }
  });
  function draw() {
    fill(body, rules.map((r, i) => h("tr", {},
      h("td", {}, h("select", { "aria-label": "Rule", onchange: e => change(r, "exclude", e.target.value === "x") }, h("option", { value: "" }, "Include"), h("option", { value: "x", selected: r.exclude }, "Exclude"))),
      h("td", {}, h("input", { class: "mono", "aria-label": "Host", value: r.host, placeholder: "example.com or *.example.com", oninput: e => change(r, "host", e.target.value) })),
      h("td", {}, h("input", { type: "number", "aria-label": "Port", min: 0, max: 65535, value: r.port || "", placeholder: "Any", oninput: e => change(r, "port", +e.target.value) })),
      h("td", {}, h("input", { class: "mono", "aria-label": "Path prefix", value: r.path, placeholder: "Any", oninput: e => change(r, "path", e.target.value) })),
      h("td", {}, iconBtn("trash", "Remove rule", () => { rules.splice(i, 1); dirty = true; draw(); })))),
      !rules.length && h("tr", {}, h("td", { colspan: 5, class: "dim pad" }, "Nothing is in scope, so scans and Intruder attacks are switched off.")));
    paint();
  }
  const load = s => { if (!dirty) { rules = s.map(r => ({ ...r })); draw(); } };
  onScope(load);
  fill(root, h("div", { class: "page" },
    h("p", { class: "lead" }, "Scans and Intruder attacks run only against hosts listed here. List only systems you own or have written permission to test. When rules overlap, Exclude wins."),
    h("table", { class: "table edit" }, h("thead", {}, h("tr", {}, ["Rule", "Host", "Port", "Path starts with", ""].map((x, i) => h("th", { style: { width: ["110px", "auto", "110px", "28%", "44px"][i] } }, x)))), body), foot));
}

register({ id: "target", label: "Target", icon: "target", subs: [{ id: "map", label: "Site map", mount: siteMap }, { id: "scope", label: "Scope", mount: scopeView }] });
