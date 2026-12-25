import { h, fill, api, post, token, register, btn, iconBtn, select, check, field, guard, toast, split, originOf, parseOrigin, empty, size, go, save as saveFile, toText, fromText, num, dialog, debounce } from "./core.js";
import { grid } from "./grid.js";
import { messageView, splitMessage, header } from "./message.js";
import { flowMenu, needScope, status } from "./flows.js";

const S = "§", SAFE = "\ue000";
const modes = {
  sniper: ["Sniper", "One payload set. Tries every payload in each position in turn, and leaves the other positions as they are."],
  ram: ["Battering ram", "One payload set. Puts the same payload in every position at once."],
  pitchfork: ["Pitchfork", "One payload set per position, stepped through together: first with first, second with second."],
  cluster: ["Cluster bomb", "One payload set per position. Tries every combination, so the number of requests multiplies."],
};
const lists = {
  "SQL injection probes": ["'", "\"", "')", "' OR '1'='1", "' OR 1=1-- -", "\" OR \"\"=\"", "1 OR 1=1", "1 AND 1=2", "' UNION SELECT NULL-- -", "' UNION SELECT NULL,NULL-- -", "'; WAITFOR DELAY '0:0:5'-- -", "' AND SLEEP(5)-- -", "1;SELECT pg_sleep(5)-- -"],
  "Cross-site scripting probes": ["<script>alert(1)</script>", "\"><script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg onload=alert(1)>", "'-alert(1)-'", "javascript:alert(1)", "\" autofocus onfocus=alert(1) x=\"", "</title><svg onload=alert(1)>", "${alert(1)}"],
  "Path traversal probes": ["../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd", "....//....//....//etc/passwd", "/etc/passwd", "..\\..\\..\\windows\\win.ini", "..%5c..%5c..%5cwindows%5cwin.ini", "/etc/passwd%00.png"],
  "Special characters": [..."!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"],
  "HTTP methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"],
};
const processing = ["url-encode", "url-encode-all", "url-decode", "base64-encode", "base64url-encode", "base64-decode", "hex-encode", "html-encode", "unicode-encode", "md5", "sha1", "sha256", "upper", "lower", "reverse"];

let a = { target: { host: "", port: 443, tls: true }, raw: "", mode: "sniper", sets: [], concurrency: 10, delayMs: 0, match: "", extract: "" };
const newSet = () => ({ kind: "list", list: [], from: 1, to: 100, step: 1, pad: 0, charset: "abcdefghijklmnopqrstuvwxyz", minLen: 1, maxLen: 2, count: 10, prefix: "", suffix: "", process: [] });
let ui = null, results = null;
const persist = debounce(() => { if (ui) a.raw = ui.rq.get(); post("/ui?key=intruder", a).catch(() => {}); }, 800);

export async function setAttack(target, raw) {
  await ready();
  a.target = target; a.raw = raw.replaceAll(fromText(S), ""); persist();
  if (ui) { ui.load(); ui.auto(); } else a.fresh = true;
}
let loaded;
const ready = () => loaded ||= api("/ui?key=intruder").then(r => { if (r.value) a = { ...a, ...r.value }; if (!a.sets.length) a.sets = [newSet()]; });

function setup(root) {
  const host = h("input", { class: "mono grow", "aria-label": "Target", placeholder: "https://example.com", spellcheck: "false" });
  host.addEventListener("change", () => { try { a.target = parseOrigin(host.value); host.value = originOf(a.target); persist(); } catch { toast("Enter a target such as https://example.com", "err"); } });
  const start = btn("Start attack", () => begin(), { class: "primary", icon: "play", title: "Start attack (Ctrl+Enter)" });
  const about = h("p", { class: "dim" }), side = h("div", { class: "side scroll" }), total = h("span", { class: "dim nowrap" });
  const mode = select(Object.entries(modes).map(([k, v]) => [k, v[0]]), a.mode, v => { a.mode = v; drawSide(); persist(); });
  let which = 0;
  const count = () => Math.floor((rq.area.value.split(S).length - 1) / 2);
  const rq = messageView({ kind: "request", title: "Request template", edit: true, onedit: () => { drawSide.soon(); persist(); }, onmenu: () => flowMenu({ target: a.target, raw: unmark(rq.get()) }).filter(i => !i || i[0] !== "Send to Intruder"),
    extra: h("span", { class: "row tight" }, btn("Add §", mark, { class: "small", title: "Mark the selected text as a payload position" }), btn("Auto §", () => auto(), { class: "small", title: "Mark every parameter value" }), btn("Clear §", () => put(rq.area.value.replaceAll(S, "")), { class: "small" })) });
  const unmark = s => s.replaceAll(s.includes(fromText(S)) ? fromText(S) : S, "");
  function put(v, sel) { rq.area.value = v; rq.area.dispatchEvent(new Event("input")); if (sel) { rq.area.focus({ preventScroll: true }); rq.area.setSelectionRange(...sel); } }
  function mark() {
    const t = rq.area, x = t.selectionStart, y = t.selectionEnd, v = t.value;
    put(v.slice(0, x) + S + v.slice(x, y) + S + v.slice(y), [x + 1, y + 1]);
  }
  function auto() {
    const m = splitMessage(rq.area.value.replaceAll(S, "")), lines = m.head.split("\n");
    const mk = s => s.replace(/(^|&)([^=&]+)=([^&]*)/g, (_, p, k, v) => `${p}${k}=${S}${v}${S}`);
    const first = lines[0].split(" ");
    if (first[1]?.includes("?")) { const i = first[1].indexOf("?"); first[1] = first[1].slice(0, i + 1) + mk(first[1].slice(i + 1)); lines[0] = first.join(" "); }
    const type = header(m.head, "content-type");
    let body = m.body;
    if (/urlencoded/.test(type)) body = mk(body);
    else if (/json/.test(type)) body = body.replace(/(:\s*)("(?:[^"\\]|\\.)*"|-?\d[\d.eE+-]*|true|false|null)/g, (_, p, v) => p + (v[0] === '"' ? `"${S}${v.slice(1, -1)}${S}"` : S + v + S));
    put(lines.join("\n") + m.sep + body);
    if (!count()) toast("No parameter found. Select some text and choose Add §.");
  }
  const need = () => a.mode === "pitchfork" || a.mode === "cluster" ? Math.max(1, count()) : 1;
  function setSize(p) {
    if (p.kind === "list") return p.list.length;
    if (p.kind === "numbers") return p.to >= p.from ? Math.floor((p.to - p.from) / Math.max(1, p.step)) + 1 : 0;
    if (p.kind === "null") return p.count;
    let n = 0; const k = [...p.charset].length; for (let l = p.minLen; l <= p.maxLen && n < 1e9; l++) n += k ** l; return n;
  }
  function tally() {
    const n = need(), sizes = a.sets.slice(0, n).map(setSize), pos = count();
    const t = a.mode === "sniper" ? sizes[0] * Math.max(1, pos) : a.mode === "ram" ? sizes[0] : a.mode === "pitchfork" ? Math.min(...sizes) : sizes.reduce((x, y) => x * y, 1);
    total.textContent = `${pos} position${pos === 1 ? "" : "s"}, ${num(t || 0)} request${t === 1 ? "" : "s"}`;
    start.disabled = !t || !pos && a.sets[0].kind !== "null";
  }
  function drawSide() {
    about.textContent = modes[a.mode][1];
    const n = need(); while (a.sets.length < n) a.sets.push(newSet());
    which = Math.min(which, n - 1);
    const p = a.sets[which], inp = (k, o = {}) => h("input", { type: o.text ? "text" : "number", value: p[k], class: o.text ? "mono" : "", oninput: e => { p[k] = o.text ? e.target.value : +e.target.value; tally(); persist(); } });
    const area = h("textarea", { class: "mono", rows: 9, placeholder: "One payload per line", value: p.list.join("\n"), oninput: e => { p.list = e.target.value.split("\n").filter(x => x !== ""); tally(); persist(); } });
    const file = h("input", { type: "file", hidden: true, onchange: guard(async () => { const f = file.files[0]; if (!f) return; p.list = (await f.text()).split(/\r?\n/).filter(Boolean); drawSide(); persist(); toast(num(p.list.length) + " payloads loaded"); }) });
    const kinds = {
      list: () => [area, h("div", { class: "row" }, select([["", "Add a built-in list…"], ...Object.keys(lists).map(k => [k, k])], "", v => { p.list = p.list.concat(lists[v]); drawSide(); persist(); }), btn("Load file", () => file.click()), btn("Clear", () => { p.list = []; drawSide(); persist(); }), file)],
      numbers: () => [h("div", { class: "row" }, field("From", inp("from")), field("To", inp("to")), field("Step", inp("step")), field("Pad to digits", inp("pad")))],
      chars: () => [field("Characters", inp("charset", { text: true })), h("div", { class: "row" }, field("Shortest", inp("minLen")), field("Longest", inp("maxLen")))],
      null: () => [field("How many times", inp("count"), { hint: "Sends the request unchanged. Useful for race conditions and for collecting tokens." })],
    };
    fill(side,
      h("h3", {}, "Payloads"),
      n > 1 && h("div", { class: "seg wrap" }, a.sets.slice(0, n).map((_, i) => h("button", { type: "button", "aria-selected": i === which, onclick: () => { which = i; drawSide(); } }, "Position " + (i + 1)))),
      field("Type", select([["list", "List"], ["numbers", "Numbers"], ["chars", "Brute force"], ["null", "No payload (repeat)"]], p.kind, v => { p.kind = v; drawSide(); persist(); })), kinds[p.kind](),
      p.kind !== "null" && h("details", { open: !!(p.prefix || p.suffix || p.process.length) }, h("summary", {}, "Processing"),
        h("div", { class: "row" }, field("Prefix", inp("prefix", { text: true })), field("Suffix", inp("suffix", { text: true }))),
        h("div", { class: "row wrap" }, p.process.map((op, i) => h("span", { class: "chip" }, op, iconBtn("close", "Remove " + op, () => { p.process.splice(i, 1); drawSide(); persist(); }))), select([["", "Add a step…"], ...processing.map(x => [x, x])], "", v => { p.process.push(v); drawSide(); persist(); }))),
      h("h3", {}, "Sending"),
      h("div", { class: "row" }, field("Requests at once", h("input", { type: "number", min: 1, max: 64, value: a.concurrency, oninput: e => { a.concurrency = +e.target.value; persist(); } })), field("Delay between (ms)", h("input", { type: "number", min: 0, value: a.delayMs, oninput: e => { a.delayMs = +e.target.value; persist(); } }))),
      h("h3", {}, "Results"),
      field("Flag responses that contain", h("textarea", { class: "mono", rows: 2, value: a.match, placeholder: "One text per line, for example: Welcome", oninput: e => { a.match = e.target.value; persist(); } })),
      field("Extract with a regular expression", h("input", { class: "mono", value: a.extract, placeholder: "<title>(.*?)</title>", oninput: e => { a.extract = e.target.value; persist(); } }), { hint: "The first group is shown in the results." }));
    tally();
  }
  drawSide.soon = debounce(drawSide, 300);
  const begin = guard(async () => {
    const raw = rq.get(), clean = unmark(raw), path = (clean.split(" ")[1] || "/").split("?")[0];
    if (!a.target.host) { toast("Enter a target first", "err"); host.focus(); return; }
    if (!await needScope(a.target, path)) return;
    const u = s => fromText(s);
    results.run({
      target: a.target, template: raw.replaceAll(raw.includes(fromText(S)) ? fromText(S) : S, SAFE), mode: a.mode, concurrency: a.concurrency || 1, delayMs: a.delayMs || 0,
      match: a.match.split("\n").filter(Boolean).map(u), extract: a.extract, sets: a.sets.slice(0, need()).map(p => ({ ...p, list: p.kind === "list" ? p.list.map(u) : [], prefix: u(p.prefix), suffix: u(p.suffix) })),
    });
    go("intruder", "results");
  });
  ui = { rq, auto, load() { host.value = a.target.host ? originOf(a.target) : ""; mode.value = a.mode; rq.set(a.raw); drawSide(); } };
  root.addEventListener("keydown", e => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && !start.disabled) { e.preventDefault(); begin(); } });
  fill(root, h("div", { class: "bar" }, field("Attack type", mode, { class: "inline" }), host, total, start), h("div", { class: "bar sub" }, about), split("row", "intruder", [rq.el, side], [2.2, 1]));
  ready().then(() => { ui.load(); if (a.fresh) { delete a.fresh; auto(); } });
}

function resultView(root) {
  let rows = [], attack = 0, ctrl = null, total = 0, cfg = null, base = null;
  const rq = messageView({ kind: "request", title: "Request", placeholder: "Select a result to see what was sent.", onmenu: () => cfg && g.selected ? flowMenu({ target: cfg.target, raw: rq.get(), resp: rs.get() }) : [] }), rs = messageView({ kind: "response", title: "Response" });
  const text = p => p.map(x => toText(x).text).join("  |  ");
  const diff = (k, r) => base && !r.error && r[k] !== base[k];
  const g = grid({
    key: "attack", id: r => r.n, sort: ["n", 1],
    cols: [{ key: "n", label: "#", w: 60, num: true }, { key: "payloads", label: "Payload", w: "2fr", mono: true, get: r => text(r.payloads || []) }, { key: "position", label: "Position", w: 74, num: true, get: r => r.position || "" },
      { key: "status", label: "Status", w: 70, num: true, cell: r => r.error ? h("span", { class: "st5", title: r.error }, "error") : status(r.status) },
      { key: "length", label: "Length", w: 80, num: true, cell: r => h("span", { class: diff("length", r) ? "odd" : "" }, r.error ? "" : num(r.length)) }, { key: "words", label: "Words", w: 70, num: true, cell: r => h("span", { class: diff("words", r) ? "odd" : "" }, r.error ? "" : num(r.words)) },
      { key: "ms", label: "Time", w: 76, num: true, cell: r => r.ms + " ms" }, { key: "matches", label: "Flagged", w: 80, get: r => (r.matches || []).filter(Boolean).length, cell: r => (r.matches || []).some(Boolean) ? h("span", { class: "st2", title: cfg.match.filter((_, i) => r.matches[i]).join("\n") }, "✓ " + r.matches.filter(Boolean).length) : "" }, { key: "extract", label: "Extracted", w: "1fr", mono: true, get: r => toText(r.extract || "").text }],
    onselect: guard(async r => { const d = await api(`/intruder/result?attack=${attack}&n=${r.n}`); rq.set(d.req); rs.set(d.resp, { decoded: d.decoded, blank: "No response: " + (r.error || "nothing was received") }); }),
    onmenu: r => cfg ? flowMenu({ target: cfg.target, raw: rq.get(), resp: rs.get() }) : [],
    empty: () => empty("No attack yet", "Send a request to Intruder, mark the parts to change, choose payloads and start.", btn("Set up an attack", () => go("intruder", "setup"))),
  });
  const bar = h("progress", { max: 1, value: 0 }), text1 = h("span", { class: "dim nowrap" }), stop = btn("Stop", () => ctrl?.abort(), { icon: "stop", disabled: true });
  const csv = btn("Export CSV", () => {
    // A leading = + - @ would run as a formula in a spreadsheet.
    const q = v => { let s = String(v ?? ""); if (/^[=+\-@\t]/.test(s) && !/^-?\d+(\.\d+)?$/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
    saveFile(new Blob([["#,payload,position,status,length,words,ms,flagged,extracted,error", ...rows.map(r => [r.n, text(r.payloads || []), r.position, r.status, r.length, r.words, r.ms, (r.matches || []).filter(Boolean).length, r.extract, r.error].map(q).join(","))].join("\r\n")], { type: "text/csv" }), "probelight-intruder.csv");
  }, { icon: "download", disabled: true });
  let t0 = 0;
  function note(end) {
    bar.max = total || 1; bar.value = rows.length;
    const s = (performance.now() - t0) / 1000;
    text1.textContent = `${num(rows.length)} of ${num(total)}` + (end ? ", " + end : s > 1 ? `, ${Math.round(rows.length / s)} per second` : "");
    csv.disabled = !rows.length;
  }
  results = { async run(attackCfg, onrow) {
    ctrl?.abort();
    const mine = ctrl = new AbortController(); cfg = attackCfg; rows = []; base = null; total = 0; t0 = performance.now();
    g.clear(); g.set(rows); rq.set(""); rs.set("", { blank: "" }); stop.disabled = false;
    let dirty = false, end = "finished";
    const paint = setInterval(() => { if (dirty) { dirty = false; g.set(rows); note(); } }, 150);
    try {
      const r = await fetch("/api/intruder", { method: "POST", signal: mine.signal, headers: { "X-Probelight-Token": token, "Content-Type": "application/json" }, body: JSON.stringify(cfg) });
      if (!r.ok) throw new Error((await r.json()).error);
      const rd = r.body.pipeThrough(new TextDecoderStream()).getReader(); let buf = "";
      for (;;) {
        const { value, done } = await rd.read(); if (done) break;
        const parts = (buf + value).split("\n"); buf = parts.pop();
        for (const l of parts) {
          if (!l) continue;
          const o = JSON.parse(l);
          if (o.total !== undefined) { total = o.total; attack = o.attack; continue; }
          rows.push(o); dirty = true;
        }
        // The commonest length and word count are the baseline; others stand out.
        const c = {}; for (const x of rows.slice(0, 500)) if (!x.error) { const k = x.length + "," + x.words; c[k] = (c[k] || 0) + 1; }
        const top = Object.entries(c).sort((x, y) => y[1] - x[1])[0]; if (top && top[1] > 1) { const [l, w] = top[0].split(","); base = { length: +l, words: +w }; }
      }
      if (rows.length < total) end = "ended early";
    } catch (e) { end = e.name === "AbortError" ? "stopped" : "failed"; if (e.name !== "AbortError") toast(e.message, "err"); }
    clearInterval(paint);
    if (ctrl === mine) { stop.disabled = true; g.set(rows); note(end); }
  } };
  fill(root, h("div", { class: "bar" }, stop, bar, text1, h("span", { class: "grow" }), csv), split("col", "attack", [g.el, split("row", "attack-detail", [rq.el, rs.el])], [1.2, 1]));
}

register({ id: "intruder", label: "Intruder", icon: "intruder", eager: true, subs: [{ id: "setup", label: "Set up", mount: setup }, { id: "results", label: "Results", mount: resultView }] });
