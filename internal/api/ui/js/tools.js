// Decoder, Comparer, Sequencer and the out-of-band server.
import { h, fill, api, post, token, on, register, btn, iconBtn, select, check, field, guard, toast, split, toText, fromText, copy, empty, go, originOf, num, clock, throttle, debounce, plural } from "./core.js";
import { grid } from "./grid.js";
import { messageView } from "./message.js";
import { needScope } from "./flows.js";

// ---- Decoder ----
const groups = {
  Decode: ["url-decode", "base64-decode", "hex-decode", "html-decode", "unicode-decode", "jwt-decode", "gunzip"],
  Encode: ["url-encode", "url-encode-all", "base64-encode", "base64url-encode", "hex-encode", "html-encode", "unicode-encode", "gzip"],
  Hash: ["md5", "sha1", "sha256", "sha512"], Change: ["upper", "lower", "reverse", "json-pretty"],
};
const names = { "url-decode": "URL", "url-encode": "URL", "url-encode-all": "URL, every character", "base64-decode": "Base64", "base64-encode": "Base64", "base64url-encode": "Base64, URL-safe", "hex-decode": "Hex", "hex-encode": "Hex", "html-decode": "HTML", "html-encode": "HTML", "unicode-decode": "Unicode \\u", "unicode-encode": "Unicode \\u", "jwt-decode": "JWT", gunzip: "Gzip", gzip: "Gzip", md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", sha512: "SHA-512", upper: "UPPER CASE", lower: "lower case", reverse: "Reverse", "json-pretty": "Indent JSON" };
const verb = op => Object.keys(groups).find(g => groups[g].includes(op));
const dec = { input: "", ops: [], draw: null };
export function toDecoder(text) { dec.input = text; dec.ops = []; go("decoder"); dec.draw?.(); }
register({ id: "decoder", label: "Decoder", icon: "decoder", mount(root) {
  const input = h("textarea", { class: "mono", rows: 6, spellcheck: "false", placeholder: "Paste or type text here", "aria-label": "Input", oninput: () => { dec.input = input.value; soon(); } });
  const steps = h("div", { class: "col" });
  let seq = 0;
  const run = guard(async smart => {
    const n = ++seq;
    if (!dec.input) { fill(steps); return; }
    const r = await post("/decoder", smart ? { input: fromText(dec.input), smart: true } : { input: fromText(dec.input), ops: dec.ops }, { softError: true });
    if (n !== seq) return;
    if (smart) { dec.ops = r.ops || []; if (!dec.ops.length) toast("No known encoding was recognised"); }
    fill(steps, (r.steps || []).map((s, i) => { const t = toText(s.out).text; return h("section", { class: "step" }, h("header", {}, h("b", {}, i + 1 + ". " + verb(s.op) + ": " + names[s.op]), h("span", { class: "dim grow" }, plural(s.out.length, "byte")), iconBtn("copy", "Copy result", () => copy(t)), iconBtn("close", "Remove this step", () => { dec.ops.splice(i, 1); run(); })), h("pre", {}, t)); }),
      r.error && h("section", { class: "step bad" }, h("header", {}, h("b", { class: "grow" }, r.error), btn("Remove step", () => { dec.ops.splice((r.steps || []).length, 1); run(); }, { class: "small" }))));
  });
  const soon = debounce(() => run(), 200);
  dec.draw = () => { input.value = dec.input; run(true); };
  fill(root, h("div", { class: "scroll fill" }, h("div", { class: "page" }, input,
    h("div", { class: "row wrap" }, btn("Decode automatically", () => run(true), { class: "primary" }), Object.entries(groups).map(([g, ops]) => { const s = select([["", g + "…"], ...ops.map(o => [o, names[o]])], "", v => { dec.ops.push(v); s.value = ""; run(); }); s.setAttribute("aria-label", g); return s; }), btn("Clear steps", () => { dec.ops = []; run(); })), steps)));
  if (dec.input) dec.draw();
} });

// ---- Comparer ----
const cmp = { items: [], a: null, b: null, draw: null, next: 1 };
export function toComparer(text, name) {
  cmp.items.push({ id: cmp.next++, name, text });
  cmp.a === null ? cmp.a = cmp.items.at(-1).id : cmp.b = cmp.items.at(-1).id;
  toast(name + " sent to Comparer"); cmp.draw?.();
}
register({ id: "comparer", label: "Comparer", icon: "comparer", mount(root) {
  const words = check("Word by word", true, () => compare()), out = [h("pre", { class: "code diff" }), h("pre", { class: "code diff" })];
  const sum = h("span", { class: "dim nowrap" }), panes = out.map((p, i) => h("section", { class: "msg" }, h("div", { class: "mbar" }), h("div", { class: "mbody" }, p)));
  const compare = guard(async () => {
    const [a, b] = [cmp.a, cmp.b].map(id => cmp.items.find(i => i.id === id));
    out.forEach(o => fill(o)); sum.textContent = "";
    if (!a || !b) return;
    const { parts } = await post("/compare", { a: a.text, b: b.text, words: words.input.checked });
    let n = 0;
    for (const p of parts) {
      if (p.op === "same") { out[0].append(p.text); out[1].append(p.text); } else { n++; out[p.op === "del" ? 0 : 1].append(h("mark", { class: p.op }, p.text)); }
    }
    sum.textContent = n ? plural(n, "difference") : "Identical";
  });
  const place = h("div", { class: "fill" });
  const paste = i => guard(async () => {
    const { ask } = await import("./core.js"), t = await ask("Paste text", "Text", "", { multiline: true, action: "Use" });
    if (t) { cmp.items.push({ id: cmp.next, name: "Pasted text " + cmp.next, text: t }); cmp[i ? "b" : "a"] = cmp.next++; cmp.draw(); }
  });
  cmp.draw = () => {
    if (!cmp.items.length) { fill(place, empty("Nothing to compare yet", "Right-click a request or response anywhere and choose Send to Comparer, or paste two texts.", btn("Paste first text", paste(0), { class: "primary" }))); return; }
    panes.forEach((p, i) => { const k = i ? "b" : "a"; fill(p.firstChild, h("b", {}, i ? "Second" : "First"), select([["", "Choose…"], ...cmp.items.map(x => [String(x.id), x.name])], String(cmp[k] ?? ""), v => { cmp[k] = +v || null; compare(); }), h("span", { class: "grow" }), btn("Paste", paste(i), { class: "small" })); });
    if (!view.isConnected) fill(place, view);
    compare();
  };
  const view = split("row", "comparer", panes);
  let lock = false; // scroll both sides together
  panes.forEach((p, i) => p.lastChild.addEventListener("scroll", () => { if (lock) { lock = false; return; } const o = panes[1 - i].lastChild; if (o.scrollTop !== p.lastChild.scrollTop) { lock = true; o.scrollTop = p.lastChild.scrollTop; } }));
  fill(root, h("div", { class: "bar" }, words, sum, h("span", { class: "grow" }), btn("Swap", () => { [cmp.a, cmp.b] = [cmp.b, cmp.a]; cmp.draw(); }), btn("Clear all", () => { cmp.items = []; cmp.a = cmp.b = null; cmp.draw(); })), place);
  cmp.draw();
} });

// ---- Sequencer ----
const seqr = { set: null, pending: null };
export function toSequencer(target, raw) { seqr.pending = { target, raw }; const open = seqr.set; go("sequencer"); open?.(); }
register({ id: "sequencer", label: "Sequencer", icon: "sequencer", mount(root) {
  let src = null, ctrl = null;
  const tokens = h("textarea", { class: "mono", rows: 12, spellcheck: "false", placeholder: "One token per line", oninput: () => tally() });
  const count = h("span", { class: "dim" }), out = h("div", { class: "col" }), cap = h("div", { class: "col" });
  const list = () => tokens.value.split("\n").map(x => x.trim()).filter(Boolean);
  const go1 = btn("Analyze", guard(async () => {
    const r = await post("/sequencer", { tokens: list().map(x => fromText(x)) }), bits = r.entropyBits, max = Math.max(...r.positions.map(p => p.bits), 1);
    fill(out, h("div", { class: "verdict " + (bits >= 64 ? "good" : bits >= 32 ? "warn" : "bad") }, h("b", {}, Math.floor(bits) + " bits"), h("span", {}, r.verdict)),
      h("div", { class: "stats" }, [[num(r.tokens), "tokens"], [num(r.unique), "different"], [r.minLen === r.maxLen ? r.minLen : r.minLen + "–" + r.maxLen, "characters long"], [r.constantChars, "fixed characters"]].map(([a, b]) => h("div", {}, h("b", {}, a), h("span", {}, b)))),
      h("p", { class: "dim" }, "Reliability of this estimate: " + r.reliability + ". It is an upper limit: it cannot see a pattern that a predictable generator hides."),
      h("h3", {}, "Randomness at each position"), h("div", { class: "bars", role: "img", "aria-label": "Bits of randomness at each character position" }, r.positions.slice(0, 200).map(p => h("i", { style: { height: Math.max(2, p.bits / max * 100) + "%" }, class: p.bits < 0.5 ? "low" : "", title: `Character ${p.pos + 1}: ${p.bits.toFixed(1)} bits, ${plural(p.charset, "different value")}` }))),
      r.correlated.length > 0 && [h("h3", {}, "Patterns found"), h("ul", {}, r.correlated.slice(0, 50).map(c => h("li", {}, c)))]);
  }), { class: "primary" });
  const tally = () => { const n = list().length; count.textContent = plural(n, "token") + (n < 100 ? ", at least 100 needed" : n < 1000 ? ", 1,000 or more give a better estimate" : ""); go1.disabled = n < 100; };
  function drawCap() {
    if (!src) { fill(cap, h("p", { class: "dim" }, "To collect tokens automatically, right-click a request whose response sets a token, such as a login page, and choose Send to Sequencer. Or paste tokens below.")); return; }
    const n = h("input", { type: "number", min: 100, max: 20000, value: 1000 }), re = h("input", { class: "mono", value: src.re, placeholder: "name=([^;]+)" }), state = h("span", { class: "dim" });
    const stop = btn("Stop", () => ctrl?.abort(), { disabled: true });
    const start = btn("Collect", guard(async () => {
      const path = (src.raw.split(" ")[1] || "/").split("?")[0];
      if (!re.value) { toast("Say which part of the response is the token", "err"); return; }
      if (!await needScope(src.target, path)) return;
      ctrl = new AbortController(); start.disabled = true; stop.disabled = false; let got = 0, seen = 0; tokens.value = ""; const all = [];
      try {
        const r = await fetch("/api/intruder", { method: "POST", signal: ctrl.signal, headers: { "X-Probelight-Token": token, "Content-Type": "application/json" }, body: JSON.stringify({ target: src.target, template: src.raw, mode: "ram", sets: [{ kind: "null", count: +n.value }], concurrency: 5, extract: re.value }) });
        if (!r.ok) throw new Error((await r.json()).error);
        const rd = r.body.pipeThrough(new TextDecoderStream()).getReader(); let buf = "";
        for (;;) {
          const { value, done } = await rd.read(); if (done) break;
          const l = (buf + value).split("\n"); buf = l.pop();
          for (const x of l) { const o = JSON.parse(x); if (o.total !== undefined) continue; seen++; if (o.extract) { got++; all.push([o.n, toText(o.extract).text]); } }
          state.textContent = `${num(seen)} sent, ${num(got)} tokens`;
        }
        if (!got) toast("No response contained that token. Check the pattern.", "err");
      } catch (e) { if (e.name !== "AbortError") throw e; }
      finally { tokens.value = all.sort((a, b) => a[0] - b[0]).map(x => x[1]).join("\n"); tally(); start.disabled = false; stop.disabled = true; }
    }), { class: "primary" });
    const pick = select([["", "Choose a cookie…"], ...src.cookies.map(c => [c, c])], src.cookies[0] || "", v => { re.value = pattern(v); });
    fill(cap, h("p", {}, "From ", h("span", { class: "mono" }, src.raw.split("\r\n")[0].slice(0, 120)), " at ", h("span", { class: "mono" }, originOf(src.target))),
      h("div", { class: "row" }, src.cookies.length > 0 && field("Cookie", pick), field("How many", n)), field("Token pattern", re, { hint: "A regular expression. Its first group is the token." }), h("div", { class: "row" }, start, stop, state));
  }
  const pattern = c => "(?mi)^Set-Cookie: " + c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "=([^;\\r\\n]+)";
  seqr.set = guard(async () => {
    const { target, raw } = seqr.pending; seqr.pending = null;
    src = { target, raw, cookies: [], re: "" }; drawCap();
    // Send it once to see which cookies the target sets.
    const r = await post("/repeater", { target, raw, fixLength: true }, { softError: true });
    if (r.error) { toast("The request failed: " + r.error, "err"); return; }
    src.cookies = [...r.resp.split("\r\n\r\n")[0].matchAll(/^set-cookie:\s*([^=;\s]+)=/gim)].map(m => m[1]);
    src.re = src.cookies.length ? pattern(src.cookies[0]) : ""; drawCap();
  });
  fill(root, h("div", { class: "scroll fill" }, h("div", { class: "page two" }, h("div", { class: "col" }, h("p", { class: "lead" }, "Measures how hard session tokens are to guess."), cap, field("Tokens", tokens), h("div", { class: "row" }, go1, count)), out)));
  drawCap(); tally(); if (seqr.pending) seqr.set();
} });

// ---- Out-of-band ----
register({ id: "oast", label: "Out-of-band", icon: "oast", mount(root) {
  const raw = messageView({ kind: "request", title: "Interaction", placeholder: "Select an interaction to see what arrived." });
  const g = grid({
    key: "oast", id: x => x.i, sort: ["i", -1], onselect: x => raw.set(x.raw),
    cols: [{ key: "i", label: "#", w: 50, num: true }, { key: "kind", label: "Kind", w: 70, cell: x => x.kind.toUpperCase() }, { key: "label", label: "Caused by", w: "2fr" }, { key: "from", label: "From", w: 190, mono: true }, { key: "token", label: "Token", w: 210, mono: true }, { key: "ts", label: "Time", w: 80, cell: x => clock(x.ts) }],
    empty: () => empty("No interactions yet", "When a target contacts this server because of a payload, it is listed here. That proves flaws which show nothing in the response."),
  });
  const en = check("Listen for interactions", false), f = { http: h("input", { class: "mono" }), public: h("input", { class: "mono", placeholder: "203.0.113.5:8088" }), dns: h("input", { class: "mono", placeholder: "Off, or 0.0.0.0:53" }), domain: h("input", { class: "mono", placeholder: "None, or oast.example.com" }) };
  const state = h("span"), link = h("div", { class: "row" });
  const make = btn("Make a payload address", guard(async () => { const { url } = await post("/oast/payload"); fill(link, h("code", {}, url), iconBtn("copy", "Copy address", () => copy(url))); copy(url, "Address copied"); }));
  function read({ config: c, hits }, keep) {
    if (!keep) { en.input.checked = c.enabled; f.http.value = c.http || "0.0.0.0:8088"; for (const k of ["public", "dns", "domain"]) f[k].value = c[k] || ""; }
    fill(state, h("i", { class: "dot" + (c.enabled ? " on" : "") }), c.enabled ? "Listening" : "Off"); make.disabled = !c.enabled;
    g.set((hits || []).map((x, i) => ({ ...x, i: i + 1 })));
  }
  const load = guard(async keep => read(await api("/oast"), keep));
  const save = guard(async () => { const b = { enabled: en.input.checked }; for (const k in f) b[k] = f[k].value.trim(); read(await post("/oast", b)); toast(b.enabled ? "The server is listening" : "The server is off"); });
  on("oast", throttle(() => load(true), 700));
  const form = h("div", { class: "side scroll" }, h("div", { class: "row" }, h("h3", { class: "grow" }, "Server"), state), h("p", { class: "dim" }, "Confirms blind command injection and SSRF: scans place an address of this server in their payloads and watch for the target to contact it. The target must be able to reach this computer."),
    en, field("Listen on (HTTP)", f.http), field("Address the target can reach", f.public, { hint: "Your public or VPN address, with the port." }), h("details", {}, h("summary", {}, "DNS"), field("Listen on (DNS)", f.dns), field("Domain delegated to this server", f.domain)), h("div", { class: "row" }, btn("Save", save, { class: "primary" })), h("h3", {}, "Test by hand"), h("div", { class: "row" }, make), link);
  fill(root, split("row", "oast", [split("col", "oast-list", [g.el, raw.el], [1.3, 1]), form], [2.6, 1]));
  load();
} });
