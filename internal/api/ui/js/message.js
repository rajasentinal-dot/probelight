// The HTTP message viewer and editor, with syntax colours, search, hex and a
// safe rendering of HTML responses.
import { h, fill, btn, iconBtn, icon, toText, fromText, size, copy, menu, menuAt, debounce, save, toast } from "./core.js";

const esc = s => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
// tag colours a token without letting a span cross a line break.
const tag = (cls, s) => s.split("\n").map(x => x ? `<span class="${cls}">${esc(x)}</span>` : "").join("\n");

export function splitMessage(text) {
  const m = /\r?\n\r?\n/.exec(text);
  return m ? { head: text.slice(0, m.index), sep: m[0], body: text.slice(m.index + m[0].length) } : { head: text, sep: "", body: "" };
}
export function headersOf(head) {
  return head.split(/\r?\n/).slice(1).map(l => { const i = l.indexOf(":"); return i < 0 ? [l, ""] : [l.slice(0, i), l.slice(i + 1).trim()]; });
}
export const header = (head, name) => headersOf(head).find(([n]) => n.toLowerCase() === name)?.[1] || "";

function language(type, body) {
  type = type.toLowerCase();
  const s = body.slice(0, 200).trimStart();
  if (type.includes("json") || /^[[{]\s*["{[\]}]/.test(s)) return "json";
  if (type.includes("html") || type.includes("xml") || /^<(!doctype|html|\?xml)/i.test(s)) return "html";
  if (type.includes("javascript") || type.includes("ecmascript")) return "js";
  if (type.includes("css")) return "css";
  if (type.includes("urlencoded")) return "form";
  return "";
}
function scan(re, classes, s) {
  let out = "", at = 0;
  for (const m of s.matchAll(re)) {
    const i = m.slice(1).findIndex(g => g !== undefined);
    out += esc(s.slice(at, m.index)) + tag(classes[i], m[0]);
    at = m.index + m[0].length;
  }
  return out + esc(s.slice(at));
}
const form = s => s.split(/([&=])/).reduce((a, p) => {
  if (p === "&" || p === "=") { a.key = p === "&"; a.out += tag("t-p", p); }
  else a.out += tag(a.key ? "t-k" : "t-s", p);
  return a;
}, { key: true, out: "" }).out;

function paint(body, lang) {
  switch (lang) {
    case "json": return scan(/("(?:[^"\\\n]|\\.)*"(?=\s*:))|("(?:[^"\\\n]|\\.)*")|(-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)|\b(true|false|null)\b/g, ["t-k", "t-s", "t-n", "t-w"], body);
    case "js": return scan(/(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`)|(\b\d+(?:\.\d+)?\b)|\b(async|await|break|case|catch|class|const|continue|default|delete|do|else|export|extends|finally|for|function|if|import|in|instanceof|let|new|of|return|switch|this|throw|try|typeof|var|void|while|yield|true|false|null|undefined)\b/g, ["t-c", "t-s", "t-n", "t-w"], body);
    case "css": return scan(/(\/\*[\s\S]*?\*\/)|("[^"\n]*"|'[^'\n]*')|([\w-]+(?=\s*:[^{}]*[;}]))/g, ["t-c", "t-s", "t-k"], body);
    case "form": return form(body);
    case "html": {
      let out = "", at = 0;
      for (const m of body.matchAll(/<!--[\s\S]*?(?:-->|$)|<\/?[a-zA-Z!?][^<>]*>?/g)) {
        out += esc(body.slice(at, m.index));
        at = m.index + m[0].length;
        if (m[0].startsWith("<!--")) { out += tag("t-c", m[0]); continue; }
        const t = /^(<[/!?]?)([\w:-]*)([\s\S]*)$/.exec(m[0]);
        out += tag("t-p", t[1]) + tag("t-w", t[2]) + scan(/("[^"]*"|'[^']*')|([\w:@.-]+)(?=\s*=)|(\/?\??>)/g, ["t-s", "t-k", "t-p"], t[3]);
      }
      return out + esc(body.slice(at));
    }
  }
  return esc(body);
}
function target(s) { // path?query of a request line
  const i = s.indexOf("?");
  return i < 0 ? esc(s) : esc(s.slice(0, i)) + tag("t-p", "?") + form(s.slice(i + 1));
}
// highlight returns HTML with one entry per line. All text is escaped.
export function highlight(text, kind) {
  if (kind === "message") return paint(text.replace(/\r\n/g, "\n"), language("", text)).split("\n"); // no HTTP head
  const { head, sep, body } = splitMessage(text);
  const lines = head.split(/\r?\n/).map((l, i) => {
    if (!i) {
      const m = kind === "request" ? /^(\S+)( +)(.*?)( +HTTP\/[\d.]+)?$/.exec(l) : /^(HTTP\/[\d.]+)( +)(\d+)(.*)$/.exec(l);
      if (!m) return esc(l);
      return kind === "request" ? tag("t-w", m[1]) + m[2] + target(m[3]) + tag("t-p", m[4] || "")
        : tag("t-p", m[1]) + m[2] + `<span class="st${m[3][0]}">${esc(m[3] + m[4])}</span>`;
    }
    const c = l.indexOf(":");
    return c > 0 ? tag("t-h", l.slice(0, c)) + tag("t-p", ":") + esc(l.slice(c + 1)) : esc(l);
  });
  if (!sep) return lines;
  return lines.concat("", paint(body.replace(/\r\n/g, "\n"), language(header(head, "content-type"), body)).split("\n"));
}

// prettyJSON re-indents without parsing numbers, so large ids keep every digit.
export function prettyJSON(s) {
  JSON.parse(s);
  let out = "", d = 0;
  const nl = () => "\n" + "  ".repeat(d);
  for (const [t] of s.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\],:]|[^\s{}[\],:"]+/g)) {
    if (t === "{" || t === "[") { d++; out += t + nl(); }
    else if (t === "}" || t === "]") { d--; out = /[{[]\s*$/.test(out) ? out.trimEnd() + t : out + nl() + t; }
    else if (t === ",") out += t + nl();
    else if (t === ":") out += ": ";
    else out += t;
  }
  return out;
}
function prettyHTML(s) {
  if (s.length > 400000) return s;
  const voids = /^(area|base|br|col|embed|hr|img|input|link|meta|source|track|wbr|!doctype|\?xml)$/i;
  let d = 0, out = [], raw = null;
  for (const m of s.matchAll(/<!--[\s\S]*?-->|<\/?([a-zA-Z!?][\w:-]*)[^<>]*>|[^<]+|</g)) {
    const t = m[0], name = (m[1] || "").toLowerCase();
    if (raw) { // leave scripts, styles and preformatted text alone
      if (t.toLowerCase().startsWith("</" + raw)) { raw = null; d--; if (out.at(-1).trimStart().startsWith("<" + name)) out[out.length - 1] += t; else out.push("  ".repeat(d) + t); } else if (t.trim()) out.push(t.replace(/^\n+|\s+$/g, ""));
      continue;
    }
    if (!t.trim()) continue;
    if (t.startsWith("</")) { d = Math.max(0, d - 1); const last = out.at(-1); if (last?.startsWith("  ".repeat(d) + "<" + name) && !last.includes("</")) out[out.length - 1] += t; else if (out.length > 1 && out.at(-2).startsWith("  ".repeat(d) + "<" + name) && !out.at(-1).trim().startsWith("<") && out.at(-1).length < 120) out.splice(-2, 2, out.at(-2) + out.at(-1).trim() + t); else out.push("  ".repeat(d) + t); continue; }
    out.push("  ".repeat(d) + t.trim());
    if (name && !voids.test(name) && !t.endsWith("/>")) { d++; if (/^(script|style|pre|textarea)$/.test(name)) raw = name; }
  }
  return out.join("\n");
}
function pretty(text, kind) {
  if (kind === "message") { try { return prettyJSON(text); } catch { return text; } }
  const { head, sep, body } = splitMessage(text);
  const lang = language(header(head, "content-type"), body);
  try {
    if (lang === "json") return head + "\r\n\r\n" + prettyJSON(body);
    if (lang === "html") return head + "\r\n\r\n" + prettyHTML(body);
    if (lang === "form" && body) return head + "\r\n\r\n" + body.replace(/&/g, "&\n");
  } catch { /* not what it claims to be: show it as it is */ }
  return text;
}
function hexDump(bytes, limit) {
  const out = [];
  for (let i = 0; i < Math.min(bytes.length, limit); i += 16) {
    let a = "", b = "";
    for (let k = i; k < i + 16; k++) {
      if (k < bytes.length) { const c = bytes.charCodeAt(k); a += c.toString(16).padStart(2, "0") + (k % 8 === 7 ? "  " : " "); b += c > 31 && c < 127 ? bytes[k] : "."; }
      else a += k % 8 === 7 ? "    " : "   ";
    }
    out.push(`<span class="t-p">${i.toString(16).padStart(8, "0")}</span>  ${a} <span class="t-s">${esc(b)}</span>`);
  }
  return out;
}

const LIMIT = 300000;

// messageView shows one message. With edit it is an editor; get() then returns
// the bytes, unchanged where the tester did not touch them.
export function messageView({ kind, title, edit, onmenu, onedit, extra, placeholder }) {
  let raw = "", utf8 = true, shown = "", mode = edit ? "Raw" : "Pretty", all = false, decoded = "", blank = placeholder || "";
  const modes = edit ? ["Raw", "Hex"] : kind === "response" ? ["Pretty", "Raw", "Hex", "Render"] : ["Pretty", "Raw", "Hex"];
  const tabs = h("div", { class: "seg", role: "tablist" });
  const info = h("span", { class: "minfo" });
  const find = h("input", { class: "find", placeholder: "Find", "aria-label": "Find in " + kind, type: "search" });
  const count = h("span", { class: "minfo" });
  const code = h("pre", { class: "code" });
  const area = edit && h("textarea", { class: "code", spellcheck: "false", autocapitalize: "off", autocomplete: "off", "aria-label": title });
  const body = h("div", { class: "mbody" });
  const el = h("section", { class: "msg", "aria-label": title }, h("div", { class: "mbar" }, h("b", {}, title), tabs, info, h("span", { class: "grow" }), count, find, extra), body);

  function drawTabs() {
    fill(tabs, modes.map(m => h("button", { type: "button", role: "tab", "aria-selected": m === mode, onclick: () => { mode = m; draw(); } }, m)));
  }
  function setLines(lines) {
    const tpl = document.createElement("template");
    tpl.innerHTML = lines.map(l => `<div class="ln">${l}</div>`).join(""); // every line was escaped above
    code.replaceChildren(tpl.content);
  }
  function draw() {
    drawTabs();
    if (edit && mode === "Raw") {
      if (!area.isConnected) fill(body, h("div", { class: "edwrap" }, code, area));
      paintEditor();
      return;
    }
    if (!raw) { fill(body, h("div", { class: "mblank" }, blank)); search(); return; }
    if (mode === "Render") {
      const b = splitMessage(toText(raw).text).body;
      const f = h("iframe", { class: "render", sandbox: "", title: "Rendered response" });
      // No scripts, no requests: this is the target's content.
      f.srcdoc = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">` + b;
      fill(body, f);
      return;
    }
    const bytes = edit ? api.get() : raw;
    if (mode === "Hex") {
      setLines(hexDump(bytes, all ? Infinity : 65536));
      fill(body, code, !all && bytes.length > 65536 && more(bytes.length));
    } else {
      let t = mode === "Pretty" ? pretty(shown, kind) : shown;
      const cut = !all && t.length > LIMIT;
      const lines = highlight(cut ? t.slice(0, LIMIT) : t, kind);
      while (lines.length > 1 && !lines.at(-1)) lines.pop();
      setLines(lines);
      fill(body, code, cut && more(t.length));
    }
    search();
  }
  const more = n => h("div", { class: "more" }, "Showing the first part of " + size(n) + ". ", btn("Show everything", () => { all = true; draw(); }));
  function paintEditor() {
    if (area.value.length > LIMIT) { code.textContent = ""; body.classList.add("plain"); }
    else { body.classList.remove("plain"); setLines(highlight(area.value, kind)); }
    search();
  }
  function search() {
    const name = "find-" + kind, q = find.value.toLowerCase();
    if (!window.Highlight) return;
    const ranges = [];
    if (q && code.isConnected) {
      const w = document.createTreeWalker(code, NodeFilter.SHOW_TEXT);
      for (const ln of code.children) {
        const t = ln.textContent.toLowerCase();
        let i = t.indexOf(q);
        if (i < 0) continue;
        const nodes = []; let at = 0;
        w.currentNode = ln;
        for (let n = w.nextNode(); n && ln.contains(n); n = w.nextNode()) { nodes.push([at, n]); at += n.length; }
        for (; i >= 0 && ranges.length < 2000; i = t.indexOf(q, i + q.length)) {
          const pos = k => { let p = nodes[0]; for (const n of nodes) if (n[0] <= k) p = n; return [p[1], Math.min(k - p[0], p[1].length)]; };
          const r = document.createRange();
          r.setStart(...pos(i)); r.setEnd(...pos(i + q.length));
          ranges.push(r);
        }
      }
    }
    api.hits = ranges;
    CSS.highlights.set(name, new Highlight(...ranges));
    count.textContent = q ? ranges.length + (ranges.length === 1 ? " match" : " matches") : "";
  }
  let hit = -1;
  find.addEventListener("input", () => { hit = -1; search(); next(1); });
  find.addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); next(e.shiftKey ? -1 : 1); } });
  function next(d) {
    const r = api.hits; if (!r?.length) return;
    hit = (hit + d + r.length) % r.length;
    const b = r[hit].getBoundingClientRect(), v = body.getBoundingClientRect();
    if (b.top < v.top || b.bottom > v.bottom) body.scrollTop += b.top - v.top - v.height / 3;
  }
  if (edit) {
    area.addEventListener("input", () => { paintEditor(); onedit?.(); });
    area.addEventListener("keydown", e => { if (e.key === "Tab" && !e.shiftKey && !e.ctrlKey && area.selectionStart !== area.selectionEnd) { e.preventDefault(); area.setRangeText("  ", area.selectionStart, area.selectionEnd, "end"); area.dispatchEvent(new Event("input")); } });
  }
  el.addEventListener("contextmenu", e => {
    if (e.target === find) return;
    e.preventDefault();
    menu(e.clientX, e.clientY, [...selectionMenu(), ...(onmenu?.() || []), null, ["Copy whole message", () => copy(toText(api.get()).text)], ["Save to file", () => { const b = api.get(), u = Uint8Array.from(b, c => c.charCodeAt(0)); save(new Blob([u]), kind + ".txt"); }]]);
  });
  function selectionMenu() {
    const s = api.selection();
    return s ? [["Copy", () => copy(s)], ["Send selection to Decoder", () => import("./tools.js").then(m => m.toDecoder(s))], ["Send selection to Comparer", () => import("./tools.js").then(m => m.toComparer(s, "Selection"))], null] : [];
  }
  const api = {
    el, area, hits: [],
    set(bytes, o = {}) {
      raw = bytes || ""; all = false; hit = -1;
      ({ text: shown, utf8 } = toText(raw));
      decoded = o.decoded || ""; if (o.blank !== undefined) blank = o.blank;
      fill(info, o.info, decoded && h("span", { class: "chip", title: "The body was sent compressed and is shown decoded" }, decoded + " decoded"));
      if (edit) area.value = shown;
      if (!edit || mode !== "Raw") body.scrollTop = 0;
      draw();
    },
    info(...x) { fill(info, x); },
    get() {
      if (!edit) return raw;
      const was = shown.replace(/\r\n/g, "\n").replace(/\r/g, "\n"), now = area.value;
      if (now === was) return raw;
      const a = splitMessage(now), old = splitMessage(shown), sep = a.sep || (a.head ? "\n\n" : "");
      if (!a.head) return "";
      let b = a.body;
      if (b === old.body.replace(/\r\n/g, "\n").replace(/\r/g, "\n")) b = old.body;
      else if (/\r\n/.test(old.body) || /multipart\//i.test(header(a.head, "content-type"))) b = b.replace(/\n/g, "\r\n");
      return fromText(a.head.replace(/\n/g, "\r\n") + (sep && "\r\n\r\n") + b, utf8);
    },
    selection() {
      if (edit && mode === "Raw") return area.value.slice(area.selectionStart, area.selectionEnd);
      const s = getSelection();
      return s && el.contains(s.anchorNode) ? s.toString() : "";
    },
    focus: () => (area || body).focus(), find: () => find.focus(),
  };
  draw();
  return api;
}

const dec = s => { try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; } };
export const pairs = s => s ? s.split("&").filter(Boolean).map(p => { const i = p.indexOf("="); return i < 0 ? [dec(p), ""] : [dec(p.slice(0, i)), dec(p.slice(i + 1))]; }) : [];

// inspector lists the parts of a request and its response, decoded.
export function inspector() {
  const el = h("aside", { class: "inspector", "aria-label": "Inspector" });
  const section = (name, rows) => rows.length > 0 && h("details", { open: rows.length < 25 }, h("summary", {}, name, h("span", { class: "n" }, rows.length)),
    h("div", { class: "kv" }, rows.map(([k, v]) => h("div", { class: "kvrow", tabindex: 0, title: "Click to copy the value", onclick: () => { if (!getSelection().toString()) copy(v, "Copied " + k); }, onkeydown: e => { if (e.key === "Enter") copy(v, "Copied " + k); } }, h("span", { class: "k" }, k), h("span", { class: "v" }, v)))));
  return {
    el,
    set(req, resp) {
      if (!req) { fill(el, h("div", { class: "mblank" }, "Select a request to see its parts.")); return; }
      const q = splitMessage(toText(req).text), s = splitMessage(toText(resp || "").text);
      const line = q.head.split(/\r?\n/)[0].split(" "), type = header(q.head, "content-type");
      const url = line[1] || "", qs = url.includes("?") ? url.slice(url.indexOf("?") + 1) : "";
      const cookies = headersOf(q.head).filter(([n]) => n.toLowerCase() === "cookie").flatMap(([, v]) => v.split(/;\s*/)).filter(Boolean).map(c => { const i = c.indexOf("="); return i < 0 ? [c, ""] : [c.slice(0, i), c.slice(i + 1)]; });
      let body = [];
      if (type.includes("urlencoded")) body = pairs(q.body);
      else if (type.includes("json")) try { const v = JSON.parse(q.body); if (v && typeof v === "object") body = Object.entries(v).map(([k, x]) => [k, typeof x === "string" ? x : JSON.stringify(x)]); } catch { /* shown in the message */ }
      const rh = resp ? headersOf(s.head) : [];
      fill(el, section("Query parameters", pairs(qs)), section("Body parameters", body), section("Request cookies", cookies), section("Request headers", headersOf(q.head).filter(([n]) => n.toLowerCase() !== "cookie")),
        section("Cookies set", rh.filter(([n]) => n.toLowerCase() === "set-cookie").map(([, v]) => { const i = v.indexOf("="); return [v.slice(0, i), v.slice(i + 1)]; })),
        section("Response headers", rh.filter(([n]) => n.toLowerCase() !== "set-cookie")));
    },
  };
}
