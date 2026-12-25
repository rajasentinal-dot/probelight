// A virtual table: only visible rows exist in the page, so a history of many
// thousand requests stays fast.
import { h, fill, menu } from "./core.js";

const ROW = 25;

// cols: {key, label, w (px or "2fr"), num, get(row), cell(row)}
export function grid({ key, cols, id = r => r.id, onselect, onopen, onmenu, onkey, onend, empty, sort }) {
  const widths = { ...Object.fromEntries(cols.map(c => [c.key, c.w])), ...JSON.parse(localStorage.getItem("cols:" + key) || "{}") };
  let all = [], view = [], sel = null, order = sort || null;
  const head = h("div", { class: "ghead", role: "row" });
  const space = h("div", { class: "gspace" });
  const none = h("div", { class: "gnone" });
  const body = h("div", { class: "gbody", tabindex: 0, role: "rowgroup" }, space, none);
  const el = h("div", { class: "grid", role: "grid", "aria-label": key }, h("div", { class: "gscroll" }, head, body));

  // Flexible columns are turned into pixels here so that the header and every
  // row agree, whatever their content.
  function template() {
    const fr = c => typeof widths[c.key] === "number" ? 0 : parseFloat(widths[c.key]);
    const free = body.clientWidth - cols.reduce((n, c) => n + (fr(c) ? 0 : widths[c.key]), 0), parts = cols.reduce((n, c) => n + fr(c), 0);
    const px = cols.map(c => fr(c) ? Math.max(90, Math.floor(free * fr(c) / parts)) : widths[c.key]);
    const total = px.reduce((a, b) => a + b, 0) + "px";
    el.style.setProperty("--cols", px.map(p => p + "px").join(" "));
    el.style.setProperty("--gw", total);
  }
  const get = c => c.get || (r => r[c.key]);
  function arrange() {
    view = all;
    if (order) {
      const c = cols.find(c => c.key === order[0]), g = get(c), s = order[1];
      view = all.slice().sort((a, b) => { const x = g(a), y = g(b); return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y))) * s; });
    }
  }
  function header() {
    fill(head, cols.map(c => {
      const cell = h("div", { class: "gh" + (c.num ? " num" : ""), role: "columnheader", "aria-sort": order?.[0] === c.key ? (order[1] > 0 ? "ascending" : "descending") : null },
        h("button", { type: "button", onclick: () => {
          order = order?.[0] === c.key ? (order[1] > 0 ? [c.key, -1] : sort && sort[0] === c.key ? [c.key, 1] : sort || null) : [c.key, 1];
          header(); arrange(); draw();
        } }, c.label, order?.[0] === c.key && h("i", {}, order[1] > 0 ? "▲" : "▼")));
      const grip = h("div", { class: "grip" });
      grip.addEventListener("pointerdown", e => {
        grip.setPointerCapture(e.pointerId);
        const from = e.clientX, w0 = cell.offsetWidth;
        grip.onpointermove = m => { widths[c.key] = Math.max(36, w0 + m.clientX - from); template(); };
        grip.onpointerup = () => { grip.onpointermove = null; localStorage.setItem("cols:" + key, JSON.stringify(widths)); };
      });
      cell.append(grip);
      return cell;
    }));
  }
  let drawn = "";
  function draw(force = true) {
    space.style.height = view.length * ROW + "px";
    none.hidden = view.length > 0;
    if (!view.length) { fill(none, typeof empty === "function" ? empty() : empty); }
    const a = Math.max(0, Math.floor(body.scrollTop / ROW) - 8), b = Math.min(view.length, a + Math.ceil(body.clientHeight / ROW) + 16);
    if (!force && drawn === a + ":" + b) return;
    drawn = a + ":" + b;
    const out = [];
    for (let i = a; i < b; i++) {
      const r = view[i], on = id(r) === sel;
      const row = h("div", { class: "gr" + (on ? " sel" : "") + (r.dim ? " dim" : ""), role: "row", "aria-selected": on, style: { top: i * ROW + "px" } },
        cols.map(c => { const v = c.cell ? c.cell(r) : get(c)(r); return h("div", { class: "gc" + (c.num ? " num" : "") + (c.mono ? " mono" : ""), role: "gridcell", title: typeof v === "string" && v.length > 12 ? v : null }, v ?? ""); }));
      row.dataset.i = i;
      out.push(row);
    }
    space.replaceChildren(...out);
    if (onend && b >= view.length - 40 && view.length) onend();
  }
  function select(i, reveal = true) {
    if (i < 0 || i >= view.length) return;
    sel = id(view[i]);
    if (reveal) {
      const top = i * ROW;
      if (top < body.scrollTop) body.scrollTop = top;
      else if (top + ROW > body.scrollTop + body.clientHeight) body.scrollTop = top + ROW - body.clientHeight;
    }
    draw();
    onselect?.(view[i]);
  }
  const rowAt = e => { const r = e.target.closest(".gr"); return r ? +r.dataset.i : -1; };
  body.addEventListener("pointerdown", e => { const i = rowAt(e); if (i >= 0 && (id(view[i]) !== sel || e.button === 0)) select(i, false); });
  body.addEventListener("dblclick", e => { const i = rowAt(e); if (i >= 0) onopen?.(view[i]); });
  body.addEventListener("contextmenu", e => { const i = rowAt(e); if (i >= 0 && onmenu) { e.preventDefault(); menu(e.clientX, e.clientY, onmenu(view[i])); } });
  body.addEventListener("scroll", () => draw(false), { passive: true });
  body.addEventListener("keydown", e => {
    const i = view.findIndex(r => id(r) === sel), page = Math.max(1, Math.floor(body.clientHeight / ROW) - 1);
    const to = { ArrowDown: i + 1, ArrowUp: i - 1, PageDown: i + page, PageUp: i - page, Home: 0, End: view.length - 1 }[e.key];
    if (to !== undefined) { select(Math.max(0, Math.min(view.length - 1, to))); e.preventDefault(); return; }
    if (i < 0 || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === "Enter") onopen?.(view[i]);
    else if ((e.key === "ContextMenu" || e.key === "F10" && e.shiftKey) && onmenu) {
      const r = space.querySelector(".sel")?.getBoundingClientRect() || body.getBoundingClientRect();
      menu(r.left + 40, r.bottom, onmenu(view[i])); e.preventDefault();
    } else if (onkey?.(e.key, view[i])) e.preventDefault();
  });
  new ResizeObserver(() => { template(); draw(); }).observe(el);
  template(); header(); // the observer draws once there is a size
  return {
    el,
    get rows() { return all; }, get selected() { return all.find(r => id(r) === sel) || null; },
    set(rows) { all = rows; arrange(); draw(); },
    // prepend keeps the rows under the reader's eyes in place.
    prepend(rows) { all = rows.concat(all); arrange(); if (body.scrollTop > 0 && (!order || order[1] < 0)) body.scrollTop += rows.length * ROW; draw(); },
    append(rows) { all = all.concat(rows); arrange(); draw(); },
    redraw: draw, select(v) { const i = view.findIndex(r => id(r) === v); if (i >= 0) select(i); }, clear() { sel = null; draw(); },
    focus: () => body.focus(),
  };
}
