import { h, fill, api, post, on, emit, register, btn, iconBtn, select, check, field, guard, toast, split, sev, cap, num, plural, empty, go, download, menuAt, copy, confirmBox, throttle, debounce, dialog, originOf, parseOrigin } from "./core.js";
import { grid } from "./grid.js";
import { messageView } from "./message.js";
import { flowMenu, act, needScope } from "./flows.js";

// ---- findings, shared with the dashboard ----
export let issues = [];
const watch = [];
export const onIssues = f => { watch.push(f); f(issues); };
export const loadIssues = guard(async () => { issues = (await api("/issues")).issues; watch.forEach(f => f(issues)); });
on("issue", throttle(loadIssues, 900)); on("resync", loadIssues);
export const order = ["high", "medium", "low", "info"];
export const sure = ["certain", "firm", "tentative"];
export const openIssues = () => issues.filter(i => i.status === "open");
export async function setStatus(i, status) { await post(`/issue/${i.id}/status`, { status }); await loadIssues(); }

export const reportMenu = el => menuAt(el, [["html", "HTML report"], ["md", "Markdown"], ["csv", "CSV"], ["json", "JSON"]].map(([f, l]) => [l, () => download("/report?format=" + f)]));

function issuePanel() {
  let cur = null, want = 0;
  const target = () => parseOrigin(cur.issue.origin);
  const items = () => cur?.req ? flowMenu({ target: target(), raw: cur.req, resp: cur.resp, path: cur.issue.path }) : [];
  const rq = messageView({ kind: "request", title: "Request", onmenu: items }), rs = messageView({ kind: "response", title: "Response", onmenu: items });
  const text = h("article", { class: "advisory scroll" });
  const el = split("row", "issue", [text, split("col", "issue-msg", [rq.el, rs.el])], [1, 1.25]);
  function draw() {
    if (!cur) { fill(text, h("div", { class: "mblank" }, "Select a finding to read about it.")); rq.set("", { blank: "" }); rs.set("", { blank: "" }); return; }
    const i = cur.issue, mark = s => guard(async () => { await setStatus(i, s); i.status = s; draw(); });
    fill(text, h("h2", {}, i.name),
      h("div", { class: "row wrap" }, sev(i.severity), h("span", { class: "chip" }, cap(i.confidence)), i.cwe > 0 && h("a", { class: "chip", href: `https://cwe.mitre.org/data/definitions/${i.cwe}.html`, target: "_blank", rel: "noreferrer" }, "CWE-" + i.cwe), i.status !== "open" && h("span", { class: "chip" }, i.status === "fixed" ? "Marked fixed" : "Marked false positive")),
      h("dl", {}, h("dt", {}, "Where"), h("dd", { class: "mono" }, `${i.method} ${i.origin}${i.path}`), i.param && [h("dt", {}, "Parameter"), h("dd", { class: "mono" }, i.param)]),
      h("h3", {}, "What was found"), h("p", {}, i.detail),
      i.evidence && [h("h3", {}, "Evidence"), h("pre", { class: "evidence" }, i.evidence)],
      i.remediation && [h("h3", {}, "How to fix it"), h("p", {}, i.remediation)],
      h("div", { class: "row wrap actions" }, cur.req && btn("Send to Repeater", guard(() => act.repeater({ target: target(), raw: cur.req })), { icon: "repeater" }),
        i.status === "open" ? [btn("Mark false positive", mark("false_positive")), btn("Mark fixed", mark("fixed"))] : btn("Reopen", mark("open"))));
    rq.set(cur.req, { blank: "This finding has no saved request." }); rs.set(cur.resp, { decoded: cur.decoded, blank: "This finding has no saved response." });
  }
  draw();
  return { el, show: guard(async id => { const n = ++want, d = await api("/issue/" + id); if (n === want) { cur = d; draw(); } }) };
}
let reveal = null;
export function openIssue(id) { go("scanner", "findings"); reveal(id); }

function findings(root) {
  const f = { q: "", sev: new Set(), state: "open" };
  const panel = issuePanel();
  const g = grid({
    key: "issues", onselect: i => panel.show(i.id),
    cols: [{ key: "severity", label: "Severity", w: 96, get: i => order.indexOf(i.severity), cell: i => sev(i.severity) }, { key: "confidence", label: "Confidence", w: 92, get: i => sure.indexOf(i.confidence), cell: i => cap(i.confidence) }, { key: "name", label: "Finding", w: "2fr" }, { key: "origin", label: "Host", w: 190 }, { key: "method", label: "Method", w: 72 }, { key: "path", label: "Path", w: "2fr" }, { key: "param", label: "Parameter", w: 120 }],
    onmenu: i => [["Send to Repeater", async () => { const d = await api("/issue/" + i.id); if (!d.req) { toast("This finding has no saved request"); return; } act.repeater({ target: parseOrigin(i.origin), raw: d.req }); }], ["Copy URL", () => copy(i.origin + i.path)], null, ...(i.status === "open" ? [["Mark false positive", () => setStatus(i, "false_positive")], ["Mark fixed", () => setStatus(i, "fixed")]] : [["Reopen", () => setStatus(i, "open")]])],
    empty: () => issues.length ? empty("No finding matches this filter") : empty("No findings yet", "Findings from scans, and from passive checks on pages you browse, are listed here.", btn("New scan", () => go("scanner", "scan"), { class: "primary" })),
  });
  const count = h("span", { class: "dim nowrap" });
  function draw() {
    const q = f.q.toLowerCase();
    const l = issues.filter(i => (f.state === "all" || i.status === f.state) && (!f.sev.size || f.sev.has(i.severity)) && (!q || (i.name + i.origin + i.path + i.param).toLowerCase().includes(q)));
    g.set(l); count.textContent = plural(l.length, "finding");
  }
  onIssues(draw);
  reveal = id => { f.q = q.value = ""; f.sev.clear(); f.state = state.value = issues.find(i => i.id === id)?.status || "all"; bar(); draw(); g.select(id); panel.show(id); };
  const q = h("input", { type: "search", class: "grow", placeholder: "Filter by name, host, path or parameter", "aria-label": "Filter findings", oninput: () => { f.q = q.value; draw(); } });
  const state = select([["open", "Open"], ["false_positive", "False positives"], ["fixed", "Fixed"], ["all", "All"]], "open", v => { f.state = v; draw(); });
  const chips = h("div", { class: "chips" });
  const bar = () => fill(chips, order.map(s => { const b = h("button", { type: "button", "aria-pressed": f.sev.has(s), onclick: () => { f.sev.has(s) ? f.sev.delete(s) : f.sev.add(s); b.setAttribute("aria-pressed", f.sev.has(s)); draw(); } }, cap(s)); return b; }));
  bar();
  fill(root, h("div", { class: "bar" }, q, chips, state, count, btn("Report", e => reportMenu(e.currentTarget), { icon: "download" })), split("col", "findings", [g.el, panel.el], [1, 1.5]));
}

// ---- scan ----
export let progress = {};
const pw = [];
export const onProgress = f => { pw.push(f); f(progress); };
function setProgress(p) { const was = progress.running; progress = p; pw.forEach(f => f(p)); if (was && !p.running) loadIssues(); }
on("scan", setProgress);
const poll = guard(async () => setProgress(await api("/scan/progress")));
// Events can be dropped under load, so check while a scan runs.
setInterval(() => { if (progress.running) poll(); }, 3000);
export const phases = { "sign-in": "Signing in", crawl: "Finding pages", audit: "Testing for flaws", done: "Finished", stopped: "Stopped", failed: "Failed" };
export const stopScan = guard(() => post("/scan/stop"));

export function progressCard() {
  const el = h("div", { class: "scanstate", role: "status" });
  onProgress(p => {
    if (!p.phase || !p.startedAt) { fill(el, h("div", { class: "dim" }, "No scan has run since Probelight started.")); return; }
    const secs = Math.max(0, Math.round((Date.now() - p.startedAt) / 1000));
    const stat = (n, l) => h("div", {}, h("b", {}, n), h("span", {}, l));
    fill(el, h("div", { class: "row" }, h("strong", { class: "grow phase " + p.phase }, phases[p.phase] || p.phase), p.running && h("span", { class: "dim" }, secs > 90 ? Math.round(secs / 60) + " min" : secs + " s"), p.running && btn("Stop scan", stopScan, { icon: "stop" })),
      p.running && h("progress", p.phase === "audit" && p.queued ? { max: p.queued, value: p.audited } : {}),
      h("div", { class: "stats" }, stat(num(p.pages), "pages found"), stat(p.queued ? num(p.audited) + " / " + num(p.queued) : "–", "requests tested"), stat(num(p.issues), "new findings"), p.signIns > 0 && stat(p.signIns, p.signIns === 1 ? "sign-in" : "sign-ins")),
      p.message && h("p", { class: p.phase === "failed" ? "error" : "dim" }, p.message), p.verified && h("p", { class: "dim" }, "Session recognised by " + p.verified),
      p.skipped?.length > 0 && h("details", {}, h("summary", {}, plural(p.skipped.length, "request") + " skipped to protect the session"), h("ul", { class: "mono plainlist" }, p.skipped.map(x => h("li", {}, x)))));
  });
  return el;
}

let urlBox, pendingURL = "";
export function newScan(url) { pendingURL = url; go("scanner", "scan"); if (urlBox) { urlBox.value = url; urlBox.focus(); } }
function scanView(root) {
  const o = { crawl: true, passive: true, active: true, signIn: false, maxPages: 300, maxRequests: 50000, concurrency: 8 };
  urlBox = h("input", { class: "mono", type: "url", placeholder: "https://example.com/", value: pendingURL, required: true });
  const n = (k, max) => h("input", { type: "number", min: 1, max, value: o[k], oninput: e => { o[k] = +e.target.value; } });
  const opt = (k, label, hint) => { const c = check(label, o[k], v => { o[k] = v; }); c.append(h("span", { class: "fhint" }, hint)); return c; };
  const sign = opt("signIn", "Sign in first", "Uses the account under the Sign-in tab.");
  signInState.push(v => { o.signIn = sign.input.checked = v; });
  const start = h("button", { class: "btn primary big", type: "submit" }, "Start scan");
  onProgress(p => { start.disabled = !!p.running; });
  const f = h("form", { class: "page scanform", onsubmit: guard(async e => {
    e.preventDefault();
    let u; try { u = new URL(urlBox.value.trim()); if (!/^https?:$/.test(u.protocol)) throw 0; } catch { throw new Error("Enter a full address that starts with http:// or https://"); }
    if (!o.crawl && !o.active) throw new Error("Choose at least one of finding pages or active checks");
    if (!await needScope(parseOrigin(u.origin), u.pathname)) return;
    await post("/scan/start", { url: u.href, options: o });
    poll();
  }) },
    h("div", { class: "col" }, field("Address to scan", urlBox, { hint: "The scan covers this folder and everything below it." }),
      h("fieldset", {}, h("legend", {}, "What to do"), opt("crawl", "Find pages", "Follows links and forms from this address."), opt("passive", "Passive checks", "Reads responses for weak headers, cookies and leaks. Sends nothing extra."), opt("active", "Active checks", "Sends attack payloads for XSS, SQL and command injection, path traversal, open redirect, template injection and SSRF. This can change data on the target."), sign),
      h("details", {}, h("summary", {}, "Limits"), h("div", { class: "row" }, field("Most pages", n("maxPages")), field("Most requests", n("maxRequests")), field("Requests at once", n("concurrency", 32)))),
      h("div", { class: "row" }, start)),
    h("div", { class: "col" }, h("h3", {}, "Progress"), progressCard(), h("div", { class: "row" }, btn("See findings", () => go("scanner", "findings")), btn("Report", e => reportMenu(e.currentTarget), { icon: "download" }))));
  fill(root, h("div", { class: "scroll fill" }, f));
}

// ---- sign-in ----
// Secrets are sent to the local server and never read back.
const signInState = [];
function signInView(root) {
  const inp = (ph, type) => h("input", { placeholder: ph || "", type: type || "text", autocomplete: type === "password" ? "new-password" : "off" });
  const area = (rows, ph) => h("textarea", { rows, class: "mono", placeholder: ph });
  const f = {
    loginUrl: inp("https://example.com/login"), username: inp(), password: inp("", "password"), userField: inp("Found automatically"), passField: inp("Found automatically"),
    body: area(3, '{"username":"{{username}}","password":"{{password}}"}'), tokenField: inp("Found automatically, or for example data.token"),
    cookie: inp("sessionid=…; other=…", "password"), headers: area(2, "Authorization: Bearer …"),
    checkUrl: inp("Found automatically, or for example https://example.com/account"), inText: inp("Found automatically"), outText: inp("Found automatically"), avoid: area(3, "/admin/reset\n/billing"),
  };
  const mode = select([["form", "Login form"], ["request", "Login API (JSON or form body)"], ["manual", "Session copied from my browser"]], "form", show);
  const login = field("Login page address", f.loginUrl), on1 = check("Use this sign-in for scans", false);
  const only = {
    form: h("div", { class: "row" }, field("Username field name", f.userField), field("Password field name", f.passField)),
    request: h("div", { class: "col" }, field("Request body", f.body), field("Where the token is in the reply", f.tokenField)),
    manual: h("div", { class: "col" }, field("Cookie header value", f.cookie), field("Other headers, one per line", f.headers)),
  };
  const creds = h("div", { class: "row" }, field("Username", f.username), field("Password", f.password));
  function show() {
    const m = mode.value;
    login.querySelector(".lbl").textContent = m === "manual" ? "Site the session is for" : m === "form" ? "Login page address" : "Login API address";
    creds.hidden = m === "manual"; for (const k in only) only[k].hidden = k !== m;
  }
  const state = h("div", { role: "status" });
  function read(r) {
    const c = r.config; if (c.mode) mode.value = c.mode;
    for (const k in f) if (!["password", "cookie", "headers"].includes(k)) f[k].value = c[k] || "";
    f.password.value = f.cookie.value = f.headers.value = "";
    f.password.placeholder = r.hasPassword ? "Kept in memory" : ""; f.cookie.placeholder = r.hasSession ? "Kept in memory" : "sessionid=…; other=…";
    on1.input.checked = !!c.enabled; signInState.forEach(s => s(!!c.enabled)); show();
  }
  const test = btn("Save and test", () => save(true), { class: "primary" });
  async function save(andTest) {
    const body = { enabled: andTest || on1.input.checked, mode: mode.value };
    for (const k in f) body[k] = f[k].value;
    test.disabled = true; fill(state, andTest && "Signing in…");
    try {
      read(await post("/signin", body));
      if (!andTest) { fill(state, "Saved."); return; }
      const r = await post("/signin/test", { url: urlBox?.value || body.loginUrl });
      fill(state, h("span", { class: "good" }, "Signed in. "), "The session is recognised by " + r.how + ", checked at " + r.checkUrl + ".");
    } catch (e) { fill(state, h("span", { class: "error" }, e.message)); }
    finally { test.disabled = false; }
  }
  fill(root, h("div", { class: "scroll fill" }, h("div", { class: "page narrow" },
    h("p", { class: "lead" }, "Use a test account that you can afford to change: a signed-in scan submits forms as that user. Requests that sign out, change the password or close the account are skipped."),
    on1, field("How to sign in", mode), login, creds, Object.values(only),
    h("details", {}, h("summary", {}, "Recognising the session, and pages to avoid"), h("div", { class: "col" }, field("A page that needs a login", f.checkUrl), h("div", { class: "row" }, field("Text shown only when signed in", f.inText), field("Text shown only when signed out", f.outText)), field("Never request addresses that contain (one per line)", f.avoid))),
    h("div", { class: "row" }, test, btn("Save", () => save(false))), state,
    h("p", { class: "dim" }, "The password and session you enter are kept in memory until Probelight closes, and never written to disk. Recorded requests in the project file do contain session cookies, so keep that file private."))));
  show(); api("/signin").then(read).catch(e => toast(e.message, "err"));
}

register({ id: "scanner", label: "Scanner", icon: "scanner", subs: [{ id: "scan", label: "Scan", mount: scanView }, { id: "findings", label: "Findings", mount: findings }, { id: "signin", label: "Sign-in", mount: signInView }] });
export const startScanner = () => { poll(); return loadIssues(); };
