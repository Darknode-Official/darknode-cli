#!/usr/bin/env node
"use strict";
// ============================================================================
// browser-mcp — stands between an engine and a browser MCP server:
//   node browser-mcp.js '<json options>' <command> <args...>
// It passes every message through untouched, and adds what Nexus needs:
//   - asks Nexus before the first tool call when the user must agree
//   - tells Nexus which site is open (address without query string)
//   - takes a screenshot for /browser show
//   - closes the browser on /browser stop, when the engine goes away, or when
//     Nexus itself is gone (the socket closes), however it ended
// Runs as its own process, so every engine gets the same behaviour. No deps.
// ============================================================================
const net = require("net");
const path = require("path");
const { spawn } = require("child_process");
const { safeUrl, LABEL } = require("./silent-browser");

const OPEN_TOOLS = /^(navigate_page|new_page|browser_navigate|puppeteer_navigate)$/;
const NO_START = /Target closed|Failed to launch|EACCES|ENOENT|Could not find (Google )?Chrome|Executable doesn't exist|browserType\.launch/i;
const fenced = () => { try { return /^NoNewPrivs:\s*1/m.test(require("fs").readFileSync("/proc/self/status", "utf8")); } catch (_) { return false; } }; // Landlock on: Chrome's own sandbox can't start inside it
const SHOT_TOOLS = /^(take_screenshot|browser_take_screenshot|puppeteer_screenshot)$/;
const textOf = (r) => (r && Array.isArray(r.content) ? r.content.filter((c) => c && c.type === "text").map((c) => c.text || "").join("\n") : "");
// The page a tool result says is open: "- Page URL: <url>" (Playwright), "2: <title> (<url>) [selected]" (Chrome DevTools).
function pageIn(text) {
  const m = /^-? ?Page URL: (\S+)/m.exec(text) || /^\d+: (?:.*\()?([a-z][\w+.-]*:[^\s)]+)\)?.*\[selected\]/m.exec(text);
  return m ? m[1] : "";
}
const fail = (id, text) => JSON.stringify({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: true } });

function main(argv) {
  const o = JSON.parse(argv[0]), cmd = argv[1]; let args = argv.slice(2);
  const env = Object.assign({}, process.env); delete env.PKG_EXECPATH;
  const out = (line) => { try { process.stdout.write(line + "\n"); } catch (_) {} };

  // ---- Nexus ----
  let nx = null, nbuf = "", seq = 0; const nwait = new Map(), hold = [];
  const tell = (m) => { if (nx) { try { nx.write(JSON.stringify(m) + "\n"); } catch (_) {} } };
  if (o.sock) {
    nx = net.connect(o.sock);
    nx.setEncoding("utf8");
    nx.on("connect", () => tell({ op: "hello", name: o.name, kind: o.kind, real: !!o.real, pid: process.pid }));
    nx.on("data", (d) => {
      nbuf += d; let nl;
      while ((nl = nbuf.indexOf("\n")) >= 0) {
        const line = nbuf.slice(0, nl); nbuf = nbuf.slice(nl + 1); let m; try { m = JSON.parse(line); } catch (_) { continue; }
        if (m.op === "answer") { const f = nwait.get(m.id); nwait.delete(m.id); if (f) f(m); }
        else if (m.op === "stop") { stopped = true; closeChild("The user closed the browser. Don't open it again unless they ask."); }
        else if (m.op === "shot") shot().then((r) => tell(Object.assign({ op: "shot", id: m.id }, r)));
      }
    });
    nx.on("error", () => {});
    nx.on("close", () => { nx = null; for (const f of nwait.values()) f({ ok: false }); nwait.clear(); quit(); }); // Nexus is gone: so is its browser
  }
  const askNexus = (url) => new Promise((resolve) => { if (!nx) return resolve({ ok: false }); const id = ++seq; nwait.set(id, resolve); tell({ op: "consent", id, name: o.name, kind: o.kind, need: o.consent, url }); });

  // ---- the browser server ----
  let kid = null, ready = false, queue = [], init = null, answered = false, used = false, stopped = false, quitting = false, last = null;
  const closing = new Set(), calls = new Map(), mine = new Map(), tools = new Map();
  const toKid = (line) => { if (ready) { try { kid.stdin.write(line + "\n"); } catch (_) {} } else queue.push(line); };
  const ask = (method, params, ms) => new Promise((resolve) => {
    const id = "nexus:" + ++seq, t = setTimeout(() => { mine.delete(id); resolve({ error: { message: "no answer" } }); }, ms || 10000);
    mine.set(id, (m) => { clearTimeout(t); resolve(m); });
    try { kid.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n"); } catch (_) {}
  });
  const start = () => {
    const win = process.platform === "win32", shim = win && /^(npx|npm|pnpm|pnpx|bunx|yarn)(\.cmd)?$/i.test(path.basename(cmd)); // a .cmd file only starts through cmd.exe
    const k = spawn(shim ? "cmd.exe" : cmd, shim ? ["/d", "/c", cmd].concat(args) : args, { stdio: ["pipe", "pipe", "inherit"], env, detached: !win, windowsHide: true }); // its own group, so npx and what it starts end together
    let buf = ""; kid = k; ready = true; answered = false;
    k.stdin.on("error", () => {});
    k.stdout.setEncoding("utf8");
    k.stdout.on("data", (d) => { buf += d; let nl; while ((nl = buf.indexOf("\n")) >= 0) { const line = buf.slice(0, nl); buf = buf.slice(nl + 1); if (line.trim()) fromKid(line); } });
    const gone = (e) => {
      if (kid !== k) return; kid = null; ready = false;
      if (!answered && o.maybe && !stopped && !quitting && !e) { args = args.filter((a) => !o.maybe.includes(a)); o.maybe = null; start(); if (init) toKid(JSON.stringify(init)); return; } // an older server that does not know the flag
      if (quitting) return process.exit(0);
      if (!stopped) { if (e) process.stderr.write("nexus: could not start " + cmd + ": " + e.message + "\n"); process.exit(1); } // as if it had been started directly
    };
    k.on("error", gone); k.on("exit", () => gone());
  };
  const group = (k, sig) => { try { if (process.platform === "win32") spawn("taskkill", ["/pid", String(k.pid), "/t", "/f"], { stdio: "ignore", windowsHide: true }); else process.kill(-k.pid, sig); } catch (_) { try { k.kill(sig); } catch (_) {} } };
  function closeChild(why) {
    for (const [id] of calls) out(fail(id, why)); calls.clear(); used = false; last = null; tell({ op: "closed" });
    const k = kid; if (!k) return; kid = null; ready = false; closing.add(k);
    k.once("exit", () => { closing.delete(k); if (quitting && !closing.size) process.exit(0); });
    try { k.stdin.end(); } catch (_) {} // end of input: both servers close their Chrome and exit
    setTimeout(() => { if (k.exitCode === null && k.signalCode === null) group(k, "SIGTERM"); }, 1500);
    setTimeout(() => { if (k.exitCode === null && k.signalCode === null) group(k, "SIGKILL"); if (quitting) process.exit(0); }, 3500);
  }
  function quit() { if (quitting) return; quitting = true; if (kid) closeChild("Nexus closed the browser."); else if (!closing.size) process.exit(0); }
  // After a stop: a fresh server, introduced exactly as the engine introduced the first one.
  const again = async () => {
    stopped = false; start(); ready = false;
    if (init) { const r = await ask("initialize", init.params, 60000); if (!kid) return; if (r.error) { queue = []; return closeChild("The browser server did not start again."); } kid.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n'); }
    ready = true; for (const l of queue.splice(0)) toKid(l);
  };
  const site = (u) => { const s = safeUrl(u); if (s && s !== last) { last = s; tell({ op: "site", url: s }); } };

  function fromKid(line) {
    let m; try { m = JSON.parse(line); } catch (_) { return out(line); }
    if (!m || m.method || m.id == null) return out(line);
    if (mine.has(m.id)) { const f = mine.get(m.id); mine.delete(m.id); return f(m); }
    if (init && m.id === init.id && m.result && !answered) {
      answered = true;
      if (o.note) { m.result.instructions = (m.result.instructions ? m.result.instructions + "\n\n" : "") + o.note; line = JSON.stringify(m); }
    }
    const c = calls.get(m.id);
    if (c) { calls.delete(m.id);
      if (c.list && m.result && Array.isArray(m.result.tools)) {
        for (const t of m.result.tools) { tools.set(t.name, t); if (o.note && OPEN_TOOLS.test(t.name)) t.description = (t.description ? t.description.replace(/\s*$/, " ") : "") + o.note; } // not every engine passes on `instructions`
        line = JSON.stringify(m);
      } else if (!c.list && m.result && c.first && m.result.isError && NO_START.test(textOf(m.result))) { // it never opened: nothing is in use
        used = false; last = null; tell({ op: "closed" });
        if (fenced()) { m.result.content = [].concat(m.result.content || [], { type: "text", text: "The browser can't start inside Nexus's engine sandbox. Don't retry; tell the user, who can change /sandbox." }); line = JSON.stringify(m); }
      } else if (!c.list && m.result) {
        if (!o.real) site(pageIn(textOf(m.result))); // the user's own tabs are never recorded, only what the AI opened
        const img = SHOT_TOOLS.test(c.tool) && Array.isArray(m.result.content) && m.result.content.find((x) => x && x.type === "image" && x.data);
        if (img) shot.last = { data: img.data, mime: img.mimeType };
      }
    }
    out(line);
  }

  async function shot() {
    if (!kid || !used) return shot.last && used ? shot.last : { error: "no page is open" };
    const name = [...tools.keys()].find((n) => SHOT_TOOLS.test(n)); if (!name) return shot.last || { error: "this browser server has no screenshot tool" };
    const props = (tools.get(name).inputSchema || {}).properties || {}, a = {};
    if (props.pageId && tools.has("list_pages")) { const m = /^(\d+): .*\[selected\]/m.exec(textOf((await ask("tools/call", { name: "list_pages", arguments: {} })).result)); if (m) a.pageId = +m[1]; }
    if (props.format) a.format = "png"; if (props.type) a.type = "png"; if (props.scale) a.scale = "css"; if (name === "puppeteer_screenshot") a.name = "nexus";
    const r = await ask("tools/call", { name, arguments: a }, 15000), img = r.result && (r.result.content || []).find((x) => x && x.type === "image" && x.data);
    return img ? { data: img.data, mime: img.mimeType } : shot.last || { error: textOf(r.result).split("\n")[0] || (r.error && r.error.message) || "no picture" };
  }

  // ---- the engine ----
  async function fromEngine(line) {
    let m; try { m = JSON.parse(line); } catch (_) { return toKid(line); }
    if (m && m.method === "initialize" && m.id != null) init = m;
    if (m && m.method === "tools/list" && m.id != null) calls.set(m.id, { list: true });
    if (m && m.method === "notifications/cancelled" && m.params) calls.delete(m.params.requestId);
    if (m && m.method === "tools/call" && m.id != null) {
      const p = m.params || {}, a = p.arguments || {}, url = typeof a.url === "string" ? a.url : "";
      if (o.consent) {
        const r = await askNexus(safeUrl(url));
        if (!r.ok) return out(fail(m.id, "Not opened: " + (r.why || "the user did not agree to " + (o.real ? "the AI using their own browser (" + (LABEL[o.kind] || o.kind) + " " + o.real + ")" : "opening a browser")) + ". Don't try again; carry on without it or ask the user."));
      }
      if (o.headless && o.kind === "pup" && a.launchOptions) { a.launchOptions = Object.assign({}, a.launchOptions, { headless: true }); line = JSON.stringify(m); }
      calls.set(m.id, { tool: String(p.name || ""), first: !used }); used = true;
      if (!kid && stopped) again();
      if (url) site(url); else if (!last) tell({ op: "use" });
    } else if (!kid && stopped) { if (m && m.id != null && m.method) again(); else return; }
    toKid(line);
  }
  let ibuf = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (d) => { ibuf += d; let nl; while ((nl = ibuf.indexOf("\n")) >= 0) { const line = ibuf.slice(0, nl); ibuf = ibuf.slice(nl + 1); if (line.trim()) fromEngine(line); } });
  process.stdin.on("end", quit); process.stdin.on("error", quit); process.stdout.on("error", quit);
  for (const s of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(s, quit);
  start();
}

if (require.main === module) main(process.argv.slice(2));
module.exports = { pageIn };
