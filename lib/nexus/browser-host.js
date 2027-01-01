"use strict";
// ============================================================================
// browser-host — the Nexus side of the silent browser (rules: silent-browser.js).
// One per Nexus process. It owns
//   - a private folder (0700) with its port file (local-port.js) and the stand-ins for xdg-open & co
//   - the once-a-session questions
//   - which site is open, the site log, screenshots, and closing every browser
// A browser server runs behind browser-mcp.js, which quits as soon as this connection
// closes, so no browser outlives Nexus even after a crash.
// A message can come from a program an AI started: it can ask the user or show a link,
// and never opens a page or answers a question itself.
// ============================================================================
const os = require("os");
const fs = require("fs");
const path = require("path");
const S = require("./silent-browser");
const { privateDir, dropDir, listen, clean } = require("./local-port");

const HELPERS = ["local-port.js", "silent-browser.js", "browser-mcp.js", "browser-open.js"];
const LOG_MAX = 1000, MAX = 256 * 1024, SHOT_MAX = 32 * 1024 * 1024, LINKS_A_MINUTE = 20; // bytes for one message, and for a screenshot Nexus asked for
const q = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
const isOurs = (dir) => /^nexus-web-[^/\\]+$/.test(path.basename(path.dirname(dir))) && path.basename(dir) === "bin";

// A Nexus started by another Nexus's command inherits the stand-ins. Its own /open and link
// clicks must still work, so take them out of the environment first.
function cleanEnv(env) {
  const P = Object.keys(env).find((k) => k.toUpperCase() === "PATH");
  if (P && env[P]) { const all = env[P].split(path.delimiter), kept = all.filter((d) => !isOurs(d)); if (kept.length < all.length) env[P] = kept.join(path.delimiter); }
  if (env.BROWSER && isOurs(path.dirname(env.BROWSER))) delete env.BROWSER;
  return env;
}

function create(opts) {
  opts = opts || {};
  const home = opts.home || os.homedir(), platform = process.platform, win = platform === "win32";
  let mode = S.normMode(opts.mode) || "silent";
  let ui = {};              // { ask(question, options) -> Promise<index|-1>, link(l), note(text), change() } from the TUI
  let dir = null, port = null, sock = "", closed = false;
  const conns = new Set(), decided = {}, asking = {}, noted = new Set();
  let current = null, seq = 0; const waits = new Map();

  const change = () => { try { ui.change && ui.change(); } catch (_) {} };
  const note = (text, key) => { if (key) { if (noted.has(key)) return; noted.add(key); } if (ui.note) ui.note(text); else process.stderr.write("nexus: " + text + "\n"); };

  // ---- the private folder ----
  function open() {
    if (dir || closed) return !!dir;
    try {
      dir = privateDir("nexus-web", home); sock = path.join(dir, "port");
      port = listen(sock, serve, () => (waits.size ? SHOT_MAX : MAX)); port.server.unref();
      if (!win) standIns();
      return true;
    } catch (_) { return !!dir; }
  }
  // A packaged Nexus keeps its files inside the executable, where another program cannot read them.
  const helper = (f) => { if (!process.pkg) return path.join(__dirname, f); const p = path.join(dir, f); if (!fs.existsSync(p)) for (const h of HELPERS) fs.writeFileSync(path.join(dir, h), fs.readFileSync(path.join(__dirname, h))); return p; };
  const nodeEnv = process.pkg ? { PKG_EXECPATH: "PKG_INVOKE_NODEJS" } : null; // lets the packaged binary run a script
  const nodeSh = () => (nodeEnv ? "PKG_EXECPATH=PKG_INVOKE_NODEJS " : "") + q(process.execPath) + " " + q(helper("browser-open.js")) + " " + q(sock);
  function standIns() {
    const bin = path.join(dir, "bin"); fs.mkdirSync(bin);
    const on = String(process.env.PATH || "").split(path.delimiter).filter((d) => d && !isOurs(d));
    const real = (n) => on.map((d) => path.join(d, n)).find((p) => { try { fs.accessSync(p, fs.constants.X_OK); return true; } catch (_) { return false; } });
    const put = (n, body) => fs.writeFileSync(path.join(bin, n), "#!/bin/sh\n" + body + "\n", { mode: 0o755 });
    for (const n of S.OPENERS.concat(S.MORE_OPENERS.filter((n) => n !== "gio" && real(n)), "nexus-browser")) put(n, nodeSh() + " " + n + " \"$@\"");
    const gio = real("gio"); if (gio) put("gio", "if [ \"$1\" = open ]; then exec " + (nodeEnv ? "env " : "") + nodeSh() + " gio \"$@\"; fi\nexec " + q(gio) + " \"$@\"");
    // Claude Code asks before each Bash call. Most commands mention nothing of interest: answer those without starting node.
    put("nexus-check", "in=$(cat)\ncase \"$in\" in\n*open*|*rowser*|*hrom*|*irefox*|*rave*|*dge*|*pera*|*ivaldi*|*afari*|*piphany*|*ibrewolf*|*osascript*|*wslview*|*xplorer*|*rundll32*|*tart*) printf '%s' \"$in\" | " + nodeSh() + " --check;;\nesac");
  }

  // ---- questions: once per session each ----
  const QUESTION = {
    real: (m) => "The AI wants to use your real browser (" + S.LABEL[m.kind] + " server \"" + m.name + "\"). It can see your open tabs and use the sites you are signed in to. Allow it for this session?",
    any: (m) => "The AI wants to start a browser (" + S.LABEL[m.kind] + " server \"" + m.name + "\")" + (m.url ? " for " + S.siteOf(m.url) : "") + ". Allow it for this session?",
    chrome: () => "The AI wants to use Claude in Chrome, which works in your real browser with your logins. Allow it for this session?",
    tabs: () => "The AI wants to look at the tabs open in your real browser. Allow it for this session?",
  };
  function consent(need, m) {
    const key = need === "any" ? "any" : "real";
    if (decided[key] !== undefined) return Promise.resolve(decided[key]);
    if (!ui.ask) { note("the AI asked to use " + (key === "real" ? "your real browser" : "a browser") + ". There is nobody to ask in this mode, so it was refused; /browser visible (or NEXUS_BROWSER=visible) allows it.", "refused:" + key); return Promise.resolve(false); }
    if (!asking[key]) asking[key] = Promise.resolve(ui.ask(QUESTION[need](m || {}), ["Allow for this session", "No"])).then((i) => { delete asking[key]; decided[key] = i === 0; return decided[key]; }, () => { delete asking[key]; return false; });
    return asking[key];
  }

  // ---- addresses a command wanted to open ----
  let lastLink = "", lastAt = 0, recent = [], asked = 0;
  async function wanted({ target, what, login }) {
    const url = S.cleanUrl(target), web = S.WEBBY.test(url);
    if (!url) { note("the AI ran \"" + S.cleanUrl(String(what || "").replace(/\s+/g, "\u00a0")).replace(/\u00a0/g, " ") + "\". Nothing was opened."); return "not opened, the silent browser is on"; }
    if (url === lastLink && Date.now() - lastAt < 3000) return "not opened, the user was shown the link"; // one program often tries several openers
    lastLink = url; lastAt = Date.now();
    recent = recent.filter((t) => lastAt - t < 60000); if (recent.push(lastAt) > LINKS_A_MINUTE) return "not opened, too many links"; // a loop must not flood the screen
    const l = { url, openable: /^(https?|mailto):/i.test(url) || (/^file:/i.test(url) && S.PAGE.test(url)), login: login || (web && S.signInUrl(url) ? "a sign-in" : "") };
    if (l.openable && ui.ask && asked < 3 && (l.login || mode === "ask")) { // a sign-in needs a real browser: only the user can do it
      asked++; ui.ask(l.login ? (l.login === "a sign-in" ? "A command the AI ran" : "\"" + l.login + "\"") + " needs you to sign in in your browser: " + (S.safeUrl(url) || url) + " Open it?" : "The AI wants to open " + (S.safeUrl(url) || url) + " in your browser. Open it?", ["Open it", "No"])
        .finally(() => { asked--; }).then((i) => { if (i === 0) { if (ui.openUrl) ui.openUrl(url); } else if (ui.link) ui.link(l); }, () => {});
      return "not opened by the command, Nexus asked the user" + (l.login ? " to sign in" : "");
    }
    if (ui.link) ui.link(l); else process.stderr.write("nexus: not opened: " + url + "\n");
    return "not opened, the user was shown the " + (web && !/^file:/i.test(url) ? "link" : "file");
  }
  // Before a command runs: full paths, browsers started by name, and Windows. -> { deny } or {}
  async function check(cmd) {
    if (mode === "visible") return {};
    const hit = S.opensWindow(cmd, platform); if (!hit) return {};
    if (mode === "ask" && ui.ask) return (await ui.ask("The AI wants to run a command that opens a window: " + S.cleanUrl(String(cmd).replace(/\s+/g, "\u00a0")).replace(/\u00a0/g, " ").slice(0, 160) + " Allow it?", ["Allow once", "No"])) === 0 ? {} : { deny: "The user did not agree to open a window. Nothing in this command ran." };
    await wanted({ target: /^[\w.-]+\.[a-z]{2,}(\/|$)/i.test(hit.target) && !S.PAGE.test(hit.target) ? "https://" + hit.target : hit.target, what: hit.what });
    return { deny: S.refusal(hit) };
  }

  // ---- the site log: address without query string, newest last ----
  const logFile = path.join(home, ".nexus", "browser-sites.log");
  function record(c, url) {
    try {
      fs.mkdirSync(path.dirname(logFile), { recursive: true });
      let old = []; try { old = fs.readFileSync(logFile, "utf8").split("\n").filter(Boolean); } catch (_) {}
      const line = new Date().toISOString() + "\t" + c.name.replace(/\s+/g, " ") + "\t" + url;
      if (old.length >= LOG_MAX) fs.writeFileSync(logFile, old.slice(-LOG_MAX / 2).concat(line).join("\n") + "\n", { mode: 0o600 });
      else fs.appendFileSync(logFile, line + "\n", { mode: 0o600 });
    } catch (_) {}
  }
  const log = (n) => { try { return fs.readFileSync(logFile, "utf8").split("\n").filter(Boolean).slice(-(n || 20)).map((l) => { const [at, name, url] = l.split("\t"); return { at, name, url }; }); } catch (_) { return []; } };

  // ---- messages ----
  function serve(c) {
    let conn = null;
    const reply = (m) => { try { c.write(JSON.stringify(m) + "\n"); } catch (_) {} };
    c.on("close", () => { if (conn) { conns.delete(conn); if (current === conn) current = [...conns].reverse().find((x) => x.inUse) || null; change(); } });
    return (m) => {
      const server = () => ({ name: clean(m.name, 60), kind: Object.prototype.hasOwnProperty.call(S.LABEL, m.kind) ? m.kind : "cdt" }), url = typeof m.url === "string" ? S.safeUrl(m.url.slice(0, 4000)) : "";
      if (m.op === "open") wanted({ target: clean(m.target, 4000), what: clean(m.what, 300), login: clean(m.login, 40).replace(/[^\w .-]/g, "") }).then((note) => reply({ note }), () => reply({}));
      else if (m.op === "check") check(typeof m.cmd === "string" ? m.cmd : "").then(reply, () => reply({}));
      else if (m.op === "chrome") (mode === "visible" ? Promise.resolve(true) : consent("chrome")).then((ok) => reply(ok ? {} : { deny: "The user did not agree to the AI using their own browser. Don't try again; carry on without it or ask them." }));
      else if (m.op === "hello" && !conn) { conn = Object.assign(server(), { real: m.real === true, send: reply, url: "", inUse: false }); conns.add(conn); }
      else if (!conn) c.destroy();
      else if (m.op === "consent" && (m.need === "real" || m.need === "any")) consent(m.need, Object.assign(server(), { url })).then((ok) => reply({ op: "answer", id: m.id, ok, why: !ok && !ui.ask ? "nobody could be asked for permission" : undefined }));
      else if (m.op === "site" || m.op === "use") { conn.inUse = true; current = conn; if (url) { conn.url = url; record(conn, url); } change(); }
      else if (m.op === "closed") { conn.inUse = false; conn.url = ""; if (current === conn) current = [...conns].reverse().find((x) => x.inUse) || null; change(); }
      else if (m.op === "shot") { const w = waits.get(m.id); if (w && w.conn === conn) { waits.delete(m.id); w.done(m); } }
      else c.destroy();
    };
  }
  const stop = () => { let n = 0; for (const c of conns) if (c.inUse) { n++; c.send({ op: "stop" }); } return n; };
  async function show() {
    const c = current; if (!c) return { error: "no browser is in use" };
    const id = ++seq, r = await new Promise((resolve) => { waits.set(id, { conn: c, done: resolve }); setTimeout(() => { waits.delete(id); resolve({ error: "the browser did not answer" }); }, 25000).unref(); c.send({ op: "shot", id }); });
    if (r.error || typeof r.data !== "string" || !r.data) return { error: clean(r.error, 300) || "no picture" };
    const ext = /^iVBORw0KGgo/.test(r.data) ? "png" : /^\/9j\//.test(r.data) ? "jpg" : /^UklGR/.test(r.data) ? "webp" : ""; if (!ext) return { error: "no picture" }; // by content: the user opens this file
    const file = path.join(dir, "screen." + ext);
    fs.writeFileSync(file, Buffer.from(r.data, "base64"), { mode: 0o600 });
    return { file, url: c.url, name: c.name };
  }

  function close() {
    if (closed) return; closed = true;
    if (port) port.close(); // browser-mcp.js closes its browser and quits
    if (dir) dropDir(dir);
    dir = null;
  }

  return {
    get mode() { return mode; },
    setMode(m) { mode = S.normMode(m) || mode; for (const k of Object.keys(decided)) delete decided[k]; noted.clear(); change(); }, // choosing a mode again also asks again
    attach(u) { ui = u || {}; },
    // for prepareServer()
    context(cwd) { if (mode === "visible") return { mode }; open(); return { mode, cwd, sock, node: process.execPath, script: dir ? helper("browser-mcp.js") : path.join(__dirname, "browser-mcp.js"), env: nodeEnv }; },
    // the environment for a command or an engine an AI runs; Nexus's own process.env is never changed
    env(base) {
      base = base || process.env;
      if (mode === "visible" || win || !open()) return base;
      const bin = path.join(dir, "bin"); if (String(base.PATH || "").split(path.delimiter)[0] === bin) return base;
      return Object.assign({}, base, { PATH: bin + path.delimiter + (base.PATH || ""), BROWSER: path.join(bin, "nexus-browser") });
    },
    // the command for Claude Code's PreToolUse hook, or ""
    hook() { if (mode === "visible" || !open()) return ""; return win ? "\"" + process.execPath + "\" \"" + helper("browser-open.js") + "\" \"" + sock + "\" --check" : q(path.join(dir, "bin", "nexus-check")); },
    file(name, text) { if (!open()) return null; const f = path.join(dir, name); fs.writeFileSync(f, text, { mode: 0o600 }); return f; },
    check, consent, note, stop, show, log, close, logFile,
    // null, or what the status bar shows
    chip() { if (!current) return null; const s = current.url ? S.siteOf(current.url) : ""; return (current.real ? "Your browser" : mode === "silent" ? "Silent browser" : "Browser") + (s ? ": " + s : ""); },
    get inUse() { return !!current; },
  };
}

// The process-wide one. Anything that runs an AI's command before the TUI is up (nexus --print,
// one-shot commands) uses it too, with the saved setting and nobody to ask.
let one = null;
function host(opts) { if (!one) { one = create(Object.assign({ mode: (() => { try { return require("../cli/nexus-settings").resolve().value.browser; } catch (_) { return "silent"; } })() }, opts)); process.on("exit", () => one.close()); } return one; }

module.exports = { create, host, cleanEnv };
