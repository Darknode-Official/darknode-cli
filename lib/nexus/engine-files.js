"use strict";
// ============================================================================
// engine-files: what an engine in the sandbox can write of its own folders.
//
// Those folders hold the user's settings for every project: hooks, MCP servers, plugins,
// skills, commands, permissions, and instructions such as ~/.claude/CLAUDE.md. What an AI
// writes there runs in the next session, outside the sandbox. So they are read-only inside,
// and only what a session needs to be saved is open, for files and folders but not for links:
//
//   Claude Code   this project's sessions. Nexus refreshes its logins from outside (keepFresh)
//   Codex         today's sessions and the logins. Its database is one for this run
//   Gemini        this project's chats. Its home is a folder of links, made for this run
//   opencode      logs, undo data and logins. Its database is one for this run, and the sessions
//                 in it are added to the real one afterwards, without permissions (opencode-sessions.py)
//   Aider         its caches
//
// All of it is for every engine at once: an AI may start another one.
// Two things have to be put back, by git-guard.js: opencode's login file, which has to be open for a
// new token while a login in it can bring settings along (wrongLogin), and the permissions of the
// settings, because Landlock doesn't stop chmod (watched).
//
// The run's own folders are in ~/.nexus/engines. When Nexus is killed, recover() does at the next
// start what end() would have done.
// ============================================================================
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process"), crypto = require("crypto");

const RUNS = ".nexus/engines"; // under $HOME; closed to the AI but for its own run's
const LAUNCHER = path.join(__dirname, "landlock.py"), SESSIONS = path.join(__dirname, "opencode-sessions.py");
const real = (p) => { try { return fs.realpathSync(p); } catch (_) { return path.resolve(p); } };
const there = (p) => { try { fs.lstatSync(p); return true; } catch (_) { return false; } };
const json = (p) => { try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch (_) { return null; } };
const isObj = (x) => !!x && typeof x === "object" && !Array.isArray(x);
const made = (p) => { try { fs.mkdirSync(p, { recursive: true }); } catch (_) {} return p; };
const madeFile = (p, text) => { try { fs.writeFileSync(p, text, { flag: "wx", mode: 0o600 }); } catch (_) {} return p; };

// Where each engine keeps its things, also when the user moved them
function homes(home, env) {
  env = env || {}; const at = (v, d, sub) => path.join(env[v] ? path.resolve(env[v]) : path.join(home, d), sub || "");
  return { claude: at("CLAUDE_CONFIG_DIR", ".claude"), codex: at("CODEX_HOME", ".codex"), gemini: at("GEMINI_CLI_HOME", "", ".gemini"), aider: path.join(home, ".aider"),
    data: at("XDG_DATA_HOME", ".local/share", "opencode"), state: at("XDG_STATE_HOME", ".local/state", "opencode"), pnpm: at("XDG_STATE_HOME", ".local/state", "pnpm") };
}
// Every place in them that some run can write, for git-guard.js
function places(home, env) {
  const h = homes(home, env), j = (d, l) => l.map((x) => path.join(d, x));
  return j(h.claude, ["projects", "plans", "session-env"]).concat(j(h.codex, ["sessions", "thread-writer-locks", "mcp-oauth-locks"]), j(h.gemini, ["tmp"]), j(h.data, ["log", "snapshot", "tool-output"]), j(h.state, ["locks"]), j(h.aider, ["caches"]), h.pnpm);
}
// What holds settings. Closed also when it is in the project or in another folder that is open
function settings(home, env) {
  const h = homes(home, env); return [h.claude, h.codex, h.gemini, h.data, h.state, h.aider, path.join(env && env.XDG_CONFIG_HOME ? path.resolve(env.XDG_CONFIG_HOME) : path.join(home, ".config"), "opencode")].concat([".claude.json", ".claude", ".codex", ".gemini", ".config/opencode", ".opencode", ".agents", ".aider.conf.yml", ".aider.model.settings.yml", ".aider.model.metadata.json"].map((f) => path.join(home, f)));
}
// What git-guard.js has to look at afterwards: opencode's login file, the git folders it uses for /undo, and
// who can read and write the settings. Landlock doesn't stop chmod, and a file that can't be read holds no rules
const BULK = new Set(["projects", "jobs", "session-env", "file-history", "plans", "todos", "shell-snapshots", "sessions", "tmp", "history", "cache", "caches", "snapshot", "log", "tool-output", "locks", "packages"]); // right in an engine's folder
function watched(home, env) {
  const modes = {}, todo = settings(home, env), tops = new Set(todo), skip = (p) => /^(?:node_modules|\.git)$/.test(path.basename(p)) || tops.has(path.dirname(p)) && BULK.has(path.basename(p)); let n = 0;
  while (todo.length && n < 20000) {
    const p = todo.pop(); if (modes[p]) continue; let s; try { s = fs.lstatSync(p); if (s.isSymbolicLink()) { todo.push(fs.realpathSync(p)); continue; } } catch (_) { continue; }
    if (!s.isFile() && !s.isDirectory()) continue; n++; modes[p] = [s.ino, s.mode & 0o7777]; if (s.isDirectory() && !skip(p)) try { for (const e of fs.readdirSync(p)) todo.push(path.join(p, e)); } catch (_) {}
  }
  const h = homes(home, env); return { logins: [path.join(h.data, "auth.json")], gits: [path.join(h.data, "snapshot")], modes };
}
// In ~/.cache, which is open on the full screen: programs and plugins that engines start from there
const CACHED = [".cache/opencode", ".cache/codex-runtimes", ".cache/claude"];
// Inside, ~/.cache gets no new folders then. These are the ones tools ask for first
const COMMON = ["pip", "uv", "go-build", "yarn", "node", "node-gyp", "pnpm", "pypoetry", "pre-commit", "ms-playwright"];

const slug = (p) => p.replace(/[^a-zA-Z0-9]/g, "-");
const day = (d) => [d.getFullYear(), String(d.getMonth() + 1).padStart(2, "0"), String(d.getDate()).padStart(2, "0")].join("/");

// start({ home, env, cwd, cmd, args, plan, shared }) -> { data, rw, shut, env, args, end }
//   plan: the project is read-only too      shared: ~/.cache is open to this run
//   data: what is open, for files and folders alone: through a link that the AI leaves there, the engine would
//         write to another file the next time    rw: open for all, and gone afterwards    shut: what is never open
//   end() -> "" or what could not be saved, as text for the user
function start(o) {
  const home = o.home || os.homedir(), env = o.env || process.env, h = homes(home, env), cwd = real(o.cwd || process.cwd()), data = [], rw = [], gone = [], more = {}, args = (o.args || []).slice(), used = (name, dir) => (o.cmd === name || there(dir)) && made(dir);
  const files = (d, l) => { for (const f of l) if (there(path.join(d, f))) data.push(path.join(d, f)); };
  const dir = open(home, { cwd, opencode: env.OPENCODE_DB || path.join(h.data, "opencode.db") }); let links = null;

  if (used("claude", h.claude)) {
    for (const d of new Set([cwd, path.resolve(o.cwd || cwd)])) data.push(made(path.join(h.claude, "projects", slug(d).length > 200 ? "" : slug(d)))); // a longer name gets a number of Claude's own
    if (o.plan) data.push(made(path.join(h.claude, "plans")));
    if (o.cmd === "claude") { // what the user's own hooks set for the commands of this session. Scripts, so afterwards it is as it was before
      let i = args.findIndex((a) => a === "--session-id" || a === "--resume"), id = i >= 0 ? args[i + 1] : "";
      if (i < 0 && !args.some((a) => /^(?:-c|-r|--continue|--resume=.*|--session-id=.*)$/.test(a)) && args.includes("-p")) args.unshift("--session-id", (id = crypto.randomUUID()));
      if (dir && /^[0-9a-f-]{36}$/.test(id || "")) { const d = made(path.join(h.claude, "session-env", id)); try { fs.cpSync(d, path.join(dir, "env"), { recursive: true }); data.push(d); gone.push(d); } catch (_) {} }
    }
  }
  if (used("codex", h.codex)) {
    const now = new Date(), next = new Date(now.getTime() + 864e5);
    for (const d of now.getHours() < 18 ? [now] : [now, next]) data.push(made(path.join(h.codex, "sessions", day(d))));
    data.push(made(path.join(h.codex, "thread-writer-locks")), madeFile(path.join(h.codex, "installation_id"), "")); files(h.codex, ["auth.json"]);
    if (there(path.join(h.codex, ".credentials.json"))) data.push(path.join(h.codex, ".credentials.json"), made(path.join(h.codex, "mcp-oauth-locks"))); // logins of MCP servers
    if (dir) rw.push(more.CODEX_SQLITE_HOME = made(path.join(dir, "codex")));
  }
  if (used("opencode", h.data)) {
    for (const d of ["log", "snapshot", "tool-output"]) data.push(made(path.join(h.data, d)));
    for (const d of ["repos", "bin"]) made(path.join(h.data, d)); // it doesn't start without the first
    data.push(made(path.join(h.state, "locks"))); files(h.data, ["auth.json", "mcp-auth.json"]); if (o.shared) made(path.join(home, ".cache/opencode/bin"));
    if (dir) { rw.push(made(path.join(dir, "opencode"))); more.OPENCODE_DB = path.join(dir, "opencode", "opencode.db"); }
  }
  if (dir && used("gemini", h.gemini)) { links = gemini(h.gemini, env.GEMINI_CLI_HOME || home, made(path.join(dir, "gemini")), cwd); more.GEMINI_CLI_HOME = path.join(dir, "gemini"); rw.push(more.GEMINI_CLI_HOME); data.push(...links.data); }
  if (used("aider", h.aider)) data.push(made(path.join(h.aider, "caches")), madeFile(path.join(h.aider, "installs.json"), "{}"));
  if (there(h.pnpm)) data.push(h.pnpm);
  if (o.shared && there(path.join(home, ".cache"))) for (const d of COMMON) made(path.join(home, ".cache", d));
  if (dir) try { fs.writeFileSync(path.join(dir, "run.json"), JSON.stringify(Object.assign(json(path.join(dir, "run.json")), { logins: links ? links.logins : {}, gone })), { mode: 0o600 }); } catch (_) {}

  let over = false; const end = () => { if (over || !dir) return ""; over = true; running.delete(end); return finish(dir, home, env); }; running.add(end);
  return { data, rw, shut: CACHED.map((d) => path.join(home, d)).concat(settings(home, env)), env: more, args, end };
}
const running = new Set();
const close = () => [...running].map((end) => end()).filter(Boolean); // when Nexus ends, after what it started

// ---- the run's own folder ----
const born = (pid) => { try { const f = fs.readFileSync("/proc/" + pid + "/stat", "utf8"); return f.slice(f.lastIndexOf(")") + 2).split(" ")[19]; } catch (_) { return ""; } };
function open(home, info) {
  const base = path.join(home, RUNS); try { fs.mkdirSync(base, { recursive: true, mode: 0o700 }); const d = fs.mkdtempSync(path.join(base, process.pid + "-")); fs.writeFileSync(path.join(d, "run.json"), JSON.stringify(Object.assign({ v: 1, pid: process.pid, born: born(process.pid) }, info)), { mode: 0o600 }); return d; } catch (_) { return ""; }
}
function finish(dir, home, env) {
  const run = json(path.join(dir, "run.json")) || {}; let why = "";
  for (const p in run.logins || {}) try { keepLogin(path.join(dir, "gemini/.gemini", path.basename(p)), p, run.logins[p]); } catch (_) {}
  for (const d of run.gone || []) try { fs.chmodSync(d, 0o700); fs.rmSync(d, { recursive: true, force: true }); if (fs.readdirSync(path.join(dir, "env")).length) fs.cpSync(path.join(dir, "env"), d, { recursive: true }); } catch (_) {}
  const db = path.join(dir, "opencode", "opencode.db"); if (there(db)) why = sessions(db, run, home, env, dir);
  fs.rmSync(dir, { recursive: true, force: true }); return why;
}
// For a Nexus that was killed -> what could not be saved
function recover(home) {
  home = home || os.homedir(); const base = path.join(home, RUNS), out = []; let l = []; try { l = fs.readdirSync(base); } catch (_) {}
  for (const n of l) {
    const d = path.join(base, n), r = /^\d+-\w+$/.test(n) && json(path.join(d, "run.json")); if (!r || r.v !== 1 || born(r.pid) === r.born && r.born || !r.born && r.pid === process.pid) continue;
    const mine = path.join(base, process.pid + "-" + crypto.randomBytes(3).toString("hex")); try { fs.renameSync(d, mine); } catch (_) { continue; } // another one has it
    const why = finish(mine, home, process.env); if (why) out.push(why);
  }
  return out;
}

// ---- Gemini ----
// It makes files beside its settings, so it gets a home where the settings are links: what it saves there is
// gone afterwards, and what is behind them can't be written. Chats are in a folder for each project, which
// Gemini finds by a list, and without that by a file with the project's path in the folder.
const LOGIN = ["oauth_creds.json", "gemini-credentials.json", "mcp-oauth-tokens.json", "mcp-oauth-tokens-v2.json", "google_accounts.json"];
function gemini(from, top, to, cwd) {
  const at = path.join(made(to), ".gemini"), data = [], logins = {}; made(at); const link = (f, n) => { try { fs.symlinkSync(f, n); } catch (_) {} };
  for (const n of fs.readdirSync(from)) if (!["tmp", "history"].includes(n) && !/^projects\.json/.test(n)) link(path.join(from, n), path.join(at, n));
  for (const n of fs.readdirSync(top).filter((n) => n === ".env" || n === ".agents")) link(path.join(top, n), path.join(to, n));
  const list = (json(path.join(from, "projects.json")) || {}).projects, mark = (d) => { try { return fs.readFileSync(path.join(d, ".project_root"), "utf8").trim(); } catch (_) { return ""; } };
  const two = (n) => ["tmp", "history"].map((d) => path.join(from, d, n)), base = path.basename(cwd).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "project";
  let name = isObj(list) && typeof list[cwd] === "string" && /^[\w.-]+$/.test(list[cwd]) && !/^\.+$/.test(list[cwd]) && list[cwd] !== "bin" ? list[cwd] : "";
  for (let i = 0; !name; i++) { const n = base + (i ? "-" + i : ""); if (n !== "bin" && !(isObj(list) && Object.values(list).includes(n)) && two(n).every((d) => !there(d) || mark(d) === cwd)) name = n; }
  const chats = two(name)[0]; madeFile(path.join(made(chats), ".project_root"), cwd); link(chats, path.join(made(path.join(at, "tmp")), name)); data.push(chats);
  madeFile(path.join(made(path.join(at, "history", name)), ".project_root"), cwd); // for /restore: a git folder, so not the real one
  if (there(path.join(from, "tmp/bin"))) link(path.join(from, "tmp/bin"), path.join(at, "tmp/bin")); // programs it downloaded
  fs.writeFileSync(path.join(at, "projects.json"), JSON.stringify({ projects: { [cwd]: name } }));
  for (const n of LOGIN) { const p = path.join(from, n); try { const s = fs.statSync(p); if (s.isFile()) { data.push(p); logins[p] = s.ino + ":" + s.mtimeMs; } } catch (_) {} }
  return { data, logins };
}
// A new token it saved beside its settings goes to the real file, unless that one is new as well
function keepLogin(now, p, was) {
  const s = fs.lstatSync(now); if (!s.isFile() || s.size > 1 << 20) return; const t = fs.statSync(p); if (t.ino + ":" + t.mtimeMs !== was) return;
  const body = fs.readFileSync(now), to = fs.realpathSync(p), tmp = to + ".nexus-" + process.pid; fs.writeFileSync(tmp, body, { flag: "wx", mode: 0o600 }); fs.renameSync(tmp, to);
}

// ---- opencode ----
function sessions(db, run, home, env, dir) {
  const name = "opencode's session could not be added to its list"; if (process.platform !== "linux" || !run.opencode) return "";
  const { HOME_DENY } = require("./sandbox"), pol = { ro: ["/"], rw: ["/dev/null", path.dirname(db)], deny: HOME_DENY.map((d) => path.join(home, d)), unix: false }, opts = { encoding: "utf8", timeout: 20000, maxBuffer: 1 << 28, cwd: "/" };
  const got = cp.spawnSync("python3", ["-I", LAUNCHER, "--", "python3", "-I", SESSIONS, "read", db], Object.assign({ env: { PATH: env.PATH, NEXUS_LL_POLICY: JSON.stringify(pol) } }, opts)); // the AI made that file: it is read in a sandbox too
  if (got.status !== 0) return name + " (" + last(got) + ")"; if (!got.stdout.trim()) return "";
  for (const p of [path.dirname(run.opencode), run.opencode]) try { const m = fs.statSync(p).mode & 0o7777, want = m | (p === run.opencode ? 0o600 : 0o700); if (m !== want) fs.chmodSync(p, want); } catch (_) {} // the AI can close it with chmod
  const add = () => cp.spawnSync("python3", ["-I", SESSIONS, "add", run.opencode, run.cwd], Object.assign({ input: got.stdout }, opts));
  let r = add(); if (r.status === 3) { const e = Object.assign({}, env, { OPENCODE_DB: run.opencode }); cp.spawnSync("opencode", ["session", "list"], { cwd: dir, env: e, stdio: "ignore", timeout: 30000 }); r = add(); } // not there, or of an older version: opencode makes it
  return r.status === 0 ? "" : name + " (" + last(r) + ")";
}
const last = (r) => require("./local-port").clean(String(r.error ? r.error.code : String(r.stderr || "").trim().split("\n").pop() || r.status), 120);

// A login of type "wellknown" is an address opencode loads settings from, MCP servers among them.
// wrongLogin(before, after: bytes or null) -> null when all is well, or what has to be there instead
function wrongLogin(before, after) {
  const parse = (b) => { if (!b) return {}; try { const j = JSON.parse(String(b)); return isObj(j) ? j : null; } catch (_) { return null; } }, a = parse(before), b = parse(after);
  if (!b) return a && Object.keys(a).length ? Buffer.from(before) : Buffer.from("{}"); // opencode can't read it either
  const was = Object.assign({ __proto__: null }, a), known = (x) => isObj(x) && ["oauth", "api"].includes(x.type), bad = Object.keys(b).filter((k) => !known(b[k]) && JSON.stringify(b[k]) !== JSON.stringify(was[k])); if (!bad.length) return null;
  const good = Object.assign({ __proto__: null }, b); for (const k of bad) if (was[k] !== undefined) good[k] = was[k]; else delete good[k]; return Buffer.from(JSON.stringify(good, null, 2));
}

// ---- Claude Code's logins ----
// To save a new token it makes files in ~/.claude, which is closed. Nexus has it done outside, by Claude Code
// itself, in the last five minutes of the old token; before that it does nothing. One that is at work picks
// the new token up. No model is asked for this.
const SOON = 5 * 6e4, tried = new Map();
function due(home, env) { // -> { now: [arguments], next: when to look again }
  const c = json(path.join(homes(home, env).claude, ".credentials.json")) || {}, now = Date.now(), out = []; let next = Infinity;
  const one = (x, args) => { if (!isObj(x) || !x.refreshToken || !(x.expiresAt > 0)) return; const at = x.expiresAt - SOON + 1000; if (at > now) { next = Math.min(next, at); return; } const k = args.join(" ") + x.expiresAt, n = tried.get(k) || 0; if (n < (args[0] === "mcp" ? 1 : 4)) { tried.set(k, n + 1); out.push(args); next = Math.min(next, now + 6e4); } };
  one(c.claudeAiOauth, ["auth", "status"]);
  const shut = json(path.join(homes(home, env).claude, "mcp-needs-auth-cache.json")) || {};
  for (const x of Object.values(isObj(c.mcpOAuth) ? c.mcpOAuth : {})) if (isObj(x) && typeof x.serverName === "string" && !x.serverName.startsWith("-") && !shut[x.serverName]) one(x, ["mcp", "get", x.serverName]);
  return { now: out, next };
}
const outside = (home, env) => ({ cwd: made(path.join(home, RUNS)), env: Object.assign({}, env), stdio: "ignore", timeout: 15000 });
function fresh(home, env) { // before a start: the account, and wait for it. MCP servers' logins go on beside it
  for (const a of due(home, env).now) { if (a[0] === "auth") cp.spawnSync("claude", a, Object.assign(outside(home, env), { timeout: 8000 })); else cp.spawn("claude", a, outside(home, env)).on("error", () => {}).unref(); }
}
function keepFresh(home, env) { // while it runs -> stop()
  let t; const look = (first) => { const d = due(home, env); if (!first) for (const a of d.now) cp.spawn("claude", a, outside(home, env)).on("error", () => {}).unref(); if (d.next !== Infinity) { t = setTimeout(look, Math.min(Math.max(d.next - Date.now(), 1000), 36e5)); t.unref(); } };
  look(true); return () => clearTimeout(t);
}

module.exports = { start, close, recover, places, settings, homes, wrongLogin, watched, fresh, keepFresh, RUNS };
