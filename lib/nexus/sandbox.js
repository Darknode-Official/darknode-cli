"use strict";
// ================= engine sandbox (Linux Landlock) =================
// Wraps an engine spawn so the engine, and every process it starts, can read the
// system but NOT the user's secrets (~/.ssh, cloud/CLI tokens, browser profiles,
// shell history), and can write only the project (not in plan mode), the temp dir
// and the engine's own state dirs. Network stays open: cloud engines need it.
//
// Unprivileged: Landlock needs no root, setuid helper or user namespaces (bubblewrap
// is blocked by AppArmor's userns restriction on Ubuntu 24.04+). The policy is applied
// by lib/nexus/landlock.py, a stdlib-only python3 launcher: it stays outside as the parent,
// and when the engine ends, or Nexus does, it ends whatever the engine left running. Stop it
// with stop(), never with SIGKILL. Git's settings are looked at afterwards (git-guard.js). Where Landlock or python3 is missing, sandboxFor() returns
// null with a reason and the engine runs unsandboxed, as before.
//
// Settings (/sandbox, NEXUS_SANDBOX): "auto" (default) sandboxes plan-mode turns and
// repos whose .nexus config is held back as untrusted; "always" sandboxes every engine
// turn; "off" never does. `nexus --print` has it in every folder that isn't trusted, whatever the
// setting says, unless it is started with --no-sandbox (demand). With --sandbox that run doesn't
// start when the sandbox can't hold it; otherwise it runs without, and says so.
//
// Both also take away Unix sockets (unix: false): behind them sit programs outside the
// sandbox that run commands or use keys for whoever asks (Docker, ssh-agent, gpg-agent,
// systemd, D-Bus). On a processor where that can't be done, --sandbox refuses to
// run, and the screen and --print alone keep the rest of the sandbox and warn (sandbox.warn).

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const { RUN, mine } = require("./local-port");
const Guard = require("./git-guard");

const LAUNCHER = path.join(__dirname, "landlock.py");
const MODES = ["auto", "always", "off"];

// Under $HOME: never readable by a sandboxed engine.
const HOME_DENY = [
  ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".netrc", ".git-credentials", ".npmrc", ".pypirc",
  ".vault-token", ".terraform.d", ".password-store", ".pki", ".mozilla", ".thunderbird", ".wrangler", ".darknode",
  ".bash_history", ".zsh_history", ".python_history", ".node_repl_history", ".psql_history", ".mysql_history", ".sqlite_history",
  ".config/gh", ".config/hub", ".config/gcloud", ".config/doctl", ".config/rclone", ".config/darknode", ".config/configstore",
  ".config/.wrangler", ".config/op", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".config/microsoft-edge",
  ".config/vivaldi", ".config/opera", ".local/share/keyrings", ".local/share/fish/fish_history", "snap/firefox", "snap/chromium",
  ".var/app/org.mozilla.firefox", ".var/app/com.google.Chrome",
  ".config/git/credentials", ".config/glab-cli", ".cargo/credentials.toml", ".cargo/credentials", ".gem/credentials",
  Guard.STATE, Guard.KEPT, // how git's settings were: an address in them can have a password
  RUN, // how to reach each running Nexus; policy() gives back only this one's
];
// Under $HOME: engine state the engines must write (logins, sessions, caches).
const CACHES = [".cache", ".npm", ".bun"]; // --print gives each run its own instead (sandbox-run.js)
const HOME_WRITE = CACHES.concat([
  ".claude", ".claude.json", ".claude.json.backup", ".gemini", ".codex", ".qwen", ".config/goose", ".local/share/goose",
  ".config/opencode", ".local/share/opencode", ".local/state/opencode", ".local/state", ".aider",
  ".aider.chat.history.md", ".aider.input.history",
]);

// The same folders when the user keeps them elsewhere. Without them the engine doesn't start inside.
const MOVED = [["CLAUDE_CONFIG_DIR"], ["CODEX_HOME"], ["XDG_CONFIG_HOME", "opencode"], ["XDG_DATA_HOME", "opencode"], ["XDG_STATE_HOME", "opencode"]];
const moved = (home, env) => MOVED.filter(([k]) => (env || process.env)[k]).map(([k, sub]) => path.resolve((env || process.env)[k], sub || "")).filter((p) => !(home + path.sep).startsWith(p === "/" ? p : p + path.sep));

// An engine's own folders, which it can't make on a first run inside: only what exists can be opened to it.
const OWN = { aider: [".aider"], opencode: [".config/opencode", ".local/share/opencode", ".local/state/opencode", ".cache"] };

let _probe; // { ok, abi, why, noSockets } — probed once per process. noSockets: "" or why Unix sockets can't be closed
function probe(force) {
  if (_probe && !force) return _probe;
  if (process.platform !== "linux") return (_probe = { ok: false, why: "the sandbox needs Linux (Landlock)" });
  if (!fs.existsSync(LAUNCHER)) return (_probe = { ok: false, why: "sandbox launcher missing" });
  const r = spawnSync("python3", ["-I", LAUNCHER, "--probe"], { encoding: "utf8", timeout: 5000 });
  if (r.error) return (_probe = { ok: false, why: "python3 not found (the sandbox launcher needs it)" });
  const [first, second] = String(r.stdout || "").split("\n"), abi = parseInt(first, 10);
  if (r.status !== 0 || !(abi > 0)) return (_probe = { ok: false, why: (String(r.stderr || "").replace(/^nexus-sandbox: /, "").trim() || "Landlock unavailable") });
  return (_probe = { ok: true, abi, noSockets: String(second || "").trim() });
}

const normMode = (v) => { const s = String(v == null ? "" : v).trim().toLowerCase(); return s === "on" ? "always" : MODES.includes(s) ? s : ""; };

// Should this turn be sandboxed? -> null, or { writable, reason }.
//   setting: "auto" | "always" | "off"; plan: plan mode (read-only); untrusted: repo config held back.
function decide(setting, { plan, untrusted } = {}) {
  const s = normMode(setting) || "auto";
  if (s === "off") return null;
  if (s === "always") return { writable: !plan, reason: plan ? "plan mode" : "sandbox always" };
  if (plan) return { writable: false, reason: "plan mode" };
  if (untrusted) return { writable: true, reason: "untrusted repo" };
  return null;
}

// The Landlock policy for one engine run.
function policy({ cwd, home, writable, extraWrite, unix, ownCaches, state, env }) {
  home = home || os.homedir();
  const tmp = os.tmpdir();
  const rw = ["/dev/null", "/dev/tty", "/dev/pts", "/dev/ptmx", "/dev/shm", tmp];
  if (tmp !== "/tmp") rw.push("/tmp");
  if (writable && cwd) rw.push(path.resolve(cwd));
  for (const r of HOME_WRITE) if (!ownCaches || !CACHES.includes(r)) rw.push(path.join(home, r));
  rw.push(...moved(home, env));
  for (const x of extraWrite || []) if (x) rw.push(path.resolve(x));
  const deny = HOME_DENY.map((r) => path.join(home, r));
  return Object.assign({ ro: ["/"].concat(mine()), rw, deny }, unix === false ? { unix } : {}, state ? Object.assign({ state }, process.pkg ? {} : { after: [process.execPath, require.resolve("./git-guard"), home] }) : {});
}

// Every other place than the project that the AI can write, for git-guard.js
const places = (home) => ["/tmp", "/dev/shm", os.tmpdir()].concat(HOME_WRITE.map((r) => path.join(home || os.homedir(), r)), moved(home || os.homedir()));

// Before Linux 6.12 the kernel doesn't keep signals inside.
const LOOSE = "this Linux can't stop it from ending Nexus or the sandbox's own parent (that needs 6.12 or later), so git's settings are not fully protected. Nexus looks at them again when it starts";

// stop(child, signal): the engine or command and all it started. Its parent outside the sandbox gets
// SIGUSR1 for SIGKILL: killed itself, it could not end the rest.
const isLauncher = (pid) => { try { return fs.readFileSync("/proc/" + pid + "/cmdline", "utf8").split("\0")[2] === LAUNCHER; } catch (_) { return false; } };
function stop(child, sig) {
  const pid = child && child.pid; if (pid == null) { try { child.kill(sig); } catch (_) {} return; }
  try { if (process.platform === "linux" && isLauncher(pid)) process.kill(pid, sig === "SIGKILL" ? "SIGUSR1" : sig); else if (process.platform !== "win32") process.kill(-pid, sig); else child.kill(sig); } catch (_) { try { child.kill(sig); } catch (_) {} }
}

// Rewrite a spawn so it runs under the sandbox. Returns { cmd, args, env }.
function wrap(cmd, args, env, pol) {
  const e = Object.assign({}, env || process.env, { NEXUS_LL_POLICY: JSON.stringify(pol) });
  return { cmd: "python3", args: ["-I", LAUNCHER, "--", cmd].concat(args || []), env: e };
}

// What a program says when its socket was refused -> what was blocked. Fixed names: the text is the AI's.
const REFUSED = [
  ["Docker", /permission denied[^\n]*\bdocker\b|docker[^\n]*permission denied|docker\.sock[^\n]*EACCES|EACCES[^\n]*docker\.sock/i],
  ["ssh-agent", /Error connecting to agent: Permission denied/],
  ["gpg-agent", /can't connect to the gpg-agent|\.gnupg[^\n]*Permission denied/],
  ["systemd and D-Bus", /Failed to connect to [\w ]*bus[^\n]*Permission denied|message bus[^\n]*Permission denied|Unable to create socket: Permission denied/],
  ["the AI's browser", /browser can't start inside Nexus's engine sandbox/],
  ["a program behind a local socket", /(?:connect|listen) EACCES(?:: permission denied)? \/|error connecting to \/[^\n]*\(Permission denied\)|create (?:UNIX )?socket[^\n]*(?:Permission denied|\(13\))/i],
];
const blockedIn = (text) => { text = String(text || ""); return /permission denied|EACCES|gpg-agent|browser can't|\(13\)/i.test(text) ? REFUSED.filter((x) => x[1].test(text)).map((x) => x[0]) : []; };

// The same for files and logins. nexus --print names these too: it gets the sandbox without being asked.
const NO_FILES = [
  ["your SSH keys", /Permission denied \((?:[\w-]+,)*publickey|\.ssh\/[^\n]*Permission denied|Host key verification failed|Failed to add the host to the list of known hosts/],
  ["your saved git login", /could not read (?:Username|Password) for|\.git-credentials[^\n]*Permission denied/],
  ["your GitHub login (gh)", /\bgh auth login\b|\.config\/gh[^\n]*permission denied/i],
];
const esc = (p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
function filesIn(text, cwd, home) {
  text = String(text || ""); const out = new Set(NO_FILES.filter((x) => x[1].test(text)).map((x) => x[0])); let real = cwd; try { real = fs.realpathSync(cwd); } catch (_) {}
  const at = new RegExp(esc(home) + "/[^\\s'\"`:;,)]*", "g"), under = (p, d) => p === d || p.startsWith(d + "/");
  for (const l of text.split("\n")) if (/permission denied|EACCES/i.test(l)) for (const p of l.match(at) || []) {
    const shut = HOME_DENY.find((d) => under(p, path.join(home, d)));
    if (shut ? !/^\.(ssh|docker|gnupg|git-credentials|config\/gh)$/.test(shut) : !under(p, cwd) && !under(p, real)) out.add(shut ? "files with your keys and logins" : "files in your home folder, outside this one");
  }
  return [...out];
}
// What the commands of a Claude Code session said. With --print it prints its answer alone, so this is read
// from the session it saves. -> "" when there is none
function claudeSaid(id, home, env) {
  const root = path.join((env || process.env).CLAUDE_CONFIG_DIR || path.join(home || os.homedir(), ".claude"), "projects"), ran = new Set(), out = [];
  try {
    const f = fs.readdirSync(root).map((d) => path.join(root, d, id + ".jsonl")).find((p) => { try { const s = fs.lstatSync(p); return s.isFile() && s.size < 3e7; } catch (_) { return false; } }); if (!f) return ""; // the AI can write there: no pipe that never ends
    for (const l of fs.readFileSync(f, "utf8").split("\n")) {
      let m; try { m = JSON.parse(l).message.content; } catch (_) { continue; } if (!Array.isArray(m)) continue;
      for (const c of m) if (c.type === "tool_use" && /^(Bash|Monitor)$/.test(c.name)) ran.add(c.id);
        else if (c.type === "tool_result" && (c.is_error || ran.has(c.tool_use_id))) out.push(typeof c.content === "string" ? c.content : (Array.isArray(c.content) ? c.content : []).map((x) => x.text || "").join("\n"));
    }
  } catch (_) {}
  return out.join("\n");
}

// While the full screen is open, every engine and every command an AI runs gets these options, so
// no way of starting one can leave them out. What the user types (! and /verify) is theirs.
let _screen = null;
const screen = (f) => { if (f !== undefined) _screen = f; return _screen ? _screen() : null; };
const on = () => { const o = screen(); return !!(o && decide(o.setting, o) && probe().ok); };

// What is remembered of git's folders while something runs in the sandbox: one guard for each folder that is
// open to it. It is looked at when a program ends, which is the end of a turn, and before Nexus's own git.
const guards = new Map(); // folder -> { g, kids, tell }
function open(cwd, opts, writable) { // -> the guards this program needs, or { why }
  const home = opts.home || os.homedir(), list = [];
  for (const d of writable ? [...new Set([cwd, opts.project].filter(Boolean).map((p) => { try { return fs.realpathSync(p); } catch (_) { return path.resolve(p); } }))] : [""]) {
    let e = guards.get(d); if (!e) { const g = Guard.take({ roots: d ? [d] : [], others: places(home), home, save: true }); if (g.why) { for (const x of list) end(x); return { why: g.why }; } guards.set(d, e = { d, g, home, kids: new Set() }); }
    e.tell = opts.changed || e.tell; list.push(e);
  }
  return { list };
}
function tell(e) { let back; try { back = e.g.check(); } catch (x) { back = [".git could not be checked (" + (x.code || x.message) + ")"]; } if (back.length && e.tell) e.tell(back, back.kept); return back; }
function end(e) { if (e.kids.size || guards.get(e.d) !== e) return; guards.delete(e.d); e.g.drop(); }
// Nexus ends: nothing an AI started stays, and git's folders are looked at once more.
function close() { for (const e of [...guards.values()]) { const gone = Guard.settle(e.g.dir); const back = tell(e); if (back.length) Guard.note(e.home, [{ cwd: e.d, back, kept: back.kept || "" }]); e.kids.clear(); if (gone) end(e); } }
process.on("exit", close);
const look = () => { for (const e of [...guards.values()]) tell(e); };

// One call for the host: decide + probe + wrap. Returns { cmd, args, env, sandbox, see, watch }; the
// host calls watch(child) right after the spawn.
// where sandbox is null (not sandboxed; .why says why when it was wanted) or
// { reason, writable, abi, sockets: false when Unix sockets are closed, warn }. opts.started(result)
// is called before the start, and opts.blocked(name, sandbox) when see(output) finds something refused.
function prepare(cmd, args, env, opts) {
  const w = build(cmd, args, env, opts || {});
  w.see = (text) => { if (!w.sandbox || !opts.blocked) return; text = String(text || "").replace(/\\n/g, "\n"); for (const b of (w.sandbox.sockets ? [] : blockedIn(text)).concat(opts.run ? filesIn(text, opts.cwd, opts.home || os.homedir()) : [])) opts.blocked(b, w.sandbox); }; // \n: in JSON
  const list = w.guards || []; delete w.guards; const key = {}; for (const e of list) e.kids.add(key); // from here on, so that none is dropped before the spawn
  let over = false; const done = () => { if (over) return; over = true; for (const e of list) { tell(e); e.kids.delete(key); end(e); } };
  w.watch = (p) => { if (opts && opts.run) opts.run.child = p; if (!list.length) return p; if (p.pid == null) done(); p.on("exit", done); p.on("error", done); return p; };
  if (opts && opts.started) opts.started(w);
  return w;
}
function build(cmd, args, env, opts) {
  const d = decide(opts.setting, opts);
  if (!d) return { cmd, args, env, sandbox: null };
  const pr = probe();
  if (!pr.ok) return { cmd, args, env, sandbox: null, why: pr.why };
  for (const p of (OWN[cmd] || []).map((r) => path.join(opts.home || os.homedir(), r)).concat(OWN[cmd] ? moved(opts.home || os.homedir(), env).filter((p) => path.basename(p) === cmd) : [])) { try { fs.mkdirSync(p, { recursive: true }); } catch (_) {} }
  const cant = opts.unix === false && pr.noSockets; // "" when they can be closed
  if (cant && opts.required) return { cmd, args, env, sandbox: null, why: cant };
  const unix = cant ? undefined : opts.unix;
  const run = opts.run; if (run && run.why && opts.required) return { cmd, args, env, sandbox: null, why: run.why };
  const gd = run ? { list: [] } : open(opts.cwd, opts, d.writable), dir = run ? run.state : gd.list && gd.list[0].g.dir; if (run) { env = Object.assign({}, env || process.env, run.env); for (const k of run.without) delete env[k]; }
  const w = wrap(cmd, args, env, policy({ cwd: opts.cwd, home: opts.home, writable: d.writable, extraWrite: (opts.extraWrite || []).concat(run ? run.extraWrite : []), unix, ownCaches: !!run, state: dir, env }));
  return Object.assign(w, { guards: gd.list || [], sandbox: Object.assign({ reason: d.reason, writable: d.writable, abi: pr.abi, sockets: unix !== false }, cant ? { warn: cant } : {}, pr.abi < 6 ? { loose: LOOSE } : {}, gd.why ? { unguarded: gd.why } : {}) });
}

// For one nexus --print run -> { opts } for prepare(), or { why } when the sandbox can't hold it. soft: nobody
// asked for it with --sandbox, so it may be one that leaves Unix sockets open.
function demand(cwd, home, soft) {
  const pr = probe(); if (!pr.ok || (pr.noSockets && !soft)) return { why: pr.why || pr.noSockets };
  const real = (p) => { try { return fs.realpathSync(p); } catch (_) { return path.resolve(p); } };
  const d = real(cwd), h = real(home || os.homedir());
  if (h === d || h.startsWith(d === "/" ? d : d + path.sep)) return { why: "it lets the AI write everything in this folder, and your home folder is in it. Run it in a project's folder" };
  return { opts: { setting: "always", unix: false, required: !soft } };
}

module.exports = { places, stop, look, close, LOOSE, screen, on, blockedIn, filesIn, claudeSaid, probe, demand, decide, policy, wrap, prepare, normMode, MODES, HOME_DENY, HOME_WRITE, LAUNCHER };
