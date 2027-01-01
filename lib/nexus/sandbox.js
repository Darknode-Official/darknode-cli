"use strict";
// ================= engine sandbox (Linux Landlock) =================
// Wraps an engine spawn so the engine, and every process it starts, can read the
// system but NOT the user's secrets (~/.ssh, cloud/CLI tokens, browser profiles,
// shell history), and can write only the project (not in plan mode), the temp dir
// and the engine's own state dirs. Network stays open: cloud engines need it.
//
// Unprivileged: Landlock needs no root, setuid helper or user namespaces (bubblewrap
// is blocked by AppArmor's userns restriction on Ubuntu 24.04+). The policy is applied
// by lib/nexus/landlock.py, a stdlib-only python3 launcher that restricts itself and
// then execs the engine. Where Landlock or python3 is missing, sandboxFor() returns
// null with a reason and the engine runs unsandboxed, as before.
//
// Settings (/sandbox, NEXUS_SANDBOX): "auto" (default) sandboxes plan-mode turns and
// repos whose .nexus config is held back as untrusted; "always" sandboxes every engine
// turn; "off" never does. `nexus --print --sandbox` asks for it for one run (demand):
// that run doesn't start when the sandbox can't hold it.
//
// Both also take away Unix sockets (unix: false): behind them sit programs outside the
// sandbox that run commands or use keys for whoever asks (Docker, ssh-agent, gpg-agent,
// systemd, D-Bus). On a processor where that can't be done, --print --sandbox refuses to
// run, and the screen keeps the rest of the sandbox and warns (sandbox.warn).

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const { RUN, mine } = require("./local-port");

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
  RUN, // how to reach each running Nexus; policy() gives back only this one's
];
// Under $HOME: engine state the engines must write (logins, sessions, caches).
const CACHES = [".cache", ".npm", ".bun"]; // --print --sandbox gives each run its own instead (sandbox-run.js)
const HOME_WRITE = CACHES.concat([
  ".claude", ".claude.json", ".claude.json.backup", ".gemini", ".codex", ".qwen", ".config/goose", ".local/share/goose",
  ".config/opencode", ".local/share/opencode", ".local/state/opencode", ".local/state", ".aider",
  ".aider.chat.history.md", ".aider.input.history",
]);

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
function policy({ cwd, home, writable, extraWrite, unix, ownCaches }) {
  home = home || os.homedir();
  const tmp = os.tmpdir();
  const rw = ["/dev/null", "/dev/tty", "/dev/pts", "/dev/ptmx", "/dev/shm", tmp];
  if (tmp !== "/tmp") rw.push("/tmp");
  if (writable && cwd) rw.push(path.resolve(cwd));
  for (const r of HOME_WRITE) if (!ownCaches || !CACHES.includes(r)) rw.push(path.join(home, r));
  for (const x of extraWrite || []) if (x) rw.push(path.resolve(x));
  const deny = HOME_DENY.map((r) => path.join(home, r));
  return Object.assign({ ro: ["/"].concat(mine()), rw, deny }, unix === false ? { unix } : {});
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

// While the full screen is open, every engine and every command an AI runs gets these options, so
// no way of starting one can leave them out. What the user types (! and /verify) is theirs.
let _screen = null;
const screen = (f) => { if (f !== undefined) _screen = f; return _screen ? _screen() : null; };
const on = () => { const o = screen(); return !!(o && decide(o.setting, o) && probe().ok); };

// One call for the host: decide + probe + wrap. Returns { cmd, args, env, sandbox, see }
// where sandbox is null (not sandboxed; .why says why when it was wanted) or
// { reason, writable, abi, sockets: false when Unix sockets are closed, warn }. opts.started(result)
// is called before the start, and opts.blocked(name, sandbox) when see(output) finds something refused.
function prepare(cmd, args, env, opts) {
  const w = build(cmd, args, env, opts || {});
  w.see = (text) => { if (w.sandbox && !w.sandbox.sockets && opts.blocked) for (const b of blockedIn(text)) opts.blocked(b, w.sandbox); };
  if (opts && opts.started) opts.started(w);
  return w;
}
function build(cmd, args, env, opts) {
  const d = decide(opts.setting, opts);
  if (!d) return { cmd, args, env, sandbox: null };
  const pr = probe();
  if (!pr.ok) return { cmd, args, env, sandbox: null, why: pr.why };
  for (const r of OWN[cmd] || []) { try { fs.mkdirSync(path.join(opts.home || os.homedir(), r), { recursive: true }); } catch (_) {} }
  const cant = opts.unix === false && pr.noSockets; // "" when they can be closed
  if (cant && opts.required) return { cmd, args, env, sandbox: null, why: cant };
  const unix = cant ? undefined : opts.unix;
  const run = opts.run; if (run) { env = Object.assign({}, env || process.env, run.env); for (const k of run.without) delete env[k]; }
  const w = wrap(cmd, args, env, policy({ cwd: opts.cwd, home: opts.home, writable: d.writable, extraWrite: (opts.extraWrite || []).concat(run ? run.extraWrite : []), unix, ownCaches: !!run }));
  return Object.assign(w, { sandbox: Object.assign({ reason: d.reason, writable: d.writable, abi: pr.abi, sockets: unix !== false }, cant ? { warn: cant } : {}) });
}

// nexus --print --sandbox -> { opts } for prepare(), or { why } when it must not start.
function demand(cwd, home) {
  const pr = probe(); if (!pr.ok || pr.noSockets) return { why: pr.why || pr.noSockets };
  const real = (p) => { try { return fs.realpathSync(p); } catch (_) { return path.resolve(p); } };
  const d = real(cwd), h = real(home || os.homedir());
  if (h === d || h.startsWith(d === "/" ? d : d + path.sep)) return { why: "it lets the AI write everything in this folder, and your home folder is in it. Run it in a project's folder" };
  return { opts: { setting: "always", unix: false, required: true } };
}

module.exports = { screen, on, blockedIn, probe, demand, decide, policy, wrap, prepare, normMode, MODES, HOME_DENY, HOME_WRITE, LAUNCHER };
