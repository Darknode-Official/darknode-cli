"use strict";
// ============================================================================
// safe-git: Nexus's own git commands.
//
// git starts programs a repo names in its settings: on `git status` (core.fsmonitor), on
// `git add` (filters), on a diff, on a commit (hooks). Nexus runs git on every message, so
// in a folder that isn't trusted, and while the sandbox is on, its git starts none of them:
//   1. every such setting is overridden for the one command
//   2. on Linux, the command can't start any program but git itself (landlock.py), for
//      what is changed between 1 and the command, and for what 1 doesn't know
// What the user types (`!git ...`, `darknode git ...`) is theirs and doesn't come through here.
// ============================================================================
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process");
const Sandbox = require("./sandbox");

let rule = () => true; // is this folder held? Set by the host; until then every folder is
const when = (f) => { rule = f; };
const held = (cwd) => !!rule(cwd);

const OFF = { // for every command
  "core.fsmonitor": "false", "core.hooksPath": "/dev/null", "core.pager": "cat", "core.editor": ":", "core.askPass": "", "core.sshCommand": "false", "core.alternateRefsCommand": "",
  "submodule.recurse": "false", "status.submoduleSummary": "false", "diff.submodule": "short", "diff.ignoreSubmodules": "all", "fetch.recurseSubmodules": "false",
  "log.showSignature": "false", "commit.gpgSign": "false", "tag.gpgSign": "false", "gc.auto": "0", "gc.autoDetach": "false", "maintenance.auto": "false", "protocol.allow": "never", "credential.helper": "",
};
const HEAVY = new Set(["add", "status", "diff", "show", "log", "blame", "restore", "checkout", "commit", "worktree", "rm", "grep"]); // these look into files; the rest only reads git's own

let _ver; const version = () => { if (_ver === undefined) { const m = /(\d+)\.(\d+)/.exec(String(cp.spawnSync("git", ["--version"], { encoding: "utf8", cwd: "/" }).stdout || "")); _ver = m ? +m[1] * 1000 + +m[2] : 0; } return _ver; };
// -> [{ scope, key, value }], everything git will go by in this folder. Reading it starts nothing
function config(cwd, env) {
  const r = cp.spawnSync("git", ["config", "--show-scope", "--includes", "--list", "-z"], { cwd, env, encoding: "utf8", timeout: 10000, maxBuffer: 64 << 20 });
  if (r.status !== 0) { const e = new Error(String(r.stderr || (r.error && r.error.message) || "git can't read its settings here").trim()); e.status = r.status; e.stderr = r.stderr; throw e; }
  const l = r.stdout.split("\0"), out = []; for (let i = 0; i + 1 < l.length; i += 2) { const n = l[i + 1].split("\n")[0]; out.push({ scope: l[i], key: n, value: l[i + 1].slice(n.length + 1) }); }
  return out;
}
const home = (p) => p.replace(/^~(?=\/|$)/, os.homedir()), real = (p) => { try { return fs.realpathSync(p); } catch (_) { return path.resolve(p); } };
function dotGit(cwd) { for (let d = real(cwd); ; d = path.dirname(d)) { const g = path.join(d, ".git"); try { const s = fs.lstatSync(g); if (!s.isFile()) return { top: d, dir: g }; const m = /^gitdir: (.+?)[\r\n]*$/.exec(fs.readFileSync(g, "utf8")); return { top: d, dir: m ? real(path.resolve(d, m[1])) : g }; } catch (_) {} if (d === path.dirname(d)) return null; } }

// The only programs git may start then: itself, and the loader that starts it.
let _only; function only() {
  if (_only !== undefined) return _only; _only = null; if (process.platform !== "linux" || !Sandbox.probe().ok) return _only;
  const dirs = String(process.env.PATH || "").split(":"), bin = dirs.map((d) => path.join(d, "git")).find((f) => { try { fs.accessSync(f, fs.constants.X_OK); return fs.statSync(f).isFile(); } catch (_) { return false; } }), x = String(cp.spawnSync("git", ["--exec-path"], { encoding: "utf8", cwd: "/" }).stdout || "").trim();
  try { // the loader is named in the program itself (ELF, PT_INTERP)
    const b = fs.readFileSync(bin); if (b.readUInt32BE(0) !== 0x7f454c46 || b[4] !== 2 || b[5] !== 1) return _only; // not a program file but a script: it needs others
    let load = ""; const off = Number(b.readBigUInt64LE(32)), size = b.readUInt16LE(54); for (let i = 0; i < b.readUInt16LE(56); i++) { const p = off + i * size; if (b.readUInt32LE(p) === 3) { const at = Number(b.readBigUInt64LE(p + 8)); load = b.toString("latin1", at, at + Number(b.readBigUInt64LE(p + 32)) - 1); } }
    _only = [...new Set([bin, x && path.join(x, "git"), load].filter((f) => f && fs.existsSync(f)).map(real))]; const t = cp.spawnSync("python3", ["-I", Sandbox.LAUNCHER, "--", "git", "--version"], { cwd: "/", env: Object.assign({}, process.env, { NEXUS_LL_ONLY: JSON.stringify(_only) }), timeout: 5000 }); if (t.status !== 0) _only = null; // seen to work
  } catch (_) { _only = null; }
  return _only;
}

// -> { cmd, args, env } for this command, held
function hold(args, o) {
  const env = Object.assign({}, o.env || process.env, { GIT_ALLOW_PROTOCOL: "none", GIT_NO_LAZY_FETCH: "1", GIT_TERMINAL_PROMPT: "0", GIT_PAGER: "cat", GIT_EDITOR: ":", GIT_OPTIONAL_LOCKS: "0" }); for (const k of ["GIT_EXTERNAL_DIFF", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS"]) delete env[k];
  let i = 0, cwd = o.cwd || process.cwd(); while (args[i] === "-C" || args[i] === "-c") { if (args[i] === "-C") cwd = path.resolve(cwd, args[i + 1]); i += 2; }
  const list = config(cwd, env), set = Object.entries(OFF), sub = args[i], g = dotGit(cwd), wt = list.filter((x) => x.key === "core.worktree").pop();
  if (wt && !(g && real(path.resolve(g.dir, home(wt.value))) === g.top)) throw new Error("this repo's settings say its files are in another folder (core.worktree), so Nexus leaves it alone");
  for (const k of new Set(list.map((x) => x.key))) {
    const m = /^(filter|hook|protocol)\.(.*)\.[^.]+$/s.exec(k); if (!m) continue; const n = m[1] + "." + m[2] + ".";
    if (m[1] === "filter") set.push([n + "clean", ""], [n + "smudge", ""], [n + "process", ""], [n + "required", "false"]); else if (m[1] === "hook") set.push([n + "enabled", "false"]); else set.push([n + "allow", "never"]);
  }
  if (sub === "config" || sub === "rev-parse") set.length = 0; // they start nothing, and should answer with what is set
  const pre = [], more = new Map(set); let n = +env.GIT_CONFIG_COUNT || 0;
  for (const [k, v] of more) if (!k.includes("=")) pre.push("-c", k + "=" + v); else if (version() < 2031) throw new Error("this repo's settings have a name this git can't be told to leave out. Update git"); else { env["GIT_CONFIG_KEY_" + n] = k; env["GIT_CONFIG_VALUE_" + n] = v; env.GIT_CONFIG_COUNT = String(++n); }
  const flags = ["diff", "show", "log"].includes(sub) ? ["--no-ext-diff", "--no-textconv", "--ignore-submodules=all"] : sub === "blame" ? ["--no-textconv"] : sub === "status" ? ["--ignore-submodules=all"] : [];
  let rest = args.slice(i + 1);
  if (sub === "add") { // git looks into each submodule with the submodule's own settings
    const r = cp.spawnSync("git", ["-c", "core.fsmonitor=false", "ls-files", "-s", "-z"].concat(g ? [":/"] : []), { cwd, env, encoding: "utf8", maxBuffer: 256 << 20 }), at = String(r.stdout || "").split("\0").filter((l) => l.startsWith("160000 ")).map((l) => ":(exclude,top,literal)" + path.relative(g ? g.top : cwd, path.resolve(real(cwd), l.slice(l.indexOf("\t") + 1))));
    if (at.length) rest = rest.concat(rest.includes("--") ? [] : ["--", ":/"], at);
  }
  const all = ["--no-pager"].concat(pre, args.slice(0, i), [sub], flags, rest), box = HEAVY.has(sub) && only();
  if (!box) return { cmd: "git", args: all, env };
  env.NEXUS_LL_ONLY = JSON.stringify(box); return { cmd: "python3", args: ["-I", Sandbox.LAUNCHER, "--", "git"].concat(all), env };
}
function plan(args, o) { Sandbox.look(); return o.held || held(o.cwd || process.cwd()) ? hold(args, o) : { cmd: "git", args, env: o.env || process.env }; }

// run(args, options) as spawnSync("git", ...), exec() as execFileSync, and async -> { err, stdout, stderr }
function run(args, o = {}) { let p; try { p = plan(args, o); } catch (e) { return { status: 128, stdout: "", stderr: e.message, error: e }; } return cp.spawnSync(p.cmd, p.args, Object.assign({ maxBuffer: 64 << 20 }, o, { env: p.env })); }
function exec(args, o = {}) { const p = plan(args, o); return cp.execFileSync(p.cmd, p.args, Object.assign({ maxBuffer: 64 << 20 }, o, { env: p.env })); }
function later(args, o = {}) { let p; try { p = plan(args, o); } catch (err) { return Promise.resolve({ err, stdout: "", stderr: err.message }); } return new Promise((res) => cp.execFile(p.cmd, p.args, Object.assign({ maxBuffer: 1e7 }, o, { env: p.env }), (err, stdout, stderr) => res({ err, stdout, stderr }))); }

// For another program that uses git itself (gh): the settings that start something on a look are off.
function calm(cwd) { const env = Object.assign({}, process.env); if (!held(cwd)) return env; let n = +env.GIT_CONFIG_COUNT || 0; for (const k of ["core.fsmonitor", "core.hooksPath", "core.sshCommand", "status.submoduleSummary", "submodule.recurse"]) { env["GIT_CONFIG_KEY_" + n] = k; env["GIT_CONFIG_VALUE_" + n++] = OFF[k]; } env.GIT_CONFIG_COUNT = String(n); return env; }

// What would run on `git commit` here -> names for the user. Nexus doesn't commit without it: what these do
// (encrypt a file, store it elsewhere, look for passwords) would silently not be done.
function onCommit(cwd) {
  const l = config(cwd, process.env), last = (k) => { const x = l.filter((y) => y.key === k).pop(); return x ? x.value : ""; }, g = dotGit(cwd), out = [];
  let dir = last("core.hookspath"); dir = dir ? path.resolve(g ? g.top : cwd, home(dir)) : path.resolve(cwd, String(cp.spawnSync("git", ["rev-parse", "--git-path", "hooks"], { cwd, encoding: "utf8" }).stdout || "").trim());
  for (const h of ["pre-commit", "prepare-commit-msg", "commit-msg", "post-commit", "reference-transaction"]) try { fs.accessSync(path.join(dir, h), fs.constants.X_OK); out.push("the " + h + " hook"); } catch (_) {}
  for (const k of new Set(l.map((x) => x.key))) { const m = /^hook\.(.*)\.command$/s.exec(k); if (m) out.push("the hook " + m[1]); }
  const drivers = new Set(l.map((x) => (/^filter\.(.*)\.(?:clean|process)$/s.exec(x.key) || [])[1]).filter(Boolean));
  if (drivers.size) { const f = cp.spawnSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", ":/"], { cwd, encoding: "utf8", maxBuffer: 256 << 20, env: Object.assign({}, process.env, { GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "core.fsmonitor", GIT_CONFIG_VALUE_0: "false" }) }), a = cp.spawnSync("git", ["check-attr", "-z", "--stdin", "filter"], { cwd, input: f.stdout || "", encoding: "utf8", maxBuffer: 256 << 20 }).stdout || ""; const s = a.split("\0"), used = new Set(); for (let i = 2; i < s.length; i += 3) if (drivers.has(s[i])) used.add(s[i]); for (const u of used) out.push("the filter " + u); }
  if (/^(?:true|yes|on|1)$/i.test(last("commit.gpgsign"))) out.push("signing");
  return out;
}
const filters = (cwd) => { try { return config(cwd, process.env).some((x) => /^filter\./.test(x.key)); } catch (_) { return false; } };

module.exports = { when, held, run, exec, later, calm, onCommit, filters };
