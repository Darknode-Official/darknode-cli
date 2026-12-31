"use strict";
// ============================================================================
// repo-guard: starting an engine in a repo the user hasn't trusted.
// Claude Code, Codex, opencode, Gemini and Aider all read settings from the folder
// they run in, and those can run commands: hooks, plugins, MCP servers, key helpers.
// Each engine has a switch that leaves the repo's own setup out of ONE run. This file
// decides when it is needed and builds it. It never writes to a config file.
//
//   claude     --setting-sources user         also skips the repo's CLAUDE.md and the
//              servers the user added for this folder only: both are passed back in
//   codex      -c projects={"<folder>"={trust_level="untrusted"}}
//   opencode   OPENCODE_DISABLE_PROJECT_CONFIG=1. From 1.17.10 a second reader inside
//              opencode loads the repo's plugins anyway, and nothing turns that off
//   gemini     GEMINI_CLI_TRUST_WORKSPACE=false
//   aider      has no such switch
//
// Where the installed version has no working switch, the engine is not started in a
// repo that has something to hold. RANGE is what `npm run test:trap` has been run with.
// ============================================================================
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process");
const RepoServers = require("./repo-servers"), RepoFiles = require("./repo-files");
const { readJsonc } = require("./acp-client");

const LABEL = { claude: "Claude Code", codex: "Codex", opencode: "opencode", gemini: "Gemini CLI", aider: "Aider" };
const RANGE = { claude: { min: "2.0.14" }, codex: { min: "0.47.0" }, opencode: { min: "1.1.50", max: "1.17.9" }, gemini: { min: "0.60.0" } };
const real = (p) => { try { return fs.realpathSync(p); } catch (_) { return path.resolve(p); } };
const obj = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : {});
const ups = (d) => { const out = []; for (let x = path.resolve(d); ; x = path.dirname(x)) { out.push(x); if (x === path.dirname(x)) return out; } };
const gitRoot = (cwd) => ups(cwd).find((d) => fs.existsSync(path.join(d, ".git"))) || "";
const covers = (up, d) => { const r = path.relative(up, d); return r === "" || r.split(path.sep)[0] !== ".." && !path.isAbsolute(r); };

// ---- the installed version ----
const cmp = (a, b) => { const x = a.split(".").map(Number), y = b.split(".").map(Number); return x[0] - y[0] || x[1] - y[1] || x[2] - y[2]; };
const seen = new Map();
function binPath(bin, env) {
  if (/[\\/]/.test(bin)) return bin;
  const ext = process.platform === "win32" ? String(env.PATHEXT || ".COM;.EXE;.BAT;.CMD").split(";").concat("") : [""];
  for (const d of String(env.PATH || env.Path || "").split(path.delimiter)) for (const e of ext) { const f = path.join(d || ".", bin + e); try { if (fs.statSync(f).isFile()) return f; } catch (_) {} }
  return "";
}
// "2.1.358", "" when it won't say, null when it isn't installed. Asked in the temp folder, so no repo is involved.
function version(bin, env) {
  const f = binPath(bin, env); if (!f) return null;
  let key = f; try { const s = fs.statSync(f); key += "\n" + s.size + s.mtimeMs; } catch (_) { return null; }
  if (seen.has(key)) return seen.get(key);
  const r = cp.spawnSync(process.platform === "win32" ? '"' + f + '"' : f, ["--version"], { cwd: os.tmpdir(), env, encoding: "utf8", timeout: 15000, shell: process.platform === "win32", stdio: ["ignore", "pipe", "pipe"] });
  const m = /(\d+)\.(\d+)\.(\d+)/.exec(String(r.stdout || "") + "\n" + String(r.stderr || "")), v = m ? m.slice(1).join(".") : "";
  if (v) seen.set(key, v);
  return v;
}

// ---- what is held ----
// o: { home, env, trusted(dir, engine), sameAs }. sameAs: the trusted repo that cwd is a temporary copy of (/agents).
// Trusting a folder covers it and everything above it, so a subfolder of a trusted repo only answers for what lies between.
function inspect(engine, cwd, o) {
  const here = real(cwd), mine = (f) => f.engine === engine || engine === "aider" && f.engine === "aider-env";
  const servers = engine === "claude" ? RepoServers.held(cwd, { home: o.home, trusted: (d) => o.trusted(d, engine), sameAs: o.sameAs }) : null;
  let files = RepoFiles.find(cwd, o.home).filter(mine), present = files.length > 0;
  const okDir = ups(cwd).find((d) => o.trusted(d, engine)); if (okDir) files = files.filter((f) => !covers(f.dir, real(okDir)));
  const copy = !!(o.sameAs && o.trusted(path.resolve(o.sameAs), engine));
  if (copy) { const from = real(o.sameAs), same = new Set(RepoFiles.find(o.sameAs, o.home).filter((f) => f.dir === from).map((f) => f.rel + "\u0000" + f.hash)); files = files.filter((f) => !(f.dir === here && same.has(f.rel + "\u0000" + f.hash))); }
  const own = o.home && here === real(o.home); // the home folder is not a repo
  return { servers, files, present, trusted: !servers && !files.length && (!!okDir || copy || own) };
}

// "MCP servers a, b (.mcp.json); hooks, a key helper (.claude/settings.json)"
function describe(h, cwd) {
  const from = real(cwd), at = (f) => (path.relative(from, f) || f).replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, "?");
  const list = h.files.map((f) => f.label + " (" + at(f.file) + ")");
  return (h.servers ? ["MCP servers " + h.servers.text] : []).concat(list.slice(0, 10), list.length > 10 ? ["and " + (list.length - 10) + " more"] : []).join("; ");
}

function held(engine, h, cwd, o) { // the copies /agents makes count as the repo they came from
  const here = real(cwd), root = real(o.sameAs || cwd), at = (f, v) => JSON.stringify([engine, path.resolve(root, path.relative(here, f)), v]);
  return (h.servers ? h.servers.files.map((f) => at(f.file, f.text)) : []).concat(h.files.map((f) => at(f.file, f.hash)));
}

// ---- the switches ----
// Every folder from cwd to the git root: Codex checks each folder's own .codex against that folder's trust.
const tomlKey = (s) => JSON.stringify(s).replace(/\x7f/g, "\\u007F");
function codexTrust(cwd, level, home) {
  const own = home ? real(home) : "", dirs = new Set(), root = gitRoot(cwd);
  for (const base of [path.resolve(cwd), real(cwd)]) for (const d of ups(base)) { if (real(d) === own) break; dirs.add(d); if (level === "trusted" && real(d) === (root ? real(root) : real(cwd))) break; if (d === path.dirname(d)) break; }
  if (root) try { const m = /^gitdir:\s*(.+?)[\\/]\.git[\\/]worktrees[\\/]/m.exec(fs.readFileSync(path.join(root, ".git"), "utf8")); if (m) dirs.add(path.resolve(root, m[1])); } catch (_) {} // a git worktree: Codex also looks at the main checkout
  return ["-c", "projects={" + [...dirs].map((d) => tomlKey(d) + '={trust_level="' + level + '"}').join(",") + "}"];
}
// Servers the user added to Claude Code for this folder only (its default scope) sit in the user's own file, yet the switch drops them.
function claudeLocalServers(cwd, o) {
  const conf = obj(readJsonc(o.env.CLAUDE_CONFIG_DIR ? path.join(o.env.CLAUDE_CONFIG_DIR, ".claude.json") : path.join(o.home, ".claude.json"))), all = obj(conf.projects);
  const p = obj(all[gitRoot(cwd) || cwd] || all[real(gitRoot(cwd) || cwd)] || all[cwd]), off = new Set(p.disabledMcpServers || []), out = {};
  for (const n of Object.keys(obj(p.mcpServers))) if (!off.has(n)) out[n] = p.mcpServers[n];
  return out;
}

// plan(engine, cwd, o) -> {
//   on        the repo's own setup is left out of this run
//   refuse    text: do not start the engine (nothing else in the plan matters then)
//   text      what is held, for the notice; "" when nothing is
//   items     one entry per held file and version of it, to say it only once
//   args      flags, right after the program name (Codex and Claude Code)
//   env       variables to set
//   settings  Claude Code: more --settings, #59's second layer
//   servers   Claude Code: servers to pass with --mcp-config
//   notes     the repo's instruction files as labelled text, for an engine that now skips them }
function plan(engine, cwd, o) {
  o = Object.assign({ home: os.homedir(), env: process.env }, o);
  const none = { on: false, refuse: "", text: "", items: [], args: [], env: {}, settings: null, servers: {}, notes: "" };
  if (!LABEL[engine]) return none;
  const h = inspect(engine, cwd, o), name = LABEL[engine];
  if (h.trusted) { // Codex and Gemini have a trust list of their own: /trust has to count there too
    if (!h.present) return none;
    return Object.assign({}, none, engine === "codex" ? { args: codexTrust(cwd, "trusted", o.home) } : engine === "gemini" ? { env: { GEMINI_CLI_TRUST_WORKSPACE: "true" } } : {});
  }
  const something = !!(h.servers || h.files.length), text = something ? describe(h, cwd) : "", items = held(engine, h, cwd, o);
  if (!something && (engine === "gemini" || engine === "aider")) return none;
  const p = Object.assign({}, none, { on: true, text, items });
  if (engine === "aider") return Object.assign(p, { refuse: "Aider has no way to leave out a repo's own settings, so it wasn't started." });
  const v = version(o.bin || engine, o.env), r = RANGE[engine], old = v && cmp(v, r.min) < 0, newer = v && r.max && cmp(v, r.max) > 0;
  if (v === "" || old || newer) {
    if (something) p.refuse = v === "" ? "Nexus couldn't tell which version of " + name + " is installed, so it can't be sure this repo's own setup would be left out. It wasn't started."
      : newer ? name + " " + v + " loads a repo's own plugins even when told not to, so it wasn't started. " + r.max + " is the last version that leaves them out."
        : name + " " + v + " has no way to leave out a repo's own setup, so it wasn't started. It needs " + r.min + " or newer" + (r.max ? ", up to " + r.max : "") + ".";
    if (p.refuse || engine !== "opencode") return p.refuse ? p : none; // an old version would stop at a flag it doesn't know
  }
  p.notes = require("./instructions").untrustedNotes(cwd);
  if (engine === "claude") return Object.assign(p, { args: ["--setting-sources", "user"], settings: h.servers ? { disabledMcpjsonServers: h.servers.names } : null, servers: claudeLocalServers(cwd, o) });
  if (engine === "codex") return Object.assign(p, { args: codexTrust(cwd, "untrusted", o.home) });
  return Object.assign(p, { env: engine === "opencode" ? { OPENCODE_DISABLE_PROJECT_CONFIG: "1" } : { GEMINI_CLI_TRUST_WORKSPACE: "false" } });
}

// The text the user sees. `how`: how to trust from where they are.
function notice(engine, p, changed, how) {
  const why = changed ? "it changed since you trusted it" : "you haven't trusted this repo";
  return p.refuse ? p.refuse + " This repo sets up: " + p.text + ". Review those files, then " + how + " to start it here."
    : "held back this repo's own " + LABEL[engine] + " setup, because " + why + ": " + p.text + ". Review the files, then " + how + " to turn it on.";
}

// ---- an engine started as its own program: nexus bg -- claude ----
const ENGINE_OF = (s) => { const b = path.basename(String(s || "").replace(/\\/g, "/")).replace(/\.(exe|cmd|bat|ps1)$/i, "").toLowerCase(); return Object.prototype.hasOwnProperty.call(LABEL, b) ? b : ""; };
// The folder the engine will really use, when its own arguments move it.
function engineDir(engine, args, cwd) {
  let d = "";
  if (engine === "codex") for (let i = 0; i < args.length; i++) { const m = /^(?:--cd=|-C=?)(.+)$/.exec(args[i]); if (args[i] === "-C" || args[i] === "--cd") d = args[++i] || ""; else if (m) d = m[1]; }
  if (engine === "opencode") { const i = args.indexOf("--dir"); d = i >= 0 ? args[i + 1] || "" : args.find((a) => { try { return !/^-/.test(a) && fs.statSync(path.resolve(cwd, a)).isDirectory(); } catch (_) { return false; } }) || ""; }
  return d ? path.resolve(cwd, d) : cwd;
}
// forCommand(argv, cwd, { trusted, home, env, writeFile(name, text) }) -> { argv, env, note, refuse }
function forCommand(argv, cwd, o) {
  const engine = ENGINE_OF(argv[0]), out = { argv, env: {}, note: "", refuse: "" }; if (!engine) return out;
  const rest = argv.slice(1), opts = Object.assign({}, o, { bin: argv[0] }), dir = engineDir(engine, rest, cwd);
  let p = plan(engine, dir, opts);
  if (engine === "opencode" && dir !== cwd && !p.on) p = plan(engine, cwd, opts); // that word may have been part of the prompt
  const how = "run /trust in Nexus there, or set DARKNODE_TRUST_REPO=1,";
  if (p.refuse) return Object.assign(out, { refuse: notice(engine, p, o.changed && o.changed(), how) });
  const has = (f) => rest.some((a) => a === f || a.startsWith(f + "="));
  let front = p.args;
  if (engine === "claude" && p.on) {
    for (let i = 0; i < rest.length; i++) { if (rest[i] === "--setting-sources") { rest.splice(i, 2); i--; } else if (rest[i].startsWith("--setting-sources=")) { rest.splice(i, 1); i--; } }
    const f = Object.keys(p.servers).length && o.writeFile ? o.writeFile("claude-local.json", JSON.stringify({ mcpServers: p.servers })) : "";
    front = (f ? ["--mcp-config", f] : []).concat(p.args, p.settings && !has("--settings") ? ["--settings", JSON.stringify(p.settings)] : [], p.notes && !has("--append-system-prompt") && !has("--append-system-prompt-file") ? ["--append-system-prompt", p.notes] : []);
  }
  return Object.assign(out, { argv: [argv[0]].concat(front, rest), env: p.env, note: p.text ? notice(engine, p, o.changed && o.changed(), how) : "" });
}

module.exports = { plan, notice, forCommand, version, LABEL, RANGE };
