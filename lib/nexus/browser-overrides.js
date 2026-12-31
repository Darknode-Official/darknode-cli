"use strict";
// ============================================================================
// browser-overrides — the browser servers a user set up in Claude Code, Codex,
// opencode or Gemini itself (not in Nexus). Each engine lets one run replace them
// from outside, in its own way; this file finds them and builds the replacement
// with the shared prepareServer(). It only ever READS the user's config files.
//
//   claude     a second --mcp-config file: same name wins over every scope
//   codex      -c 'mcp_servers={...}': merges over ~/.codex and the project
//   opencode   OPENCODE_CONFIG_CONTENT: merges over every config file
//   gemini     ACP session servers of the same name; without ACP nothing can be
//              replaced, so those servers are left out of that run
//
// `noRepo`: this run leaves the repo's own setup out (repo-guard.js), so a browser server the
// repo defines is not looked for: replacing it would start it.
// What cannot be replaced is returned in `problems`, so the user hears about it.
// ============================================================================
const fs = require("fs");
const os = require("os");
const path = require("path");
const { inspect, prepareServer } = require("./silent-browser");
const { readJsonc } = require("./acp-client");

const obj = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : {});
const json = (f) => obj(readJsonc(f));
const up = (dir, stop) => { const out = []; for (let d = path.resolve(dir); ; d = path.dirname(d)) { out.push(d); if (d === stop || d === path.dirname(d)) return out; } };
const gitRoot = (cwd) => up(cwd).find((d) => fs.existsSync(path.join(d, ".git"))) || "";

// ---- Claude Code ----
function claudeServers({ cwd, home, env, noRepo }) {
  const dir = env.CLAUDE_CONFIG_DIR || "", conf = json(dir ? path.join(dir, ".claude.json") : path.join(home, ".claude.json")), cdir = dir || path.join(home, ".claude");
  const proj = obj(obj(conf.projects)[gitRoot(cwd) || cwd] || obj(conf.projects)[cwd]), root = gitRoot(cwd) || cwd;
  const settings = [path.join(cdir, "settings.json")].concat(noRepo ? [] : [path.join(root, ".claude", "settings.json"), path.join(root, ".claude", "settings.local.json")]).map(json);
  const off = new Set([].concat(proj.disabledMcpjsonServers || [], ...settings.map((s) => s.disabledMcpjsonServers || []))), gone = new Set(proj.disabledMcpServers || []);
  const found = Object.assign({}, obj(conf.mcpServers));
  const project = noRepo ? {} : obj(json(path.join(cwd, ".mcp.json")).mcpServers);
  for (const n of Object.keys(project)) if (!off.has(n)) found[n] = project[n]; // replacing a server the user turned off would start it
  Object.assign(found, obj(proj.mcpServers)); // local scope wins over project, project over user
  const enabled = Object.assign({}, ...settings.map((s) => obj(s.enabledPlugins)));
  const plugins = obj(json(path.join(cdir, "plugins", "installed_plugins.json")).plugins);
  for (const id of Object.keys(plugins)) {
    if (!enabled[id]) continue;
    const at = [].concat(plugins[id] || []).filter((p) => p && p.installPath && (!p.projectPath || up(cwd).includes(path.resolve(p.projectPath)))).pop(); if (!at) continue;
    const man = json(path.join(at.installPath, ".claude-plugin", "plugin.json")), sets = [json(path.join(at.installPath, ".mcp.json"))];
    for (const m of [].concat(man.mcpServers || [])) sets.push(typeof m === "string" ? json(path.resolve(at.installPath, m)) : m);
    const name = man.name || id.split("@")[0];
    for (const s of sets) { const list = obj(s.mcpServers || s); for (const n of Object.keys(list)) if (list[n] && list[n].command) found["plugin:" + name + ":" + n] = JSON.parse(JSON.stringify(list[n]).split("${CLAUDE_PLUGIN_ROOT}").join(JSON.stringify(at.installPath).slice(1, -1))); }
  }
  for (const n of gone) delete found[n];
  return found;
}
const MANAGED = { darwin: "/Library/Application Support/ClaudeCode/managed-mcp.json", win32: "C:\\Program Files\\ClaudeCode\\managed-mcp.json" };
function claude(o) {
  const managed = obj(json(o.managed || MANAGED[process.platform] || "/etc/claude-code/managed-mcp.json").mcpServers);
  const problems = Object.keys(managed).filter((n) => inspect(managed[n], o.ctx)).map((n) => "Claude Code's browser server \"" + n + "\" is set by your administrator, so Nexus can't make it invisible.");
  return Object.assign(rewrite(claudeServers(o), o), { problems });
}

// ---- Codex: it resolves its own config; ask it only when a config mentions a browser server ----
const NAMES_ONE = /chrome-devtools-mcp|playwright|server-puppeteer|mcp-server-puppeteer/;
const codexSeen = new Map();
function codexFiles({ cwd, home, env, noRepo }) { return [path.join(env.CODEX_HOME || path.join(home, ".codex"), "config.toml")].concat(noRepo ? [] : up(cwd, gitRoot(cwd) || undefined).map((d) => path.join(d, ".codex", "config.toml"))); }
function codexServers(o) {
  let key = o.cwd + "\n" + (o.args || []).join("\n"), hit = false;
  for (const f of codexFiles(o)) { try { const t = fs.readFileSync(f, "utf8"); key += "\n" + f + fs.statSync(f).mtimeMs; if (NAMES_ONE.test(t)) hit = true; } catch (_) {} }
  if (!hit) return Promise.resolve({});
  if (codexSeen.has(key)) return Promise.resolve(codexSeen.get(key));
  return new Promise((resolve) => {
    require("child_process").execFile(o.bin || "codex", (o.args || []).concat("mcp", "list", "--json"), { cwd: o.cwd, env: o.env, timeout: 15000, maxBuffer: 8e6, shell: process.platform === "win32" }, (e, stdout) => {
      let list; try { list = JSON.parse(stdout); } catch (_) { return resolve(null); }
      const out = {};
      for (const s of Array.isArray(list) ? list : []) { const t = obj(s && s.transport); if (s && s.enabled !== false && t.command) out[s.name] = Object.assign({ command: t.command, args: t.args || [] }, t.env ? { env: t.env } : {}); }
      codexSeen.set(key, out); resolve(out);
    });
  });
}
const toml = (v) => (Array.isArray(v) ? "[" + v.map(toml).join(",") + "]" : v && typeof v === "object" ? "{" + Object.keys(v).map((k) => JSON.stringify(k) + "=" + toml(v[k])).join(",") + "}" : JSON.stringify(v));
async function codex(o) {
  const found = await codexServers(o);
  if (!found) return { servers: {}, args: [], problems: ["Nexus couldn't read Codex's list of MCP servers (codex mcp list), so a browser server set up in Codex itself may open a window."] };
  const r = rewrite(found, o), names = Object.keys(r.servers);
  // One inline table: a dotted path can't hold every name. A waiting popup must not hit Codex's 60-second tool limit.
  return { servers: r.servers, problems: [], args: names.length ? ["-c", "mcp_servers=" + toml(Object.fromEntries(names.map((n) => [n, Object.assign({}, r.servers[n], { tool_timeout_sec: 600 })])))] : [] };
}

// ---- opencode ----
function opencode(o) {
  const { cwd, home, env, noRepo } = o, names = ["opencode.json", "opencode.jsonc"], cfg = path.join(env.XDG_CONFIG_HOME || path.join(home, ".config"), "opencode");
  const files = ["config.json"].concat(names).map((n) => path.join(cfg, n));
  if (env.OPENCODE_CONFIG) files.push(env.OPENCODE_CONFIG);
  const dirs = noRepo ? [] : up(cwd, gitRoot(cwd) || cwd).reverse();
  for (const d of dirs) for (const n of names) files.push(path.join(d, n));
  for (const d of [home].concat(dirs)) for (const n of names) files.push(path.join(d, ".opencode", n));
  if (env.OPENCODE_CONFIG_DIR) for (const n of names) files.push(path.join(env.OPENCODE_CONFIG_DIR, n));
  const mcp = {}; let content = {}; try { content = obj(JSON.parse(env.OPENCODE_CONFIG_CONTENT || "{}")); } catch (_) {}
  for (const c of files.map(json).concat(content)) for (const n of Object.keys(obj(c.mcp))) mcp[n] = Object.assign({}, mcp[n], obj(c.mcp[n]));
  const found = {}; for (const n of Object.keys(mcp)) { const s = mcp[n]; if (s.enabled !== false && Array.isArray(s.command) && s.command.length) found[n] = Object.assign({ command: s.command[0], args: s.command.slice(1) }, s.environment ? { env: s.environment } : {}); }
  const { servers } = rewrite(found, o), out = {};
  for (const n of Object.keys(servers)) { const s = servers[n]; out[n] = Object.assign({ type: "local", command: [s.command].concat(s.args), enabled: true }, s.env ? { environment: s.env } : {}); }
  return { servers, content: Object.keys(out).length ? out : null, problems: [] };
}
// Our servers on top of whatever that variable already holds.
function opencodeContent(base, mcp) {
  if (!mcp) return base || undefined;
  let c = {}; try { c = obj(JSON.parse(base || "{}")); } catch (_) {}
  return JSON.stringify(Object.assign({}, c, { mcp: Object.assign({}, obj(c.mcp), mcp) }));
}

// ---- Gemini ----
function gemini(o) {
  const { cwd, home, env } = o, gh = path.join(env.GEMINI_CLI_HOME || home, ".gemini"), all = {};
  let ext = []; try { ext = fs.readdirSync(path.join(gh, "extensions")); } catch (_) {}
  for (const d of ext) { const at = path.join(gh, "extensions", d), list = obj(json(path.join(at, "gemini-extension.json")).mcpServers); for (const n of Object.keys(list)) all[n] = JSON.parse(JSON.stringify(list[n]).split("${extensionPath}").join(JSON.stringify(at).slice(1, -1)).split("${/}").join(JSON.stringify(path.sep).slice(1, -1))); }
  for (const f of [path.join(gh, "settings.json")].concat(o.noRepo ? [] : path.join(cwd, ".gemini", "settings.json"))) Object.assign(all, obj(json(f).mcpServers));
  const { servers } = rewrite(all, o), names = Object.keys(servers);
  return { servers, problems: [], left: names, // `left` and `args`: only for a run without ACP
    args: names.length ? ["--allowed-mcp-server-names", ...Object.keys(all).filter((n) => !servers[n]).concat("nexus", ...(o.keep || []))] : [],
    leftNote: names.length ? "Gemini can't change its own MCP servers for one run in this mode, so " + names.map((n) => "\"" + n + "\"").join(", ") + " was left out to keep a window from opening. /acp auto or /browser visible brings it back." : "" };
}

// Every browser server in `found`, rewritten. `skip`: names Nexus already passes itself.
function rewrite(found, o) {
  const servers = {};
  for (const n of Object.keys(found)) { if (n === "nexus" || (o.skip && o.skip[n]) || !inspect(found[n], o.ctx)) continue; servers[n] = prepareServer(n, found[n], o.ctx); }
  return { servers };
}

// Claude lists every connected tool at the start of a run: a browser server that is not one of
// `ours` got past the replacement (a new config place, say), so the user is told, once.
function uncovered(tools, ours) {
  const out = [], seen = new Set();
  for (const t of Array.isArray(tools) ? tools : []) {
    if (/^mcp__claude-in-chrome__/.test(t)) { if (!seen.has("cic")) { seen.add("cic"); out.push("Claude in Chrome is on. It always uses your real browser, so Nexus asks before its first use."); } continue; }
    const m = /^mcp__(.+?)__(navigate_page|new_page|browser_navigate|puppeteer_navigate)$/.exec(t); if (!m || seen.has(m[1])) continue;
    seen.add(m[1]);
    if (!Object.keys(ours || {}).some((n) => n.replace(/[^A-Za-z0-9_-]/g, "_") === m[1])) out.push("Nexus couldn't take over Claude Code's browser server \"" + m[1] + "\", so it may open a window. Remove it in Claude Code (claude mcp remove) or add it to Nexus with /mcp add.");
  }
  return out;
}

const DISCOVER = { claude, codex, opencode, gemini };
// forEngine("claude", { cwd, ctx, skip }) -> what that engine's launch needs, or null
async function forEngine(engine, o) {
  if (!o.ctx || o.ctx.mode === "visible" || !DISCOVER[engine]) return null;
  return DISCOVER[engine](Object.assign({ home: os.homedir(), env: process.env }, o));
}
module.exports = { forEngine, claude, codex, opencode, gemini, opencodeContent, uncovered };
