"use strict";
// ============================================================================
// repo-files: what a repo sets up for the engines Nexus drives, besides .mcp.json
// (repo-servers.js). Every entry here can make an engine run something: a hook, a
// plugin, a key helper, a slash command with a shell line in it. Files that are only
// text for the model (CLAUDE.md, rules, Codex skills) are left out.
// ============================================================================
const fs = require("fs"), path = require("path"), crypto = require("crypto"), cp = require("child_process");
const { readJsonc } = require("./acp-client");

const real = (p) => { try { return fs.realpathSync(p); } catch (_) { return path.resolve(p); } };
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const MAX_BYTES = 32 * 1024 * 1024, MAX_FILES = 20000;

// The content's hash, read again only when the file changed (ctime can't be set back by hand).
const known = new Map();
function shaOf(p, s) {
  const at = [s.ino, s.size, s.mtimeMs, s.ctimeMs].join(), k = known.get(p); if (k && k.at === at) return k.h;
  const h = sha(fs.readFileSync(p)); known.set(p, { at, h }); return h;
}

// A hash of a file, or of every file in a folder (links followed). null = nothing there.
function hashOf(p, st) {
  const b = st || { bytes: 0, files: 0, seen: new Set() };
  let s; try { s = fs.statSync(p); } catch (_) { return null; }
  if (s.isDirectory()) {
    const r = real(p); if (b.seen.has(r)) return "loop"; b.seen.add(r);
    let names; try { names = fs.readdirSync(p).sort(); } catch (_) { return "unreadable"; }
    let out = ""; for (const n of names) { if (n === ".git") continue; const h = hashOf(path.join(p, n), b); if (h) out += n + "\u0000" + h + "\u0000"; }
    return out ? sha(out) : null; // an empty folder is nothing
  }
  if (!s.isFile()) return "special";
  const byStat = () => "stat:" + s.size + ":" + s.mtimeMs;
  if (++b.files > MAX_FILES || (b.bytes += s.size) > MAX_BYTES) return byStat(); // too much to read on every message
  try { return shaOf(p, s); } catch (_) { return byStat(); }
}

const WORDS = { hooks: "hooks", apiKeyHelper: "a key helper", awsAuthRefresh: "a key helper", awsCredentialExport: "a key helper", gcpAuthRefresh: "a key helper", otelHeadersHelper: "a key helper", statusLine: "a status line", enabledPlugins: "plugins", extraKnownMarketplaces: "plugins", env: "environment variables", permissions: "permissions" };
const claudeSettings = (f) => { const j = readJsonc(f); if (!j || typeof j !== "object") return "settings"; const k = Object.keys(j).filter((x) => x !== "$schema"); if (!k.length) return ""; return [...new Set(k.map((x) => WORDS[x]).filter(Boolean))].join(", ") || "settings"; };
// opencode adds its own plugin package and a lock file by itself: only what else is asked for counts.
const opencodePkg = (f) => { const j = readJsonc(f) || {}, d = Object.assign({}, j.dependencies, j.devDependencies, j.optionalDependencies); delete d["@opencode-ai/plugin"]; return Object.keys(d).length ? JSON.stringify([d, j.scripts || {}]) : ""; };

// [engine, path, label or function(file) -> label ("" = nothing to hold), what to hash when not the file itself]
const LIST = [
  ["claude", ".claude/settings.json", claudeSettings], ["claude", ".claude/settings.local.json", claudeSettings],
  ...["hooks", "skills", "commands", "agents", "plugins", "workflows"].map((n) => ["claude", ".claude/" + n, n === "hooks" ? "hook scripts" : n]),
  ["codex", ".codex/config.toml", "settings"], ["codex", ".codex/hooks.json", "hooks"], ["codex", ".codex/hooks", "hook scripts"], ["codex", ".codex/agents", "agents"], ["codex", ".codex/rules", "command rules"],
  ...["opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc", ".opencode/tui.json", ".opencode/tui.jsonc"].map((f) => ["opencode", f, "settings"]),
  ...["plugin", "tool", "command", "agent", "mode"].flatMap((n) => [["opencode", ".opencode/" + n, n + "s"], ["opencode", ".opencode/" + n + "s", n + "s"]]),
  ["opencode", ".opencode/package.json", (f) => (opencodePkg(f) ? "packages" : ""), opencodePkg],
  ["gemini", ".gemini/settings.json", "settings"], ["gemini", ".gemini/.env", "environment variables"], ...["commands", "extensions", "agents", "hooks", "policies"].map((n) => ["gemini", ".gemini/" + n, n]),
  ["aider", ".aider.conf.yml", "settings"], ["aider-env", ".env", "environment variables"],
];

// Every such file from cwd up, nearest folder first: { engine, dir, rel, file, label, hash }.
// The home folder's own are the user's.
function find(cwd, home) {
  const out = [], own = home ? real(home) : "";
  for (let d = real(cwd); ; d = path.dirname(d)) {
    if (d !== own) for (const [engine, rel, label, what] of LIST) {
      const file = path.join(d, rel); if (!fs.existsSync(file)) continue;
      const l = typeof label === "function" ? label(file) : label, hash = l && (what ? sha(what(file)) : hashOf(file));
      if (hash) out.push({ engine, dir: d, rel, file, label: l, hash });
    }
    if (d === path.dirname(d)) return out;
  }
}

// Committed packages next to the setup in these folders: a plugin or hook there loads them, and a pull can change
// them. Installed ones are left out: the user's own npm install, or opencode's, would ask for trust each time.
function modules(dirs) {
  const b = { bytes: 0, files: 0, seen: new Set() }; let out = "";
  for (const d of new Set(dirs.map(real))) {
    const at = ["", ".claude/", ".codex/", ".opencode/", ".gemini/", ".nexus/"].map((x) => x + "node_modules").filter((x) => fs.existsSync(path.join(d, x))); if (!at.length) continue;
    const r = cp.spawnSync("git", ["-c", "core.fsmonitor=false", "-C", d, "ls-files", "-z", "--"].concat(at), { encoding: "utf8", timeout: 10000, maxBuffer: 64 * 1024 * 1024, windowsHide: true });
    for (const f of String(r.stdout || "").split("\u0000")) if (f) out += path.join(d, f) + "\u0000" + hashOf(path.join(d, f), b) + "\u0000";
  }
  return out && sha(out);
}

module.exports = { find, modules };
