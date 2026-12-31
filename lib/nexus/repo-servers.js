"use strict";
// ============================================================================
// repo-servers: the MCP servers a repo asks Claude Code to start.
// Claude Code reads .mcp.json in the folder it runs in and in every folder above
// it, and in -p mode it starts what it finds without asking. A server is a
// command, so a cloned repo could run anything. Until the user trusts the repo
// (/trust), Nexus names those servers in disabledMcpjsonServers for that run.
// It is the second layer behind repo-guard.js, and only covers .mcp.json: a server the user added to Claude Code
// keeps working, even one the repo tried to replace by using the same name.
// ============================================================================
const fs = require("fs");
const path = require("path");

const real = (p) => { try { return fs.realpathSync(p); } catch (_) { return path.resolve(p); } };

// Every .mcp.json with servers, nearest first. The one in the home folder is the user's own.
function find(cwd, home) {
  const out = [], own = home ? real(home) : "";
  for (let d = real(cwd); ; d = path.dirname(d)) {
    if (d !== own) {
      try {
        const file = path.join(d, ".mcp.json"), text = fs.readFileSync(file, "utf8"), s = JSON.parse(text.replace(/^\uFEFF/, "")).mcpServers;
        if (s && typeof s === "object" && Object.keys(s).length) out.push({ dir: d, file, text, names: Object.keys(s) });
      } catch (_) {} // no file, or one Claude Code cannot read either
    }
    if (d === path.dirname(d)) return out;
  }
}

// Names and paths come from the repo: nothing in them may reach the terminal as a control code.
const show = (s) => { const t = String(s).replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, "?"); return t.length > 60 ? t.slice(0, 57) + "..." : t; };
function list(files, cwd) {
  const from = real(cwd);
  return files.map((f) => f.names.slice(0, 8).map(show).join(", ") + (f.names.length > 8 ? " and " + (f.names.length - 8) + " more" : "") + " (" + (path.relative(from, f.file) || f.file).replace(/[\x00-\x1f\x7f-\x9f]/g, "?") + ")").join("; ");
}

// held(cwd, { home, trusted(dir), sameAs }) -> { names, files, text } or null.
// sameAs: the trusted repo that cwd is a temporary copy of (/agents gives each agent its own).
function held(cwd, o) {
  let files = find(cwd, o.home); if (!files.length) return null;
  // Trusting a folder covers what Claude Code reads from there and above, so a subfolder of a trusted repo is fine.
  const within = (d, up) => d === up || path.relative(up, d).split(path.sep)[0] !== ".." && !path.isAbsolute(path.relative(up, d));
  let okDir = null; for (let d = path.resolve(cwd); !okDir; d = path.dirname(d)) { if (o.trusted(d)) okDir = real(d); if (d === path.dirname(d)) break; }
  if (okDir) files = files.filter((f) => !within(okDir, f.dir));
  const copyOf = o.sameAs && o.trusted(path.resolve(o.sameAs)) ? find(o.sameAs, o.home).map((f) => f.text) : [];
  files = files.filter((f) => !(f.dir === real(cwd) && copyOf.includes(f.text)));
  return files.length ? { files, names: [...new Set([].concat(...files.map((f) => f.names)))], text: list(files, cwd) } : null;
}

module.exports = { find, held, list };
