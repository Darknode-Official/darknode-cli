"use strict";
// ============================================================================
// engine-mcp — builds the MCP-server set an EXTERNAL engine (claude, codex, …)
// is launched with, so its model reaches the same tools the local engine has.
// Always includes the `nexus` ask bridge (the real popup, via ask-mcp.js talking
// back to the TUI over a local port); optionally re-declares the servers the user
// deliberately configured for Nexus (.nexus/mcp.json) so those reach the engine
// too. Bundled defaults are intentionally NOT forwarded — the engine likely has
// its own copies, and duplicate server names only cause confusion.
// ============================================================================
const fs = require("fs");
const path = require("path");
const { prepareServer } = require("./silent-browser");

// buildEngineMcpServers({ sockPath, askMcpPath, nodePath?, userServers?, browser? })
//   -> { name: { command, args, env? }, ... }  (MCP config shape)
function buildEngineMcpServers(opts) {
  opts = opts || {};
  const out = {};
  const userServers = opts.userServers;
  if (userServers && typeof userServers === "object" && !opts.readonly) { // plan mode: only the ask bridge, no user servers that could write
    for (const k of Object.keys(userServers)) {
      const s = userServers[k];
      if (s && (s.command || s.url) && k !== "nexus") out[k] = prepareServer(k, JSON.parse(JSON.stringify(s)), opts.browser || { mode: "visible" }); // 'nexus' is reserved for the ask bridge
    }
  }
  if (opts.sockPath && opts.askMcpPath) {
    out.nexus = { command: opts.nodePath || process.execPath || "node", args: [opts.askMcpPath], env: Object.assign({ NEXUS_ASK_SOCK: opts.sockPath }, opts.readonly ? { NEXUS_MCP_READONLY: "1" } : {}, opts.sandboxed ? { NEXUS_MCP_SANDBOXED: "1" } : {}) };
  }
  return out;
}

// Write a Claude-style { mcpServers: {...} } config file into `dir` and return
// its path (or null on failure). `dir` is normally the repo's .nexus/ (gitignored).
function writeMcpConfigFile(dir, servers) {
  try {
    fs.mkdirSync(dir, { recursive: true });
    const p = path.join(dir, ".mcp-engine.json");
    fs.writeFileSync(p, JSON.stringify({ mcpServers: servers || {} }, null, 2));
    return p;
  } catch (_) { return null; }
}

// opencode uses a different schema ({ mcp: { name: { type, command:[bin,...args],
// environment, enabled } } }) and is pointed at a config file via $OPENCODE_CONFIG
// (verified read). We merge our server INTO a copy of the user's project config so
// their own providers / models / MCP servers are preserved, never replaced.
function toOpencodeConfig(servers, baseConfig) {
  const out = (baseConfig && typeof baseConfig === "object") ? JSON.parse(JSON.stringify(baseConfig)) : {};
  if (!out["$schema"]) out["$schema"] = "https://opencode.ai/config.json";
  if (!out.mcp || typeof out.mcp !== "object") out.mcp = {};
  for (const k of Object.keys(servers || {})) {
    const s = servers[k];
    if (s && !s.command && s.url) { out.mcp[k] = Object.assign({ type: "remote", url: s.url, enabled: true }, s.headers ? { headers: Object.assign({}, s.headers) } : {}); continue; } // http/sse server
    if (!s || !s.command) continue;
    const entry = { type: "local", command: [s.command].concat(s.args || []), enabled: true };
    if (s.env && Object.keys(s.env).length) entry.environment = Object.assign({}, s.env);
    out.mcp[k] = entry;
  }
  return out;
}

// gemini settings name remote servers by transport: httpUrl (streamable HTTP) or url (SSE).
function toGeminiServers(servers) {
  const out = {};
  for (const k of Object.keys(servers || {})) {
    const s = servers[k];
    if (s && !s.command && s.url) { const { type, url, ...rest } = s; out[k] = Object.assign(rest, String(type).toLowerCase() === "sse" ? { url } : { httpUrl: url }); }
    else out[k] = s;
  }
  return out;
}

// Write any config object into `dir/filename` and return the path (or null).
function writeEngineConfigFile(dir, filename, obj) {
  try {
    fs.mkdirSync(dir, { recursive: true });
    const p = path.join(dir, filename);
    fs.writeFileSync(p, JSON.stringify(obj || {}, null, 2));
    return p;
  } catch (_) { return null; }
}

// Codex has no per-invocation --mcp-config flag; it takes `-c key=value` config
// overrides instead. Translate one server spec into the `-c` args that register
// it under [mcp_servers.<name>] for this single `codex exec` run only (no global
// config mutation). Values use TOML literals (strings quoted, arrays bracketed).
function codexMcpArgs(name, spec) {
  if (!spec || !spec.command) return [];
  const toml = (v) => JSON.stringify(v); // JSON string/array literals are valid TOML here
  // codex splits the -c key path on "." with no quoting: a name like "my.server" or "a b" broke the override; it is only a label
  const base = "mcp_servers." + String(name).replace(/[^A-Za-z0-9_-]/g, "_") + ".";
  const args = ["-c", base + "command=" + toml(spec.command)];
  if (spec.args && spec.args.length) args.push("-c", base + "args=" + toml(spec.args));
  if (/browser-mcp\.js$/.test((spec.args || [])[0] || "")) args.push("-c", base + "tool_timeout_sec=600"); // its first call can wait for the user's answer; codex gives up after 60 s
  if (spec.env && Object.keys(spec.env).length) {
    const inline = "{ " + Object.keys(spec.env).map((k) => (/^[A-Za-z0-9_-]+$/.test(k) ? k : toml(k)) + " = " + toml(String(spec.env[k]))).join(", ") + " }";
    args.push("-c", base + "env=" + inline);
  }
  return args;
}

module.exports = { toGeminiServers, buildEngineMcpServers, writeMcpConfigFile, codexMcpArgs, toOpencodeConfig, writeEngineConfigFile };
