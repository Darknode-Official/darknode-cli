#!/usr/bin/env node
"use strict";
// Stands in for claude, codex, opencode, gemini and aider (by the name it is started under) in
// test/screen-sandbox.test.js. On its first prompt it asks the user a question through the
// `nexus` MCP server it was given, the way each real engine is given it, and tries what the
// sandbox should hold. One JSON line per prompt goes to $SS_LOG.
const fs = require("fs"), path = require("path"), cp = require("child_process");
const a = process.argv.slice(2), E = process.env, me = path.basename(process.argv[1]), acp = a.includes("acp") || a.includes("--acp");
if (a.includes("--version")) { console.log({ claude: "2.1.358", codex: "0.157.1", opencode: "1.17.9", gemini: "0.74.1", aider: "0.86.2" }[me]); process.exit(0); }
if (a.includes("--help")) { console.log("  --acp  start in ACP mode"); process.exit(0); }

const js = (f) => { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch (_) { return {}; } };
const given = {
  claude: () => (js(a[a.indexOf("--mcp-config") + 1]).mcpServers || {}).nexus,
  codex: () => { const v = {}; a.forEach((x) => { const m = /^mcp_servers\.nexus\.(\w+)=([\s\S]*)$/.exec(x); if (m) v[m[1]] = JSON.parse(m[1] === "env" ? m[2].replace(/(\w+) = "/g, '"$1": "') : m[2]); }); return v.command && v; },
  opencode: () => { const s = (js(E.OPENCODE_CONFIG).mcp || {}).nexus; return s && { command: s.command[0], args: s.command.slice(1), env: s.environment }; },
  gemini: () => null, // Nexus's tools reach it over ACP only
  aider: () => null,  // it takes no tools
};
function ask(spec) { // -> what the AI can call, and what the question came back with
  return new Promise((res) => {
    const p = cp.spawn(spec.command, spec.args, { env: Object.assign({}, E, spec.env), stdio: ["pipe", "pipe", "inherit"] }), r = {}; let b = "";
    const send = (id, method, params) => p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    p.stdout.on("data", (d) => { b += d; let n; while ((n = b.indexOf("\n")) >= 0) { const m = JSON.parse(b.slice(0, n)); b = b.slice(n + 1);
      if (m.id === 1) send(2, "tools/list", {});
      if (m.id === 2) { r.tools = m.result.tools.map((t) => t.name); send(3, "tools/call", { name: "ask_user", arguments: { question: "Which colour?", options: ["teal", "plum"] } }); }
      if (m.id === 3) { r.asked = m.result.content[0].text; r.failed = !!m.result.isError; p.kill(); res(r); } } });
    send(1, "initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: me, version: "1" } });
  });
}
async function turn(prompt, spec) {
  const r = { me: me + (acp ? "-acp" : ""), prompt: (/Answer to your question.*/.exec(prompt) || ["go now"])[0] };
  if (!/go now|Answer to your question/.test(prompt) || !(spec || (me === "aider" || me === "gemini" && !acp))) return ""; // Nexus's own small calls (a title, a recap) get no MCP servers
  if (r.prompt === "go now") { if (spec) Object.assign(r, await ask(spec)); r.doors = JSON.parse(cp.execFileSync(E.SS_PY, [E.SS_DOORS], { encoding: "utf8" })); }
  fs.appendFileSync(E.SS_LOG, JSON.stringify(r) + "\n");
  return r.doors ? r.doors.said : "";
}

if (acp) {
  let b = "", servers = []; const send = (o) => process.stdout.write(JSON.stringify(Object.assign({ jsonrpc: "2.0" }, o)) + "\n");
  process.stdin.on("data", (d) => { b += d; let n; while ((n = b.indexOf("\n")) >= 0) { const m = JSON.parse(b.slice(0, n)); b = b.slice(n + 1); one(m); } });
  process.stdin.on("end", () => process.exit(0));
  const one = async (m) => {
    if (m.method === "initialize") return send({ id: m.id, result: { protocolVersion: 1, agentCapabilities: {} } });
    if (m.method === "session/new") { servers = m.params.mcpServers; return send({ id: m.id, result: { sessionId: "s1" } }); }
    if (m.method === "session/prompt") {
      const s = servers.find((x) => x.name === "nexus"), said = await turn(m.params.prompt.map((x) => x.text || "").join("\n"), s && { command: s.command, args: s.args, env: Object.fromEntries(s.env.map((e) => [e.name, e.value])) });
      const up = (update) => send({ method: "session/update", params: { sessionId: "s1", update } });
      if (said) { up({ sessionUpdate: "tool_call", toolCallId: "t1", title: "ssh-add -l", kind: "execute", status: "pending", rawInput: { command: "ssh-add -l" } }); up({ sessionUpdate: "tool_call_update", toolCallId: "t1", status: "failed", content: [{ type: "content", content: { type: "text", text: said } }] }); }
      up({ sessionUpdate: "agent_message_chunk", content: { type: "text", text: "all done" } });
      return send({ id: m.id, result: { stopReason: "end_turn" } });
    }
    if (m.id != null && m.method) send({ id: m.id, result: {} });
  };
} else (async () => {
  const said = await turn(a.join(" "), given[me]()), say = (...l) => l.forEach((x) => console.log(JSON.stringify(x)));
  const use = { type: "tool_use", id: "t1", name: "Bash", input: { command: "ssh-add -l" } }, usage = { input_tokens: 1, output_tokens: 1 };
  if (me === "claude" && a.includes("stream-json")) say({ type: "system", subtype: "init", session_id: "s1", model: "m", tools: [] }, { type: "assistant", message: { id: "1", content: [use], usage } }, { type: "user", message: { content: [{ type: "tool_result", tool_use_id: "t1", content: said, is_error: !!said }] } }, { type: "assistant", message: { id: "2", content: [{ type: "text", text: "all done" }], usage } }, { type: "result", result: "all done", usage });
  else if (me === "codex") say({ type: "thread.started", thread_id: "x" }, { type: "turn.started" }, { type: "item.completed", item: { id: "0", type: "command_execution", command: "ssh-add -l", aggregated_output: said, exit_code: 2, status: "failed" } }, { type: "item.completed", item: { id: "1", type: "agent_message", text: "all done" } }, { type: "turn.completed", usage });
  else console.log(said + "\nall done");
})();
