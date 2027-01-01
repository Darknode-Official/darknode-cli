"use strict";
// ============================================================================
// ask-bridge — the Nexus-side half of letting an EXTERNAL engine (claude, codex,
// …) raise the real terminal popup. External engines run headless in their own
// process with their OWN toolset, so they can't call Nexus's in-process
// `ask_user`. The bridge closes that gap: Nexus listens on a port of this computer
// (local-port.js); the out-of-process MCP shim (ask-mcp.js, spawned by the engine)
// connects to it when the model calls the `ask_user` MCP tool, forwards the question,
// and this server shows the real popup via `onAsk` and sends the user's answer back.
//
// A question is the only thing this port takes, from any sender: nothing here can
// approve, run or open anything. The answer goes to the AI as text and nowhere else.
// Pure wiring — the popup itself lives in the host (darknode.js).
// ============================================================================
const path = require("path");
const { privateDir, dropDir, listen, clean } = require("./local-port");

const MAX = 64 * 1024; // bytes for one question
// The question in a message, with nothing else from it; null when there is none.
function question(m) {
  const q = clean(m.question, 2000); if (!q) return null;
  const options = (Array.isArray(m.options) ? m.options : []).slice(0, 9).map((o) => {
    const label = clean(o && typeof o === "object" ? o.label : o, 300), hint = clean(o && o.hint, 300);
    return hint ? { label, hint } : label;
  });
  return { question: q, options, multi: m.multi === true, input: m.input === true, placeholder: clean(m.placeholder, 100) };
}

// createAskServer(onAsk, home?) -> { sockPath, close }
// sockPath: the file that says how to connect.
// onAsk(spec, link) is called with { question, options, multi, input, placeholder };
// link.onGone(fn) runs fn if the asking engine disconnects before it gets the answer
// and must resolve to a normalized answer object:
//   { answer: "..." }            free-text
//   { selected: ["a","b"], indices:[...] }  multi-select
//   { selected: "a", index: 0 }  single-select
//   { cancelled:true } / { skipped:true }   the user dismissed it
function createAskServer(onAsk, home) {
  const dir = privateDir("nexus-ask", home), sockPath = path.join(dir, "port");
  const port = listen(sockPath, (sock) => {
    // The engine side can die mid-question (killed, crashed, user quit it). Tell the
    // host so it can withdraw the popup instead of taking an answer nobody receives.
    let closed = false; const gone = [];
    const link = { onGone: (f) => { if (closed) f(); else gone.push(f); } };
    sock.on("close", () => { closed = true; for (const f of gone.splice(0)) { try { f(); } catch (_) {} } });
    const reply = (m) => { try { sock.write(JSON.stringify(m) + "\n"); } catch (_) {} };
    return (m) => {
      const id = typeof m.id === "number" ? m.id : undefined, req = question(m);
      if (!req) return reply({ id, error: "not a question" });
      Promise.resolve().then(() => onAsk(req, link)).then((ans) => reply({ id, answer: ans || { skipped: true } }), (e) => reply({ id, error: String((e && e.message) || e) }));
    };
  }, () => MAX);
  return { sockPath, close() { port.close(); dropDir(dir); } };
}

module.exports = { createAskServer, MAX };
