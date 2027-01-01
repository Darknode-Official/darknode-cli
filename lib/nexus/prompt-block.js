"use strict";
// ============================================================================
// prompt-block: did a hook stop the prompt before the model saw it?
// Claude Code, Codex and Gemini all exit 0 then, so a script would take it for
// finished work. What each prints was measured on 2.1.358, 0.157.1 and 0.74.1;
// opencode exits with an error by itself and Aider has no such hooks.
// ============================================================================
const clean = (s) => String(s || "").replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, "").trim();

// -> null, or the hook's reason ("" when the engine doesn't give one)
function reason(engine, out) {
  const s = String(out || "").trim();
  if (engine === "claude") { // the whole answer is the hook's message, then the prompt again
    const m = /^(?:\w+ )?operation (?:blocked|stopped) by hook:?([\s\S]*)$/i.exec(s);
    return m ? clean(m[1].replace(/\n\s*Original prompt:[\s\S]*$/, "")) : null;
  }
  if (engine === "gemini") {
    let j; try { j = JSON.parse(s); } catch (_) { return null; }
    if (!j || j.response || !Array.isArray(j.warnings)) return null;
    for (const w of j.warnings) { const m = /^Agent execution (?:blocked|stopped):?([\s\S]*)$/.exec(String(w)); if (m) return clean(m[1]); }
    return null;
  }
  if (engine === "codex") { // it says nothing: a finished turn that sent no tokens and did nothing
    let ended = null;
    for (const l of s.split(/\r?\n/)) {
      let e; try { e = JSON.parse(l); } catch (_) { continue; }
      if (!e || typeof e !== "object") continue;
      if (e.item && e.item.type !== "error") return null;
      if (e.type === "turn.completed" && e.usage) ended = e.usage;
    }
    return ended && ended.input_tokens === 0 && ended.output_tokens === 0 ? "" : null;
  }
  return null;
}

// -> null, or what to tell the user
function blocked(engine, label, out) {
  const why = reason(engine, out); if (why === null) return null;
  return "the prompt was blocked before " + label + " sent it, so nothing was done. " + (why ? "The hook said: " + why.slice(0, 1500) : "Check your " + label + " hooks: it gives no reason.");
}

module.exports = { reason, blocked };
