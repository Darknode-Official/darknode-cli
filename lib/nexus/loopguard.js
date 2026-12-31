"use strict";
const { dice } = require("./edit");
// ================= loopguard: stop the agent getting stuck in a loop =================
// A classic failure mode of coding agents (worst on weaker/local models) is burning the
// whole step budget repeating itself: re-running the same failing command, re-reading the
// same file, or oscillating A,B,A,B between two actions without making progress. The model
// usually can't see that it's looping — each step looks locally reasonable.
//
// loopguard watches the stream of (tool, args, outcome) and, when it detects a stall,
// escalates: first a NUDGE (an injected system message telling the model exactly what it
// keeps doing and to try something different), then — if the same stall continues — a BREAK
// that ends the turn cleanly instead of spinning to the step cap.
//
// It is pure, dependency-free and deterministic, so it unit-tests with synthetic signatures.
//
//   const lg = makeLoopGuard();
//   const v = lg.note(lg.signature(name, args), ok);   // ok = did the action succeed?
//   if (v && v.action === "nudge") oMsgs.push({ role:"tool", content: v.message });
//   if (v && v.action === "break") { /* end the turn with v.message */ }

// How many times the SAME action may appear before it's a repeat-stall.
const REPEAT_LIMIT = 3;
// How many times the same action may FAIL before it's a failure-stall (lower — a failing
// action repeated even twice is already wasteful).
const FAIL_LIMIT = 2;
// Sliding window of recent actions we reason over.
const WINDOW = 8;

// Nearly the same step failing the same way: only a few words differ, so the exact rules above
// never match. Warn on the 3rd, stop on the 6th.
const NEAR_NUDGE = 3, NEAR_BREAK = 6, NEAR_KEEP = 12, NEAR_CMD = 0.8, NEAR_OUT = 0.9;

// Short, stable hash for long values (file contents, big commands) so two genuinely
// different large payloads don't collide just because their first chars match.
function hashStr(s) {
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0;
  return (h >>> 0).toString(36);
}

// Build a stable signature for a tool action: the tool name plus its most identifying
// argument(s). Two calls with the same signature are "the same action" for loop purposes.
function signature(name, args) {
  const a = args && typeof args === "object" ? args : {};
  const parts = [String(name || "").toLowerCase()];
  const KEYS = ["command", "path", "pattern", "query", "q", "glob", "find", "url", "to", "from", "name", "symbol", "kind"];
  for (const k of KEYS) {
    if (a[k] == null) continue;
    const v = String(a[k]);
    parts.push(k + "=" + (v.length > 120 ? "#" + hashStr(v) : v));
  }
  // content / patch bodies: hash so identical rewrites match, near-identical ones don't.
  for (const k of ["content", "patch", "diff", "replace"]) {
    if (a[k] != null) parts.push(k + "#" + hashStr(String(a[k])));
  }
  if (parts.length === 1) {
    // sorted keys: {x,y} and {y,x} are the same call, and a model reorders them freely
    const sorted = (_k, v) => v && typeof v === "object" && !Array.isArray(v) ? Object.keys(v).sort().reduce((o, k) => (o[k] = v[k], o), Object.create(null)) : v;
    try { parts.push("@" + hashStr(JSON.stringify(a, sorted))); } catch (_) { /* unserialisable */ }
  }
  return parts.join("|");
}

const EDIT_TOOLS = /^(edit_file|multi_edit|multiedit)$/, FILE_TOOLS = /^(edit_file|multi_edit|multiedit|write_file|apply_patch|patch|replace_in_files)$/;
// Error text with the parts that change on every run (times, ids, line numbers) flattened.
const flat = (s) => String(s == null ? "" : s).slice(-600).replace(/\d+/g, "0").trim();
// What a near-repeat is judged on. `out` is the tool's error or output text.
function nearOf(name, args, out) {
  const a = args && typeof args === "object" ? args : {};
  if (EDIT_TOOLS.test(name)) return { kind: "edit", miss: /^(?:error: )?edit \d+: /.test(String(out)), key: String(a.path), out: flat(out) }; // miss: the text was not found, as opposed to refused (plan mode, a rule, policy)
  if (FILE_TOOLS.test(name)) return { kind: "write", key: "", out: "" };
  if (typeof a.command === "string" && a.command.length > 12) return { kind: "cmd", key: a.command.slice(0, 4000), out: flat(out) };
  return null;
}

function makeLoopGuard(opts) {
  opts = opts || {};
  const repeatLimit = opts.repeatLimit || REPEAT_LIMIT;
  const failLimit = opts.failLimit || FAIL_LIMIT;
  const window = opts.window || WINDOW;
  const history = [];        // [{ sig, ok }]
  let near = [];             // recent failures, for near-repeats (nearOf)
  const nudged = new Set();  // signatures (or pattern keys) we've already nudged about

  // Detect A,B,A,B oscillation: the last 4 actions are two signatures alternating, each
  // with the same outcome as before. Paging two files side by side (read a, read b, read a
  // offset 200, ...) shares signatures but returns new text each time - that is progress.
  function oscillating() {
    const n = history.length;
    if (n < 4) return null;
    const [h0, h1, h2, h3] = history.slice(n - 4), [w, x, y, z] = [h0, h1, h2, h3].map((h) => h.sig);
    if (w === y && x === z && w !== x && h0.outcome === h2.outcome && h1.outcome === h3.outcome) return [w, x].sort().join("~"); // A,B,A,B and B,A,B,A are one stall
    return null;
  }

  // `outcome` (optional) is a short signature of the tool's RESULT. When supplied, the
  // fail/repeat stalls count only occurrences that produced the SAME outcome — so a genuine
  // fix loop (edit → test → edit → test) whose error CHANGES between runs is treated as
  // progress, not a stall, while a loop that keeps producing byte-identical output still
  // trips. With no `outcome` passed every entry shares `undefined`, so the match is a no-op
  // and behaviour is exactly as before (back-compatible).
  // `nr` (optional, from nearOf) also catches failures that are not byte-identical.
  function note(sig, ok, outcome, nr) {
    const exact = noteExact(sig, ok, outcome);
    return noteNear(sig, ok, nr, exact) || exact;
  }

  // Edits: the same file refused again and again, whatever the text. Commands: almost the same
  // command with almost the same error. A file change that lands is progress and clears both.
  function noteNear(sig, ok, nr, exact) {
    if (!nr) return null;
    if (ok) { if (nr.kind !== "cmd") near = near.filter((n) => n.kind === "edit" && nr.kind === "edit" && n.key !== nr.key); return null; }
    if (nr.kind === "write" || (nr.kind === "cmd" && nr.out.length < 20)) return null; // "exit 1" with no output says too little (grep finding nothing)
    const alike = near.filter((n) => n.kind === nr.kind && (nr.kind === "edit" ? n.key === nr.key && n.miss === nr.miss && (nr.miss || dice(n.out, nr.out) >= NEAR_OUT) : dice(n.key, nr.key) >= NEAR_CMD && dice(n.out, nr.out) >= NEAR_OUT));
    near.push(Object.assign({ warned: false }, nr)); if (near.length > NEAR_KEEP) near.shift();
    const count = alike.length + 1, me = near[near.length - 1];
    if (exact) { me.warned = true; return null; } // the exact rule already spoke for this step
    const warned = alike.some((n) => n.warned);
    if (warned && count >= NEAR_BREAK) return { action: "break", kind: "near-repeat", sig,
      message: "Stopped: " + count + " nearly identical attempts failed the same way even after a warning, so Nexus ended the turn instead of paying for more." };
    if (warned || count < NEAR_NUDGE) return null;
    me.warned = true;
    return { action: "nudge", kind: "near-repeat", sig,
      message: "LOOP GUARD: " + count + (nr.kind === "edit" && !nr.miss ? " edits of " + nr.key + " were refused for the same reason. Rewording the edit will not change that: do what the error says, or finish and tell the user." : nr.kind === "edit" ? " edits of " + nr.key + " did not match the file. Stop guessing the text: read_file the lines around the target and copy the find from what it shows, or say why it can't be done." : " almost identical commands failed with the same error. Changing a few words is not helping: find the cause first, then change only that. If you are resending a long script, put it in a file and edit the file."),
      notice: "loop guard: " + count + " nearly identical steps failed the same way, so Nexus told the model to find the cause first" };
  }

  function noteExact(sig, ok, outcome) {
    history.push({ sig, ok: !!ok, outcome });
    if (history.length > window) history.shift();

    // 1) same action failing with the same outcome again and again — the most wasteful stall.
    const fails = history.filter((h) => h.sig === sig && !h.ok && h.outcome === outcome).length;
    if (!ok && fails >= failLimit) {
      const key = "fail:" + sig;
      if (!nudged.has(key)) {
        nudged.add(key);
        return { action: "nudge", kind: "repeat-failure", sig,
          message: "LOOP GUARD: this exact action has now failed " + fails + " times and keeps producing the same error. Stop repeating it. Diagnose WHY it fails (re-read the file/error, check the path or syntax) and take a DIFFERENT action — or if it can't work, say so in your final answer.",
          notice: "loop guard: the same step failed " + fails + " times with the same error, so Nexus told the model to try a different approach" };
      }
      return { action: "break", kind: "repeat-failure", sig,
        message: "Stopped: the same action failed " + fails + " times even after a warning, so Nexus ended the turn instead of looping. Last error stands — try a different approach or ask the operator." };
    }

    // 2) A,B,A,B oscillation between two actions. Checked before plain repeats: once
    // A,B,A,B was nudged, the 5th step (A again) is also A's 3rd repeat, and the repeat rule
    // would nudge it a second time (then B's 3rd a third) instead of ending the turn.
    const osc = oscillating();
    if (osc) {
      const key = "osc:" + osc;
      if (!nudged.has(key)) {
        nudged.add(key);
        return { action: "nudge", kind: "oscillation", sig: osc,
          message: "LOOP GUARD: you're bouncing between the same two actions over and over. Break the cycle — step back, reconsider the plan, and take a genuinely different step.",
          notice: "loop guard: the model kept switching between the same two steps, so Nexus told it to try something different" };
      }
      return { action: "break", kind: "oscillation", sig: osc,
        message: "Stopped: oscillating between the same two actions even after a warning, so Nexus ended the turn." };
    }

    // 3) same action with the same outcome repeated many times (succeeding or not) — spinning without progress.
    const repeats = history.filter((h) => h.sig === sig && h.outcome === outcome).length;
    if (repeats >= repeatLimit) {
      const key = "rep:" + sig;
      if (!nudged.has(key)) {
        nudged.add(key);
        return { action: "nudge", kind: "repeat", sig,
          message: "LOOP GUARD: you've run this same action " + repeats + " times in a row without making progress. It is not moving the task forward — change approach, move to the next step, or finish.",
          notice: "loop guard: the same step ran " + repeats + " times without progress, so Nexus told the model to change approach" };
      }
      return { action: "break", kind: "repeat", sig,
        message: "Stopped: the same action repeated " + repeats + " times with no progress even after a warning, so Nexus ended the turn." };
    }

    return null;
  }

  function reset() { history.length = 0; near = []; nudged.clear(); }

  return { note, reset, signature, nearOf, hashStr, _history: history };
}

module.exports = { makeLoopGuard, signature, nearOf, hashStr, REPEAT_LIMIT, FAIL_LIMIT, WINDOW };
