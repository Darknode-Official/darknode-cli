"use strict";
// ================= edit-retry: a failed edit is corrected, not sent again =================
// Output tokens cost the most, and a failed edit used to cost them twice: the find text was
// off by a few characters, so the model wrote the whole replacement again. A multi_edit was
// worse: it is all-or-nothing, so one bad find in ten meant sending all ten again.
//
// Nexus now keeps the edit that failed and says so in the error. The model sends only the
// part that was wrong, with retry:true, and Nexus fills in the rest. The filled-in call then
// goes through the same checks, approval and edit engine as any other, so nothing is guessed:
// the corrected find must still match exactly one place, and it must cover the same text as
// the failed one, because the kept replacement was written for that text (see refit).
//
//   const er = makeEditRetry();
//   const { name, a } = er.fill(normalizeToolCall(o), cwd);  // a.__retryErr is set when it can't be used
//   result.error += er.failed(name, a, cwd, result.error);   // "" when resending is just as cheap
//   er.done(a, cwd);                                         // the edit landed
//
// Pure apart from resolving the path, and scoped to one agent loop.

const fs = require("fs"), path = require("path");

const MIN_KEEP = 240;      // below this, explaining the retry costs about as much as it saves
const REWRITE_MIN = 2000;  // a small file is cheap to send whole
const REWRITE_SAME = 0.8;  // share of a rewritten file that was already there

const isEdit = (n) => n === "edit_file" || n === "multi_edit" || n === "multiedit";
const yes = (v) => v === true || v === 1 || /^(true|1|yes)$/i.test(String(v == null ? "" : v).trim());
const pick = (o, keys) => { for (const k of keys) if (o[k] != null) return o[k]; return undefined; };
const one = (e) => { e = e && typeof e === "object" ? e : {}; return { find: pick(e, ["find", "old", "search"]), replace: pick(e, ["replace", "new"]), replaceAll: pick(e, ["replace_all", "replaceAll"]) }; };
const listOf = (a) => Array.isArray(a.edits) ? a.edits : Array.isArray(a.changes) ? a.changes : null;
const len = (v) => v == null ? 0 : String(v).length;

const lines = (s) => String(s).split("\n").filter((l) => l.trim()).length;

// The replacement for a corrected find when only the find was sent, or null when it may not
// fit. Lines added around the failed find (to make it unique) are put back around the
// replacement; without that they would be deleted. Otherwise both must be equally long: a
// shorter find would leave old lines behind, a longer one would delete more than was meant.
function refit(oldFind, newFind, replace) {
  oldFind = String(oldFind == null ? "" : oldFind); newFind = String(newFind);
  const at = oldFind ? newFind.indexOf(oldFind) : -1;
  if (at >= 0) return newFind.indexOf(oldFind, at + 1) >= 0 ? null : newFind.slice(0, at) + String(replace) + newFind.slice(at + oldFind.length);
  return lines(oldFind) === lines(newFind) ? replace : null;
}

function keyOf(p, cwd) {
  const abs = path.resolve(cwd || ".", String(p));
  try { return fs.realpathSync.native(abs); } catch (_) { return abs; }
}

function makeEditRetry() {
  const kept = new Map();     // file -> { name, edits, bad } of its last failed edit
  const rewrites = new Set(); // files already told about a whole-file rewrite
  const self = { saved: 0, fill, failed, done, rewrote }; // saved = characters the model did not have to send again

  // Replace a retry with the full call it stands for. Any other call comes back untouched.
  function fill(call, cwd) {
    const name = call.name, a = call.a || {};
    if (!isEdit(name) || a.path == null) return call;
    const bad = (msg) => ({ name, a: Object.assign({}, a, { __retryErr: msg }) });
    const list = listOf(a), sent = list ? list.map(one) : [one(a)];
    // A missing replacement used to mean "delete the text". A model that sends only the
    // corrected find and forgets retry:true must not lose its code that way.
    const partial = sent.some((e) => e.replace === undefined);
    if (!yes(a.retry) && !partial) return call;
    const k = kept.get(keyOf(a.path, cwd));
    if (!k) {
      if (name === "edit_file" && list) return bad("edit_file takes one find and one replace, so nothing was changed. Send one edit_file for each edit.");
      if (!yes(a.retry)) return list && !list.length ? call : bad("no replace text given, so nothing was changed. Send replace too (replace:\"\" deletes the text).");
      return partial ? bad("nothing is kept for " + a.path + ", so retry can't be used. Send the full edit.") : call;
    }
    const edits = k.edits.map((e) => Object.assign({}, e));
    let sentLen = 0;
    for (let i = 0; i < sent.length; i++) {
      const raw = list ? list[i] || {} : a, e = sent[i];
      if (e.find === undefined && e.replace === undefined && e.replaceAll === undefined) continue; // plain retry: everything as kept
      const n = list && raw.n != null ? +raw.n : null;
      if (n == null && list && list.length > 1) return partial ? bad("say which kept edit each correction is for: edits:[{\"n\":" + (k.bad + 1) + ",\"find\":\"...\"}]") : call; // a complete new list
      const at = n == null ? k.bad : n - 1;
      if (!edits[at]) return bad("there is no edit " + n + ": " + edits.length + " kept for " + a.path);
      if (e.find !== undefined && e.replace === undefined) {
        const fit = refit(edits[at].find, e.find, edits[at].replace);
        if (fit === null) return bad("the corrected find covers " + lines(e.find) + " line(s) and the failed one " + lines(edits[at].find) + ", so the kept replacement may not fit and nothing was changed. Send a find for the same lines as before, or send find and replace together");
        edits[at].replace = fit;
      }
      for (const f of ["find", "replace", "replaceAll"]) if (e[f] !== undefined) { edits[at][f] = e[f]; if (f !== "replaceAll") sentLen += len(e[f]); }
    }
    self.saved += Math.max(0, edits.reduce((t, e) => t + len(e.find) + len(e.replace), 0) - sentLen);
    if (k.name === "edit_file") return { name: "edit_file", a: { path: a.path, find: edits[0].find, replace: edits[0].replace, replace_all: edits[0].replaceAll } };
    return { name: k.name, a: { path: a.path, edits } };
  }

  // Keep a failed edit when resending it would cost more than correcting it. Returns the text
  // to add to the error, or "".
  function failed(name, a, cwd, error) {
    if (!isEdit(name) || !a || a.path == null || a.__retryErr) return "";
    error = String(error || "");
    const unread = /^read .* first \(read_file\)/.test(error);
    const m = /^edit (\d+): (?:find text not present|matches \d+ places|whitespace-flexible match is ambiguous)/.exec(error);
    if ((!m && !unread) || /already applied/.test(error)) return "";
    const list = listOf(a), edits = (list || [a]).map(one), bad = m ? +m[1] - 1 : 0;
    const total = edits.reduce((t, e) => t + len(e.find) + len(e.replace), 0);
    if (total - (unread ? 0 : len((edits[bad] || {}).find)) < MIN_KEEP) return "";
    kept.set(keyOf(a.path, cwd), { name, edits, bad });
    const fix = m && !/^edit \d+: find text/.test(error) ? "<the same find plus the line above or below it>" : "<corrected>";
    const call = name + "{\"path\":" + JSON.stringify(a.path);
    if (unread) return ". Your edit is kept: after reading, send only " + call + ",\"retry\":true}";
    if (!list) return ". Your replacement is kept, so do not write it again: send only " + call + ",\"find\":\"" + fix + "\",\"retry\":true}";
    return ". All " + edits.length + " edits are kept and none was applied, so do not write them again: send only " + call + ",\"retry\":true,\"edits\":[{\"n\":" + (bad + 1) + ",\"find\":\"" + fix + "\"}]}";
  }

  function done(a, cwd) { if (a && a.path != null) kept.delete(keyOf(a.path, cwd)); }

  // A whole file was sent to change a few lines of it. The tokens are spent, so say it once
  // per file: the next change should be an edit.
  function rewrote(p, cwd, before, after) {
    if (typeof before !== "string" || typeof after !== "string" || before.length < REWRITE_MIN) return "";
    const key = keyOf(p, cwd); if (rewrites.has(key)) return "";
    if (before === after) { rewrites.add(key); return "no change — the file already had exactly this content"; }
    const had = new Map(); for (const l of before.split("\n")) had.set(l, (had.get(l) || 0) + 1);
    const lines = after.split("\n"); let same = 0, fresh = 0;
    for (const l of lines) { const c = had.get(l); if (c) { had.set(l, c - 1); same += l.length + 1; } else fresh++; }
    if (same < after.length * REWRITE_SAME) return "";
    rewrites.add(key);
    return "only " + fresh + " of " + lines.length + " lines are new. For the next change to this file send edit_file with just the part that differs, not the whole file";
  }

  return self;
}

module.exports = { makeEditRetry, MIN_KEEP, REWRITE_MIN };
