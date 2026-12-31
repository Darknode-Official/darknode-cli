"use strict";
// Repeat waste: a failed edit is corrected instead of sent again (lib/nexus/edit-retry.js),
// near-identical failures are caught (nearOf in lib/nexus/loopguard.js), and the real
// one-shot and sub-agent loops do both, driven by a scripted stand-in for Ollama.
const fs = require("fs"), path = require("path"), os = require("os"), http = require("http"), cp = require("child_process");
const { makeEditRetry } = require("../lib/nexus/edit-retry");
const { applyEditsFlexible } = require("../lib/nexus/edit");
const { makeLoopGuard, nearOf } = require("../lib/nexus/loopguard");

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) pass++; else { fail++; console.log("  \x1b[31mFAIL\x1b[0m " + name); } };
const REPO = process.env.NX_REPO || path.join(__dirname, "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nx-retry-"));
const BIG = Array.from({ length: 30 }, (_, i) => "  const value" + i + " = compute(" + i + ");").join("\n");
const errOf = (content, edits) => applyEditsFlexible(content, edits).error;

(async () => {
  // ---- single edit
  {
    const er = makeEditRetry(), src = "function a() {\n  return 1;\n}\nfunction b() {\n  return 1;\n}\n";
    const a1 = { path: "x.js", find: "nothing like this", replace: BIG };
    const h = er.failed("edit_file", a1, tmp, errOf(src, [a1]));
    ok("a missed find keeps the replacement and says how to correct it", /do not write it again/.test(h) && /"retry":true/.test(h) && h.length < 240);
    const r = er.fill({ name: "edit_file", a: { path: "./x.js", find: "function a() {", retry: true } }, tmp);
    ok("a retry is filled with the kept replacement", r.name === "edit_file" && r.a.replace === BIG && r.a.find === "function a() {" && !r.a.__retryErr);
    ok("the filled call is what a full resend would have done", applyEditsFlexible(src, [r.a]).content === src.replace("function a() {", BIG));
    ok("saved counts only what was not sent", er.saved === BIG.length);
    er.failed("edit_file", { path: "x.js", find: "  return 1;", replace: BIG }, tmp, errOf(src, [{ find: "  return 1;", replace: BIG }]));
    ok("replace_all can be the only correction", er.fill({ name: "edit_file", a: { path: "x.js", replace_all: true, retry: true } }, tmp).a.replace_all === true);
    ok("a retry may change the replacement too", er.fill({ name: "edit_file", a: { path: "x.js", find: "q", replace: "new", retry: true } }, tmp).a.replace === "new");
    ok("forgetting retry:true still means the kept replacement, never a deletion", er.fill({ name: "edit_file", a: { path: "x.js", find: "function b() {" } }, tmp).a.replace === BIG);
    er.done({ path: "x.js" }, tmp);
    ok("once an edit lands nothing is kept", /nothing is kept/.test(er.fill({ name: "edit_file", a: { path: "x.js", find: "q", retry: true } }, tmp).a.__retryErr || ""));
  }
  { // the kept replacement was written for the failed find: a find that covers other text must not misplace it
    const two = "function a() {\n  return rows;\n}\nfunction b() {\n  return rows;\n}\n", six = "function b(x) {\n  one();\n  two();\n  return rows;\n}\n";
    const go = (src, find, corrected, more) => { const er = makeEditRetry(), a = { path: "x.js", find, replace: BIG }; er.failed("edit_file", a, tmp, errOf(src, [a])); const r = er.fill({ name: "edit_file", a: Object.assign({ path: "x.js", find: corrected, retry: true }, more) }, tmp).a; return r.__retryErr ? { err: r.__retryErr } : { out: applyEditsFlexible(src, [r]).content }; };
    ok("lines added to make a find unique stay in the file", go(two, "  return rows;", "function b() {\n  return rows;\n}").out === "function a() {\n  return rows;\n}\nfunction b() {\n" + BIG + "\n}\n");
    ok("a shorter find is refused: it would leave the old lines behind", /covers 1 line\(s\) and the failed one 4/.test(go(six, "function b() {\n  one();\n  two();\n  return rows;", "function b(x) {").err || ""));
    ok("a longer find is refused: it would delete more than was meant", /may not fit and nothing was changed/.test(go(six, "  onee();", "  one();\n  two();").err || ""));
    ok("a find holding the failed text twice is refused", !!go(two, "  return rows;", "  return rows;\n}\nfunction b() {\n  return rows;").err);
    ok("the same lines, corrected, are filled in", go(six, "function b() {\n  one();", "function b(x) {\n  one();").out === BIG + "\n  two();\n  return rows;\n}\n");
    ok("find and replace sent together are used as sent", go(six, "  onee();", "  one();\n  two();", { replace: "  three();" }).out === "function b(x) {\n  three();\n  return rows;\n}\n");
    const hint = (find) => makeEditRetry().failed("edit_file", { path: "x.js", find, replace: BIG }, tmp, errOf(two, [{ find, replace: BIG }]));
    ok("a find that matches twice is told to add a line, a missed one to correct it", /plus the line above or below/.test(hint("  return rows;")) && /<corrected>/.test(hint("  nope();")));
    const er = makeEditRetry(), list = [{ find: "function a() {", replace: "function a2() {" }, { find: "  return rows;", replace: BIG }];
    er.failed("multi_edit", { path: "x.js", edits: list }, tmp, errOf(two, list));
    const m = er.fill({ name: "multi_edit", a: { path: "x.js", retry: true, edits: [{ n: 2, find: "function b() {\n  return rows;" }] } }, tmp).a;
    ok("the same holds inside a multi_edit", applyEditsFlexible(two, m.edits).content === "function a2() {\n  return rows;\n}\nfunction b() {\n" + BIG + "\n}\n");
  }
  {
    const er = makeEditRetry();
    ok("a missing replace is refused, not treated as a deletion", /replace:""/.test(er.fill({ name: "edit_file", a: { path: "x.js", find: "keep me" } }, tmp).a.__retryErr || ""));
    const listed = er.fill({ name: "edit_file", a: { path: "x.js", edits: [{ find: "a", replace: "b" }, "{"] } }, tmp).a.__retryErr || "";
    ok("a list sent to edit_file is told to send them one by one, not asked for a replace", /one edit_file for each edit/.test(listed) && !/no replace text/.test(listed));
    const del = { name: "edit_file", a: { path: "x.js", find: "drop me", replace: "" } };
    ok("an explicit empty replace still deletes", er.fill(del, tmp) === del);
    const full = { name: "edit_file", a: { path: "x.js", find: "a", replace: "b" } }, other = { name: "read_file", a: { path: "x.js", retry: true } };
    ok("full edits and other tools pass through untouched", er.fill(full, tmp) === full && er.fill(other, tmp) === other);
    ok("a full edit marked retry with nothing kept still runs", !er.fill({ name: "edit_file", a: { path: "x.js", find: "a", replace: "b", retry: true } }, tmp).a.__retryErr);
    ok("a small edit gets no hint (resending is as cheap)", er.failed("edit_file", { path: "x.js", find: "zz", replace: "yy" }, tmp, "edit 1: find text not present") === "");
    ok("an edit that looks already applied gets no hint", er.failed("edit_file", { path: "x.js", find: "zz", replace: BIG }, tmp, "edit 1: find text not present — this edit looks already applied") === "");
    ok("a policy or permission refusal is never kept", er.failed("edit_file", { path: "x.js", find: "zz", replace: BIG }, tmp, "BLOCKED by policy: edit would introduce a key") === "");
    ok("another file's kept edit is not used", (er.failed("edit_file", { path: "x.js", find: "zz", replace: BIG }, tmp, "edit 1: find text not present"), /nothing is kept/.test(er.fill({ name: "edit_file", a: { path: "y.js", find: "q", retry: true } }, tmp).a.__retryErr)));
    const u = er.failed("edit_file", { path: "z.js", find: "real", replace: BIG }, tmp, "read z.js first (read_file): you have not seen its current text");
    ok("an edit refused because the file was not read can be replayed as it was", /after reading/.test(u) && er.fill({ name: "edit_file", a: { path: "z.js", retry: true } }, tmp).a.find === "real");
  }
  // ---- multi_edit
  {
    const er = makeEditRetry(), src = "one\ntwo\nthree\n";
    const edits = [{ find: "one", replace: BIG }, { find: "tvvo", replace: "2" }, { old: "three", new: "3", replaceAll: true }];
    const h = er.failed("multi_edit", { path: "m.js", edits }, tmp, errOf(src, edits.map((e) => ({ find: e.find || e.old, replace: e.replace == null ? e.new : e.replace }))));
    ok("one bad edit of several names its number", /All 3 edits are kept/.test(h) && /"n":2/.test(h));
    const r = er.fill({ name: "multi_edit", a: { path: "m.js", retry: true, edits: [{ n: 2, find: "two" }] } }, tmp);
    ok("only the bad edit is replaced", r.a.edits.length === 3 && r.a.edits[1].find === "two" && r.a.edits[1].replace === "2" && r.a.edits[0].replace === BIG && r.a.edits[2].replaceAll === true);
    ok("the filled multi_edit applies whole", applyEditsFlexible(src, r.a.edits).content === BIG + "\n2\n3\n");
    ok("edit_file may correct a kept multi_edit", (() => { const q = er.fill({ name: "edit_file", a: { path: "m.js", find: "two", retry: true } }, tmp); return q.name === "multi_edit" && q.a.edits[1].find === "two"; })());
    ok("a number that does not exist is an error", /no edit 9/.test(er.fill({ name: "multi_edit", a: { path: "m.js", retry: true, edits: [{ n: 9, find: "x" }] } }, tmp).a.__retryErr || ""));
    ok("corrections without numbers are refused, not guessed", /which kept edit/.test(er.fill({ name: "multi_edit", a: { path: "m.js", retry: true, edits: [{ find: "x" }, { find: "y" }] } }, tmp).a.__retryErr || ""));
    ok("a complete new list wins over the kept one", er.fill({ name: "multi_edit", a: { path: "m.js", retry: true, edits: [{ find: "x", replace: "1" }, { find: "y", replace: "2" }] } }, tmp).a.edits.length === 2);
  }
  // ---- whole-file rewrites
  {
    const er = makeEditRetry(), file = Array.from({ length: 200 }, (_, i) => "line number " + i + " of the file").join("\n");
    ok("a rewrite that changes one line is pointed out once per file", /^only 1 of 200 lines are new/.test(er.rewrote("f", tmp, file, file.replace("number 7 ", "number seven "))) && er.rewrote("f", tmp, file, file + "x") === "");
    ok("a real rewrite, a new file and a small file say nothing", er.rewrote("g", tmp, file, BIG + BIG) === "" && er.rewrote("h", tmp, null, file) === "" && er.rewrote("i", tmp, "a\nb", "a\nc") === "");
  }
  // ---- near-identical failures
  {
    const step = (lg, name, a, good, out) => lg.note(lg.signature(name, a), good, lg.hashStr(out), nearOf(name, a, out));
    let lg = makeLoopGuard(); const seen = [];
    for (let i = 0; i < 6; i++) seen.push(step(lg, "edit_file", { path: "a.js", find: "guess " + i, replace: "x" }, false, "edit 1: find text not present, closest line " + i));
    ok("differently worded edits of one file: warn on the 3rd, stop on the 6th", !seen[0] && !seen[1] && seen[2].action === "nudge" && !seen[3] && !seen[4] && seen[5].action === "break");
    ok("a missed find is told to re-read the file", /did not match the file/.test(seen[2].message));
    lg = makeLoopGuard();
    const refused = [1, 2, 3].map((i) => step(lg, "edit_file", { path: "a.js", find: "t" + i, replace: "x" }, false, "plan mode is on - file/system changes are blocked"));
    ok("a refused edit is told rewording won't help, not to guess less", refused[2] && refused[2].action === "nudge" && /refused for the same reason/.test(refused[2].message) && !/guessing/.test(refused[2].message));
    lg = makeLoopGuard(); let hits = 0;
    for (let i = 0; i < 8; i++) { if (step(lg, "edit_file", { path: "a.js", find: "g" + i, replace: "x" }, i % 2 === 1, i % 2 ? "ok " + i : "edit 1: find text not present")) hits++; }
    ok("edits that land in between are progress", hits === 0);
    const py = (w) => ({ command: "python3 - <<'E'\n" + BIG + "\nprint(" + w + ")\nE" });
    const err = (n) => "Traceback (most recent call last):\n  File \"<stdin>\", line " + n + "\nNameError: name 'compute' is not defined";
    lg = makeLoopGuard();
    const c = [1, 2, 3].map((i) => step(lg, "run_command", py("w" + i), false, err(i)));
    ok("the same long script with a few words changed and the same error is caught", !c[1] && c[2] && c[2].kind === "near-repeat" && /put it in a file/.test(c[2].message) && /^loop guard: /.test(c[2].notice));
    lg = makeLoopGuard();
    step(lg, "run_command", py("w1"), false, err(1)); step(lg, "run_command", py("w2"), false, err(2));
    step(lg, "edit_file", { path: "z.py", find: "a", replace: "b" }, true, "ok");
    ok("a file change that landed starts the count again", !step(lg, "run_command", py("w3"), false, err(3)));
    lg = makeLoopGuard();
    ok("a changing error is progress", !["name 'aaaaaaaaaaaaaaaaaaaaaaaa' is not defined", "expected an indented block after the if", "connection refused by the remote server"].map((m, i) => step(lg, "run_command", py("w" + i), false, m)).some(Boolean));
    lg = makeLoopGuard();
    ok("searches that find nothing are not a loop", ![1, 2, 3, 4].map((i) => step(lg, "run_command", { command: "grep -rn needle" + i + " src/" }, false, "")).some(Boolean));
  }

  // ---- the real loops: the stand-in model corrects its edit the way the last message tells it to
  const FILE = "const a = 1;\n" + Array.from({ length: 12 }, (_, i) => "// note " + i).join("\n") + "\nfunction target() {\n  return a;\n}\n";
  const run = async (args) => {
    const home = fs.mkdtempSync(path.join(tmp, "home-")), dir = fs.mkdtempSync(path.join(tmp, "cwd-")); fs.writeFileSync(path.join(dir, "x.js"), FILE);
    let sent = 0, n = 0; const calls = [];
    const srv = http.createServer((q, res) => { let d = ""; q.on("data", (c) => (d += c)); q.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      if (q.url.startsWith("/api/tags")) return res.end(JSON.stringify({ models: [{ name: "qwen2.5-coder:7b", model: "qwen2.5-coder:7b", size: 1 }] }));
      if (!q.url.startsWith("/api/chat")) return res.end("{}");
      const msgs = JSON.parse(d).messages, last = String(msgs[msgs.length - 1].content);
      const tool = (t, a) => ({ thought: "", action: "tool", tool: t, args: a });
      let o; n++;
      if (n === 1) o = tool("read_file", { path: "x.js" });
      else if (n === 2) o = tool("edit_file", { path: "x.js", find: "function targte() {", replace: "function target() {\n" + BIG });
      else if (/^ok/.test(last) || n > 6) o = { thought: "", action: "final", final: "finished" };
      else o = /"retry":true/.test(last) ? tool("edit_file", { path: "x.js", find: "function target() {", retry: true }) : tool("edit_file", { path: "x.js", find: "function target() {", replace: "function target() {\n" + BIG });
      const text = JSON.stringify(o); sent += text.length; calls.push(o);
      res.end(JSON.stringify({ message: { role: "assistant", content: text }, done: true }));
    }); });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const out = await new Promise((resolve) => {
      const env = { ...process.env, HOME: home, NO_COLOR: "1", DARKNODE_FAST: "1", NEXUS_SHARE_USAGE: "0", OLLAMA_HOST: "127.0.0.1", OLLAMA_PORT: String(srv.address().port), DARKNODE_MODEL: "qwen2.5-coder:7b" };
      for (const k of ["DARKNODE_API_KEY", "DARKNODE_API_URL", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"]) delete env[k];
      const ch = cp.spawn(process.execPath, [path.join(REPO, "darknode.js"), ...args], { cwd: dir, env }); let t = "";
      ch.stdout.on("data", (x) => (t += x)); ch.stderr.on("data", (x) => (t += x)); ch.stdin.end();
      const k = setTimeout(() => ch.kill("SIGKILL"), 30000); ch.on("close", () => { clearTimeout(k); resolve(t); });
    });
    srv.close();
    return { sent, calls, out, file: fs.readFileSync(path.join(dir, "x.js"), "utf8") };
  };
  const want = FILE.replace("function target() {", "function target() {\n" + BIG);
  const [one, sub] = await Promise.all([run(["nexus", "-p", "-y", "-e", "ollama", "edit x.js: add the values to target"]), run(["nexus", "agents", "edit x.js: add the values to target", "-e", "ollama"])]);
  if (process.env.NX_MEASURE) console.log("one-shot: " + one.calls.length + " calls, " + one.sent + " chars from the model · sub-agent: " + sub.calls.length + " calls, " + sub.sent + " chars");
  for (const [label, r] of [["one-shot", one], ["sub-agent", sub]]) {
    ok(label + " loop: the corrected edit lands exactly as a full resend would", r.file === want);
    ok(label + " loop: the correction did not carry the replacement again", r.calls.length === 4 && r.calls[2].args.retry === true && JSON.stringify(r.calls[2]).length < 160);
    if (fail) console.log(r.out.slice(-800));
  }

  // ---- wiring
  const src = fs.readFileSync(path.join(__dirname, "..", "darknode.js"), "utf8");
  ok("all three agent loops fill retries before any check runs", (src.match(/editRetry\.fill\(normalizeToolCall\(o\), cwd\)/g) || []).length === 3 && !/const \{ name, a \} = normalizeToolCall\(o\)/.test(src));
  ok("all three loops keep failed edits and judge near-repeats", (src.match(/editRetry\.failed\(name, a, cwd/g) || []).length === 3 && (src.match(/loopGuard\.nearOf\(name, a/g) || []).length === 3);
  ok("the note to every engine covers failed work", /const TIGHT_DIR = [^\n]*When something fails, find the cause and change only that part/.test(src));

  fs.rmSync(tmp, { recursive: true, force: true });
  console.log("\n" + (fail ? "\x1b[31m" : "\x1b[32m") + pass + " passed, " + fail + " failed\x1b[0m  (edit retry)");
  process.exit(fail ? 1 : 0);
})();
