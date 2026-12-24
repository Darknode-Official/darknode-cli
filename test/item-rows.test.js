"use strict";
// A finished item in a running reply keeps its rows; anything that changes what it draws must drop them.
const fs = require("fs"), path = require("path");
const { createItemRows } = require("../lib/cli/item-rows.js");
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) pass++; else { fail++; console.log("  \x1b[31mFAIL\x1b[0m " + name); } };

const tool = (o) => Object.assign({ type: "tool", name: "Bash", input: { command: "ls" }, label: "Bash(ls)", detail: "a", status: "ok", start: 1, end: 2, result: "a\nb" }, o);
const R = createItemRows(), rows = ["x", "y"];
const t = tool(); R.keep(t, "80", rows, "tool");
ok("a finished tool keeps its rows", R.get(t, "80") && R.get(t, "80").lines === rows && R.get(t, "80").prev === "tool");
ok("a new width or colour drops them", R.get(t, "79") === null);
ok("an identical but different item has none", R.get(tool(), "80") === null);
for (const [k, v] of Object.entries({ status: "err", label: "Bash(ps)", detail: "b", result: "a\nc", end: 3, interrupted: true, diff: { rows: [] }, input: { command: "ls" } })) {
  const it = tool(); R.keep(it, "80", rows, "tool"); it[k] = v;
  ok("a changed " + k + " drops them", R.get(it, "80") === null);
}
for (const [name, it] of [["running", tool({ status: "run", end: undefined })], ["waiting", tool({ status: "wait", end: undefined })], ["finished with no end time (its clock still runs)", tool({ end: undefined })]]) {
  R.keep(it, "80", rows, "tool"); ok("a tool that is " + name + " is always redrawn", R.get(it, "80") === null);
}
const x = { type: "text", full: "hello", shown: 3 }; R.keep(x, "80", rows, "text");
ok("text still typing out is redrawn", R.get(x, "80") === null);
x.shown = 5; R.keep(x, "80", rows, "text"); ok("text fully shown is kept", !!R.get(x, "80"));
x.full += " world"; ok("text that grew is redrawn", R.get(x, "80") === null);
const th = { type: "thinking", full: "a" }; R.keep(th, "80", rows, "thinking"); ok("thinking is kept", !!R.get(th, "80")); th.full += "b"; ok("thinking that grew is redrawn", R.get(th, "80") === null);

// Every field the renderer reads off an item must be one the memo watches, or a change to it would never show.
const src = fs.readFileSync(path.join(__dirname, "..", "darknode.js"), "utf8");
const a = src.indexOf("for (let ii = 0; ii < (m.items || []).length; ii++)"), b = src.indexOf("// live status line while this turn is running", a);
const lib = fs.readFileSync(path.join(__dirname, "..", "lib", "cli", "item-rows.js"), "utf8"), keys = JSON.parse(lib.match(/KEYS = (\[[^\]]*\])/)[1]);
const read = new Set([...src.slice(a, b).matchAll(/\bit\.([a-zA-Z_]+)/g)].map((m) => m[1]));
ok("found the item renderer", a > 0 && b > a && read.size > 5);
const missed = [...read].filter((k) => !keys.includes(k) && k !== "shown" && k !== "live"); // shown: checked by settled(); live: only drawn while a tool runs
ok("the memo watches every field drawn" + (missed.length ? ": " + missed.join(", ") : ""), missed.length === 0);

console.log("\n" + (fail ? "\x1b[31m" : "\x1b[32m") + pass + " passed, " + fail + " failed\x1b[0m  (item rows)");
process.exit(fail ? 1 : 0);
