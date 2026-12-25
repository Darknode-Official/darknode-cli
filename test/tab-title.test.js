"use strict";
// With /cheap on, Claude tabs used to be named from four words of the chat's first message, which gave
// names like "Height Limit Deadlocked Doesnt" for weeks. They are named after the project folder now.
const fs = require("fs"), path = require("path");
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) pass++; else { fail++; console.log("  \x1b[31mFAIL\x1b[0m " + name); } };

const src = fs.readFileSync(path.join(__dirname, "..", "darknode.js"), "utf8");
const m = src.match(/const genAiTitle = async \(digest\) => \{\n([^\n]*)\n/);
ok("found the tab naming", !!m);
const name = (cheapSide, engine, cwd) => new Function("cheapSide", "engine", "cwd", "impact", "base", m[1] + "\nreturn null;")(cheapSide, engine, cwd, { sideSkipped: 0 }, (p) => String(p || "").split("/").pop() || String(p || ""));
ok("cheap mode names the tab after the folder", name(true, "claude", "/home/me/projects/game") === "game");
ok("a session at the root still gets a name", name(true, "claude", "/") === "/");
ok("escape codes in a folder name never reach the terminal", name(true, "claude", "/home/me/a\x1b]0;x\x07b") === "a]0;xb");
ok("without cheap mode the model names it", name(false, "claude", "/home/me/game") === null);
ok("other engines are unaffected", name(true, "ollama", "/home/me/game") === null);

console.log("\n" + (fail ? "\x1b[31m" : "\x1b[32m") + pass + " passed, " + fail + " failed\x1b[0m  (tab title)");
process.exit(fail ? 1 : 0);
