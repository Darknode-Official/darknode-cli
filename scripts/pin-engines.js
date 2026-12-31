#!/usr/bin/env node
// Writes lib/nexus/engine-pins.json: the SHA-256 of every Deck engine file `darknode mcp`
// may download and run, plus the darknode-web commit they come from.
//
//   node scripts/pin-engines.js <darknode-web checkout> [commit, default origin/main]
//
// Run it when an engine changes on the site, review the diff, and ship it with the CLI.
// Pin a commit that is on darknode-web's main, so GitHub keeps serving it.
const fs = require("fs"), path = require("path");
const { execFileSync } = require("child_process");
const out = path.join(__dirname, "..", "lib", "nexus", "engine-pins.json");
if (!fs.existsSync(out)) fs.writeFileSync(out, '{"commit":"","files":{}}\n'); // darknode-mcp.js requires it
const M = require("../lib/nexus/darknode-mcp");

const [web, ref = "origin/main"] = process.argv.slice(2);
if (!web) { console.error("usage: node scripts/pin-engines.js <darknode-web checkout> [commit]"); process.exit(2); }
const git = (...a) => execFileSync("git", ["-C", web, ...a], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
const commit = git("rev-parse", "--verify", ref + "^{commit}").trim();
const read = (rel) => git("show", commit + ":public/js/" + rel);

const engines = [...read("api/catalog.js").matchAll(/T\("[\w-]+",\s*"[^"]*",\s*"[\w-]+",\s*"([\w/.-]+\.js)"/g)].map((m) => m[1]);
if (!engines.length) throw new Error("no engines found in api/catalog.js");
const files = {}, queue = ["api/catalog.js", "core/entitlements.js", ...engines];
while (queue.length) {
  const rel = queue.shift(); if (files[rel]) continue;
  const src = read(rel);
  files[rel] = M.sha256(M.normalize(src, rel));
  for (const sp of M.importSpecifiers(src)) { const r = M.resolveSpec(sp, rel); if (r) queue.push(r); }
}
fs.writeFileSync(out, JSON.stringify({ commit, files: Object.fromEntries(Object.entries(files).sort(([a], [b]) => (a < b ? -1 : 1))) }, null, 2) + "\n");
console.log("Pinned " + Object.keys(files).length + " files from darknode-web " + commit.slice(0, 8));
