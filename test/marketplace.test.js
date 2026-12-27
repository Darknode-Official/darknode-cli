"use strict";
// /marketplace: installed packages are folders, and names never leave the marketplace folder.
const assert = require("assert");
const fs = require("fs"), os = require("os"), path = require("path");
const { listPackages, safeName } = require("../lib/nexus/marketplace");

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nx-market-"));
try {
  assert.deepStrictEqual(listPackages(path.join(dir, "missing")), []);
  assert.deepStrictEqual(listPackages(dir), []);
  const add = (n, body) => { fs.mkdirSync(path.join(dir, n)); fs.writeFileSync(path.join(dir, n, "package.json"), body); };
  add("reviewer", "\ufeff" + JSON.stringify({ name: "reviewer", version: "1.2.0", type: "skill", description: "Reviews" }));
  add("bare", "{}");
  add("broken", "{nope");
  fs.mkdirSync(path.join(dir, "empty"));
  fs.writeFileSync(path.join(dir, "stray.json"), "{}");
  assert.deepStrictEqual(listPackages(dir), [
    { name: "bare", type: "agent", version: "?", description: "" },
    { name: "reviewer", type: "skill", version: "1.2.0", description: "Reviews" },
  ]);
  for (const n of ["reviewer", "my-agent", "a.b_c", "7zip"]) assert.ok(safeName(n), n);
  for (const n of ["", ".", "..", "../x", "a/b", "a\\b", "/etc", ".hidden", "@scope/x", null, undefined, 5, "x".repeat(101)]) assert.ok(!safeName(n), String(n));
  console.log("marketplace: ok");
} finally { fs.rmSync(dir, { recursive: true, force: true }); }
