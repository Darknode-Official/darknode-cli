"use strict";
// Certificate checks may be off only where the point is to look at a target's own
// certificate or status. Nothing that sends data may skip them. A new use fails here.
const fs = require("fs");
const path = require("path");
const root = path.join(__dirname, "..");

const ALLOWED = {
  "darknode.js": 1, // certificate inspector
  "lib/toolkit/scanners.js": 1, // content fuzzer (reads status only; ownership checked first)
  "lib/nexus/vuln-scanner.js": 2, // header and TLS scan of the target
  "lib/nexus/wait-for.js": 1, // localhost only
};

const found = {};
(function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, e.name), rel = path.relative(root, abs).split(path.sep).join("/");
    if (e.isDirectory()) { if (!/^(node_modules|test|dist|\.git)$/.test(rel)) walk(abs); continue; }
    if (!/\.(js|mjs|cjs)$/.test(e.name)) continue;
    const n = (fs.readFileSync(abs, "utf8").match(/rejectUnauthorized:\s*false|process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=/g) || []).length;
    if (n) found[rel] = n;
  }
})(root);

const same = JSON.stringify(Object.entries(found).sort()) === JSON.stringify(Object.entries(ALLOWED).sort());
console.log(same ? "1 passed, 0 failed" : "FAIL certificate checks are off in unexpected places: " + JSON.stringify(found));
process.exit(same ? 0 : 1);
