"use strict";
// Installed /marketplace packages. Each package is a folder under ~/.darknode/marketplace with a
// package.json inside; its folder name is the package name.
const fs = require("fs");
const path = require("path");

const stripBom = (s) => (s.charCodeAt(0) === 0xfeff ? s.slice(1) : s);

// One plain folder name: no separators, no "..", nothing that starts with a dot. The name comes
// from a package.json or from the user, and is joined into paths that get written and deleted.
const safeName = (n) => typeof n === "string" && /^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$/.test(n);

function listPackages(dir) {
  let names;
  try { names = fs.readdirSync(dir).sort(); } catch (_) { return []; }
  const out = [];
  for (const n of names) {
    try {
      const pkg = JSON.parse(stripBom(fs.readFileSync(path.join(dir, n, "package.json"), "utf8")));
      // the folder name is what /marketplace remove takes, so show that one
      if (pkg && typeof pkg === "object") out.push({ name: n, type: String(pkg.type || "agent"), version: String(pkg.version || "?"), description: String(pkg.description || "") });
    } catch (_) { /* not a package */ }
  }
  return out;
}

module.exports = { listPackages, safeName };
