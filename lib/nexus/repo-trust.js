"use strict";
// ============================================================================
// repo-trust: which folders the user trusted (/trust), and whether what they
// trusted is still what is there.
// The list lives outside the repo (~/.darknode/trusted-repos.json), so a repo
// cannot mark itself trusted. An entry is bound to the content of every file
// that runs commands or loosens the guard: a git pull or an agent edit that
// changes one leaves the folder untrusted until the user trusts it again.
// ============================================================================
const fs = require("fs"), os = require("os"), path = require("path"), crypto = require("crypto");
const RepoServers = require("./repo-servers"), RepoFiles = require("./repo-files");

const TRUST_FILES = [".nexus/mcp.json", ".mcp.json", ".nexus/hooks.json", ".nexus/permissions.json", ".nexus/policy.json"];
// Only the risky keys of .nexus/config.json are bound into trust (Nexus itself rewrites engine/model there).
function apiFingerprint(cwd) { try { const c = JSON.parse(fs.readFileSync(path.join(cwd, ".nexus", "config.json"), "utf8").replace(/^\uFEFF/, "")); return c && (c.apiBase || c.apiKey) ? JSON.stringify([String(c.apiBase || ""), String(c.apiKey || "")]) : ""; } catch (_) { return ""; } }

// create({ dir(), home }) -> the trust list kept in that folder.
function create({ dir, home = os.homedir() }) {
  const file = () => path.join(dir(), "trusted-repos.json");
  // Everything after the first loop is added only when it exists, so an entry made before Nexus knew about it stays valid.
  function digest(cwd) {
    const h = crypto.createHash("sha256");
    for (const f of TRUST_FILES) { let c = "\u0000missing"; try { c = fs.readFileSync(path.join(cwd, f), "utf8"); } catch (_) {} h.update(f + "\u0000" + c + "\u0000"); }
    const api = apiFingerprint(cwd); if (api) h.update(".nexus/config.json#api\u0000" + api + "\u0000");
    const dirs = TRUST_FILES.some((f) => fs.existsSync(path.join(cwd, f))) ? [cwd] : [];
    for (const f of RepoServers.find(path.dirname(path.resolve(cwd)), home)) { h.update("above\u0000" + f.file + "\u0000" + f.text + "\u0000"); dirs.push(path.dirname(f.file)); }
    for (const f of RepoFiles.find(cwd, home)) if (f.engine !== "aider-env") { h.update("engine\u0000" + f.file + "\u0000" + f.hash + "\u0000"); dirs.push(f.dir); }
    const mods = RepoFiles.modules(dirs); if (mods) h.update("modules\u0000" + mods + "\u0000");
    return h.digest("hex");
  }
  // .env changes all the time and only Aider takes commands from it, so it is kept apart and only Aider asks for it.
  const envDigest = (cwd) => RepoFiles.find(cwd, home).filter((f) => f.engine === "aider-env").map((f) => f.file + "\u0000" + f.hash).join("\u0000");
  const list = () => { try { const l = JSON.parse(fs.readFileSync(file(), "utf8")); return Array.isArray(l) ? l : []; } catch (_) { return []; } };
  function trust(cwd) {
    try {
      const rp = path.resolve(cwd), l = list().filter((x) => x !== rp && !(x && x.path === rp)), env = envDigest(cwd);
      l.push(Object.assign({ path: rp, digest: digest(cwd) }, env ? { env } : {})); fs.writeFileSync(file(), JSON.stringify(l, null, 2)); return true;
    } catch (_) { return false; }
  }
  function state(cwd, engine) { // "ok" | "changed" | "no"
    const rp = path.resolve(cwd), e = list().find((x) => x === rp || (x && x.path === rp)); if (!e) return "no";
    if (typeof e === "string") { trust(cwd); return "ok"; } // trusted before trust was content-bound: pin it to what is there now
    if (engine === "aider" && (e.env || "") !== envDigest(cwd)) return "changed";
    return e.digest === digest(cwd) ? "ok" : "changed";
  }
  return { trust, state };
}

module.exports = { create, TRUST_FILES };
