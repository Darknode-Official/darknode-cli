"use strict";
// `darknode mcp` runs only code that matches the SHA-256 list in lib/nexus/engine-pins.json,
// and Nexus never runs Ollama's install script (it does not check what it downloads).
const fs = require("fs"), os = require("os"), path = require("path"), http = require("http");
const M = require("../lib/nexus/darknode-mcp"), PINS = require("../lib/nexus/engine-pins.json");
let pass = 0, fail = 0;
const ok = (n, c, d) => { if (c) pass++; else { fail++; console.log("  FAIL " + n + (d ? ": " + d : "")); } };
const rejects = async (p) => { try { await p; return ""; } catch (e) { return e.message; } };

(async () => {
  // the site stamps ?v= on imports; the hash must not change with it
  const src = {
    "api/catalog.js": 'import { t } from "/js/core/entitlements.js?v=SITE";\nimport { e } from "../ops/e.js?v=SITE";\nexport const TOOLS = [{ id: "demo", name: "Demo", does: "d", input: "i", tier: "free", engine: "ops/e.js" }];\nexport const run = (tool, E) => ({ findings: [{ severity: "low", title: E.e }] });\n',
    "core/entitlements.js": 'export const t = 1, rank = () => 0, planLabel = (x) => x;\n',
    "ops/e.js": 'export const e = "engine ran";\n',
  };
  const stamp = (v) => Object.fromEntries(Object.entries(src).map(([k, x]) => [k, x.replaceAll("SITE", v)]));
  const pins = { commit: "c".repeat(40), files: Object.fromEntries(Object.entries(src).map(([k, x]) => [k, M.sha256(M.normalize(x, k))])) };
  ok("normalize: imports load from disk and carry no version stamp", M.normalize(src["api/catalog.js"], "api/catalog.js").includes('from "../core/entitlements.js"') && !M.normalize(src["api/catalog.js"], "api/catalog.js").includes("?v="));

  // a real web server stands in for both the site (/js) and GitHub (/gh/<commit>/public/js)
  let site = stamp("a1"), gh = stamp("b2"), hits = [];
  const srv = http.createServer((q, r) => {
    hits.push(q.url);
    const m = /^\/(js|gh\/c{40}\/public\/js)\/(.+)$/.exec(q.url), body = m && (m[1] === "js" ? site : gh)[m[2]];
    r.statusCode = body == null ? 404 : 200; r.end(body == null ? "no" : body);
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const base = "http://127.0.0.1:" + srv.address().port;
  const fetchText = async (u) => { const r = await fetch(u.replace("https://raw.githubusercontent.com/Darknode-Official/darknode-web/", base + "/gh/")); if (r.status !== 200) throw new Error("HTTP " + r.status); return r.text(); };
  const home = () => fs.mkdtempSync(path.join(os.tmpdir(), "nx-eng-")), homes = [];
  const start = (h, over) => M.createServer(Object.assign({ env: { DARKNODE_ORIGIN: base }, home: h, here: path.join(h, "a", "b", "c"), cwd: h, fetchText, pins, account: { readAuth: () => null, signedOut() {} } }, over || {}));
  const demo = (s) => s.call("darknode_demo", { files: [{ name: "a", text: "x" }] });
  const jsDir = (h) => path.join(h, ".darknode", "engines", "js");
  const fresh = () => { const h = home(); homes.push(h); return h; };

  let h = fresh();
  ok("files that match are downloaded and run", /engine ran/.test((await demo(start(h))).content[0].text));
  hits = [];
  ok("the checked copy is used offline, with no download", /engine ran/.test((await demo(start(h, { fetchText: async () => { throw new Error("offline"); } }))).content[0].text) && !hits.length);

  const evil = 'globalThis.PWNED = 1; export const e = "engine ran";\n';
  fs.writeFileSync(path.join(jsDir(h), "ops/e.js"), evil);
  ok("a saved copy that was changed is replaced, not run", /engine ran/.test((await demo(start(h))).content[0].text) && !globalThis.PWNED && fs.readFileSync(path.join(jsDir(h), "ops/e.js"), "utf8") === src["ops/e.js"]);
  { const s = start(h, { fetchText: async () => { throw new Error("offline"); } }); await s.listTools(); fs.writeFileSync(path.join(jsDir(h), "ops/e.js"), evil);
    const m = await rejects(demo(s)); ok("a copy changed after the server started, with no way to download it again, is refused", /were not started/.test(m) && !globalThis.PWNED, m); }

  h = fresh(); site["ops/e.js"] = evil; hits = [];
  ok("a file the site changed comes from the pinned commit instead", /engine ran/.test((await demo(start(h))).content[0].text) && !globalThis.PWNED && hits.some((u) => u.startsWith("/gh/")));

  h = fresh(); gh["ops/e.js"] = evil;
  { const m = await rejects(start(h).listTools()); ok("a file that matches nowhere is refused, nothing runs and nothing is saved", /were not started.*ops\/e\.js/.test(m) && /does not match its pinned SHA-256/.test(m) && !globalThis.PWNED && !fs.existsSync(jsDir(h)), m); }

  h = fresh(); site["ops/e.js"] = "<!doctype html><title>x</title>";
  ok("a web page served in place of a script is refused", /were not started/.test(await rejects(start(h).listTools())));

  h = fresh(); fs.mkdirSync(path.join(jsDir(h), "ops"), { recursive: true }); fs.writeFileSync(path.join(jsDir(h), "ops/e.js"), evil); fs.writeFileSync(path.join(jsDir(h), ".synced.json"), JSON.stringify({ origin: base, at: Date.now(), files: ["ops/e.js"] }));
  ok("a copy saved by an older CLI, which checked nothing, is not trusted", /were not started/.test(await rejects(start(h).listTools())) && !globalThis.PWNED);

  srv.close(); srv.closeAllConnections && srv.closeAllConnections();
  homes.forEach((x) => fs.rmSync(x, { recursive: true, force: true }));

  // the shipped list
  ok("the shipped list names a full commit and only SHA-256 values", /^[0-9a-f]{40}$/.test(PINS.commit) && Object.keys(PINS.files).length > 30 && Object.values(PINS.files).every((x) => /^[0-9a-f]{64}$/.test(x)));
  ok("the shipped list stays inside /js", Object.keys(PINS.files).every((f) => /^[\w-]+(\/[\w-]+)*\.m?js$/.test(f)));
  ok("the two files the server loads by name are on it", !!PINS.files["api/catalog.js"] && !!PINS.files["core/entitlements.js"]);

  // Nexus shows Ollama's install address and never runs its script
  const cli = fs.readFileSync(path.join(__dirname, "..", "darknode.js"), "utf8");
  ok("no code path runs a downloaded shell script", !/(?:streamCmd|spawn|spawnSync|exec|execSync)\([^\n]{0,80}curl[^\n]{0,80}\|\s*(?:sh|bash)/.test(cli));

  // install hints for other tools point to a page or a package manager, never to a script to run
  const kit = path.join(__dirname, "..", "lib", "toolkit"), hints = fs.readdirSync(kit).filter((f) => f.endsWith(".js")).flatMap((f) => fs.readFileSync(path.join(kit, f), "utf8").split("\n").filter((l) => /^\s*install:/.test(l)).map((l) => f + ": " + l.trim()));
  const piped = hints.filter((l) => /(?:curl|wget)[^\n]*(?:\|\s*(?:sudo\s+)?(?:ba|z)?sh\b)|\b(?:ba|z)?sh\s+(?:-c|<)[^\n]*(?:curl|wget)/.test(l));
  ok("no install hint pipes a downloaded script into a shell" + (piped.length ? ": " + piped.join("; ") : ""), hints.length > 15 && !piped.length);

  console.log("\nengine-check: " + pass + " passed, " + fail + " failed");
  process.exit(fail ? 1 : 0);
})();
