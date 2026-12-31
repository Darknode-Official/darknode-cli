"use strict";
// npm run test:browser — the silent browser against the REAL browser servers and a real Chrome (Linux).
// Not part of `npm test`: it needs google-chrome, Xvfb, xwininfo and npx (which downloads the two servers).
// On a display of its own it checks: no window in silent mode, two agents at once, the page and the
// picture are real, and nothing is left running. One visible run first shows that the check sees windows.
const fs = require("fs"), os = require("os"), path = require("path"), http = require("http"), cp = require("child_process");
const Host = require("../lib/nexus/browser-host.js"), S = require("../lib/nexus/silent-browser.js");
const missing = ["google-chrome", "Xvfb", "xwininfo", "npx"].filter((c) => cp.spawnSync("sh", ["-c", "command -v " + c]).status !== 0);
if (process.platform !== "linux" || missing.length) { console.error("needs Linux with: " + (missing.join(", ") || "google-chrome, Xvfb, xwininfo, npx")); process.exit(2); }

let bad = 0; const ok = (n, c, more) => { console.log((c ? "  ok    " : "  FAIL  ") + n + (c || !more ? "" : "  " + more)); if (!c) bad++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const T = fs.mkdtempSync(path.join(os.tmpdir(), "nexus-real-")), TAG = "NEXUS_REAL_TEST=" + path.basename(T);
// every process this test started, however far down, carries TAG in its environment
const mine = () => fs.readdirSync("/proc").filter((p) => /^\d+$/.test(p) && +p !== process.pid).filter((p) => { try { return fs.readFileSync("/proc/" + p + "/environ", "utf8").split("\0").includes(TAG) && fs.readFileSync("/proc/" + p + "/cmdline", "utf8"); } catch (_) { return false; } });
const names = () => mine().map((p) => { try { return p + " " + fs.readFileSync("/proc/" + p + "/cmdline", "utf8").replace(/\0/g, " ").slice(0, 90); } catch (_) { return p; } });

const chromes = () => mine().filter((p) => { try { const a = fs.readFileSync("/proc/" + p + "/cmdline", "utf8"); return /\/chrome\0/.test(a) && !/--type=/.test(a); } catch (_) { return false; } }); // one per browser: not its helpers

function client(spec, env) {
  const p = cp.spawn(spec.command, spec.args, { cwd: T, env: Object.assign({}, env, spec.env), stdio: ["pipe", "pipe", "ignore"] }), w = new Map(); let b = "", id = 0;
  p.stdin.on("error", () => {}); p.on("exit", (c) => { for (const f of w.values()) f({ isError: true, content: [{ text: "the server exited, code " + c }] }); });
  p.stdout.on("data", (d) => { b += d; let n; while ((n = b.indexOf("\n")) >= 0) { let m; try { m = JSON.parse(b.slice(0, n)); } catch (_) {} b = b.slice(n + 1); const f = m && w.get(m.id); if (f) f(m.result || { isError: true, content: [{ text: JSON.stringify(m.error) }] }); } });
  const call = (method, params) => new Promise((r) => { const i = ++id; w.set(i, r); setTimeout(() => r({ isError: true, content: [{ text: "no answer to " + method }] }), 60000).unref(); p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: i, method, params }) + "\n"); });
  return { p, open: async () => { const r = await call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } }); p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n'); await call("tools/list", {}); return r; }, tool: (name, a) => call("tools/call", { name, arguments: a }) };
}

(async () => {
  for (const p of Object.values(S.PINNED)) { const r = cp.spawnSync("npx", ["-y", p, "--version"], { encoding: "utf8", timeout: 120000 }); console.log(p + (r.status === 0 ? "" : " did not install: " + r.stderr)); } // first: two npx downloads of one package at the same moment break each other
  const x = cp.spawn("Xvfb", ["-displayfd", "3", "-screen", "0", "1280x800x24"], { stdio: ["ignore", "ignore", "ignore", "pipe"] });
  const display = ":" + String(await new Promise((r) => x.stdio[3].once("data", r))).trim();
  const env = Object.assign({}, process.env, { DISPLAY: display, WAYLAND_DISPLAY: "", [TAG.split("=")[0]]: path.basename(T) });
  const windows = () => (cp.spawnSync("xwininfo", ["-display", display, "-root", "-tree"], { encoding: "utf8" }).stdout.match(/^.*"(google-chrome|chromium|chrome)".*$/gim) || []).length;
  const web = http.createServer((q, r) => { r.setHeader("content-type", "text/html"); r.end("<title>Real page</title><h1>hello</h1>"); }); await new Promise((r) => web.listen(0, "127.0.0.1", r));
  const url = "http://127.0.0.1:" + web.address().port + "/a?token=secret", cdt = { command: "npx", args: ["-y", S.PINNED.cdt, "--no-usage-statistics"] }, pw = { command: "npx", args: ["-y", S.PINNED.pw] };
  const go = async (h, spec, tool) => { const c = client(S.prepareServer("web", spec, h.context(T)), env); await c.open(); c.first = await c.tool(tool, { url }); return c; };
  const h = Host.create({ mode: "silent", home: T });
  let most = 0; const watch = setInterval(() => { most = Math.max(most, windows()); }, 250);
  try {
    { const v = Host.create({ mode: "visible", home: T }), c = await go(v, cdt, "new_page"); await sleep(1000); ok("the check works: a visible browser does show a window", windows() > 0, JSON.stringify(c.first).slice(0, 200)); c.p.stdin.end(); v.close(); for (let i = 0; i < 40 && mine().length; i++) await sleep(250); }
    most = 0;
    const all = await Promise.all([go(h, cdt, "new_page"), go(h, cdt, "new_page"), go(h, pw, "browser_navigate"), go(h, pw, "browser_navigate")]);
    all.forEach((c, i) => ok((i < 2 ? "chrome-devtools" : "playwright") + ", agent " + (i % 2 + 1) + " of 2 at once: opened the page", !c.first.isError && /Real page|127\.0\.0\.1/.test(JSON.stringify(c.first)), JSON.stringify(c.first).slice(0, 300)));
    ok("four separate real Chromes are running", chromes().length === 4, names().join("\n"));
    const shot = await h.show(); ok("/browser show: a real picture", !!shot.file && fs.statSync(shot.file).size > 1000, JSON.stringify(shot));
    ok("the log has the site without the query", h.log().length > 0 && h.log().every((l) => l.url === url.split("?")[0]));
    ok("no window at any moment", most === 0, String(most));
    h.stop(); for (let i = 0; i < 40 && chromes().length; i++) await sleep(250);
    ok("/browser stop: every Chrome is gone", !chromes().length, names().join("\n"));
    const again = await all[0].tool("new_page", { url }); ok("a later call opens a new one, still invisible", !again.isError && most === 0, JSON.stringify(again).slice(0, 200));
    h.close(); for (let i = 0; i < 40 && mine().length; i++) await sleep(250);
    ok("nothing is left running when Nexus closes", !mine().length, names().join("\n"));
  } catch (e) { ok("finished", false, e.stack); }
  clearInterval(watch); h.close(); web.close(); x.kill(); for (const p of mine()) try { process.kill(+p, "SIGKILL"); } catch (_) {}
  fs.rmSync(T, { recursive: true, force: true }); console.log(bad ? "\n" + bad + " failed" : "\nall passed"); process.exit(bad ? 1 : 0);
})();
