"use strict";
// The scan log (lib/governance/scan-log.js): every scan Darknode itself runs or refuses is one
// JSON line in $DARKNODE_HOME/scan-log.jsonl. And the two checks left ungated (headers, cert)
// stay single requests. No network: ownership checkers are injected, servers are on loopback,
// and HOME / DARKNODE_HOME point at a temp dir.
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process");

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) pass++; else { fail++; console.log("  \x1b[31mFAIL\x1b[0m " + name); } };
const group = (t) => console.log("\n\x1b[1m" + t + "\x1b[0m");

const ROOT = path.join(__dirname, "..");
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "dn-scanlog-"));
const HOME_DIR = path.join(TMP, "dkhome");
process.env.DARKNODE_HOME = HOME_DIR;
const SL = require("../lib/governance/scan-log");
const O = require("../lib/governance/ownership");
const DG = require("../lib/governance/default-guard");
const SG = require("../lib/governance/shell-scan-guard");
const Scanners = require("../lib/toolkit/scanners");

const IFS = { lo: [{ address: "127.0.0.1", netmask: "255.0.0.0", family: "IPv4" }] };
const checker = (verified) => O.createOwnership({
  // a preloaded verified domain also has its TXT record published: check() looks it up live
  store: O.memoryStore({ tokens: Object.fromEntries(Object.keys(verified || {}).map((d) => [d, "t0k3n"])), verified: verified || {} }), interfaces: IFS, random: () => "t0k3n",
  resolveTxt: async (n) => { if (verified && verified[n.replace(/^_darknode-verify\./, "")]) return [["darknode-verify=t0k3n"]]; throw Object.assign(new Error("ENODATA"), { code: "ENODATA" }); },
  fetchText: async () => ({ status: 404, body: "" }),
});
const own = checker({ "example.com": { method: "dns", at: Date.now() } });
const LOG = path.join(HOME_DIR, "scan-log.jsonl");
const lines = (f) => { try { return fs.readFileSync(f || LOG, "utf8").split("\n").filter(Boolean); } catch (_) { return []; } };
const last = (f) => { const l = lines(f); return l.length ? JSON.parse(l[l.length - 1]) : null; };
const ENV = (extra) => Object.assign({}, process.env, { HOME: TMP, DARKNODE_HOME: path.join(TMP, "cli-home"), DARKNODE_ENGAGEMENT: "", NO_COLOR: "1", DARKNODE_NO_AUTOINSTALL: "1" }, extra || {});
const dn = (args, extra) => cp.spawnSync(process.execPath, [path.join(ROOT, "darknode.js")].concat(args), { encoding: "utf8", timeout: 30000, env: ENV(extra) });
// async, so a server in this process can answer while the CLI runs
const dnAsync = (args, extra, pre) => new Promise((res) => {
  const p = cp.spawn(process.execPath, (pre ? ["-r", pre] : []).concat([path.join(ROOT, "darknode.js")], args), { env: ENV(extra) });
  let out = ""; p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (out += d));
  const t = setTimeout(() => p.kill(), 30000);
  p.on("close", (code) => { clearTimeout(t); res({ code, out }); });
});

(async () => {
  group("the built-in scanners log every decision");
  {
    let r = await Scanners.tcpScan("127.0.0.1", [1], { ownership: own, timeout: 300, entry: "menu" });
    let e = last();
    ok("an allowed scan is logged: kind, target, scope, entry", !r.refused && e && e.kind === "scan" && e.target === "127.0.0.1" && e.decision === "allowed" && e.scope === "this-machine" && e.entry === "menu" && !isNaN(Date.parse(e.time)) && !e.reason);
    if (process.platform !== "win32") ok("the log file is mode 600", (fs.statSync(LOG).mode & 0o777) === 0o600);
    r = await Scanners.tcpScan("evil.example.org", [80], { ownership: own, entry: "cli" });
    e = last();
    ok("a refused scan is logged with the reason", r.refused && e.kind === "scan" && e.target === "evil.example.org" && e.decision === "refused" && /not proven/.test(e.reason) && e.entry === "cli" && !e.scope);
    r = await Scanners.quickScan("8.8.8.8", [53], { ownership: own, entry: "/scan" });
    e = last();
    ok("quickScan refusals are logged as quickscan from /scan", r.refused && e.kind === "quickscan" && e.target === "8.8.8.8" && e.entry === "/scan");
    const f = await Scanners.fuzzPaths("https://admin:hunter2@evil.example.org/x?token=abc123", ["a"], { ownership: own, entry: "menu" });
    e = last();
    ok("fuzz refusals are logged without the URL's password or query string", f.refused && e.kind === "fuzz" && e.target === "https://***@evil.example.org/x?…" && !/hunter2|abc123/.test(fs.readFileSync(LOG, "utf8")));
    const n = lines().length;
    await Scanners.tcpScan("evil.example.org", [80], { ownership: own });
    ok("a caller that names no entry point is still logged", lines().length === n + 1 && last().entry === "unknown");
  }

  group("the shell scanner guard logs what it lets through and what it refuses");
  {
    let n = lines().length;
    let r = await SG.checkCommand("nmap -p 22 www.example.com", { ownership: own, entry: "run_command" });
    let e = last();
    ok("an allowed scanner is logged with its proof (verified + domain)", r.allow && lines().length === n + 1 && e.kind === "shell:nmap" && e.target === "www.example.com" && e.decision === "allowed" && e.scope === "verified" && e.domain === "example.com" && e.entry === "run_command");
    n = lines().length;
    r = await SG.checkCommand("nuclei -u https://evil.example.org -H 'Authorization: Bearer s3cr3tT0KEN'", { ownership: own, entry: "!" });
    e = last();
    ok("a shell-guard refusal is logged: program, target, reason, entry", !r.allow && lines().length === n + 1 && e.kind === "shell:nuclei" && e.target === "https://evil.example.org" && e.decision === "refused" && /not proven/.test(e.reason) && e.entry === "!");
    ok("the command line is never logged (a header token stays out)", !/s3cr3tT0KEN|Authorization/.test(fs.readFileSync(LOG, "utf8")));
    n = lines().length;
    r = await SG.checkCommand("nmap $TARGET", { ownership: own, entry: "acp" });
    ok("a refusal with no checkable target is logged too", !r.allow && lines().length === n + 1 && last().kind === "shell:nmap" && last().entry === "acp");
    n = lines().length;
    r = await SG.checkCommand("bash -c 'nmap 127.0.0.1 localhost'", { ownership: own, entry: "agent:bisect" });
    ok("a scanner inside sh -c is logged once per target, not once per shell level", r.allow && lines().length === n + 2 && last().target === "localhost" && last().entry === "agent:bisect");
    n = lines().length;
    for (const c of ["ls -la", "npm test", "nmap --version", "which nmap", "grep -rn nmap lib/"]) await SG.checkCommand(c, { ownership: own, entry: "run_command" });
    ok("commands that run no scan are not logged", lines().length === n);
  }

  group("the CLI's active verbs log, and darknode scanlog reads the log");
  {
    let r = dn(["scanlog"]);
    ok("darknode scanlog on an empty log says so and names the file", r.status === 0 && /no scans recorded yet/.test(r.stdout) && r.stdout.includes(path.join(TMP, "cli-home", "scan-log.jsonl")));
    dn(["scan", "evil.example.org"]);
    dn(["nmap", "-iL", "hosts.txt"]);
    dn(["scan", "127.0.0.1", "1"]);
    const cl = lines(path.join(TMP, "cli-home", "scan-log.jsonl")).map((l) => JSON.parse(l));
    ok("darknode scan <unproven> is logged as refused from the cli", cl.some((e) => e.kind === "scan" && e.target === "evil.example.org" && e.decision === "refused" && e.entry === "cli"));
    ok("darknode nmap -iL is logged as refused", cl.some((e) => e.kind === "nmap" && e.decision === "refused" && /-iL/.test(e.reason)));
    ok("darknode scan 127.0.0.1 is logged once, as allowed", cl.filter((e) => e.kind === "scan" && e.target === "127.0.0.1" && e.decision === "allowed" && e.scope === "this-machine" && e.entry === "cli").length === 1);
    r = dn(["scanlog", "2"]);
    ok("darknode scanlog n lists the newest n entries", r.status === 0 && /newest 2/.test(r.stdout) && /REFUSED\s+nmap/.test(r.stdout) && /allowed\s+scan\s+127\.0\.0\.1\s+via cli\s+\(this-machine\)/.test(r.stdout));
  }

  group("a log that cannot be written never breaks or allows a scan");
  {
    const blocker = path.join(TMP, "not-a-dir");
    fs.writeFileSync(blocker, "x");
    process.env.DARKNODE_HOME = blocker; // mkdir under a regular file fails
    let threw = null, r1, r2, s1, s2;
    try {
      r1 = await Scanners.tcpScan("evil.example.org", [80], { ownership: own, entry: "cli" });
      r2 = await Scanners.tcpScan("127.0.0.1", [1], { ownership: own, timeout: 300, entry: "cli" });
      s1 = await SG.checkCommand("nmap evil.example.org", { ownership: own, entry: "!" });
      s2 = await SG.checkCommand("nmap 127.0.0.1", { ownership: own, entry: "!" });
    } catch (e) { threw = e; }
    process.env.DARKNODE_HOME = HOME_DIR;
    ok("no exception when the log cannot be written", threw === null);
    ok("a refused scan stays refused", r1 && r1.refused && s1 && !s1.allow);
    ok("an allowed scan still runs", r2 && !r2.refused && s2 && s2.allow);
    ok("record() reports the failure instead of throwing", SL.record({ kind: "scan", target: "x", decision: "refused" }, { file: path.join(blocker, "scan-log.jsonl") }) === false && SL.record({ kind: "scan" }, { file: TMP }) === false);
    const bh = path.join(TMP, "blocked-home");
    fs.mkdirSync(path.join(bh, "scan-log.jsonl"), { recursive: true }); // the log path is a directory: every append fails
    let cr = dn(["scan", "evil.example.org"], { DARKNODE_HOME: bh });
    ok("the CLI still refuses (exit 2) with an unwritable log", cr.status === 2 && /refused/.test(cr.stderr));
    cr = dn(["scan", "127.0.0.1", "1"], { DARKNODE_HOME: bh });
    ok("the CLI still scans this machine with an unwritable log", cr.status === 0 && /open port/.test(cr.stdout));
  }

  group("the log is capped");
  {
    ok("defaults: about 1 MB, at most 5,000 lines kept", SL.MAX_BYTES === 1024 * 1024 && SL.MAX_LINES === 5000);
    const f = path.join(TMP, "cap", "scan-log.jsonl");
    for (let i = 0; i < 300; i++) SL.record({ kind: "scan", target: "host" + i + ".example.com", decision: "refused", reason: "r".repeat(40), entry: "cli" }, { file: f, maxBytes: 4096, maxLines: 10 });
    const l = lines(f);
    ok("the file stays under the byte cap", fs.statSync(f).size <= 4096);
    ok("the newest entry is kept, the oldest are dropped, every line is whole JSON", JSON.parse(l[l.length - 1]).target === "host299.example.com" && JSON.parse(l[0]).target !== "host0.example.com" && l.every((x) => { try { JSON.parse(x); return true; } catch (_) { return false; } }));
    const g = path.join(TMP, "cap2", "scan-log.jsonl");
    for (let i = 0; i < 40; i++) SL.record({ kind: "scan", target: "h" + i, decision: "refused", entry: "cli" }, { file: g, maxBytes: 2000, maxLines: 5 });
    ok("a trim keeps at most the line cap", lines(g).length <= 5 + Math.ceil(2000 / 100) && lines(g).length < 40);
    if (process.platform !== "win32") ok("a trimmed log is still mode 600", (fs.statSync(f).mode & 0o777) === 0o600);
  }

  group("headers and cert stay single requests, so they stay ungated");
  {
    ok("headers and cert are not active (gated) commands", !DG.ACTIVE.has("headers") && !DG.ACTIVE.has("cert"));
    const http = require("http"), net = require("net");
    let hits = 0;
    const srv = http.createServer((req, res) => { hits++; res.writeHead(301, { Location: "/next", "X-Frame-Options": "DENY" }); res.end(); });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const r = await dnAsync(["headers", "http://127.0.0.1:" + srv.address().port + "/"]);
    srv.close();
    ok("darknode headers sends exactly one request (a redirect is reported, not followed)", hits === 1 && /^301 /m.test(r.out) && /\[\+\] X-Frame-Options/.test(r.out));

    let conns = 0;
    const tcp = net.createServer((s) => { conns++; s.destroy(); });
    await new Promise((res) => tcp.listen(0, "127.0.0.1", res));
    const pre = path.join(TMP, "tls-port.js"); // the inspector always dials 443: send that to the test listener
    fs.writeFileSync(pre, "const tls = require('tls'), real = tls.connect;\ntls.connect = function (o, ...a) { if (o && typeof o === 'object' && o.port === 443) o = Object.assign({}, o, { host: '127.0.0.1', port: +process.env.DN_TEST_TLS_PORT }); return real.call(this, o, ...a); };\n");
    const c = await dnAsync(["cert", "cert-test.example.com"], { DN_TEST_TLS_PORT: String(tcp.address().port) }, pre);
    tcp.close();
    ok("darknode cert opens exactly one connection (one handshake, no retry)", conns === 1 && c.code === 0);
  }

  fs.rmSync(TMP, { recursive: true, force: true });
  console.log("\n" + (fail ? "\x1b[31m" : "\x1b[32m") + pass + " passed, " + fail + " failed\x1b[0m  (scan log + single-request checks)");
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
