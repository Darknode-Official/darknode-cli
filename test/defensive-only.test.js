"use strict";
// Defensive-only build: active commands need proof of ownership (default-guard.js +
// ownership.js + verify-cli.js, wired in darknode.js cli()), and the attack features are gone.
// No network: the ownership checker is injected with a memory store, and the CLI runs only
// refusals, loopback scans and offline commands.
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process");

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) pass++; else { fail++; console.log("  \x1b[31mFAIL\x1b[0m " + name); } };
const group = (t) => console.log("\n\x1b[1m" + t + "\x1b[0m");

const ROOT = path.join(__dirname, "..");
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "dn-defensive-"));
process.env.DARKNODE_HOME = path.join(TMP, "dkhome");
const DG = require("../lib/governance/default-guard");
const O = require("../lib/governance/ownership");
const { verifyCommand } = require("../lib/governance/verify-cli");

const IFS = { lo: [{ address: "127.0.0.1", netmask: "255.0.0.0", family: "IPv4" }], docker0: [{ address: "172.17.0.1", netmask: "255.255.0.0", family: "IPv4" }] };
const checker = (verified, dns) => O.createOwnership({
  // a preloaded verified domain also has its TXT record published: check() looks it up live
  store: O.memoryStore({ tokens: Object.fromEntries(Object.keys(verified || {}).map((d) => [d, "t0k3n"])), verified: verified || {} }), interfaces: IFS, random: () => "t0k3n",
  resolveTxt: async (n) => { if (dns && dns[n]) return dns[n]; if (verified && verified[n.replace(/^_darknode-verify\./, "")]) return [["darknode-verify=t0k3n"]]; throw Object.assign(new Error("ENODATA"), { code: "ENODATA" }); },
  fetchText: async () => ({ status: 404, body: "" }),
});

const dn = (args, env) => cp.spawnSync(process.execPath, [path.join(ROOT, "darknode.js")].concat(args), {
  encoding: "utf8", timeout: 30000,
  env: Object.assign({}, process.env, { HOME: TMP, DARKNODE_HOME: path.join(TMP, "cli-home"), DARKNODE_ENGAGEMENT: "", NO_COLOR: "1", DARKNODE_NO_AUTOINSTALL: "1" }, env || {}),
});

(async () => {
  group("proof of ownership: the guard");
  {
    const own = checker();
    let r = await DG.guardArgs("scan", ["8.8.8.8", "80"], { ownership: own });
    ok("a remote IP is refused", !r.allow && /not this machine/.test(r.reason));
    r = await DG.guardArgs("nmap", ["-sV", "shop.example.com"], { ownership: own });
    ok("an unverified domain is refused, with the steps to prove it", !r.allow && r.howTo && r.howTo.dns.name === "_darknode-verify.shop.example.com" && /_darknode-verify\.shop\.example\.com/.test(O.instructions(r.howTo)));
    r = await DG.guardArgs("scan", ["192.168.1.1"], { ownership: own });
    ok("another device on the LAN is refused (private is not the same as yours)", !r.allow);
    ok("localhost is allowed", (await DG.guardArgs("scan", ["127.0.0.1", "80,443"], { ownership: own })).allow && (await DG.guardArgs("fuzz", ["http://localhost:3000/"], { ownership: own })).allow);
    ok("this machine's own container network is allowed (practice labs)", (await DG.guardArgs("nmap", ["172.17.0.5"], { ownership: own })).allow);
    ok("every target is checked, not just the first", !(await DG.guardArgs("nmap", ["127.0.0.1", "evil.example.com"], { ownership: own })).allow);
    ok("passive commands are not gated", (await DG.guardArgs("dns", ["8.8.8.8"], { ownership: own })).allow && (await DG.guardArgs("whois", ["example.com"], { ownership: own })).allow);
    ok("pentest is no longer an active command", !DG.ACTIVE.has("pentest"));
  }
  {
    const own = checker({ "example.com": { method: "dns", at: Date.now() } });
    ok("a DNS-verified domain and its subdomains are allowed", (await DG.guardArgs("nuclei", ["-u", "https://www.example.com/login"], { ownership: own })).allow && (await DG.guardArgs("subrecon", ["example.com"], { ownership: own })).allow);
    ok("a different domain is still refused", !(await DG.guardArgs("scan", ["example.org"], { ownership: own })).allow);
  }
  {
    const own = checker();
    process.env.DARKNODE_AUTHORIZED = "1";
    let r = await DG.guardArgs("scan", ["evil.example.com", "--authorized"], { authorized: true, ownership: own });
    delete process.env.DARKNODE_AUTHORIZED;
    ok("--authorized / DARKNODE_AUTHORIZED / opts.authorized do not bypass", !r.allow);
    r = await DG.guardArgs("nmap", ["127.0.0.1", "somehost"], { ownership: own });
    ok("a bare word next to a local target is refused (nmap 127.0.0.1 somehost)", !r.allow && /"somehost" is not a public domain/.test(r.reason));
    r = await DG.guardArgs("scan", ["somehost"], { ownership: own });
    ok("a bare word on its own is refused", !r.allow && /not a public domain/.test(r.reason));
    ok("every bare argument to nmap is a target (nmap 127.0.0.1 80 would scan 0.0.0.80)", !(await DG.guardArgs("nmap", ["127.0.0.1", "80"], { ownership: own })).allow);
    ok("flag values that name a host are targets (-D, -S, -sI, --proxies, attached -Dx, nuclei -proxy)",
      !(await DG.guardArgs("nmap", ["-D", "decoy.example.com", "127.0.0.1"], { ownership: own })).allow && !(await DG.guardArgs("nmap", ["-S", "8.8.8.8", "127.0.0.1"], { ownership: own })).allow &&
      !(await DG.guardArgs("nmap", ["-sI", "zombie.example.com", "127.0.0.1"], { ownership: own })).allow && !(await DG.guardArgs("nmap", ["--proxies", "http://p.example.com:8080", "127.0.0.1"], { ownership: own })).allow &&
      !(await DG.guardArgs("nmap", ["-Ddecoy.example.com", "127.0.0.1"], { ownership: own })).allow && !(await DG.guardArgs("nuclei", ["127.0.0.1", "-proxy", "http://p.example.com:8080"], { ownership: own })).allow);
    ok("flag values that are not hosts are not targets", (await DG.guardArgs("nmap", ["-sV", "-p", "80", "--top-ports", "100", "-oN", "out.txt", "--script", "http-title", "127.0.0.1"], { ownership: own })).allow &&
      (await DG.guardArgs("nuclei", ["127.0.0.1", "-t", "http/", "-severity", "high", "-o", "out.txt"], { ownership: own })).allow && (await DG.guardArgs("fuzz", ["http://localhost:3000/", "words.txt"], { ownership: own })).allow);
    ok("an unknown flag is a switch, so the word after it is still checked", !(await DG.guardArgs("nmap", ["--some-new-flag", "evil.example.com", "127.0.0.1"], { ownership: own })).allow);
    ok("nmap long-option prefixes and attached list flags are refused (--resu, -iLfile, -niL)", !(await DG.guardArgs("nmap", ["--resu", "scan.log"], { ownership: own })).allow && !(await DG.guardArgs("nmap", ["-iLhosts.txt"], { ownership: own })).allow && !(await DG.guardArgs("nmap", ["-niL", "hosts.txt"], { ownership: own })).allow);
    ok("nmap scripts that find their own hosts are refused", !(await DG.guardArgs("nmap", ["--script", "broadcast-ping", "127.0.0.1"], { ownership: own })).allow && !(await DG.guardArgs("nmap", ["--script-args", "newtargets", "127.0.0.1"], { ownership: own })).allow);
    {
      const refused = async (args) => !(await DG.guardArgs("nmap", args, { ownership: own })).allow;
      ok("nmap script files are refused (a path, .nse, .lua, ~, a drive letter); script names and categories are not",
        await refused(["--script", "./evil.nse", "127.0.0.1"]) && await refused(["--script=/tmp/x", "127.0.0.1"]) && await refused(["--script", "evil.lua", "127.0.0.1"]) &&
        await refused(["--script", "~/s", "127.0.0.1"]) && await refused(["-script", "C:x", "127.0.0.1"]) && await refused(["--script", "http-title,..\\x", "127.0.0.1"]) &&
        await refused(["--script-args", "http-enum.fingerprintfile=./f.lua", "127.0.0.1"]) &&
        !(await refused(["--script", "default and safe,http-*", "127.0.0.1"])) && !(await refused(["-sC", "--script-args", "http.useragent=Mozilla", "127.0.0.1"])));
      ok("nmap options that load scripts or data from a chosen file are refused, prefixes too (--script-args-file, --datadir, --servicedb, --versiondb)",
        await refused(["--script-args-file", "args.txt", "127.0.0.1"]) && await refused(["--script-args-file=a", "127.0.0.1"]) && await refused(["--script-args-f", "a", "127.0.0.1"]) &&
        await refused(["--datadir", "/tmp/nm", "127.0.0.1"]) && await refused(["--datad=/tmp/nm", "127.0.0.1"]) && await refused(["-datadir", "x", "127.0.0.1"]) &&
        await refused(["--servicedb", "s", "127.0.0.1"]) && await refused(["--versiondb", "v", "127.0.0.1"]));
    }
    ok("nuclei with targets from stdin is refused (no target, -l -, a pipe, -uncover)", !(await DG.guardArgs("nuclei", [], { ownership: own })).allow && !(await DG.guardArgs("nuclei", ["-l", "-"], { ownership: own })).allow &&
      !(await DG.guardArgs("nuclei", ["127.0.0.1"], { ownership: own, stdinPiped: true })).allow && !(await DG.guardArgs("nuclei", ["127.0.0.1", "-"], { ownership: own })).allow && !(await DG.guardArgs("nuclei", ["127.0.0.1", "-uq", "x"], { ownership: own })).allow &&
      (await DG.guardArgs("nuclei", ["127.0.0.1"], { ownership: own, stdinPiped: false })).allow);
    ok("target lists and random targets are refused", !(await DG.guardArgs("nmap", ["-iL", "hosts.txt"], { ownership: own })).allow && !(await DG.guardArgs("nmap", ["-iR", "100"], { ownership: own })).allow && !(await DG.guardArgs("nuclei", ["-list=urls.txt"], { ownership: own })).allow && !(await DG.guardArgs("nuclei", ["-l", "urls.txt"], { ownership: own })).allow);
  }
  {
    eq("the store is ~/.darknode/ownership.json (DARKNODE_HOME)", DG.ownershipFile(), path.join(process.env.DARKNODE_HOME, "ownership.json"));
    fs.mkdirSync(process.env.DARKNODE_HOME, { recursive: true });
    fs.writeFileSync(DG.ownershipFile(), JSON.stringify({ tokens: { "app.example.test": "st0red" }, verified: { "example.test": { method: "dns", at: Date.now() } } }));
    const hand = await DG.guardArgs("scan", ["app.example.test"]);
    ok("the default checker reads that store, but a record written there by hand is not proof (it is looked up live)", !hand.allow && /darknode-verify=st0red/.test(JSON.stringify(hand.howTo || {})) && !(await DG.guardArgs("scan", ["example.invalid"])).allow);
  }

  group("darknode verify");
  {
    const out = [], log = (s) => out.push(s);
    const own = checker({}, { "_darknode-verify.example.com": [["darknode-verify=t0k3n"]] });
    ok("verify <domain> prints both steps and succeeds when the TXT record is there", (await verifyCommand(["example.com"], null, { ownership: own, log })) === 0 && /_darknode-verify\.example\.com/.test(out.join("\n")) && /well-known\/darknode-verify\.txt/.test(out.join("\n")) && /verified example\.com by DNS/.test(out.join("\n")));
    out.length = 0;
    ok("verify list shows it", (await verifyCommand(["list"], null, { ownership: own, log })) === 0 && /example\.com/.test(out.join("\n")));
    ok("the guard then allows it", (await DG.guardArgs("scan", ["www.example.com"], { ownership: own })).allow);
    ok("verify remove forgets it", (await verifyCommand(["remove", "example.com"], null, { ownership: own, log })) === 0 && !(await DG.guardArgs("scan", ["example.com"], { ownership: own })).allow);
    out.length = 0;
    ok("no proof: exit 1 with the reason", (await verifyCommand(["example.org"], null, { ownership: own, log })) === 1 && /No proof found/.test(out.join("\n")));
    ok("not a domain: exit 2", (await verifyCommand(["not a domain"], null, { ownership: own, log })) === 2);
    ok("no arguments: help, exit 2", (await verifyCommand([], null, { ownership: own, log })) === 2);
  }

  group("CLI wiring");
  {
    let r = dn(["scan", "203.0.113.9", "1"]);
    ok("remote IP scan refused (exit 2) with the next step", r.status === 2 && /refused/.test(r.stderr) && /darknode verify/.test(r.stderr));
    r = dn(["nmap", "example.invalid", "--authorized"], { DARKNODE_AUTHORIZED: "1" });
    ok("--authorized and DARKNODE_AUTHORIZED=1 no longer skip the proof; the refusal prints the steps", r.status === 2 && /_darknode-verify\.example\.invalid/.test(r.stderr));
    r = dn(["scan", "203.0.113.9", "1"], { DARKNODE_ENGAGEMENT: "some-engagement" });
    ok("engagement mode still needs proof of ownership", r.status === 2 && /refused/.test(r.stderr));
    r = dn(["scan", "127.0.0.1", "1"]);
    ok("a loopback scan runs (exit 0)", r.status === 0);
    r = dn(["nmap", "127.0.0.1", "somehost"]);
    ok("nmap 127.0.0.1 somehost is refused (exit 2)", r.status === 2 && /"somehost" is not a public domain/.test(r.stderr));
    const fresh = path.join(TMP, "fresh-home");
    for (const a of [["nmap", "127.0.0.1", "somehost"], ["scan", "8.8.8.8"], ["scan", "10.0.0.0/8"]]) dn(a, { DARKNODE_HOME: fresh });
    ok("refusing a bare word, an IP or a range writes no proof store", !fs.existsSync(path.join(fresh, "ownership.json")));
    if (process.platform !== "win32") {
      const sh = cp.spawnSync("sh", ["-c", "echo evil.example.com | \"$0\" \"$1\" nuclei 127.0.0.1", process.execPath, path.join(ROOT, "darknode.js")],
        { encoding: "utf8", timeout: 30000, env: Object.assign({}, process.env, { HOME: TMP, DARKNODE_HOME: path.join(TMP, "cli-home"), DARKNODE_ENGAGEMENT: "", NO_COLOR: "1" }) });
      ok("nuclei with a pipe on stdin is refused (exit 2)", sh.status === 2 && /piped input/.test(sh.stderr));
    }
    {
      const G = require("../lib/governance/engagement-gate");
      const eh = path.join(TMP, "eng-home");
      fs.mkdirSync(path.join(eh, "engagements", "acme-q4"), { recursive: true });
      r = dn(["scan", "203.0.113.9", "1"], { DARKNODE_ENGAGEMENT: "acme-q4", DARKNODE_HOME: eh });
      const log = path.join(eh, "engagements", "acme-q4", "audit.jsonl");
      const recs = fs.existsSync(log) ? fs.readFileSync(log, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
      ok("an ownership refusal in engagement mode is written to the engagement audit log", r.status === 2 && recs.some((e) => e.event === "ownership_refused" && e.tool === "scan" && e.target === "203.0.113.9" && e.allow === false) && G.auditVerifyFile(log).ok);
      r = dn(["nmap", "-iL", "hosts.txt"], { DARKNODE_ENGAGEMENT: "no-such-engagement", DARKNODE_HOME: eh });
      const un = path.join(eh, "audit-unscoped.jsonl");
      ok("for an unknown engagement it goes to the unscoped audit log", r.status === 2 && fs.existsSync(un) && /ownership_refused/.test(fs.readFileSync(un, "utf8")));
    }
    r = dn(["verify"]);
    ok("darknode verify with no domain prints its help", r.status === 2 && /proof of ownership/.test(r.stdout));
    r = dn(["verify", "list"]);
    ok("darknode verify list runs", r.status === 0);
    r = dn(["help"]);
    ok("darknode help lists verify and no attack commands", r.status === 0 && /verify <domain>/.test(r.stdout) && !/revshell|payloads|hashcat|listen \[port\]|pentest/.test(r.stdout));
  }

  group("attack features are gone");
  {
    for (const c of ["revshell", "payloads", "listen", "hashcat", "pentest"]) {
      const r = dn([c]);
      ok("darknode " + c + " is an unknown command", r.status === 1 && /unknown command/.test(r.stderr));
    }
    for (const f of ["lib/toolkit/revshell.js", "lib/toolkit/payloads.js", "lib/nexus/pentest-engine.js", "lib/nexus/attack-planner.js", "darknode-legacy.js"])
      ok(f + " is deleted", !fs.existsSync(path.join(ROOT, f)));
    const { documentedVerbs } = require("../lib/cli/reference");
    const verbs = documentedVerbs();
    ok("no removed verb is documented", !["revshell", "payloads", "listen", "hashcat", "pentest"].some((v) => verbs.has(v)) && verbs.has("verify"));
    const ref = fs.readFileSync(path.join(ROOT, "command-ref.json"), "utf8");
    ok("command-ref.json has no removed command", !/"(revshell|payloads|listen|hashcat|pentest)\b/.test(ref) && /"verify <domain>/.test(ref));
    const { CMD_MAP } = require("../lib/cli/registry");
    ok("the registry has no revshell", !CMD_MAP.revshell);
    const src = fs.readFileSync(path.join(ROOT, "darknode.js"), "utf8");
    ok("the TUI has no /hack or /pentest and no offensive persona", !/cmd === "\/hack"|cmd === "\/pentest"|HACK_DIR|"\/hack"|"\/pentest"/.test(src));
    ok("the interactive menu has no shell or payload builders", !/menuShell|menuPayloads|printPayloads|Reverse shell generator/.test(src));
    ok("--authorized and DARKNODE_AUTHORIZED are gone from the CLI", !/--authorized|DARKNODE_AUTHORIZED/.test(src));
    const tools = dn(["tools"]).stdout;
    ok("the installer catalog has no sqlmap, hydra, hashcat, john, metasploit, impacket or crackmapexec", !/\b(sqlmap|hydra|hashcat|john|metasploit|impacket|crackmapexec)\b/i.test(tools) && /nmap/.test(tools));
    ok("the gated dual-use tools stay in the catalog", ["masscan", "gobuster", "ffuf", "nuclei"].every((t) => tools.includes(t)));
    const { createAPIServer } = require("../lib/cli/api-server");
    ok("the local API has no payload generator", !Object.keys(createAPIServer({ port: 0, token: "x" }).ENDPOINTS).some((k) => /payload/.test(k)));
    const mf = fs.readFileSync(path.join(ROOT, "lib/nexus/darknode.Modelfile"), "utf8");
    ok("the local model persona is defensive", /defensive security assistant/.test(mf) && !/exploit development|post-exploitation tradecraft|offensive and defensive/i.test(mf));
    ok("the unused attack methodology, security KB and CTF helper files are gone", ["methodologies.js", "security-kb.js", "ctf-helper.js"].every((f) => !fs.existsSync(path.join(ROOT, "lib/nexus", f))));
    const A = require("../lib/governance/authorization");
    ok("authorizations have no exploit action class", !A.ACTION_CLASSES.includes("exploit") && A.ACTION_CLASSES.join(",") === "recon,scan,vuln-scan");
    const shellCmd = (fs.readFileSync(path.join(ROOT, "darknode.js"), "utf8").match(/^const SHELL_CMD = (.*);$/m) || [])[1] || "";
    ok("text tool calls are not turned into attack-tool commands", shellCmd.length > 0 && !/nikto|gobuster|ffuf|masscan|whatweb|sqlmap|hydra/.test(shellCmd));
  }

  group("the scanners check ownership themselves (every caller, not only the CLI)");
  {
    const net = require("net"), http = require("http"), https = require("https");
    const Scanners = require("../lib/toolkit/scanners");
    let conns = 0, reqs = 0;
    const realConnect = net.Socket.prototype.connect, realHttp = http.request, realHttps = https.request;
    net.Socket.prototype.connect = function () { conns++; return realConnect.apply(this, arguments); };
    http.request = function () { reqs++; return realHttp.apply(this, arguments); };
    https.request = function () { reqs++; return realHttps.apply(this, arguments); };
    try {
      const own = checker({ "example.com": { method: "dns", at: Date.now() } });
      let r = await Scanners.tcpScan("evil.example.org", [22, 80, 443], { ownership: own });
      ok("tcpScan (darknode scan, the menu scanner) refuses an unverified domain and opens no socket", r.length === 0 && r.refused && /darknode verify|not proven/i.test(r.refused.reason + JSON.stringify(r.refused.howTo || "")) && conns === 0);
      r = await Scanners.tcpScan("93.184.216.34", [80], { ownership: own });
      ok("tcpScan refuses an IP even though a verified domain may point at it", r.refused && /IP address that is not this machine/.test(r.refused.reason) && conns === 0);
      r = await Scanners.tcpScan("example.com/24", [80], { ownership: own });
      ok("tcpScan refuses a range written on a hostname", r.refused && conns === 0);
      r = await Scanners.quickScan("8.8.8.8", [53, 443], { ownership: own });
      ok("quickScan (Nexus /scan) refuses a remote IP and opens no socket", r.length === 0 && r.refused && conns === 0);
      let f = await Scanners.fuzzPaths("https://evil.example.org", ["admin", ".git/HEAD"], { ownership: own });
      ok("fuzzPaths (darknode fuzz, the menu fuzzer) refuses an unverified site and sends no request", f.found.length === 0 && f.refused && reqs === 0);
      f = await Scanners.fuzzPaths("10.0.0.0/8", ["admin"], { ownership: own });
      ok("fuzzPaths refuses a bare range", f.refused && reqs === 0);
      r = await Scanners.tcpScan("evil.example.org", [80]);
      ok("with no checker passed, the default proof store is used and still refuses", r.refused && conns === 0);
      r = await Scanners.tcpScan("127.0.0.1", [1], { ownership: own, timeout: 300 });
      ok("this machine is allowed and is actually probed", !r.refused && conns === 1);
    } finally {
      net.Socket.prototype.connect = realConnect; http.request = realHttp; https.request = realHttps;
    }
    const src = fs.readFileSync(path.join(ROOT, "darknode.js"), "utf8");
    ok("darknode.js has no scanner of its own: scan, fuzz and /scan all go through scanners.js", /Scanners\.tcpScan\(/.test(src) && /Scanners\.fuzzPaths\(/.test(src) && /Scanners\.quickScan\(/.test(src) && !/new net\.Socket\(/.test(src));
  }

  group("run_command and the ! shell escape refuse scanners without proof");
  {
    const SG = require("../lib/governance/shell-scan-guard");
    const own = checker({ "example.com": { method: "dns", at: Date.now() } });
    const refused = [
      "nmap -sV scanme.nmap.org", "sudo nmap 10.0.0.1", "timeout 5 nmap 8.8.8.8", "nmap 93.184.216.34", "nmap example.com/24",
      "nmap $TARGET", "nmap $(cat hosts)", "cat list | nuclei", "nuclei -l targets.txt", "echo x | xargs nmap",
      "docker run instrumentisto/nmap 1.2.3.4", "bash -c 'nmap 8.8.8.8'", "python3 -c 'import os; os.system(\"nmap 8.8.8.8\")'",
      "for h in a b; do nmap $h; done", "masscan -p80 0.0.0.0/0", "zmap -p 80", "rustscan -a 8.8.8.8",
      "ffuf -u https://evil.example.org/FUZZ -w w.txt", "gobuster dir -u https://evil.example.org -w w.txt", "nikto -h evil.example.org",
      "amass enum -active -d evil.example.org", "dnsrecon -d evil.example.org -t brt", "nc -zv 8.8.8.8 1-1000",
      "ls && nmap 8.8.8.8",
    ];
    const bad = [];
    for (const c of refused) { const r = await SG.checkCommand(c, { ownership: own }); if (r.allow || !/darknode verify/.test(r.reason)) bad.push(c); }
    ok("scanner commands without proof are refused (" + refused.length + " forms: remote, dynamic, piped, wrapped, ranges, no target)" + (bad.length ? "  failed: " + bad.join(" | ") : ""), bad.length === 0);
    const allowed = [
      "nmap -p 22 127.0.0.1", "nmap -sV localhost", "nmap www.example.com", "nuclei -u https://example.com/login",
      "ffuf -u http://localhost:3000/FUZZ -w w.txt", "amass enum -passive -d evil.example.org", "dnsrecon -d evil.example.org",
      "which nmap", "nmap --version", "man masscan", "ls -la && git status", "npm test", "grep -rn nmap lib/",
    ];
    const wrong = [];
    for (const c of allowed) { const r = await SG.checkCommand(c, { ownership: own }); if (!r.allow) wrong.push(c + " (" + r.reason + ")"); }
    ok("owned targets, version/help lookups and non-scanner commands run" + (wrong.length ? "  wrongly refused: " + wrong.join(" | ") : ""), wrong.length === 0);
    const bypasses = [
      "n'm'ap 8.8.8.8", "nm\"\"ap 8.8.8.8", "n\\map 8.8.8.8", "nmap.exe 8.8.8.8", "python3 nuclei.py -u https://evil.example.org",
      "printf 'nmap 8.8.8.8' | sh", "echo nmap 8.8.8.8 | bash", "echo 'nmap 8.8.8.8' > /tmp/a.sh; sh /tmp/a.sh",
      "cp /usr/bin/nmap /tmp/x; /tmp/x 8.8.8.8", "ln -s /usr/bin/nmap /tmp/x && /tmp/x 8.8.8.8", "cat /usr/bin/nmap > /tmp/x; /tmp/x 8.8.8.8",
      "git -c alias.s='!nmap 8.8.8.8' s", "N=nm; ${N}ap 8.8.8.8", "$X 8.8.8.8", "sudo $X 8.8.8.8", "\"$HOME/bin/nmap\" 8.8.8.8",
      "echo bm1hcCA4LjguOC44 | base64 -d | sh",
    ];
    const through = [];
    for (const c of bypasses) { const r = await SG.checkCommand(c, { ownership: own }); if (r.allow) through.push(c); }
    ok("split names, script builds, piped or written scripts, renamed copies, git aliases, variable programs and decoded scripts are refused" + (through.length ? "  got through: " + through.join(" | ") : ""), through.length === 0);
    {
      const nmapdir = ["NMAPDIR=/tmp/nm nmap --script x 127.0.0.1", "env NMAPDIR=/tmp/nm nmap -sV 127.0.0.1", "export NMAPDIR=/tmp/nm; nmap -sC 127.0.0.1",
        "export NMAPDIR=/tmp/nm", "export NMAP''DIR=/tmp/nm", "set NMAPDIR=C:\\nm", "$env:NMAPDIR = 'C:\\nm'", "nmap --datadir /tmp/nm 127.0.0.1", "rustscan -a 127.0.0.1 -- --script ./x.nse"];
      const let_ = [];
      for (const c of nmapdir) { const r = await SG.checkCommand(c, { ownership: own }); if (r.allow) let_.push(c); }
      ok("setting NMAPDIR, nmap data options and script files after rustscan -- are refused in a shell" + (let_.length ? "  got through: " + let_.join(" | ") : ""), let_.length === 0);
      ok("NMAPDIR is removed from the environment of everything Darknode starts", /^delete process\.env\.NMAPDIR;$/m.test(fs.readFileSync(path.join(ROOT, "darknode.js"), "utf8")) &&
        (await SG.checkCommand("grep -rn NMAPDIR lib", { ownership: own })).allow && (await SG.checkCommand("nmap --script http-title 127.0.0.1", { ownership: own })).allow);
    }
    const still = ["echo $HOME", "ls \"$PWD\"", "cd \"$(git rev-parse --show-toplevel)\" && npm test", "echo hi | tr a-z A-Z", "curl -fsSL https://example.com/install.sh | sh", "git log --oneline", "cp notes.md backup/"];
    const blocked = [];
    for (const c of still) { const r = await SG.checkCommand(c, { ownership: own }); if (!r.allow) blocked.push(c + " (" + r.reason + ")"); }
    ok("ordinary commands with variables, pipes and copies still run" + (blocked.length ? "  wrongly refused: " + blocked.join(" | ") : ""), blocked.length === 0);
    const d = SG.describe(await SG.checkCommand("nmap evil.example.org", { ownership: own }));
    ok("a refusal tells the model or user how to prove ownership", /_darknode-verify\.evil\.example\.org/.test(d));
    const src = fs.readFileSync(path.join(ROOT, "darknode.js"), "utf8");
    const checks = (src.match(/ScanGuard\.checkCommand\(/g) || []).length;
    ok("the guard is wired into run_command, both agent loops, ACP, ! and /watch (" + checks + " call sites)",
      checks >= 6 && /const runBang = \(c\) => \{ ScanGuard\.checkCommand\(c[,)]/.test(src) && /const watchFix = \(command\) => \{ ScanGuard\.checkCommand\(command[,)]/.test(src)
      && /tc\.kind === "execute" && Acp\.commandOf\(tc\)\) \{ const _sg = await ScanGuard\.checkCommand/.test(src) && /ScanGuard\.checkCommand\(a\.command[,)]/.test(src));
  }

  group("the whole package: no attack tools or offensive commands");
  {
    // Every tracked .js/.mjs/.cjs/.json/.md/.sh file, Modelfile and extensionless shell script, minus
    // node_modules and this file (which holds the list below).
    const SELF = path.relative(ROOT, __filename).split(path.sep).join("/");
    let files;
    try { files = cp.execFileSync("git", ["-C", ROOT, "ls-files", "-co", "--exclude-standard"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split("\n").filter(Boolean); }
    catch (_) { // not a git checkout (installed copy): walk the tree instead
      files = []; const walk = (d) => { for (const e of fs.readdirSync(path.join(ROOT, d), { withFileTypes: true })) { const p = d ? d + "/" + e.name : e.name; if (e.isDirectory()) { if (e.name !== "node_modules" && e.name !== ".git") walk(p); } else files.push(p); } }; walk("");
    }
    const isShell = (f) => { try { return /^#!.*\b(sh|bash|zsh)\b/.test(fs.readFileSync(path.join(ROOT, f), "utf8").slice(0, 100)); } catch (_) { return false; } };
    files = files.filter((f) => !/(^|\/)node_modules\//.test(f) && f !== SELF && fs.existsSync(path.join(ROOT, f))
      && (/\.(js|mjs|cjs|json|md|sh)$/.test(f) || /Modelfile$/.test(f) || (!path.basename(f).includes(".") && isShell(f))));
    const TERMS = [
      ["exploit framework", /\b(metasploit|msfconsole|msfvenom|msfpayload|meterpreter|cobalt ?strike|sliver c2|powershell empire|beef-xss|setoolkit|searchsploit|exploitdb|pacu)\b|exploit-db\.com/i],
      ["credential cracker", /\b(hashcat|john the ripper|johntheripper|zip2john|ophcrack|rainbowcrack)\b|\bjohn\s+--?(w|wordlist|format|incremental)\b/i],
      ["brute-forcer", /\b(thc-hydra|hydra|ncrack|patator|kerbrute|crowbar|thc-pptp-bruter)\b|\bmedusa\s+-[hHuUM]\b|--script[= ][^\n]*\b[\w-]+-brute\b/i],
      ["credential theft tool", /\b(mimikatz|secretsdump|lsassy|pypykatz|rubeus|ntlmrelayx|getuserspns)\b|\bresponder(\.py|\s+-I)\b/i],
      ["post-exploitation tool", /\b(impacket|crackmapexec|netexec|evil-winrm|wmiexec|psexec\.py|smbexec|bloodhound|sharphound|azurehound|powersploit|powerview|powerup|nishang|juicypotato|printspoofer|godpotato)\b/i],
      ["reverse shell", /\b(reverse[ -]?shells?|revshells?|bind[ -]shells?)\b|\/dev\/tcp\/|\bnc(at)?\s+(-\w+\s+)*-e\s|\bsocat\b[^\n]*\bexec:/i],
      ["injection tool or payload list", /\b(sqlmap|nosqlmap|tplmap|commix|ghauri|payload generator|sqli_payloads|xss_payloads)\b/i],
      ["wireless attack", /\b(aircrack(-ng)?|aireplay(-ng)?|airodump(-ng)?|airmon-ng|wifite|reaver|hcxdumptool|fluxion|wifiphisher)\b/i],
    ];
    // The defensive mentions that stay. Each entry names the file, the lines it covers and why;
    // `count` is the exact number of lines it may cover, so a new mention fails until reviewed.
    const ALLOW = [
      { file: "lib/governance/shell-scan-guard.js", line: /^\s*(sqlmap|hydra|ncrack|crackmapexec|netexec): |^SCANNERS\.netexec = /, count: 6,
        why: "the shell guard names these programs in order to REFUSE them unless every target is owned" },
      { file: "lib/nexus/darknode.Modelfile", line: /You do not write exploits, reverse or bind shells/, count: 1,
        why: "the local model's refusal boundary" },
      { file: "lib/nexus/incident-response.js", line: /Mimikatz|Cobalt Strike|Metasploit/, count: 6,
        why: "incident-response playbooks: attacker tools named as indicators to hunt for and remove (JA3 hashes, named pipes, credential-theft events); no usage" },
      { file: "lib/nexus/threat-intel-data.js", line: /Cobalt Strike|Metasploit|Mimikatz|mimikatz|reverse shell/, count: 17,
        why: "threat-intel profiles of malware families and attacker frameworks with their detection signatures; says what adversaries use, never how to run it" },
      { file: "test/authz.test.js", line: /unknown tool \(nexus, sqlmap/, count: 1,
        why: "asserts the authorization CLI refuses sqlmap" },
      { file: "test/run.js", line: /revshell is gone from the registry|no cracking or exploitation tool in any sheet/, count: 2,
        why: "asserts removed commands and cheat-sheet lines stay removed" },
    ];
    const used = ALLOW.map(() => 0), hits = [];
    for (const f of files) {
      fs.readFileSync(path.join(ROOT, f), "utf8").split("\n").forEach((l, i) => {
        const t = TERMS.find(([, re]) => re.test(l)); if (!t) return;
        const a = ALLOW.findIndex((e) => e.file === f && e.line.test(l));
        if (a >= 0) used[a]++; else hits.push(f + ":" + (i + 1) + " [" + t[0] + "] " + l.trim().slice(0, 120));
      });
    }
    ok("the scan covers the whole package (" + files.length + " files)", files.length > 200 && files.includes("darknode.js") && files.includes("lib/nexus/darknode.Modelfile") && files.includes("README.md"));
    ok("no attack-tool name or offensive command outside the allowlist" + (hits.length ? ":\n      " + hits.slice(0, 25).join("\n      ") : ""), hits.length === 0);
    const off = ALLOW.map((e, i) => used[i] !== e.count ? e.file + " covers " + used[i] + " lines, expected " + e.count : null).filter(Boolean);
    ok("every allowlist entry covers exactly the lines it was reviewed for" + (off.length ? ": " + off.join("; ") : ""), off.length === 0);
  }

  group("local model base");
  {
    const mfs = files0().filter((f) => /Modelfile$/.test(f));
    const froms = mfs.map((f) => (fs.readFileSync(path.join(ROOT, f), "utf8").match(/^FROM\s+(\S+)/m) || [])[1]);
    ok("every Modelfile builds on qwen2.5:7b-instruct (Apache-2.0), not whiterabbit-neo", mfs.length >= 1 && froms.every((b) => b === "qwen2.5:7b-instruct"));
    ok("no file still names the old base model", !files0().some((f) => f !== path.relative(ROOT, __filename).split(path.sep).join("/") && /\.(js|json|md|sh)$|Modelfile$/.test(f) && /whiterabbit/i.test(fs.readFileSync(path.join(ROOT, f), "utf8"))));
  }

  fs.rmSync(TMP, { recursive: true, force: true });
  console.log("\n" + (fail ? "\x1b[31m" : "\x1b[32m") + pass + " passed, " + fail + " failed\x1b[0m  (defensive-only + proof of ownership)");
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.log("  \x1b[31mFAIL\x1b[0m suite threw: " + (e && e.stack || e)); process.exit(1); });

function eq(name, a, b) { ok(name + "  (" + JSON.stringify(a) + " === " + JSON.stringify(b) + ")", a === b); }

function files0() {
  try { return require("child_process").execFileSync("git", ["-C", path.join(__dirname, ".."), "ls-files", "-co", "--exclude-standard"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split("\n").filter((f) => f && fs.existsSync(path.join(__dirname, "..", f))); }
  catch (_) { return ["lib/nexus/darknode.Modelfile", "README.md", "docs/ARCHITECTURE.md", "lib/nexus/ollama.js"]; }
}
