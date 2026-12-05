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
  store: O.memoryStore({ tokens: {}, verified: verified || {} }), interfaces: IFS, random: () => "t0k3n",
  resolveTxt: async (n) => { if (dns && dns[n]) return dns[n]; throw Object.assign(new Error("ENODATA"), { code: "ENODATA" }); },
  resolveAddrs: async () => [], fetchText: async () => ({ status: 404, body: "" }),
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
    ok("nuclei with targets from stdin is refused (no target, -l -, a pipe, -uncover)", !(await DG.guardArgs("nuclei", [], { ownership: own })).allow && !(await DG.guardArgs("nuclei", ["-l", "-"], { ownership: own })).allow &&
      !(await DG.guardArgs("nuclei", ["127.0.0.1"], { ownership: own, stdinPiped: true })).allow && !(await DG.guardArgs("nuclei", ["127.0.0.1", "-"], { ownership: own })).allow && !(await DG.guardArgs("nuclei", ["127.0.0.1", "-uq", "x"], { ownership: own })).allow &&
      (await DG.guardArgs("nuclei", ["127.0.0.1"], { ownership: own, stdinPiped: false })).allow);
    ok("target lists and random targets are refused", !(await DG.guardArgs("nmap", ["-iL", "hosts.txt"], { ownership: own })).allow && !(await DG.guardArgs("nmap", ["-iR", "100"], { ownership: own })).allow && !(await DG.guardArgs("nuclei", ["-list=urls.txt"], { ownership: own })).allow && !(await DG.guardArgs("nuclei", ["-l", "urls.txt"], { ownership: own })).allow);
  }
  {
    eq("the store is ~/.darknode/ownership.json (DARKNODE_HOME)", DG.ownershipFile(), path.join(process.env.DARKNODE_HOME, "ownership.json"));
    fs.mkdirSync(process.env.DARKNODE_HOME, { recursive: true });
    fs.writeFileSync(DG.ownershipFile(), JSON.stringify({ tokens: {}, verified: { "example.test": { method: "dns", at: Date.now() } } }));
    ok("the default checker reads that store", (await DG.guardArgs("scan", ["app.example.test"])).allow && !(await DG.guardArgs("scan", ["example.invalid"])).allow);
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
    const kb = require("../lib/nexus/security-kb");
    ok("the security KB has no shells, default logins or attack payloads", !kb.REVERSE_SHELLS && !kb.DEFAULT_CREDS && kb.ATTACK_PATTERNS.every((p) => !("payload" in p) && p.prevention) && kb.COMMON_VULNS.every((v) => !("exploitation" in v) && v.remediation));
    const M = require("../lib/nexus/methodologies");
    ok("the methodology has no exploitation phases; AD keeps only detection indicators", !M.PENTEST_METHODOLOGY.some((p) => /Exploitation/.test(p.phase)) && M.AD_METHODOLOGY.every((p) => p.techniques.every((t) => !t.command && t.indicators)));
  }

  fs.rmSync(TMP, { recursive: true, force: true });
  console.log("\n" + (fail ? "\x1b[31m" : "\x1b[32m") + pass + " passed, " + fail + " failed\x1b[0m  (defensive-only + proof of ownership)");
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.log("  \x1b[31mFAIL\x1b[0m suite threw: " + (e && e.stack || e)); process.exit(1); });

function eq(name, a, b) { ok(name + "  (" + JSON.stringify(a) + " === " + JSON.stringify(b) + ")", a === b); }
