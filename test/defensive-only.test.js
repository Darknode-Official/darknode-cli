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
    const r = await DG.guardArgs("scan", ["evil.example.com", "--authorized"], { authorized: true, ownership: own });
    delete process.env.DARKNODE_AUTHORIZED;
    ok("--authorized / DARKNODE_AUTHORIZED / opts.authorized do not bypass", !r.allow);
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
    ok("the installer catalog has no sqlmap, hydra, hashcat or john", !/\b(sqlmap|hydra|hashcat|john)\b/.test(tools) && /nmap/.test(tools));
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
