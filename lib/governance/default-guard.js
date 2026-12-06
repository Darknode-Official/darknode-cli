"use strict";
// NX-002 — default-posture guard: proof of ownership for active commands.
//
// Commands that actively probe a host (port scan, content fuzz, vuln templates,
// subdomain probing) run only against targets the user has PROVEN they own:
// this machine (loopback, its own addresses, its own VM and container networks)
// or a domain verified with a DNS TXT record or a /.well-known file
// (`darknode verify <domain>`, lib/governance/ownership.js). An IP address that is not
// this machine is refused, even one a verified domain points at. There is no flag or environment variable
// that skips this: a box the user ticks is not proof. Engagement mode
// (DARKNODE_ENGAGEMENT) adds its signed scope gate ON TOP of this check.
// Passive lookups over public data (dns/whois/cert/headers/subs) are not gated.
//
// isLocalTarget() is a separate, older test (private/loopback address or local
// name) kept for SSRF protection in the HTTP fetch tools.
const { ipToInt, inCidr, cidrCalc } = require("../toolkit/scanutil");

// Commands that reach out and touch the target host itself.
// subrecon is active (engagement-gate.js classifies it cls:"scan") — it probes
// every discovered subdomain over HTTP, so it belongs here or it slips the gate.
const ACTIVE = new Set(["scan", "nmap", "nuclei", "fuzz", "subrecon"]);

// RFC1918 + loopback + link-local + CGNAT + "this host" — i.e. your own infra.
const PRIVATE_V4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8"];
// Hostname suffixes that are, by convention, local/non-public.
const LOCAL_SUFFIX = /(^|\.)(localhost|local|internal|intranet|lan|test|example|invalid|localdomain)$/i;

// Reduce a raw argument (url / host:port / userinfo@host / [v6]) to a bare host.
function hostOf(raw) {
  let s = String(raw || "").trim();
  if (!s) return "";
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, ""); // scheme://
  s = s.replace(/[/\\?#].*$/, "");               // path / query / fragment (URL() treats a backslash as "/": http://evil.com\@127.0.0.1 is evil.com)
  s = s.replace(/^[^@]*@/, "");                  // userinfo@
  if (s[0] === "[") { const m = s.match(/^\[([^\]]+)\]/); return (m ? m[1] : s).toLowerCase(); } // [v6]:port
  if ((s.match(/:/g) || []).length === 1) s = s.replace(/:\d+$/, ""); // host:port, but not a bare IPv6 literal
  return s.toLowerCase();
}

function isLocalTarget(raw) {
  // a bare CIDR (nmap 127.0.0.1/0) is a RANGE: local only if all of it sits in one private block - hostOf would drop the /bits
  const cm = /^\s*([0-9a-f:.]+)\/(\d{1,3})\s*$/i.exec(String(raw || ""));
  if (cm) { const c = cidrCalc(cm[1] + "/" + cm[2]); return !!c && PRIVATE_V4.some((p) => inCidr(c.network, p) && inCidr(c.broadcast, p)); }
  const h = hostOf(raw);
  if (!h) return false;
  if (h === "localhost") return true;
  if (/^::1$/.test(h) || /^fe[89a-f][0-9a-f]:/i.test(h) || /^fc[0-9a-f]{2}:/i.test(h) || /^fd[0-9a-f]{2}:/i.test(h)) return true; // v6 loopback / link-local fe80::/10 / site-local fec0::/10 / ULA
  if (ipToInt(h) !== null) return PRIVATE_V4.some((c) => inCidr(h, c));
  if (h === "::") return true; // unspecified address = this host
  // an IPv4 address carried in IPv6 (::ffff:169.254.169.254 - URL() rewrites it to ::ffff:a9fe:a9fe - or NAT64 64:ff9b::) reaches that IPv4 host
  // also the deprecated IPv4-compatible ::a.b.c.d and 6to4 2002:AABB:CCDD:: forms, where a host's stack routes them
  const m6to4 = /^2002:([0-9a-f]{1,4}):([0-9a-f]{1,4})(?::|$)/i.exec(h);
  if (m6to4) { const a = parseInt(m6to4[1], 16), b = parseInt(m6to4[2], 16), v4 = [a >> 8, a & 255, b >> 8, b & 255].join("."); if (PRIVATE_V4.some((c) => inCidr(v4, c))) return true; }
  const m4 = /^(?:::ffff:|64:ff9b::|::)(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/i.exec(h);
  if (m4) { const v4 = m4[1] || [parseInt(m4[2], 16) >> 8, parseInt(m4[2], 16) & 255, parseInt(m4[3], 16) >> 8, parseInt(m4[3], 16) & 255].join("."); return ipToInt(v4) !== null && PRIVATE_V4.some((c) => inCidr(v4, c)); }
  if (h.indexOf(":") !== -1) return false; // any other IPv6 literal => remote
  return LOCAL_SUFFIX.test(h);
}

// The proof store: ~/.darknode/ownership.json (DARKNODE_HOME moves it, like the engagement store).
function ownershipFile() { return require("path").join(require("./engagement-gate").home(), "ownership.json"); }
// One checker per store file, so a live proof found for one command is reused by the next
// (for LIVE_MS) instead of repeating the DNS and file lookups.
const _owners = new Map();
function defaultOwnership() {
  const f = ownershipFile();
  if (!_owners.has(f)) _owners.set(f, require("./ownership").createOwnership({ file: f }));
  return _owners.get(f);
}

// cmd: the CLI verb. target: the raw target argument. opts.ownership: a checker from
// ownership.createOwnership (tests inject one with a memory store; default = the file store).
// -> Promise<{ allow, scope?: "this-machine"|"verified", domain?, reason?, howTo? }>
async function guardActive(cmd, target, opts) {
  const o = opts || {};
  if (!ACTIVE.has(cmd)) return { allow: true };           // passive / non-active verb
  const r = await (o.ownership || defaultOwnership()).check(target);
  if (r.allow) return { allow: true, scope: r.scope, domain: r.domain };
  return { allow: false, target: String(target == null ? "" : target), howTo: r.howTo,
    reason: "'" + cmd + "' only runs against this machine or a target you have proven you own. " + r.reason };
}

// How each active command reads its arguments, so every token that can name a host is
// checked. Fail closed: a bare argument is a target unless the grammar says otherwise, and
// an unknown flag is taken to be a switch, so the word after it is checked as a target too.
//   positional: "targets" = every bare argument is a target; [roles] = fixed slots as the
//               CLI reads them (rest[0], rest[1]) whatever they look like; extra ones are targets.
//   flags: 1 = takes a value that is not a host, "t" = takes a host (a target),
//          "list" = reads targets from a file, stdin, a search engine or at random: refused.
//          "file" = loads nmap's scripts, data or script arguments from a file you choose: refused.
const NMAP_FLAGS = {
  "-iL": "list", "-iR": "list", "--resume": "list",
  "--datadir": "file", "--servicedb": "file", "--versiondb": "file", "--script-args-file": "file",
  "-S": "t", "-D": "t", "-sI": "t", "-b": "t", "--proxies": "t", "--proxy": "t",
  "-p": 1, "-T": 1, "-e": 1, "-g": 1, "--source-port": 1, "--top-ports": 1, "--port-ratio": 1, "--exclude-ports": 1,
  "-oN": 1, "-oX": 1, "-oG": 1, "-oA": 1, "-oS": 1, "-oM": 1, "--script": 1, "--script-args": 1,
  "--script-timeout": 1, "--max-retries": 1, "--host-timeout": 1, "--min-rate": 1, "--max-rate": 1,
  "--min-parallelism": 1, "--max-parallelism": 1, "--min-hostgroup": 1, "--max-hostgroup": 1,
  "--min-rtt-timeout": 1, "--max-rtt-timeout": 1, "--initial-rtt-timeout": 1, "--scan-delay": 1, "--max-scan-delay": 1,
  "--data": 1, "--data-string": 1, "--data-length": 1, "--ttl": 1, "--mtu": 1, "--spoof-mac": 1, "--version-intensity": 1,
  "--stylesheet": 1, "--exclude": 1, "--excludefile": 1,
  "--dns-servers": 1, "--stats-every": 1, "--scanflags": 1, "--max-os-tries": 1, "--ip-options": 1,
};
const NUCLEI_FLAGS = {
  "-l": "list", "-list": "list", "-uncover": "list", "-uc": "list", "-uq": "list", "-uncover-query": "list",
  "-ue": "list", "-uncover-engine": "list", "-resume": "list",
  "-u": "t", "-target": "t", "-p": "t", "-proxy": "t",
  "-t": 1, "-templates": 1, "-w": 1, "-workflows": 1, "-tags": 1, "-etags": 1, "-exclude-tags": 1, "-itags": 1, "-include-tags": 1,
  "-s": 1, "-severity": 1, "-es": 1, "-exclude-severity": 1, "-type": 1, "-pt": 1, "-ept": 1, "-exclude-type": 1,
  "-id": 1, "-template-id": 1, "-eid": 1, "-exclude-id": 1, "-a": 1, "-author": 1, "-tc": 1, "-template-condition": 1,
  "-et": 1, "-exclude-templates": 1, "-it": 1, "-include-templates": 1, "-o": 1, "-output": 1, "-je": 1, "-jsonl-export": 1,
  "-me": 1, "-markdown-export": 1, "-se": 1, "-sarif-export": 1, "-rl": 1, "-rate-limit": 1, "-rlm": 1, "-c": 1, "-concurrency": 1,
  "-bs": 1, "-bulk-size": 1, "-timeout": 1, "-retries": 1, "-mhe": 1, "-max-host-error": 1, "-H": 1, "-header": 1,
  "-V": 1, "-var": 1, "-r": 1, "-resolvers": 1, "-config": 1, "-tp": 1, "-profile": 1, "-ss": 1, "-scan-strategy": 1,
  "-im": 1, "-input-mode": 1, "-eh": 1, "-exclude-hosts": 1, "-sni": 1, "-i": 1, "-interface": 1, "-sip": 1, "-source-ip": 1,
  "-iserver": 1, "-interactsh-server": 1, "-itoken": 1, "-srd": 1, "-store-resp-dir": 1,
};
const GRAMMAR = {
  scan: { positional: ["target", "value"] },      // scan <host> [ports]
  fuzz: { positional: ["target", "value"] },      // fuzz <url> [wordlist-file]
  subrecon: { positional: ["target"] },           // subrecon <domain>
  nmap: { positional: "targets", flags: NMAP_FLAGS },
  nuclei: { positional: "targets", flags: NUCLEI_FLAGS }, // darknode nuclei <target> [flags] runs nuclei -u <target> [flags]
};

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
// The kind of a flag. nmap and Go tools accept -name and --name alike, and nmap accepts any
// unique prefix of a long option, so a prefix of a list or host flag counts as that flag.
function flagKind(flags, name) {
  if (own(flags, name)) return flags[name];
  const bare = name.replace(/^-+/, "");
  for (const f of ["-" + bare, "--" + bare]) if (own(flags, f)) return flags[f];
  if (bare.length >= 2) for (const f of Object.keys(flags)) { const fb = f.replace(/^-+/, ""); if (fb.length > bare.length && fb.startsWith(bare) && (flags[f] === "list" || flags[f] === "t" || flags[f] === "file")) return flags[f]; }
  return undefined;
}
const SCRIPT_FILE_REFUSED = "nmap scripts run only by name or category (for example --script http-title or --script default). A script file (a path, or a .nse or .lua file) is refused, because Darknode cannot check what it does.";
const LIST_REFUSED = (cmd, name) => "'" + cmd + " " + name + "' takes its targets from a file, standard input, a search engine or at random, so their ownership cannot be checked. Name each target on the command line.";

// -> { targets[], refuse? }  Every comma-separated part of a target is its own target.
// grammar: { positional, flags } (default GRAMMAR[cmd]); the shell guard passes its own for
// scanners run from a shell (masscan, ffuf, gobuster...). family "nmap" turns on nmap's rules.
function parseTargets(cmd, args, grammar) {
  const g = grammar || GRAMMAR[cmd] || { positional: "targets" }, flags = g.flags || {}, nm = cmd === "nmap" || g.family === "nmap", argv = (args || []).map((a) => String(a == null ? "" : a));
  const targets = [], add = (v) => { for (const p of String(v).split(",")) targets.push(p.trim()); };
  if (nm && argv.some((a) => /newtargets/i.test(a))) return { targets, refuse: "nmap scripts that add new targets (newtargets) are refused: name each target on the command line." };
  let i = 0;
  if (Array.isArray(g.positional)) { // fixed slots, read by position as the CLI does
    for (const role of g.positional) { if (i < argv.length) { if (role === "target") add(argv[i]); i++; } }
  }
  for (; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-") return { targets, refuse: "'" + cmd + " -' would read its targets from standard input, so their ownership cannot be checked." };
    if (a[0] !== "-" || a === "") { add(a); continue; }
    const eq = a.indexOf("="), name = eq > 0 ? a.slice(0, eq) : a;
    let kind = flagKind(flags, name), val = eq > 0 ? a.slice(eq + 1) : null;
    if (nm) {
      if (kind === undefined && /^-[A-Za-z0-9]*i[LR]/.test(a)) return { targets, refuse: LIST_REFUSED(cmd, a) }; // -iLfile, -niL file
      if (kind === undefined && /^-(?:[SDb]|sI)./.test(a) && eq < 0) { add(a.replace(/^-(?:sI|[SDb])/, "")); continue; } // attached host: -Sx, -Dx,y, -bx, -sIzombie
      if (kind === undefined && /^-s[A-Za-z]*I[A-Za-z]*$/.test(a)) kind = "t"; // idle scan combined with others: -sSI zombie
      const sv = val !== null ? val : argv[i + 1] || "";
      if (flagKind(flags, name) === 1 && /^--?script$/.test(name) && /(^|,)\s*(broadcast|targets-)/i.test(sv)) return { targets, refuse: "nmap broadcast and target-discovery scripts probe hosts that are not named, so they are refused." };
      if (flagKind(flags, name) === 1 && /^--?script$/.test(name) && /[\/\\~.:]/.test(sv)) return { targets, refuse: SCRIPT_FILE_REFUSED };
      if (flagKind(flags, name) === 1 && /^--?script-args$/.test(name) && /\.(nse|lua)\b/i.test(sv)) return { targets, refuse: SCRIPT_FILE_REFUSED };
    }
    if (kind === "list") return { targets, refuse: LIST_REFUSED(cmd, name) };
    if (kind === "file") return { targets, refuse: "'" + cmd + " " + name + "' loads nmap's scripts, data or script arguments from a file you choose, so Darknode cannot check what it runs. nmap's own files are used without it." };
    if (kind === undefined) { if (val !== null) add(val); continue; } // unknown flag: a switch; an inline value is checked as a target
    if (val === null) { if (i + 1 >= argv.length) continue; val = argv[++i]; }
    if (kind === "t") add(val);
  }
  return { targets };
}
function targetsOf(args, cmd) { return parseTargets(cmd || "nmap", args).targets.filter(Boolean); }

// guardActive over every target in argv. opts.stdinPiped: standard input is a pipe or a file.
async function guardArgs(cmd, args, opts) {
  if (!ACTIVE.has(cmd)) return { allow: true };
  const o = opts || {}, p = parseTargets(cmd, args);
  if (p.refuse) return { allow: false, reason: p.refuse };
  const ts = p.targets;
  if (cmd === "nuclei" && o.stdinPiped) return { allow: false, reason: "nuclei would also read targets from the piped input, so their ownership cannot be checked. Run it without a pipe and name each target." };
  if (!ts.length) return cmd === "nuclei" ? { allow: false, reason: "nuclei with no target reads its targets from standard input, so their ownership cannot be checked. Name the target: darknode nuclei <target>." } : guardActive(cmd, "", o);
  let last = { allow: true }; const checked = [];
  for (const t of ts) { last = await guardActive(cmd, t, o); if (!last.allow) return last; checked.push({ target: t, scope: last.scope, domain: last.domain }); }
  return Object.assign({}, last, { checked }); // checked: each target with its scope, for the scan log
}

module.exports = { ACTIVE, PRIVATE_V4, GRAMMAR, NMAP_FLAGS, NUCLEI_FLAGS, isLocalTarget, hostOf, guardActive, guardArgs, parseTargets, targetsOf, ownershipFile, defaultOwnership };
