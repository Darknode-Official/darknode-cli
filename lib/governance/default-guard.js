"use strict";
// NX-002 — default-posture guard: proof of ownership for active commands.
//
// Commands that actively probe a host (port scan, content fuzz, vuln templates,
// subdomain probing) run only against targets the user has PROVEN they own:
// this machine (loopback, its own addresses, its own VM and container networks)
// or a domain verified with a DNS TXT record or a /.well-known file
// (`darknode verify <domain>`, lib/governance/ownership.js). A public IP passes
// while a verified domain points at it. There is no flag or environment variable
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
function defaultOwnership() { return require("./ownership").createOwnership({ file: ownershipFile() }); }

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

// Flags that read targets from a file or pick them at random: their hosts never appear
// on the command line, so their ownership cannot be checked.
const TARGET_LIST_FLAGS = { nmap: ["-iL", "-iR"], nuclei: ["-l", "-list"] };
function targetListFlag(cmd, args) {
  const flags = TARGET_LIST_FLAGS[cmd] || [];
  for (const a of args || []) { const v = String(a == null ? "" : a); for (const f of flags) if (v === f || v.startsWith(f + "=")) return f; }
  return "";
}

// Every argument that names a network target, not just the first: `nmap 127.0.0.1 evil.com`
// and `nuclei localhost -u evil.com` passed the local check and then scanned evil.com.
// Port specs (80,443 / 1-1000) and file names (out.txt, words.lst) are not targets.
const FILE_EXT = /\.(txt|lst|list|json|ya?ml|xml|csv|html?|log|nmap|gnmap|md|conf|cfg|out|sh|py|js)$/i;
function looksLikeTarget(a) {
  if (!a || /^[\d,\-]+$/.test(a)) return false;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(a) || /^\[?[0-9a-f]*:[0-9a-f:.]+\]?$/i.test(a) || /^localhost(:\d+)?$/i.test(a)) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?(:\d+)?$/.test(a)) return true;
  return /^(?:[^@\s/]+@)?[a-z0-9-]+(\.[a-z0-9-]+)+\.?(:\d+)?$/i.test(a) && !FILE_EXT.test(a);
}
function targetsOf(args) {
  const out = [];
  for (const raw of args || []) {
    if (raw == null) continue;
    const v = String(raw).replace(/^-{1,2}[A-Za-z][\w-]*=/, ""); // --target=x / -u=x carry their value inline
    if (v[0] === "-") continue;
    for (const part of v.split(",")) if (looksLikeTarget(part.trim())) out.push(part.trim());
  }
  return out;
}
// guardActive over every target in argv; falls back to the first positional when none look like one.
async function guardArgs(cmd, args, opts) {
  if (!ACTIVE.has(cmd)) return { allow: true };
  const lf = targetListFlag(cmd, args);
  if (lf) return { allow: false, reason: "'" + cmd + " " + lf + "' takes its targets from a file or at random, so their ownership cannot be checked. Name each target on the command line." };
  const ts = targetsOf(args);
  if (!ts.length) return guardActive(cmd, (args || []).find((a) => a && a[0] !== "-") || (args || [])[0], opts);
  let last = { allow: true };
  for (const t of ts) { last = await guardActive(cmd, t, opts); if (!last.allow) return last; }
  return last;
}

module.exports = { ACTIVE, PRIVATE_V4, isLocalTarget, hostOf, guardActive, guardArgs, targetsOf, ownershipFile, defaultOwnership };
