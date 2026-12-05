"use strict";
// `darknode verify …` — prove you own a domain, so active commands (scan, nmap, nuclei,
// fuzz, subrecon) may touch it. The rules live in ownership.js; this is the operator surface.
// Returns a process exit code. opts.ownership / opts.log let tests run it without a network.
const DG = require("./default-guard");
const O = require("./ownership");

const id = (s) => s;
const PLAIN = { red: id, green: id, yellow: id, cyan: id, gray: id, bold: id };

const HELP = `darknode verify — proof of ownership for active scans

  verify <domain>          show the two ways to prove you own <domain>, then check for the proof
  verify list              domains you have proven, how, and when
  verify remove <domain>   forget a domain (and its token)

Active commands (scan, nmap, nuclei, fuzz, subrecon) run only against this machine
(loopback, its own addresses, its own VMs and containers) or a verified domain. A DNS
proof covers the domain and its subdomains; a file proof covers that exact host. Scan a
verified domain by name: an IP address that is not this machine is refused, even one the
domain points at. The proof is looked up again live before each scan (one answer is
reused for ${O.LIVE_MS / 60000} minutes), so removing the record stops scans.`;

async function verifyCommand(rest, colors, opts) {
  const c = Object.assign({}, PLAIN, colors || {}), o = opts || {};
  const log = o.log || ((s) => console.log(s));
  const own = o.ownership || DG.defaultOwnership();
  const args = rest || [], sub = String(args[0] || "").toLowerCase();

  if (!sub || sub === "help" || sub === "--help" || sub === "-h") { log(HELP); return sub ? 0 : 2; }

  if (sub === "list" || sub === "ls") {
    const rows = own.list();
    if (!rows.length) { log("  " + c.gray("no verified domains yet. Prove one with: ") + "darknode verify <domain>"); return 0; }
    for (const r of rows) {
      const how = r.method === "dns" ? "DNS (covers subdomains)" : "file (this host only)";
      log("  " + c.bold(r.domain.padEnd(32)) + " " + how.padEnd(24) + " " + new Date(r.at).toISOString().slice(0, 10) + (r.current ? "" : c.yellow("  not seen for " + O.VALID_DAYS + " days")));
    }
    if (!o.ownership) log("  " + c.gray("stored in " + DG.ownershipFile()));
    return 0;
  }

  if (sub === "remove" || sub === "rm") {
    if (!args[1]) { log(c.red("usage: darknode verify remove <domain>")); return 2; }
    const r = own.remove(args[1]);
    log(r.ok ? "  " + c.green("removed ") + O.hostOf(args[1]) : "  " + c.gray("not in the list: ") + O.hostOf(args[1]));
    return r.ok ? 0 : 1;
  }

  const t = own.tokenFor(args[0]);
  if (!t.ok) { log(c.red("  " + t.error)); return 2; }
  log("\n" + O.instructions(t).split("\n").map((l) => "  " + l).join("\n") + "\n");
  log("  " + c.gray("checking " + t.domain + " …"));
  const r = await own.verify(t.domain);
  if (r.ok) {
    log("  " + c.green("verified ") + c.bold(r.domain) + " by " + (r.method === "dns" ? "DNS TXT record (covers its subdomains too)" : "file (this host only)") +
      ". Active scans may target it while the proof stays published (it is looked up again before each scan).");
    return 0;
  }
  log("  " + c.yellow("not verified: ") + r.reason);
  log("  " + c.gray("Publish one of the two above, then run ") + "darknode verify " + t.domain + c.gray(" again (new DNS records can take a few minutes)."));
  return 1;
}

module.exports = { verifyCommand, HELP };
