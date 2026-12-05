"use strict";
// The scan log: one JSON line for every scan Darknode itself runs or refuses, in
// $DARKNODE_HOME/scan-log.jsonl (default ~/.darknode/scan-log.jsonl, file mode 600, created on
// the first scan). Written by the built-in scanners (scanners.js: scan, quickscan, fuzz), the
// shell scanner guard (shell-scan-guard.js: nmap, nuclei, ffuf... from run_command, agent
// tools, ACP, "!" and /watch) and the CLI's active verbs (darknode nmap, nuclei, subrecon).
// Read it with `darknode scanlog [n]`.
//
//   { time, kind, target, decision: "allowed"|"refused", scope?, domain?, reason?, entry }
//
// Only the target is recorded, never the command line or its environment (a header or a
// token on the command line stays out), and a URL target loses its user:password@ part and
// its query string. Writing is best effort: a failure returns false and never throws, so it
// can neither break nor allow a scan. The file is capped: past MAX_BYTES it is cut to the
// newest lines (at most MAX_LINES, at most half of MAX_BYTES).
const fs = require("fs"), path = require("path");

const MAX_BYTES = 1024 * 1024, MAX_LINES = 5000;
const file = () => path.join(require("./engagement-gate").home(), "scan-log.jsonl");

const clip = (v, n) => { const s = String(v == null ? "" : v).replace(/[\x00-\x1f\x7f]+/g, " ").trim(); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
// http://user:pass@host/x?token=1 -> http://***@host/x?…
function cleanTarget(t) {
  return clip(t, 300).replace(/^([a-z][a-z0-9+.-]*:\/\/)?[^/@?#\s]*@/i, (m, sch) => (sch || "") + "***@").replace(/[?#].*$/, "?…");
}

function trim(f, opts) {
  const maxBytes = opts.maxBytes || MAX_BYTES, maxLines = opts.maxLines || MAX_LINES;
  if (fs.statSync(f).size <= maxBytes) return;
  const lines = fs.readFileSync(f, "utf8").split("\n").filter(Boolean), keep = [];
  let bytes = 0;
  for (let i = lines.length - 1; i >= 0 && keep.length < maxLines; i--) { bytes += Buffer.byteLength(lines[i]) + 1; if (bytes > maxBytes / 2) break; keep.push(lines[i]); }
  const tmp = f + "." + process.pid + ".tmp";
  fs.writeFileSync(tmp, keep.reverse().join("\n") + (keep.length ? "\n" : ""), { mode: 0o600 });
  fs.renameSync(tmp, f);
}

// e: { kind, target, decision, scope?, domain?, reason?, entry }. opts: { file, maxBytes, maxLines } (tests).
// -> true when written, false otherwise. Never throws.
function record(e, opts) {
  try {
    const o = opts || {}, f = o.file || file(), x = e || {};
    const rec = { time: new Date().toISOString(), kind: clip(x.kind || "scan", 60), target: cleanTarget(x.target), decision: x.decision === "allowed" ? "allowed" : "refused" };
    if (rec.decision === "allowed") { if (x.scope) rec.scope = clip(x.scope, 40); if (x.domain) rec.domain = clip(x.domain, 255); }
    else rec.reason = clip(x.reason || "refused", 400);
    rec.entry = clip(x.entry || "unknown", 60);
    fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
    fs.appendFileSync(f, JSON.stringify(rec) + "\n", { mode: 0o600 });
    try { trim(f, o); } catch (_) {}
    return true;
  } catch (_) { return false; }
}

// The newest n entries, oldest first. -> [{...}]
function read(n, opts) {
  let lines = [];
  try { lines = fs.readFileSync((opts && opts.file) || file(), "utf8").split("\n").filter(Boolean); } catch (_) { return []; }
  const out = [];
  for (const l of lines.slice(-Math.max(1, n || 20))) { try { out.push(JSON.parse(l)); } catch (_) {} }
  return out;
}

// One entry as a line of text.
function format(r) {
  const why = r.decision === "allowed" ? (r.scope === "verified" && r.domain ? "verified " + r.domain : r.scope || "") : r.reason || "";
  return [r.time, r.decision === "allowed" ? "allowed" : "REFUSED", r.kind, r.target || "-", "via " + (r.entry || "?")].join("  ") + (why ? "  (" + why + ")" : "");
}

module.exports = { record, read, format, file, cleanTarget, MAX_BYTES, MAX_LINES };
