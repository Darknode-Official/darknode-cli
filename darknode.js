#!/usr/bin/env node
"use strict";
/*!
 * Darknode — Terminal Edition
 * AI-powered security platform CLI for Windows and Linux.
 * Uses only Node.js built-ins. Copyright (c) 2026 Darknode. All rights reserved.
 * Active scans run only against this machine or targets you prove you own (darknode verify).
 */
// Restart-supervisor handshake: read it once, then scrub it from our env so it
// never leaks into anything we spawn (engines, shell commands, a nested nexus) —
// an inherited flag made a nested nexus's /restart exit with no supervisor to respawn it.
const NEXUS_SUPERVISED = process.env.NEXUS_SUPERVISED === "1"; delete process.env.NEXUS_SUPERVISED;
// NMAPDIR makes nmap load its scripts and data files from a folder of the caller's choosing, which
// the scan gate cannot check (lib/governance/default-guard.js). Nothing Darknode starts inherits it.
delete process.env.NMAPDIR;
const net = require("net");
const tls = require("tls");
const http = require("http");
const https = require("https");
const { execFile, spawn } = require("child_process");
const crypto = require("crypto");
const readline = require("readline");
const os = require("os");
const dnsp = require("dns").promises;
// Read the version from package.json so the banner / --version / /health can never drift from the
// published version again; fall back to a literal for a bundled standalone binary where the JSON
// may not be require-able.
let VERSION = "2.46.3"; try { VERSION = require("./package.json").version || VERSION; } catch (_) {}

// ---- backward compat: accept old SENTINEL_* env vars as DARKNODE_* ----
for (const k of Object.keys(process.env)) { if (k.startsWith("SENTINEL_") && !process.env["DARKNODE_" + k.slice(9)]) process.env["DARKNODE_" + k.slice(9)] = process.env[k]; }

// ---------- colors ----------
// Color on when attached to a TTY, unless NO_COLOR is set. FORCE_COLOR (the
// near-universal convention) forces it on even through a pipe/redirect, so colored
// output survives `| less -R` or a logfile when the user wants it. NO_COLOR wins;
// FORCE_COLOR=0/false counts as off.
const _forceColor = process.env.FORCE_COLOR !== undefined && process.env.FORCE_COLOR !== "0" && process.env.FORCE_COLOR !== "false";
const useColor = !process.env.NO_COLOR && (_forceColor || !!process.stdout.isTTY);
let tuiActive = false; // set while the full-screen TUI owns the terminal, so the global SIGINT handler defers to the TUI's own cleanup
const A = { reset: "\x1b[0m", b: "\x1b[1m", dim: "\x1b[2m", cyan: "\x1b[36m", green: "\x1b[32m", red: "\x1b[31m", yellow: "\x1b[33m", mag: "\x1b[35m", gray: "\x1b[90m", blue: "\x1b[34m" };
const p = (code, s) => (useColor ? code + s + A.reset : s);
const cyan = (s) => p(A.cyan, s), green = (s) => p(A.green, s), red = (s) => p(A.red, s), yellow = (s) => p(A.yellow, s), gray = (s) => p(A.gray, s), bold = (s) => p(A.b, s), mag = (s) => p(A.mag, s), blue = (s) => p(A.blue, s), dim = (s) => p(A.dim, s), strike = (s) => p("\x1b[9m", s);
// Semantic palette — the single place the UI maps meaning to color. Build new
// UI from these roles (accent/ok/warn/err/muted/faint/info/strong) rather than
// reaching for a raw color, so the look stays consistent and themeable.
// Claude Code's dark-theme diff palette (sampled from its terminal output): white text
// on a deep green (+) / deep red (-) row. Truecolor when the terminal advertises it,
// nearest xterm-256 otherwise.
const _tc = /truecolor|24bit/i.test(process.env.COLORTERM || "");
// Diff colors matching Claude Code: additions on a dark navy-blue, removals on a
// hard (true, un-pinked) red; the changed-word highlight is a brighter shade of
// the same hue. White text throughout.
const CC_DIFF = _tc ? { add: "\x1b[48;2;24;52;71m\x1b[38;2;255;255;255m", del: "\x1b[48;2;120;28;30m\x1b[38;2;255;255;255m", addWord: "\x1b[48;2;38;92;128m\x1b[38;2;255;255;255m", delWord: "\x1b[48;2;175;45;48m\x1b[38;2;255;255;255m" } : { add: "\x1b[48;5;17m\x1b[97m", del: "\x1b[48;5;52m\x1b[97m", addWord: "\x1b[48;5;25m\x1b[97m", delWord: "\x1b[48;5;124m\x1b[97m" };
const UI = { accent: cyan, ok: green, warn: yellow, err: red, muted: gray, faint: dim, info: blue, special: mag, strong: bold };

const { frameDiff, wordHi, wordFlags } = require("./lib/cli/diff"); // terminal render helpers (lib/diff.js)
const { loopDecision, clampRounds, loopPrompt } = require("./lib/nexus/loop"); // autonomous /loop controller (lib/loop.js)
const { CMD_MAP } = require("./lib/cli/registry"); // data-driven command registry (lib/registry.js)
const { renderMd } = require("./lib/cli/md-render");
const { findLinks, wrappedLinks, hyperlinkRow, hyperlinksOk, openLink } = require("./lib/cli/links");
const Tail = require("./lib/cli/tool-tail"); // live tail of a running command under its tool card
const Pager = require("./lib/cli/pager");
const { noteText, addNote } = require("./lib/cli/notes");
const { getSnippet, saveBody, expandSnippet } = require("./lib/cli/snippets"); // "#note" detection + ## Notes insertion
const { expandAts } = require("./lib/cli/at-mentions"); // @path → inlined file contents (TUI + line mode)
const Branches = require("./lib/cli/branches"); // /branch files: what is saved, what a switch restores
const { conversationText, exportMarkdown } = require("./lib/cli/convo-text"); // /find: the whole conversation (with tool output) as searchable text // /pager: read a whole tool output in-place (less-style keys + search) // click a URL / CVE / GHSA / CWE in the transcript to open it // answer markdown: highlighted code, tables, quotes, links
const { asText, sanitizeTerm, charWidth, strWidth, cutIdx, toolResultView, bootHeader, welcomeCard, idleHome, MARK_ORBIT, orbitGlyph, activityLabel, footerLine, helpLines, padRight: padRightV, ansiWrap, setWrapMarks, MARK_RE, modelLabel, effortLabel, explainEngineError, fitWidth, wrapHelp } = require("./lib/cli/tui-format"); // pure TUI layout helpers (compact boot header + model/effort display names)
const Composer = require("./lib/cli/composer"); // pure composer model + key dispatch + per-project history (lib/cli/composer.js)
const Ask = require("./lib/cli/ask"); // pure renderer + key reducer for the model's ask_user multiple-choice prompt (lib/cli/ask.js)
const CompactAnim = require("./lib/cli/compact-anim");
const Ledger = require("./lib/cli/ledger");
const TokCount = require("./lib/cli/tokcount"); // pure /tokens estimator — price files before @-attaching them (lib/cli/tokcount.js) // pure per-session cost ledger (/turns) + lossless cost advisor (/costtips) (lib/cli/ledger.js) // pure renderer for the live compaction "condenser" animation (lib/cli/compact-anim.js)
const Cheap = require("./lib/nexus/cheap"); // /cheap on the claude engine: launch flags, model-switch hold, measured spend
const CacheWarm = require("./lib/cli/cachewarm"); // pure prompt-cache TTL countdown for the status chip + /warm (lib/cli/cachewarm.js)
const Agents = require("./lib/cli/agents"); // pure renderer + key reducer for the Agents panel (live sub-agent list under the prompt bar) (lib/cli/agents.js)
const { listPackages, safeName } = require("./lib/nexus/marketplace"); // /marketplace packages
const { idleWatchdog, engineWaits } = require("./lib/nexus/engine-watchdog"); // engine hang guard: idle-based (ask_user no longer holds the engine open)
const AskDefer = require("./lib/nexus/ask-defer"); // ask_user never blocks the engine: answer later, sent as the next prompt
const { createAskServer } = require("./lib/nexus/ask-bridge"); // socket that lets external engines raise the real popup (lib/nexus/ask-bridge.js)
const { buildEngineMcpServers, writeMcpConfigFile, toOpencodeConfig, toGeminiServers, writeEngineConfigFile } = require("./lib/nexus/engine-mcp"); const { ensureNexusDir } = require("./lib/nexus/nexus-dir"); // MCP-server set for external engines (lib/nexus/engine-mcp.js); codexMcpArgs is used inside engines.js
const ASK_MCP_PATH = require("path").join(__dirname, "lib", "nexus", "ask-mcp.js"); // stdio MCP shim spawned by the engine
const Term = require("./lib/cli/term"); // terminal-mode registry: always restore modes, even on a hard crash (lib/cli/term.js)
const Acp = require("./lib/nexus/acp-client"); // Agent Client Protocol transport for engines that speak it (lib/nexus/acp-client.js)
const { prepareServer, inspect: isBrowserServer } = require("./lib/nexus/silent-browser"), Web = require("./lib/nexus/browser-host"), WebOverrides = require("./lib/nexus/browser-overrides"); // silent browser (/browser)
const RepoServers = require("./lib/nexus/repo-servers"); // .mcp.json servers held back until /trust
const RepoFiles = require("./lib/nexus/repo-files"); // ... and the hooks, plugins and settings it sets up for each engine
const RepoGuard = require("./lib/nexus/repo-guard"); // starts an engine without an untrusted repo's own hooks, plugins and settings
Web.cleanEnv(process.env); // started by an AI inside another Nexus: our own /open and link clicks must still work
const Sandbox = require("./lib/nexus/sandbox"); // Landlock engine sandbox (lib/nexus/sandbox.js + landlock.py)
const SandboxRun = require("./lib/nexus/sandbox-run"); // --print --sandbox: git, package caches and tokens for one run
const Jail = require("./lib/nexus/jail"); // canonical path jail shared by every file tool (symlink/dot-dot safe) (lib/nexus/jail.js)
const Redact = require("./lib/nexus/redact"); // central sink redaction + keyed placeholders (lib/nexus/redact.js)
const NexusDocs = require("./lib/cli/nexus-docs"); // the Nexus reference the model reads on questions about Nexus itself
const nexusSettings = require("./lib/cli/nexus-settings"); // persistent, off-by-default TUI settings (~/.nexus/settings.json)
const { totp, secondsRemaining } = require("./lib/toolkit/totp"); // TOTP 2FA codes (lib/totp.js)

// ---------- data ----------
const { SERVICES } = require("./lib/toolkit/ports"); // port<->service map, used by scan (lib/ports.js)
const { digests, genPass } = require("./lib/toolkit/hashing"); // hash digests + password gen (lib/hashing.js)
const { COMMAND_GROUPS, renderCommands, documentedVerbs, nearestCommands, nearestFlag } = require("./lib/cli/reference"); // help catalog = single source of truth (lib/reference.js)
const CmdHelp = require("./lib/cli/command-help"); // per-command usage + examples: `/help <cmd>` cards + shared usage lines
// Documented darknode verbs NOT bridged into the Nexus TUI as /commands: they
// block (server/listener), prompt for input, or already have a richer in-TUI
// handler. Everything else documented becomes a slash command automatically.
const NEXUS_NO_BRIDGE = new Set(["nexus", "code", "ai", "serve", "login", "setup", "git", "lab", "api"]);
const { parsePorts, idHash, parseCve } = require("./lib/toolkit/scanutil"); // security-console core logic (lib/scanutil.js)

const { CHEATS } = require("./lib/toolkit/cheats"); // command cheat-sheets by topic (lib/cheats.js)

const TOOLS = [
  ["nmap", "Recon", "sudo apt install -y nmap"],
  ["masscan", "Recon", "sudo apt install -y masscan"],
  ["gobuster", "Web", "sudo apt install -y gobuster"],
  ["ffuf", "Web", "sudo apt install -y ffuf"],
  ["nuclei", "Web", "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"],
];

// ---------- helpers ----------
function banner() {
  const art = [
    "  ██████╗  █████╗ ██████╗ ██╗  ██╗███╗   ██╗ ██████╗ ██████╗ ███████╗",
    "  ██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝████╗  ██║██╔═══██╗██╔══██╗██╔════╝",
    "  ██║  ██║███████║██████╔╝█████╔╝ ██╔██╗ ██║██║   ██║██║  ██║█████╗  ",
    "  ██║  ██║██╔══██║██╔══██╗██╔═██╗ ██║╚██╗██║██║   ██║██║  ██║██╔══╝  ",
    "  ██████╔╝██║  ██║██║  ██║██║  ██╗██║ ╚████║╚██████╔╝██████╔╝███████╗",
    "  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═════╝ ╚══════╝",
  ];
  // smooth vertical cyan → violet → magenta gradient (256-color, falls back to plain)
  const grad = ["38;5;51", "38;5;45", "38;5;44", "38;5;99", "38;5;134", "38;5;170"];
  console.log("");
  if (useColor) art.forEach((l, i) => console.log("\x1b[1;" + grad[i] + "m" + l + "\x1b[0m"));
  else art.forEach((l) => console.log(l));
  console.log("  " + gray("╭─ ") + bold(cyan("security console")) + gray(" · terminal edition · ") + mag("v" + VERSION) + gray(" · ") + gray(os.platform() + "/" + os.arch()));
  console.log("  " + gray("╰─ ") + dim("active scans: this machine or what you prove you own.") + "\n");
}
const rl = () => readline.createInterface({ input: process.stdin, output: process.stdout });
let _piped = null; // stdin is a pipe or file: one shared reader, so queued lines are not lost between questions
const pipedLine = () => { if (!_piped) _piped = require("./lib/cli/line-reader").makeLineReader(process.stdin); return _piped.next(); };
function ask(q) {
  if (!process.stdin.isTTY) { process.stdout.write(cyan("  " + q + " ")); return pipedLine().then((a) => { process.stdout.write("\n"); return a == null ? "" : a.trim(); }); }
  return new Promise((res) => { const r = rl(); r.question(cyan("  " + q + " "), (a) => { r.close(); res(a.trim()); }); });
}
// Claude-Code-style bordered chat input box.
function chatInput() {
  return new Promise((res) => {
    const W = 58;
    process.stdout.write(cyan("  ╭─ ") + gray("you") + cyan(" " + "─".repeat(W - 6) + "╮") + "\n");
    const done = (a) => { process.stdout.write(cyan("  ╰" + "─".repeat(W) + "╯") + "\n\n"); res(a.trim()); };
    if (!process.stdin.isTTY) { process.stdout.write(cyan("  │ ") + mag("› ")); pipedLine().then((a) => { if (a != null) process.stdout.write(a); process.stdout.write("\n"); done(a == null ? "/exit" : a); }); return; } // end of input ends the session
    const r = rl();
    r.question(cyan("  │ ") + mag("› "), (a) => { r.close(); done(a); });
  });
}
function h1(t) { console.log("\n  " + bold(cyan("▌ " + t)) + "\n"); }
function ok(s) { return green("● ") + s; }
function copyHint(cmd) { console.log("  " + cmd); }

// ---------- port scanner ----------
// The scanners live in lib/toolkit/scanners.js and check proof of ownership themselves, so the
// menu scanner, the nmap fallback and every other caller are covered. A refusal opens no socket.
const Scanners = require("./lib/toolkit/scanners");
function printRefusal(refused) {
  console.error("  " + red("refused: ") + refused.reason);
  const steps = require("./lib/governance/ownership").instructions(refused.howTo);
  if (steps) console.error("\n" + steps.split("\n").map((l) => "  " + l).join("\n") + "\n\n  then run: " + bold("darknode verify " + refused.howTo.domain));
  else console.error("  " + gray("prove a domain with: ") + "darknode verify <domain>" + gray("   (this machine and its own VMs/containers need no proof)"));
}
async function scan(host, ports, entry, timeout = 900, conc = 250) { // entry: menu / cli, for the scan log
  const clearLine = () => { if (process.stdout.isTTY) { readline.clearLine(process.stdout, 0); readline.cursorTo(process.stdout, 0); } };
  let headed = false;
  const head = () => { if (!headed) { headed = true; console.log("  " + gray(`PORT   SERVICE     BANNER`)); } };
  const open = await Scanners.tcpScan(host, ports, { timeout, conc, entry: entry || "cli",
    onOpen: (port, banner) => { head(); clearLine(); console.log("  " + green(String(port).padEnd(7)) + (SERVICES[port] || "").padEnd(12) + gray(banner.slice(0, 60))); },
    onProgress: (done, total, n) => { head(); if (process.stdout.isTTY) { clearLine(); process.stdout.write("  " + gray(`scanned ${done}/${total} · ${n} open`)); } } });
  if (open.refused) { printRefusal(open.refused); return open; }
  clearLine();
  console.log("  " + ok(`${open.length} open port${open.length === 1 ? "" : "s"} on ${host}`));
  if (open.length) console.log("  " + gray("nmap: ") + `nmap -sV -sC -p ${open.join(",")} ${host}`);
  return open;
}

// ---------- encoders / hashes ----------
const { ENC } = require("./lib/toolkit/encoders"); // encode/decode op map, shared with the menu (lib/encoders.js)
function hashes(s) { return digests(s).map(([a, hex]) => "  " + a.padEnd(8) + cyan(hex)).join("\n"); }

// ---------- recon: DNS / WHOIS / headers ----------
async function dnsLookup(host) {
  host = host.replace(/^https?:\/\//, "").split("/")[0];
  const kinds = [["A", "resolve4"], ["AAAA", "resolve6"], ["MX", "resolveMx"], ["NS", "resolveNs"], ["TXT", "resolveTxt"], ["CNAME", "resolveCname"]];
  const out = [];
  for (const [label, fn] of kinds) { try { for (const v of (await dnsp[fn](host)) || []) out.push([label, label === "MX" ? v.priority + " " + v.exchange : Array.isArray(v) ? v.join("") : v]); } catch (_) {} }
  try { const a = await dnsp.resolve4(host); if (a[0]) for (const ptr of (await dnsp.reverse(a[0]).catch(() => [])) || []) out.push(["PTR", ptr]); } catch (_) {}
  return out;
}
function whoisAsk(server, query) {
  return new Promise((res) => { const s = net.connect(43, server); let data = ""; s.setTimeout(9000);
    s.on("connect", () => s.write(query + "\r\n")); s.on("data", (d) => (data += d.toString()));
    s.on("end", () => res(data)); s.on("timeout", () => { try { s.destroy(); } catch (_) {} res(data); }); s.on("error", () => res(data)); });
}
async function whois(query) {
  query = query.replace(/^https?:\/\//, "").split("/")[0];
  let t = await whoisAsk("whois.iana.org", query);
  const ref = (t.match(/refer:\s*(\S+)/i) || [])[1] || (t.match(/whois:\s*(\S+)/i) || [])[1];
  if (ref) { const m = await whoisAsk(ref, query); if (m && m.trim()) t = m; }
  return t.trim();
}
const SEC = [["strict-transport-security", "HSTS"], ["content-security-policy", "CSP"], ["x-frame-options", "X-Frame-Options"], ["x-content-type-options", "X-Content-Type-Options"], ["referrer-policy", "Referrer-Policy"], ["permissions-policy", "Permissions-Policy"]];
async function headers(url) {
  if (!/^https?:\/\//.test(url)) url = "https://" + url;
  // exactly one request, never a redirect chain: a single header request is ordinary web traffic,
  // which is why headers (like cert) needs no proof of ownership (test/scan-log.test.js holds it to one)
  const r = await fetch(url, { redirect: "manual" }).catch((e) => ({ __err: e.message }));
  if (r.__err) return { err: r.__err };
  const h = {}; r.headers.forEach((v, k) => (h[k] = v));
  return { status: r.status, server: h.server || "?", h };
}

function certInspect(host) {
  host = host.replace(/^https?:\/\//, "").split("/")[0];
  return new Promise((res) => {
    let done = false; const fin = (v) => { if (done) return; done = true; res(v); };
    const s = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: 9000 }, () => {
      const c = s.getPeerCertificate(false), flat = (o) => Object.entries(o || {}).map(([k, v]) => k + "=" + v).join(", ");
      fin({ ok: true, protocol: s.getProtocol(), cipher: (s.getCipher() || {}).name, subject: flat(c.subject), issuer: flat(c.issuer), valid_from: c.valid_from, valid_to: c.valid_to, san: (c.subjectaltname || "").replace(/DNS:/g, ""), serial: c.serialNumber, fp: c.fingerprint256, daysLeft: c.valid_to ? Math.round((new Date(c.valid_to) - Date.now()) / 86400000) : null });
      s.end();
    });
    s.on("error", (e) => fin({ ok: false, error: e.message }));
    s.on("timeout", () => { try { s.destroy(); } catch (_) {} fin({ ok: false, error: "timeout" }); });
  });
}
async function subs(domain) {
  domain = domain.replace(/^https?:\/\//, "").split("/")[0].toLowerCase();
  const ctrl = new AbortController(), to = setTimeout(() => ctrl.abort(), 20000);
  try {
    const r = await fetch("https://crt.sh/?q=%25." + encodeURIComponent(domain) + "&output=json", { signal: ctrl.signal, headers: { "User-Agent": "Darknode" } });
    const txt = await r.text(); let data;
    try { data = JSON.parse(txt); } catch { return { err: "crt.sh is busy — try again in a moment" }; }
    const set = new Set();
    for (const e of data) for (const n of String(e.name_value || "").split("\n")) { const s = n.trim().toLowerCase(); if (s && !s.includes("*") && (s === domain || s.endsWith("." + domain))) set.add(s); }
    return [...set].sort();
  } catch (e) { return { err: e.name === "AbortError" ? "crt.sh timed out" : e.message }; }
  finally { clearTimeout(to); }
}

// ---------- content fuzzer ----------
const COMMON_PATHS = ["admin", "administrator", "login", "logout", "register", "dashboard", "api", "api/v1", "v1", "v2", ".git", ".git/config", ".env", "config", "config.php", "wp-admin", "wp-login.php", "wp-content", "phpmyadmin", "robots.txt", "sitemap.xml", "backup", "backups", "backup.zip", "db", "database", "dump.sql", "test", "dev", "staging", "uploads", "images", "assets", "js", "css", "includes", "tmp", "old", ".htaccess", ".htpasswd", "server-status", "status", "health", "healthz", "metrics", "actuator", "actuator/health", "swagger", "swagger-ui", "api-docs", "graphql", "console", "debug", "info.php", "phpinfo.php", "README.md", "CHANGELOG.md", "LICENSE", ".DS_Store", "web.config", "crossdomain.xml", ".well-known/security.txt", "users", "user", "account", "profile", "settings", "private", "secret", "internal", "portal", "cpanel", "webmail", "mail", "ftp", "git", "svn", ".svn", "vendor", "composer.json", "package.json", "Dockerfile", "docker-compose.yml", ".gitignore", "error_log", "logs", "log"];
async function fuzz(base, wlFile, entry) {
  if (!base) { console.log("  " + red("usage: fuzz <url> [wordlist-file]")); return; }
  let words = COMMON_PATHS;
  if (wlFile) { try { words = require("fs").readFileSync(wlFile, "utf8").split("\n").map((s) => s.trim()).filter(Boolean); } catch (_) { console.log("  " + red("can't read " + wlFile)); return; } }
  const color = (s) => s < 300 ? green : s < 400 ? cyan : (s === 401 || s === 403) ? yellow : gray;
  const r = await Scanners.fuzzPaths(base, words, { entry: entry || "cli", onHit: (h) => { console.log("  " + color(h.status)(String(h.status)) + "  " + h.path + gray(h.loc ? "  -> " + h.loc : (h.len ? "  " + h.len + "b" : ""))); } });
  if (r.refused) { printRefusal(r.refused); return; }
  console.log("  " + ok(r.found.length + " path" + (r.found.length === 1 ? "" : "s") + " found on " + r.base + gray("  (" + words.length + " paths tried)")));
}

// ---------- CVE search (NVD) ----------
async function cveSearch(q) {
  q = (q || "").trim();
  if (!q) { console.log("  " + red("usage: cve <keyword or CVE-id>")); return; }
  const isId = /^CVE-\d{4}-\d+$/i.test(q);
  const url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + (isId ? "cveId=" + q.toUpperCase() : "keywordSearch=" + encodeURIComponent(q)) + "&resultsPerPage=15";
  console.log("  " + gray("searching NVD..."));
  const r = await fetch(url, { headers: { "User-Agent": "Darknode" } }).catch((e) => ({ __err: e.message }));
  if (r.__err) { console.log("  " + red(r.__err)); return; }
  if (!r.ok) { console.log("  " + red(r.status + (r.status === 403 ? " — NVD rate limit, wait a moment" : " " + r.statusText))); return; }
  const d = await r.json();
  if (!d.vulnerabilities || !d.vulnerabilities.length) { console.log("  " + gray("no results")); return; }
  console.log("  " + gray(d.totalResults + " total, showing " + Math.min(15, d.vulnerabilities.length)));
  d.vulnerabilities.slice(0, 15).forEach((v) => { const c = parseCve(v); const tag = c.score ? " [" + c.sev + " " + c.score + "]" : ""; console.log("  " + cyan(c.id) + yellow(tag) + " " + c.desc.slice(0, 78)); });
}

// ---------- GitHub (system git + token) ----------
const Git = require("./lib/nexus/safe-git"); // Nexus's own git: starts nothing a repo that isn't trusted names in its settings
function sh(args, opts) { return new Promise((res) => execFile("git", args, { maxBuffer: 1e7, ...opts }, (err, stdout, stderr) => res({ err, stdout, stderr }))); }
const ghToken = () => process.env.DARKNODE_GH_TOKEN || process.env.GITHUB_TOKEN || "";
const ghAuth = (url, t) => (t && /^https:\/\//i.test(url)) ? url.replace(/^https:\/\//i, "https://" + t + "@") : url;
const ghScrub = (s, t) => String(s || "").split(t || " __none__").join("***").trim();
async function gitClone(url) {
  if (!/^https:\/\//i.test(url)) { console.log("  " + red("use an https repo URL")); return; }
  const t = ghToken(), name = (url.split("/").pop() || "repo").replace(/\.git$/, "");
  console.log("  " + gray("cloning " + name + "..."));
  const r = await sh(["clone", ghAuth(url, t), name]);
  if (r.err) { console.log("  " + red(ghScrub(r.stderr || r.err.message, t))); return; }
  await sh(["-C", name, "remote", "set-url", "origin", url]);
  console.log("  " + ok("cloned into ./" + name));
}
async function gitPush(msg) {
  const t = ghToken();
  await sh(["add", "-A"]);
  await sh(["-c", "user.name=Darknode", "-c", "user.email=darknode@local", "commit", "-m", msg || "Update via Darknode"]);
  const remote = (await sh(["remote", "get-url", "origin"])).stdout.trim();
  const branch = (await sh(["rev-parse", "--abbrev-ref", "HEAD"])).stdout.trim();
  const p = await sh(["push", ghAuth(remote, t), "HEAD:" + branch]);
  console.log("  " + (p.err ? red(ghScrub(p.stderr || p.err.message, t)) : ok("pushed to " + branch)));
}
async function gitStatus() { const r = await sh(["status", "--short", "-b"]); console.log((r.stdout || r.stderr || "").trim().split("\n").map((l) => "  " + l).join("\n")); }
async function gitPull() {
  const t = ghToken(), remote = (await sh(["remote", "get-url", "origin"])).stdout.trim();
  const r = await sh(["pull", ghAuth(remote, t)]);
  console.log("  " + (r.err ? red(ghScrub(r.stderr || r.err.message, t)) : ok("pulled\n  " + (r.stdout || "").trim())));
}
async function ghApiJson(path, method, body) {
  const t = ghToken();
  const opt = { method: method || "GET", headers: { Accept: "application/vnd.github+json", "User-Agent": "Darknode" } };
  if (t) opt.headers.Authorization = "Bearer " + t;
  if (body) { opt.body = JSON.stringify(body); opt.headers["Content-Type"] = "application/json"; }
  const r = await fetch("https://api.github.com" + path, opt).catch((e) => ({ __err: e.message }));
  if (r.__err) return { err: r.__err };
  if (!r.ok) return { err: r.status + " " + r.statusText };
  return { data: await r.json() };
}
async function gitBranches() { const r = await sh(["branch", "-a"]); console.log((r.stdout || r.stderr || "").replace(/^/gm, "  ").trimEnd()); }
async function gitLog() { const r = await sh(["log", "--oneline", "-20", "--no-color"]); console.log((r.stdout || r.stderr || "no commits").replace(/^/gm, "  ").trimEnd()); }
async function gitDiff(file) { const r = await sh(file ? ["diff", "--no-color", "--", file] : ["diff", "--no-color"]); const t = (r.stdout || "").trimEnd(); console.log(t ? t : "  " + gray("no working-tree changes")); }
async function ghNewIssue(repo, title, body) {
  if (!repo || !repo.includes("/") || !title) { console.log("  " + red('usage: git issue <owner/repo> "title" ["body"]')); return; }
  const r = await ghApiJson("/repos/" + repo + "/issues", "POST", { title, body: body || "" });
  if (r.err) { console.log("  " + red(r.err)); return; }
  console.log("  " + ok("created #" + r.data.number) + " " + gray(r.data.html_url));
}
async function ghNewPR(title, base) {
  const remote = (await sh(["remote", "get-url", "origin"])).stdout.trim();
  const m = remote.match(/github\.com[:/]([^/]+\/[^/.]+?)(?:\.git)?$/i), repo = m && m[1];
  if (!repo) { console.log("  " + red("no github remote")); return; }
  if (!title) { console.log("  " + red('usage: git pr "title" [base]')); return; }
  const head = (await sh(["rev-parse", "--abbrev-ref", "HEAD"])).stdout.trim();
  if (!base) { const ri = await ghApiJson("/repos/" + repo); base = (ri.data && ri.data.default_branch) || "main"; }
  if (head === base) { console.log("  " + red("on base branch (" + base + ") — checkout a feature branch first")); return; }
  const r = await ghApiJson("/repos/" + repo + "/pulls", "POST", { title, head, base, body: "" });
  if (r.err) { console.log("  " + red(r.err)); return; }
  console.log("  " + ok("created PR #" + r.data.number) + " " + gray(r.data.html_url));
}
async function ghComment(repo, num, body) {
  if (!repo || !repo.includes("/") || !num || !body) { console.log("  " + red('usage: git comment <owner/repo> <number> "text"')); return; }
  const r = await ghApiJson("/repos/" + repo + "/issues/" + num + "/comments", "POST", { body });
  if (r.err) { console.log("  " + red(r.err)); return; }
  console.log("  " + ok("commented on #" + num) + " " + gray(r.data.html_url));
}
async function ghGists() {
  const r = await ghApiJson("/gists?per_page=30");
  if (r.err) { console.log("  " + red(r.err)); return; }
  if (!r.data.length) { console.log("  " + gray("no gists")); return; }
  r.data.forEach((g) => console.log("  " + (g.public ? gray("public") : yellow("secret")) + " " + (Object.keys(g.files)[0] || "gist") + gray("  " + g.html_url)));
}
async function ghNewGist(file, desc) {
  if (!file) { console.log("  " + red("usage: git gist <file> [description]")); return; }
  let content; try { content = require("fs").readFileSync(file, "utf8"); } catch (_) { console.log("  " + red("can't read " + file)); return; }
  const name = file.split(/[\\/]/).pop();
  const r = await ghApiJson("/gists", "POST", { description: desc || "", public: true, files: { [name]: { content } } });
  if (r.err) { console.log("  " + red(r.err)); return; }
  console.log("  " + ok("gist created") + " " + gray(r.data.html_url));
}
async function gitCheckout(name) {
  if (!name) { console.log("  " + red("usage: git checkout <branch>")); return; }
  const r = await sh(["checkout", name]);
  console.log("  " + (r.err ? red((r.stderr || r.err.message).trim()) : ok("switched to " + name)));
}
async function ghIssues(repo, kind) {
  if (!repo || !repo.includes("/")) { console.log("  " + red("usage: git " + (kind === "pulls" ? "prs" : "issues") + " <owner/repo>")); return; }
  const r = await ghApiJson("/repos/" + repo + "/" + (kind === "pulls" ? "pulls" : "issues") + "?state=open&per_page=25");
  if (r.err) { console.log("  " + red(r.err)); return; }
  const items = (kind === "pulls" ? r.data : r.data.filter((x) => !x.pull_request));
  if (!items.length) { console.log("  " + gray("none open")); return; }
  items.forEach((x) => console.log("  " + cyan((kind === "pulls" ? "PR#" : "#") + x.number) + " " + x.title + gray("  @" + (x.user ? x.user.login : "?"))));
}
async function ghReposList() {
  const r = await ghApiJson("/user/repos?sort=updated&per_page=100");
  if (r.err) { console.log("  " + red(r.err)); return; }
  r.data.forEach((x) => console.log("  " + (x.private ? yellow("private") : gray("public ")) + " " + bold(x.full_name) + gray("  " + x.clone_url)));
}
async function ghNewRepo(name) {
  if (!name) { console.log("  " + red("usage: git new <name>")); return; }
  const r = await ghApiJson("/user/repos", "POST", { name, private: true, auto_init: true });
  if (r.err) { console.log("  " + red(r.err)); return; }
  console.log("  " + ok("created " + r.data.full_name) + "\n  " + gray(r.data.clone_url));
}

// ---------- interactive menus ----------
async function menuScan() {
  h1("Port scanner");
  const host = await ask("host / IP:");
  if (!host) return;
  const spec = await ask("ports [top / 1-1024 / 80,443]:") || "top";
  console.log("");
  await scan(host, parsePorts(spec), "menu");
}
async function menuDns() {
  h1("DNS lookup");
  const host = await ask("domain:"); if (!host) return;
  console.log("");
  const recs = await dnsLookup(host);
  if (!recs.length) { console.log("  " + red("no records found")); return; }
  recs.forEach(([k, v]) => console.log("  " + cyan(k.padEnd(6)) + v));
}
async function menuWhois() {
  h1("WHOIS");
  const q = await ask("domain / IP:"); if (!q) return;
  console.log("\n  " + gray("querying whois..."));
  const t = await whois(q); console.log("");
  console.log(t.split("\n").slice(0, 60).map((l) => "  " + l).join("\n"));
}
async function menuHeaders() {
  h1("HTTP security headers");
  const url = await ask("url:"); if (!url) return;
  console.log("\n  " + gray("fetching..."));
  const r = await headers(url); console.log("");
  if (r.err) { console.log("  " + red(r.err)); return; }
  console.log("  " + ok(r.status + " · server: " + r.server));
  SEC.forEach(([k, label]) => { const on = r.h[k] !== undefined; console.log("  " + (on ? green("●") : red("●")) + " " + label.padEnd(24) + (on ? gray(String(r.h[k]).slice(0, 60)) : gray("missing"))); });
}
async function menuCert() {
  h1("TLS certificate");
  const host = await ask("host:"); if (!host) return;
  console.log("\n  " + gray("connecting..."));
  const c = await certInspect(host); console.log("");
  if (!c.ok) { console.log("  " + red(c.error)); return; }
  const d = c.daysLeft, exp = d == null ? "" : d < 0 ? red("EXPIRED " + -d + "d ago") : d < 21 ? yellow(d + "d left") : green(d + "d left");
  console.log("  " + ok(c.protocol + " · " + c.cipher + "  " + exp));
  [["Subject", c.subject], ["Issuer", c.issuer], ["Valid", c.valid_from + " -> " + c.valid_to], ["SAN", c.san], ["Serial", c.serial], ["SHA-256", c.fp]].forEach(([k, v]) => console.log("  " + cyan(k.padEnd(9)) + gray(String(v))));
}
async function menuSubs() {
  h1("Subdomains · certificate transparency");
  const dom = await ask("domain:"); if (!dom) return;
  console.log("\n  " + gray("querying crt.sh..."));
  const r = await subs(dom); console.log("");
  if (r.err) { console.log("  " + red(r.err)); return; }
  console.log("  " + ok(r.length + " subdomains"));
  r.forEach((s) => console.log("  " + s));
}
async function menuGit() {
  h1("GitHub");
  console.log("  token: " + (ghToken() ? green("set (env)") : red("not set — export DARKNODE_GH_TOKEN=ghp_...")));
  console.log("  actions: clone push pull status log diff branch checkout repos new issues prs issue pr comment gists gist\n");
  const act = await ask("action:");
  console.log("");
  if (act === "clone") { const url = await ask("repo url:"); if (url) { console.log(""); await gitClone(url); } }
  else if (act === "push") { const m = await ask("commit message:"); console.log(""); await gitPush(m); }
  else if (act === "pull") await gitPull();
  else if (act === "status") await gitStatus();
  else if (act === "branch") await gitBranches();
  else if (act === "checkout") { const b = await ask("branch:"); console.log(""); await gitCheckout(b); }
  else if (act === "log") await gitLog();
  else if (act === "diff") await gitDiff();
  else if (act === "issue") { const r = await ask("owner/repo:"); const t = await ask("title:"); console.log(""); await ghNewIssue(r, t); }
  else if (act === "repos") await ghReposList();
  else if (act === "new") { const n = await ask("repo name:"); console.log(""); await ghNewRepo(n); }
  else if (act === "issues") { const r = await ask("owner/repo:"); console.log(""); await ghIssues(r, "issues"); }
  else if (act === "prs") { const r = await ask("owner/repo:"); console.log(""); await ghIssues(r, "pulls"); }
  else if (act === "pr") { const t = await ask("title:"); console.log(""); await ghNewPR(t); }
  else if (act === "comment") { const r = await ask("owner/repo:"); const n = await ask("issue #:"); const t = await ask("comment:"); console.log(""); await ghComment(r, n, t); }
  else if (act === "gists") await ghGists();
  else if (act === "gist") { const f = await ask("file path:"); console.log(""); await ghNewGist(f); }
  else console.log("  " + red("unknown action"));
}
async function menuEncode() {
  h1("Encode / decode / hash");
  console.log("  ops: b64e b64d hexe hexd urle urld hash hashid\n");
  const op = await ask("op:");
  const val = await ask("input:");
  console.log("");
  try {
    if (op === "hash") console.log(hashes(val));
    else if (op === "hashid") console.log("  " + cyan(idHash(val)));
    else if (ENC[op]) console.log("  " + cyan(ENC[op](val)));
    else console.log("  " + red("unknown op"));
  } catch (e) { console.log("  " + red("error: " + e.message)); }
}
async function menuCheats() {
  h1("Cheat sheets");
  console.log("  topics: " + Object.keys(CHEATS).join(", ") + "\n");
  const t = await ask("topic:");
  const lines = CHEATS[t];
  console.log("");
  if (!lines) { console.log("  " + red("no such topic")); return; }
  lines.forEach((l) => console.log("  " + cyan("$ ") + l));
}
function listTools() {
  h1("Tools catalog");
  TOOLS.forEach(([n, cat, inst]) => console.log("  " + bold(n.padEnd(14)) + gray(cat.padEnd(10)) + inst));
  console.log("\n  " + gray("configure any tool with: ") + "darknode setup <name>");
}
// Auto-configure a tool: run its install command, streaming output to the terminal.
function setupTool(name) {
  return new Promise((resolve) => {
    if (!name) { console.log("  " + red("usage: darknode setup <tool>   e.g. darknode setup nmap")); return resolve(); }
    const t = TOOLS.find((x) => x[0].toLowerCase() === String(name).toLowerCase());
    if (!t) { console.log("  " + red("unknown tool. see: darknode tools")); return resolve(); }
    let inst = t[2];
    if (process.platform !== "win32" && inst.startsWith("sudo ") && process.getuid && process.getuid() !== 0 && process.env.DARKNODE_NO_PKEXEC !== "1") {
      // prefer a graphical prompt if available, else sudo will prompt in the terminal
    }
    h1("Configuring " + t[0]);
    console.log("  " + gray("first-time setup, this can take a few minutes...") + "\n  " + gray(inst) + "\n");
    const p = spawn(process.platform === "win32" ? "cmd.exe" : "/bin/bash", process.platform === "win32" ? ["/c", inst] : ["-lc", inst], { stdio: "inherit" });
    p.on("close", (code) => { console.log("\n  " + (code === 0 ? ok(t[0] + " is ready.") : red("setup exited with code " + code))); resolve(); });
    p.on("error", (e) => { console.log("  " + red("error: " + e.message)); resolve(); });
  });
}

// ---------- practice targets ----------
const PRACTICE = [
  ["dvwa", "DVWA", "SQLi / XSS / CSRF / command injection / file upload", "docker run --rm -it -p 4280:80 vulnerables/web-dvwa", "http://localhost:4280", "admin / password (then Setup > Create Database)"],
  ["juice", "OWASP Juice Shop", "OWASP Top 10 · modern JS · CTF-style", "docker run --rm -p 3000:3000 bkimminich/juice-shop", "http://localhost:3000", "register your own account"],
  ["webgoat", "OWASP WebGoat", "guided lessons · Java", "docker run --rm -p 8080:8080 -p 9090:9090 webgoat/webgoat", "http://localhost:8080/WebGoat", "register on first run"],
  ["bwapp", "bWAPP", "100+ bugs · PHP", "docker run --rm -p 8081:80 raesene/bwapp", "http://localhost:8081/install.php", "bee / bug (run /install.php once)"],
  ["mutillidae", "Mutillidae II (NOWASP)", "OWASP Top 10 · hints", "docker run --rm -p 8082:80 citizenstig/nowasp", "http://localhost:8082", "no login required"],
];
function labList() {
  h1("Practice targets");
  console.log("  " + gray("deliberately vulnerable apps — run locally with Docker. use only on systems you own.") + "\n");
  PRACTICE.forEach(([id, name, focus, cmd, url, creds]) => {
    console.log("  " + bold(cyan(id.padEnd(12))) + name);
    console.log("  " + " ".repeat(12) + gray(focus));
    console.log("  " + " ".repeat(12) + cmd);
    console.log("  " + " ".repeat(12) + gray("url ") + url + "   " + gray("login ") + creds + "\n");
  });
  console.log("  " + gray("tip: ") + "darknode lab <id>" + gray("  prints one target's launch command"));
}
function labOne(id) {
  const t = PRACTICE.find((x) => x[0] === String(id).toLowerCase());
  if (!t) { console.log("  " + red("unknown target — try: " + PRACTICE.map((x) => x[0]).join(", "))); return; }
  h1(t[1]);
  console.log("  focus   " + t[2]);
  console.log("  launch  " + bold(t[3]));
  console.log("  url     " + t[4]);
  console.log("  login   " + t[5]);
}

// ---------- security lab: isolated targets + malware-detonation sandbox ----------
// Docker targets bind to 127.0.0.1 only (never exposed to the LAN). Metasploitable
// is a VM, guided into a host-only, no-internet network. The sandbox is an air-
// gapped detonation recipe for samples YOU supply — nothing malicious ships here.
const LAB_TARGETS = { __proto__: null,
  "metasploitable": { kind: "vm", name: "Metasploitable 2", note: "the classic deliberately-vulnerable Linux VM (Rapid7)",
    url: "https://sourceforge.net/projects/metasploitable/files/Metasploitable2/" },
  "juice-shop": { kind: "docker", name: "OWASP Juice Shop", image: "bkimminich/juice-shop", port: 3000, hostPort: 3000, note: "modern vulnerable web app" },
  "dvwa": { kind: "docker", name: "DVWA", image: "vulnerables/web-dvwa", port: 80, hostPort: 8081, note: "Damn Vulnerable Web App" },
  "webgoat": { kind: "docker", name: "WebGoat", image: "webgoat/webgoat", port: 8080, hostPort: 8082, note: "OWASP training app" },
};

async function labCmd(rest) {
  const sub = (rest[0] || "").toLowerCase();
  if (!sub) return labList();
  if (sub === "doctor") return labDoctor();
  if (sub === "up") return labUp(rest[1], rest.slice(2));
  if (sub === "sandbox") return labSandbox();
  if (sub === "down") return labDown(rest[1]);
  if (PRACTICE.find((x) => x[0] === sub)) return labOne(sub);
  if (LAB_TARGETS[sub]) return labUp(sub, rest.slice(1));
  console.log("  " + red("unknown lab command") + gray("  — darknode lab [doctor | up <target> | sandbox | down] · practice ids: " + PRACTICE.map((x) => x[0]).join(", ")));
}

function labDoctor() {
  h1("Lab environment");
  const rows = [["docker", "Docker", "quickest for web targets (juice-shop, dvwa, webgoat)"],
    ["vboxmanage", "VirtualBox", "full VMs + host-only isolated networks + snapshots"],
    ["qemu-system-x86_64", "QEMU/KVM", "full VMs (Linux virtualization)"],
    ["vagrant", "Vagrant", "declarative VM provisioning + snapshots"]];
  for (const [bin, name, note] of rows) { const ok = hasBin(bin) || hasBin(bin.toUpperCase()); console.log("  " + (ok ? green("✓") : gray("·")) + " " + bold(name.padEnd(12)) + (ok ? green("found") : gray("not found")) + gray("   " + note)); }
  const anyVM = hasBin("vboxmanage") || hasBin("VBoxManage") || hasBin("qemu-system-x86_64");
  const anyDocker = hasBin("docker");
  console.log("");
  if (anyDocker) console.log("  " + green("→ ") + bold("darknode lab up juice-shop") + gray("   isolated web target (docker, 127.0.0.1 only)"));
  if (anyVM) console.log("  " + green("→ ") + bold("darknode lab up metasploitable") + gray("   isolated VM target (host-only network)"));
  if (!anyVM && !anyDocker) console.log("  " + yellow("no hypervisor or Docker found") + gray(" — install Docker (light) or VirtualBox (full VMs), then re-run"));
  console.log("  " + green("→ ") + bold("darknode lab sandbox") + gray("   air-gapped malware-detonation recipe"));
}

function labUp(target, opts) {
  opts = opts || [];
  const t = LAB_TARGETS[String(target || "").toLowerCase()];
  if (!t) { console.log("  " + red("unknown target — ") + gray("choose: " + Object.keys(LAB_TARGETS).join(", "))); return; }
  const run = opts.includes("--run");
  h1(t.name + gray("  — " + t.note));
  if (t.kind === "docker") {
    const cmd = "docker run --rm -d --name nexus-lab-" + target + " -p 127.0.0.1:" + t.hostPort + ":" + t.port + " " + t.image;
    console.log("  " + gray("isolated launch (bound to loopback — not reachable from your LAN):"));
    console.log("    " + bold(cmd));
    console.log("  " + gray("practice target ") + cyan("http://127.0.0.1:" + t.hostPort) + gray("   ·  teardown: ") + "darknode lab down " + target);
    if (run) {
      if (!hasBin("docker")) { console.log("\n  " + red("--run: docker not found") + gray(" — install Docker or run the command above yourself")); return; }
      console.log("\n  " + gray("--run: starting…"));
      const r = spawn("docker", ["run", "--rm", "-d", "--name", "nexus-lab-" + target, "-p", "127.0.0.1:" + t.hostPort + ":" + t.port, t.image], { stdio: "inherit" });
      r.on("close", (c) => console.log(c ? red("  docker exited " + c) : green("  up → http://127.0.0.1:" + t.hostPort)));
    } else {
      console.log("  " + gray("add ") + "--run" + gray(" to launch it now (needs Docker)."));
    }
    return;
  }
  // VM target (Metasploitable): guide an isolated, offline import. Automated VM
  // import is host-specific, so print exact steps rather than guess-executing.
  console.log("  " + yellow("VM target — set up in an ISOLATED, host-only network (no internet route):"));
  console.log("    1. Download the official image:  " + cyan(t.url));
  console.log("    2. VirtualBox → Import, then set the VM's network to " + bold("Host-only Adapter") + gray("  (NOT NAT/Bridged — keeps it off the internet)"));
  console.log("    3. Take a snapshot named " + bold("clean") + gray("  so you can revert after each session"));
  console.log("    4. Boot it; default login " + bold("msfadmin / msfadmin") + gray("  — check it from your machine over the host-only network"));
  console.log("  " + gray("Never bridge this VM to a real network."));
}

function labSandbox() {
  h1("Malware-detonation sandbox" + gray("  — air-gapped; you supply the samples"));
  console.log("  " + red("Safety model: ") + "isolated host-only network, a FAKE internet, disposable snapshots. Nothing malicious ships with Nexus — you bring your own sample and detonate it here, never on a real system or network.\n");
  const stack = [
    ["Isolation", "VirtualBox/QEMU host-only net (no NAT/bridge) + a snapshot you revert after every run"],
    ["Fake internet", "INetSim or FakeNet-NG — malware 'phones home' to a simulated server, never the real net"],
    ["Analyst VMs", "REMnux (Linux) + FLARE-VM (Windows) — the tooling workstations"],
    ["Orchestration", "CAPEv2 or Cuckoo3 — submit a sample, auto-detonate in a throwaway VM, get a behavior report"],
    ["Static/forensics", "YARA (classify) · CAPA (capabilities) · Volatility (memory) · CyberChef (offline)"],
  ];
  const w = Math.max.apply(null, stack.map((s) => s[0].length));
  stack.forEach(([k, v]) => console.log("  " + bold(cyan(k.padEnd(w))) + "  " + v));
  console.log("\n  " + gray("checklist: ") + "darknode lab doctor" + gray("   ·  vulnerable practice targets: ") + "darknode lab");
  console.log("  " + gray("recommended flow: import REMnux → snapshot 'clean' → start INetSim → drop sample → detonate → revert snapshot."));
}

function labDown(target) {
  target = String(target || "").toLowerCase();   // match labUp, else teardown silently no-ops
  h1("Lab teardown");
  if (target && LAB_TARGETS[target] && LAB_TARGETS[target].kind === "docker") {
    const cmd = "docker rm -f nexus-lab-" + target;
    console.log("  " + bold(cmd));
    if (hasBin("docker")) { const r = spawn("docker", ["rm", "-f", "nexus-lab-" + target], { stdio: "inherit" }); r.on("close", (c) => console.log(c ? gray("  (nothing to remove)") : green("  removed"))); }
    return;
  }
  console.log("  docker targets:  " + bold("docker rm -f nexus-lab-<target>") + gray("   (or: docker ps → docker rm -f <id>)"));
  console.log("  VM targets:      power off, then restore the " + bold("clean") + " snapshot to wipe any changes");
}

// ---------- utilities: password gen, public IP, HTTP status ----------
async function myIp() {
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 8000);
  try { const r = await fetch("https://api.ipify.org?format=json", { signal: ctrl.signal }); const d = await r.json(); return d.ip || "(unknown)"; }
  catch (e) { return "error: " + (e.name === "AbortError" ? "timed out" : e.message); }
  finally { clearTimeout(t); }
}

async function mainMenu() {
  banner();
  const items = [
    ["a", bold("Nexus — AI coding agent") + gray("  (chat with cloud or free local AI)"), async () => aiCoder("")],
    ["1", "Port scanner", menuScan],
    ["2", "DNS lookup", menuDns],
    ["3", "WHOIS", menuWhois],
    ["4", "HTTP security headers", menuHeaders],
    ["5", "TLS certificate", menuCert],
    ["6", "Subdomains (crt.sh)", menuSubs],
    ["v", "CVE search (NVD)", async () => { h1("CVE search"); const q = await ask("keyword / CVE-id:"); console.log(""); await cveSearch(q); }],
    ["f", "Content fuzzer", async () => { h1("Content fuzzer"); const u = await ask("url:"); console.log(""); await fuzz(u, undefined, "menu"); }],
    ["8", "Encode / decode / hash", menuEncode],
    ["l", "Practice targets", async () => labList()],
    ["x", "Password generator", async () => { const n = await ask("length (blank = 20):"); h1("Generated password"); console.log("  " + bold(genPass(n))); }],
    ["i", "My public IP", async () => { h1("Public IP"); console.log("  " + await myIp()); }],
    ["g", "GitHub (clone / push)", menuGit],
    ["c", "Cheat sheets", menuCheats],
    ["t", "Tools catalog", async () => listTools()],
    ["0", "Exit", null],
  ];
  let firstPass = true;
  while (true) {
    console.log("");
    if (firstPass) { console.log("  " + gray("New here? Press ") + cyan("[a]") + gray(" for the AI coder, or ") + cyan("[1]") + gray(" to scan a host.")); firstPass = false; }
    items.forEach(([k, label]) => console.log("  " + cyan("[" + k + "]") + " " + label));
    const choice = await ask("\n  select:");
    const item = items.find((i) => i[0] === choice);
    if (!item) { console.log("  " + red("invalid choice")); continue; }
    if (item[0] === "0") { console.log("\n  " + gray("stay sharp.") + "\n"); process.exit(0); }
    try { await item[2](); } catch (e) { console.log("  " + red("error: " + e.message)); }
    await ask("\n  " + gray("[enter] menu"));
    console.clear();
    banner();
  }
}

// ---------- extra utilities ----------
async function ipInfo(ip) {
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 8000);
  try {
    const r = await fetch("http://ip-api.com/json/" + encodeURIComponent(ip || ""), { signal: ctrl.signal });
    const d = await r.json();
    if (d.status !== "success") { console.log(red(d.message || "lookup failed")); return; }
    h1("IP " + d.query);
    [["Location", [d.city, d.regionName, d.country].filter(Boolean).join(", ")], ["ISP", d.isp], ["Org", d.org], ["AS", d.as], ["Coords", d.lat + "," + d.lon], ["Timezone", d.timezone]].forEach(([k, v]) => v && console.log("  " + k.padEnd(10) + cyan(sanitizeTerm(String(v)))));
  } catch (e) { console.log(red("error: " + (e.name === "AbortError" ? "timed out" : e.message))); }
  finally { clearTimeout(t); }
}
function fileHash(f) {
  if (!f) { console.log(red("usage: darknode hashfile <file>  — md5/sha1/sha256/sha512 of a file")); return; }
  try { const buf = require("fs").readFileSync(f); h1("Hashes of " + f); ["md5", "sha1", "sha256", "sha512"].forEach((a) => console.log("  " + a.padEnd(8) + cyan(crypto.createHash(a).update(buf).digest("hex")))); }
  catch (e) { console.log(red("error: " + e.message)); }
}
// Headless Nexus: a loopback-only, token-gated JSON service so the app or any
// script can drive Nexus programmatically. POST /run {goal, yes?} runs one headless
// turn (via the real `nexus --print` path in a child, so engine behavior is
// identical) and returns its output. Same safety shape as the honeypot bridge:
// 127.0.0.1 only + Bearer token. `darknode nexus serve [port]`.
async function nexusServe(args, ctx) {
  const crypto = require("crypto");
  const rawPort = String((args || [])[0] || process.env.DARKNODE_SERVE_PORT || "8765").trim();
  const port = /^\d+$/.test(rawPort) ? +rawPort : NaN;
  if (!(port >= 1 && port <= 65535)) { console.error(red("  not a port: " + rawPort) + gray(" — use a number from 1 to 65535, e.g. nexus serve 8765")); process.exitCode = 2; return; }
  const token = process.env.DARKNODE_SERVE_TOKEN || crypto.randomBytes(24).toString("base64url");
  const engineDefault = (ctx && ctx.engine) || "claude";
  const srv = http.createServer((req, res) => {
    const send = (code, obj) => { const b = JSON.stringify(obj); res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(b) }); res.end(b); };
    const ra = req.socket.remoteAddress || "";
    if (!/^(127\.0\.0\.1|::1|::ffff:127\.0\.0\.1)$/.test(ra)) return send(403, { error: "loopback only" }); // never expose to the network
    const url = req.url.split("?")[0];
    if (req.method === "GET" && url === "/health") return send(200, { ok: true, engine: engineDefault, version: VERSION });
    { const _got = Buffer.from(req.headers["authorization"] || ""), _exp = Buffer.from("Bearer " + token); if (_got.length !== _exp.length || !crypto.timingSafeEqual(_got, _exp)) return send(401, { error: "unauthorized" }); }
    if (req.method === "POST" && url === "/run") {
      // over 1 MB: answer 413 and close, rather than resetting the connection with no reply
      let body = "", tooBig = false; req.on("data", (d) => { if (tooBig) return; body += d; if (body.length > 1e6) { tooBig = true; body = ""; res.setHeader("Connection", "close"); send(413, { error: "request body over 1 MB" }); } });
      req.on("end", () => {
        if (tooBig) return;
        let j = {}; try { j = JSON.parse(body || "{}"); } catch (_) { return send(400, { error: "bad json" }); }
        const goal = String(j.goal || j.task || "").trim();
        if (!goal) return send(400, { error: "missing 'goal'" });
        const eng = String(j.engine || engineDefault);
        const model = typeof j.model === "string" && j.model.trim() ? ["-m", j.model.trim()] : [];
        const yes = j.yes === true ? ["-y"] : []; // the token holder may allow pushes, sudo, rm -r, like -y on the command line
        const child = _cp.spawn(process.execPath, [__filename, "nexus", "--print", "-e", eng, ...model, ...yes, "--", goal], { cwd: process.cwd(), env: Object.assign({}, process.env, { NO_COLOR: "1" }) });
        let out = "", err = ""; child.stdout.on("data", (b) => out += b); child.stderr.on("data", (b) => err += b);
        // a caller that hung up gets nothing back: stop the agent instead of letting it keep working unattended
        res.on("close", () => { if (!res.writableEnded && child.exitCode === null) child.kill("SIGTERM"); });
        // exit 2 is a usage error (unknown/uninstalled engine, bad model flag): the request's fault, not the server's
        child.on("close", (code) => { if (!res.writableEnded && !res.destroyed) send(code === 2 ? 400 : code ? 500 : 200, { ok: !code, engine: eng, output: out.trim(), error: code ? (err.trim() || "nexus exited " + code) : undefined }); });
        child.on("error", (e) => send(500, { error: String((e && e.message) || e) }));
      });
      return;
    }
    send(404, { error: "not found — GET /health · POST /run {goal, engine?, model?, yes?}" });
  });
  srv.on("error", (e) => { console.error(red("  serve failed: " + (e && e.code === "EADDRINUSE" ? "port " + port + " is already in use" : (e && e.message || e))) + (e && e.code === "EADDRINUSE" ? gray(" — pick another: nexus serve " + (port < 65535 ? port + 1 : 8765)) : "")); process.exit(1); });
  srv.listen(port, "127.0.0.1", () => {
    h1("Nexus headless service");
    console.log("  " + green("listening ") + cyan("http://127.0.0.1:" + port) + gray("   (loopback only)"));
    console.log("  engine    " + bold(engineDefault));
    console.log("  token     " + bold(token) + gray("   (send as: Authorization: Bearer <token>)"));
    console.log("");
    console.log("  " + gray("health  ") + "curl http://127.0.0.1:" + port + "/health");
    console.log("  " + gray("run     ") + "curl -s http://127.0.0.1:" + port + "/run -H 'Authorization: Bearer " + token + "' -d '{\"goal\":\"list the files here\"}'");
    console.log("\n  " + gray("Ctrl-C to stop"));
  });
  await new Promise(() => {});
}

function serveDir(port, dir) {
  port = parseInt(port, 10) || 8000; dir = dir || ".";
  const fs = require("fs"), path = require("path");
  const srv = http.createServer((req, res) => {
    let rel; try { rel = decodeURIComponent(req.url.split("?")[0]); } catch (_) { res.writeHead(400); return res.end("bad request"); } // a malformed %-escape threw and took the server down
    let p = path.join(dir, rel);
    const _root = path.resolve(dir), _rp = path.resolve(p);
    if (_rp !== _root && !_rp.startsWith(_root + path.sep)) { res.writeHead(403); return res.end("forbidden"); }
    fs.stat(p, (e, st) => {
      if (e) { res.writeHead(404); return res.end("not found"); }
      if (st.isDirectory()) { let items; try { items = fs.readdirSync(p); } catch (_) { res.writeHead(403); return res.end("forbidden"); } res.writeHead(200, { "Content-Type": "text/html" }); const h = (x) => String(x).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";"), base = rel.replace(/\/$/, "").split("/").map(encodeURIComponent).join("/");
        return res.end(items.map((i) => `<a href="${h(base + "/" + encodeURIComponent(i))}">${h(i)}</a>`).join("<br>")); } // names are text, not markup, and #/?/space in a name stay part of the link
      console.log("  " + green("GET ") + req.url + gray("  " + (req.socket.remoteAddress || "")));
      const rs = fs.createReadStream(p); // an unreadable file errored with no handler and took the server down
      rs.on("open", () => { res.writeHead(200); rs.pipe(res); }); rs.on("error", () => { if (!res.headersSent) res.writeHead(403); res.end(); });
    });
  });
  srv.listen(port, () => { h1("HTTP file server"); console.log("  serving " + bold(path.resolve(dir)) + " on " + cyan("http://0.0.0.0:" + port)); console.log("  " + gray("Ctrl-C to stop") + "\n"); });
}
// ---------- one-shot CLI ----------
// Self-update: if the CLI is a git checkout, fetch origin, show what's new, and
// fast-forward (running `npm install` when deps changed). Returns a plain string
// for both the `update` verb and the TUI `/update` command. { apply:false } only checks.
const { semverGt, autoUpdateMode, shouldCheck } = require("./lib/nexus/update");
function nexusUpdate(opts) {
  const apply = !!(opts && opts.apply), silent = !!(opts && opts.silent);
  // silent (background) mode stays quiet when there is nothing worth interrupting the user for.
  const hush = (msg) => (silent ? "" : msg);
  const cp = require("child_process"), fs = require("fs"), path = require("path");
  const dir = __dirname;
  // Windows npm is npm.cmd, which spawn can only run through a shell (args here are fixed or semver-checked).
  const W = process.platform === "win32", sp = (c, a, o) => cp.spawnSync(W && c === "npm" ? "npm.cmd" : c, a, W && c === "npm" ? { ...o, shell: true } : o);
  const run = (c, a) => sp(c, a, { cwd: dir, encoding: "utf8", timeout: 120000 });
  if (!fs.existsSync(path.join(dir, ".git"))) {
    // installed from npm (global) — compare against the registry and, on apply, reinstall.
    if (!hasBin("npm")) return hush("installed at " + dir + "\nnot a git checkout and npm not found — reinstall to update.");
    const v = run("npm", ["view", "darknode-cli", "version"]);
    const latest = (v.stdout || "").trim();
    if (v.status !== 0 || !/^\d+\.\d+\.\d+[0-9A-Za-z.+-]*$/.test(latest)) return hush("update check failed (npm view): " + (((v.stderr || "") + (v.error ? v.error.message : "")).trim().split("\n").slice(-1)[0] || "no output"));
    if (!semverGt(latest, VERSION)) return hush("up to date — v" + VERSION + " is the latest (npm).");
    const L = ["update available: v" + VERSION + " → v" + latest + " (npm)"];
    if (!apply) { L.push("run  " + cyan("darknode update") + "  to install (npm i -g darknode-cli@latest)."); return L.join("\n"); }
    const ni = sp("npm", ["install", "-g", "darknode-cli@" + latest, "--no-audit", "--no-fund"], { encoding: "utf8", timeout: 600000 });
    if (ni.status !== 0) { L.push("auto-update failed (a global npm install may need elevated permissions): " + (((ni.stderr || "") + (ni.error ? ni.error.message : "")).trim().split("\n").slice(-2).join(" ") || "npm error") + "\n  install manually:  npm install -g darknode-cli@latest"); return L.join("\n"); }
    L.push(green("updated") + " to v" + latest + " — restart Nexus to load it."); return L.join("\n");
  }
  if (!hasBin("git")) return hush("git not found — install git to self-update, or reinstall the CLI.");
  const f = run("git", ["fetch", "--quiet", "origin"]);
  if (f.status !== 0) return hush("update check failed: " + (((f.stderr || "") + (f.error ? f.error.message : "")).trim() || "git fetch error"));
  const local = (run("git", ["rev-parse", "HEAD"]).stdout || "").trim();
  let remote = (run("git", ["rev-parse", "--verify", "-q", "@{u}"]).stdout || "").trim();
  if (!remote) remote = (run("git", ["rev-parse", "--verify", "-q", "origin/main"]).stdout || "").trim();
  if (!remote || local === remote) return hush("up to date — v" + VERSION + " is the latest (" + dir + ").");
  const behind = run("git", ["rev-list", "--count", "HEAD.." + remote]).stdout.trim() || "?";
  if (behind === "0") return hush("up to date — v" + VERSION + " is the latest (" + dir + ")."); // local is level with or ahead of the remote
  const log = run("git", ["log", "--oneline", "-6", "HEAD.." + remote]).stdout.trim();
  const L = [behind + " update(s) available for v" + VERSION + ":"];
  if (log) L.push(log.split("\n").map((l) => "  " + l).join("\n"));
  if (!apply) { L.push("run  " + cyan("darknode update") + "  (or  /update apply  in the TUI) to install."); return L.join("\n"); }
  // Untracked files (logs, a package-lock.json from an earlier update) cannot break a
  // fast-forward, so only tracked edits block it.
  const dirty = run("git", ["status", "--porcelain", "--untracked-files=no"]).stdout.trim();
  // in silent/background mode, a dirty checkout is the user's own WIP — surface that an update
  // exists (so /update still works) but never nag every launch about their local changes.
  if (dirty) { L.push(silent ? "(local changes in the install dir block auto-apply; run /update after committing)" : "can't auto-update — you have local changes in " + dir + ". Commit or stash them first."); return L.join("\n"); }
  const pull = run("git", ["merge", "--ff-only", "--quiet", remote]); // the commit just compared: `git pull` re-resolved @{u}, which is missing when we fell back to origin/main
  if (pull.status !== 0) { L.push("update failed: " + (((pull.stderr || "") + (pull.error ? pull.error.message : "")).trim() || "git pull error")); return L.join("\n"); }
  const changed = (run("git", ["diff", "--name-only", local, "HEAD"]).stdout) || "";
  if (/package(-lock)?\.json/.test(changed) && hasBin("npm")) { const ni = sp("npm", ["install", "--silent", "--no-audit", "--no-fund", "--no-package-lock"], { cwd: dir, encoding: "utf8", timeout: 600000 }); if (ni.status !== 0) L.push("note: npm install after update reported an issue — run `npm install` in " + dir); }
  let newV = VERSION; try { newV = JSON.parse(stripBom(fs.readFileSync(path.join(dir, "package.json"), "utf8"))).version || newV; } catch (_) {}
  L.push(green("updated") + " v" + VERSION + " → v" + newV + " — restart Nexus (" + cyan("/exit") + ", then " + cyan("darknode nexus") + ") to load it.");
  return L.join("\n");
}

// Proof of ownership (lib/governance/default-guard.js + ownership.js): every target an
// active command names must be this machine or a domain the user has verified. This runs
// first, in engagement mode too: a signed engagement adds its scope gate, it does not
// replace the proof. There is no flag that skips it.
function refuseActive(g) {
  console.error("  " + red("refused: ") + g.reason);
  const steps = require("./lib/governance/ownership").instructions(g.howTo);
  if (steps) console.error("\n" + steps.split("\n").map((l) => "  " + l).join("\n") + "\n\n  then run: " + bold("darknode verify " + g.howTo.domain));
  else console.error("  " + gray("prove a domain with: ") + "darknode verify <domain>" + gray("   (this machine and its own VMs/containers need no proof)"));
}
// Engagement mode (DARKNODE_ENGAGEMENT=<id>): only gated tools run, each behind the
// authorization & scope gate (lib/governance/engagement-gate.js). Allow-list, fail closed.
// A shell pipe or a redirected file on stdin (not a terminal, not a parent's socket).
function stdinIsPipeOrFile() { try { const s = require("fs").fstatSync(0); return s.isFIFO() || s.isFile(); } catch (_) { return false; } }
async function cli(args) {
  const eng = process.env.DARKNODE_ENGAGEMENT, [cmd, ...rest] = args;
  try { _recovered = GitGuard.recover(); _recovered.push(...require("./lib/nexus/engine-files").recover().map((unsaved) => ({ unsaved }))); } catch (_) {} // before any git command: a Nexus that was killed couldn't look at what its AI left in .git
  for (const r of _recovered) console.error("  " + recoveredText(r));
  if (cmd === "authz") { process.exitCode = await require("./lib/governance/authz-cli").authzCommand(rest); return; }
  if (cmd === "verify") { process.exitCode = await require("./lib/governance/verify-cli").verifyCommand(rest, { red, green, yellow, cyan, gray, bold }); return; } // gathers proof; usable in engagement mode too
  if (cmd === "scanlog") { // the scan log (lib/governance/scan-log.js): every scan Darknode ran or refused; reads only
    const SLr = require("./lib/governance/scan-log"), n = Math.min(5000, Math.max(1, parseInt(rest[0], 10) || 20)), list = SLr.read(n);
    console.log(gray("  " + SLr.file() + (list.length ? "  (newest " + list.length + ")" : "")));
    if (!list.length) console.log("  no scans recorded yet");
    for (const r of list) console.log("  " + sanitizeTerm(SLr.format(r)));
    return;
  }
  const DG = require("./lib/governance/default-guard");
  const SL = require("./lib/governance/scan-log");
  if (DG.ACTIVE.has(cmd)) {
    const g = await DG.guardArgs(cmd, rest, { stdinPiped: stdinIsPipeOrFile() }); // every target in argv, not only the first
    if (!g.allow) {
      SL.record({ kind: cmd, target: g.target != null ? g.target : DG.targetsOf(rest, cmd)[0], decision: "refused", reason: g.reason, entry: "cli" }); // the scan log: every refusal
      // in engagement mode the refusal goes on the engagement's audit trail too
      if (eng) require("./lib/governance/engagement-gate").auditOwnership(eng, { event: "ownership_refused", tool: cmd, argv: rest, target: g.target || null, reason: g.reason });
      refuseActive(g); process.exitCode = 2; return;
    }
    // the scan log: scan and fuzz log themselves in scanners.js (so does nmap's fallback to scan)
    if (cmd === "subrecon" || ((cmd === "nmap" || cmd === "nuclei") && hasBin(cmd))) for (const c of g.checked || []) SL.record({ kind: cmd, target: c.target, decision: "allowed", scope: c.scope, domain: c.domain, entry: "cli" });
  }
  if (!eng) return cliRun(args);
  const G = require("./lib/governance/engagement-gate");
  const deny = (e) => { console.error("  " + red(e.message)); process.exitCode = 1; };
  try {
    if (Object.prototype.hasOwnProperty.call(G.TOOLS, cmd)) {
      if (G.TOOLS[cmd].bin) { const r = await G.runExternal(eng, cmd, rest); process.exitCode = r.code; return; }   // nmap / nuclei: the gate spawns the binary itself
      return await G.guard(eng, cmd, rest, () => cliRun(args, { filter: (hosts) => G.filterInScope(eng, "scan", hosts) }));
    }
    if (Object.prototype.hasOwnProperty.call(CMD_MAP, cmd) || G.OFFLINE_COMMANDS.has(cmd)) return cliRun(args);   // offline helpers: no target is touched
    const d = G.authorize({ engagement: eng, tool: cmd || "", argv: rest });   // unknown command: audited deny
    throw new G.GateDenied(d.allow ? { code: "GATE_ERROR", reason: "unexpected allow for ungated command" } : d);
  } catch (e) {
    if (e instanceof G.GateDenied) { if (DG.ACTIVE.has(cmd)) SL.record({ kind: cmd, target: DG.targetsOf(rest, cmd)[0], decision: "refused", reason: "engagement gate: " + e.message, entry: "cli" }); return deny(e); }
    throw e;
  }
}
async function cliRun(args, gate) {
  const [cmd, ...rest] = args; // active commands were checked for proof of ownership in cli()
  if (Object.prototype.hasOwnProperty.call(CMD_MAP, cmd)) { console.log(CMD_MAP[cmd].run({ rest, c: { red, green, yellow, cyan, gray, bold } })); }
  else if (cmd === "scan") { const host = rest[0]; if (!host) return usage(); await scan(host, parsePorts(rest[1]), "cli"); }
  else if (cmd === "dns") { const recs = await dnsLookup(rest[0] || ""); recs.forEach(([k, v]) => console.log(k.padEnd(6) + sanitizeTerm(String(v)))); }
  else if (cmd === "whois") { console.log(sanitizeTerm(await whois(rest[0] || ""), true)); }
  else if (cmd === "headers") { const r = await headers(rest[0] || ""); if (r.err) { console.log(r.err); return; } console.log(r.status + " server:" + sanitizeTerm(String(r.server))); SEC.forEach(([k, label]) => console.log((r.h[k] !== undefined ? "[+] " : "[-] ") + label)); }
  else if (cmd === "cert") { const c = await certInspect(rest[0] || ""); if (!c.ok) { console.log(c.error); return; } console.log("Protocol " + c.protocol + " " + c.cipher); console.log("Subject  " + c.subject); console.log("Issuer   " + c.issuer); console.log("Valid    " + c.valid_from + " -> " + c.valid_to + (c.daysLeft != null ? " (" + c.daysLeft + "d left)" : "")); console.log("SAN      " + c.san); console.log("SHA-256  " + c.fp); }
  else if (cmd === "subs") { const r = await subs(rest[0] || ""); if (r.err) { console.log(r.err); return; } r.forEach((s) => console.log(sanitizeTerm(String(s)))); }
  else if (cmd === "nmap") { const host = rest[0]; if (!host) return usage(); if (hasBin("nmap")) await runTool("nmap", rest.length > 1 ? rest : ["-T4", "-F", host]); else { console.log(yellow("nmap not installed — using Darknode's native scanner instead.")); await scan(host, parsePorts(rest[1]), "cli"); } }
  else if (cmd === "nuclei") { const t = rest[0]; if (!t) return usage(); if (!hasBin("nuclei")) { console.log(red("nuclei not installed — get it: https://github.com/projectdiscovery/nuclei  (go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)")); return; } await runTool("nuclei", ["-u", t, ...rest.slice(1)]); }
  else if (cmd === "subrecon") { if (!rest[0]) return usage(); await subrecon(rest[0], ownedFilter(gate && gate.filter, process.env.DARKNODE_ENGAGEMENT)); }
  else if (cmd === "cve") await cveSearch(rest.join(" "));
  else if (cmd === "fuzz") await fuzz(rest[0], rest[1], "cli");
  else if (cmd === "git") {
    const sub = rest[0];
    if (sub === "clone") await gitClone(rest[1] || "");
    else if (sub === "push") await gitPush(rest.slice(1).join(" "));
    else if (sub === "pull") await gitPull();
    else if (sub === "status") await gitStatus();
    else if (sub === "repos") await ghReposList();
    else if (sub === "new") await ghNewRepo(rest[1]);
    else if (sub === "branch") await gitBranches();
    else if (sub === "checkout") await gitCheckout(rest[1]);
    else if (sub === "log") await gitLog();
    else if (sub === "diff") await gitDiff(rest[1]);
    else if (sub === "issues") await ghIssues(rest[1], "issues");
    else if (sub === "prs") await ghIssues(rest[1], "pulls");
    else if (sub === "issue") await ghNewIssue(rest[1], rest[2], rest.slice(3).join(" "));
    else if (sub === "pr") await ghNewPR(rest[1], rest[2]);
    else if (sub === "comment") await ghComment(rest[1], rest[2], rest.slice(3).join(" "));
    else if (sub === "gists") await ghGists();
    else if (sub === "gist") await ghNewGist(rest[1], rest.slice(2).join(" "));
    else console.log("git clone|push|pull|status|log|diff|branch|checkout|repos|new|issues|prs|issue|pr|comment|gists|gist  (token: DARKNODE_GH_TOKEN)");
  }
  else if (cmd === "totp") { const secret = rest.join(" ").replace(/\s+/g, ""); const code = totp(secret); if (!code) { console.log(red("usage: darknode totp <base32-secret>   — generate a TOTP 2FA code")); } else { console.log(bold(cyan(code))); const left = secondsRemaining(30); console.log(gray("  valid " + left + "s" + (left <= 5 ? " (expiring — a new code is imminent)" : ""))); } }
  else if (cmd === "hash") console.log(hashes(rest.join(" ")));
  else if (cmd === "lab") { await labCmd(rest); }
  else if (cmd === "update") {
    const check = rest.includes("--check") || rest.includes("-n");
    if (rest.includes("--auto")) { const s = nexusUpdate({ apply: !check, silent: true }); if (s) process.stdout.write(s + "\n"); return; } // quiet mode for the background auto-updater: prints only when there is something to say
    banner(); h1("Update Nexus / Darknode CLI"); console.log("  installed  " + gray(__dirname) + "\n  version    " + cyan("v" + VERSION) + "\n"); console.log("  " + nexusUpdate({ apply: !check }).split("\n").join("\n  ") + "\n");
  }
  else if (cmd === "genpass") console.log(genPass(rest[0]));
  else if (cmd === "myip") console.log(await myIp());
  else if (cmd === "ipinfo") await ipInfo(rest[0] || "");
  else if (cmd === "hashfile") fileHash(rest[0]);
  else if (cmd === "api") {
    const sub = (rest[0] || "").toLowerCase();
    if (sub === "start") {
      const { createAPIServer } = require("./lib/cli/api-server");
      const portArg = rest.indexOf("--port"); const apiPort = portArg >= 0 ? parseInt(rest[portArg + 1], 10) || 8080 : 8080;
      const apiToken = process.env.DARKNODE_API_TOKEN || crypto.randomBytes(24).toString("base64url"); // never unauthenticated: /api/v1/ai/ask runs the agent with auto-approve
      const hostArg = rest.indexOf("--host"), apiHost = hostArg >= 0 && rest[hostArg + 1] ? rest[hostArg + 1] : "127.0.0.1"; // loopback by default; --host 0.0.0.0 opts in to the LAN
      const { srv, port: p, token: t } = createAPIServer({ port: apiPort, token: apiToken, host: apiHost });
      srv.listen(apiPort, apiHost, () => {
        h1("Darknode API Server"); console.log("  " + green("listening ") + cyan("http://" + (apiHost.includes(":") ? "[" + apiHost + "]" : apiHost) + ":" + apiPort) + (apiHost === "127.0.0.1" ? gray("   (this machine only · --host 0.0.0.0 to serve the network)") : ""));
        console.log("  token     " + bold(t) + gray("   (send as: X-API-Key: <token> · set DARKNODE_API_TOKEN to pick your own)"));
        console.log("\n  " + gray("health  ") + "curl http://localhost:" + apiPort + "/health -H 'X-API-Key: " + t + "'");
        console.log("  " + gray("scan    ") + "curl -s http://localhost:" + apiPort + "/api/v1/scan/url -H 'X-API-Key: " + t + "' -H 'Content-Type: application/json' -d '{\"url\":\"https://target.com\"}'");
        console.log("\n  " + gray("Ctrl-C to stop"));
      });
      srv.on("error", (e) => { console.log(red("  api server failed: " + (e && e.message || e))); process.exit(1); });
      await new Promise(() => {});
    } else if (sub === "stop") { console.log(gray("  send SIGTERM to the darknode api process to stop it")); }
    else { console.log("darknode api start [--port 8080] [--host 127.0.0.1]   start the REST API server (loopback unless --host)\ndarknode api stop                  stop the server"); }
  }
  else if (cmd === "serve") { serveDir(rest[0], rest[1]); await new Promise(() => {}); }
  else if (cmd === "tools") { h1("Tools"); TOOLS.forEach(([n, cat, inst]) => console.log("  " + bold(n.padEnd(14)) + gray(cat.padEnd(10)) + (inst.split(" ").slice(0,3).join(" ")))); console.log("\n  " + gray("configure any tool with: ") + "darknode setup <name>"); }
  else if (cmd === "setup") await setupTool(rest[0]);
  else if (cmd === "init") nexusInit();
  else if (cmd === "docs" || cmd === "doc" || (cmd === "help" && rest[0])) nexusDocs(rest[0]);
  else if (cmd === "login") {
    const a0 = (rest[0] || "").toLowerCase();
    if (a0 === "--help" || a0 === "-h" || a0 === "help") loginHelp();
    else if (a0 === "status" || a0 === "whoami") { const a = nexusAuth(); console.log(a ? "  " + green("signed in as ") + (a.name || a.email || "your account") : "  " + gray(notSignedIn() || "not signed in — paste your code: `darknode login` (see `darknode login --help`)")); }
    else { try { const code = rest[0] || await ask("Paste your code from the Deck (Settings, Nexus CLI):"); await nexusLoginCode(code); } catch (e) { console.log("  " + red(e.message)); } }
  }
  else if (cmd === "logout") console.log(nexusLogout() ? "  " + green(SIGNED_OUT_HERE) : "  " + gray("was not signed in."));
  else if (cmd === "whoami") { const a = nexusAuth(); console.log(a ? "  " + (a.name || a.email || "signed in") + (a.name && a.email ? gray("  " + a.email) : "") : "  " + gray(notSignedIn() || "not signed in")); }
  else if (cmd === "policy") {
    if (rest[0] === "init") { const fs = require("fs"), path = require("path"); const dir = path.join(process.cwd(), ".nexus"), f = path.join(dir, "policy.json"); if (fs.existsSync(f)) console.log("  " + yellow(".nexus/policy.json already exists — not overwriting")); else { ensureNexusDir(process.cwd()); fs.writeFileSync(f, JSON.stringify(POLICY_DEFAULTS, null, 2) + "\n"); console.log("  " + green("created ") + ".nexus/policy.json" + gray(" — a starting policy; tighten protected paths, denied commands, and limits, then ") + cyan("darknode policy") + gray(" to review")); } return; }
    const p = loadPolicy(process.cwd());
    if (rest[0] === "--json") { console.log(JSON.stringify(p, null, 2)); }
    else { banner(); h1("Effective security policy" + (p.org ? "  (ORG-ENFORCED)" : "")); const row = (k, v) => console.log("  " + k.padEnd(22) + v); row("source", p.org ? "org floor (~/.darknode/policy.json) + local .nexus/policy.json" : ".nexus/policy.json (or defaults)"); row("protected paths", (p.protectedPaths || []).length + "  " + gray((p.protectedPaths || []).slice(0, 6).join(", ") + ((p.protectedPaths || []).length > 6 ? " …" : ""))); row("denied commands", (p.deniedCommands || []).length ? p.deniedCommands.join(", ") : gray("(built-in destructive guard only)")); row("max files / turn", p.maxFilesPerTurn || gray("unlimited")); row("block secret writes", p.blockSecrets ? green("on") : red("off")); row("network", p.allowNetwork ? "allowed" : red("blocked")); row("audit", p.audit ? "on (.nexus/audit.jsonl, hash-chained)" : gray("off")); const warns = policyWarnings(process.cwd()); if (warns.length) { console.log("\n  " + yellow("config warnings:")); warns.forEach((wn) => console.log("    " + yellow("• " + wn))); } console.log("\n  " + gray("machine-readable: ") + cyan("darknode policy --json") + "\n"); }
  }
  else if (cmd === "audit") {
    if (rest[0] === "verify") { const v = auditVerify(process.cwd()); if (v.empty) { console.log("  " + gray("audit trail is empty — nothing to verify")); process.exit(0); } console.log(v.ok ? "  " + green("OK") + " audit trail intact — " + v.count + " record(s), hash chain verified" : "  " + red("TAMPERED") + " — " + v.reason + " at record #" + v.badLine + " of " + v.count); process.exit(v.ok ? 0 : 1); } // CI gate: non-zero exit on tamper
    else { try { const fs = require("fs"), path = require("path"); const raw = fs.readFileSync(path.join(process.cwd(), ".nexus", "audit.jsonl"), "utf8").trim().split("\n").filter(Boolean); const show = (rest[0] === "--json") ? raw.slice(-50).join("\n") : raw.slice(-20).map((l) => { try { const e = JSON.parse(l); return "  " + gray((e.ts || "").slice(0, 19).replace("T", " ")) + " " + (e.status === "blocked" ? red("blocked") : e.status === "error" ? yellow("error  ") : green("ok     ")) + " " + (e.tool || "") + gray(" " + (e.path || e.cmd || "") + (e.reason ? " — " + e.reason : "")); } catch (_) { return ""; } }).filter(Boolean).join("\n"); const v = auditVerify(process.cwd()); console.log(show + "\n  " + (v.ok ? green("chain verified (" + v.count + ")") : red("CHAIN BROKEN — darknode audit verify"))); } catch (_) { console.log("  " + gray("no audit trail (.nexus/audit.jsonl) in this directory")); } }
  }
  else if (cmd === "report") {
    // Headless AI cost/usage report for finance, CI, and chargeback — reads the
    // .nexus/usage.jsonl ledger written by Nexus turns. `--json` for dashboards.
    const path = require("path");
    const si = rest.indexOf("--since"); const since = si >= 0 ? rest[si + 1] : null;
    const recs = loadUsage(process.cwd(), since ? { since } : {});
    const s = summarize(recs);
    if (rest.includes("--json")) console.log(JSON.stringify(s, null, 2));
    else if (!recs.length) console.log("  " + gray("no usage recorded in .nexus/usage.jsonl" + (since ? " since " + since : "") + " — run some Nexus turns first (darknode nexus)"));
    else console.log("\n" + renderReport(s, { project: path.basename(process.cwd()) }) + "\n");
  }
  else if (cmd === "savings") {
    // Cost-savings analysis over the .nexus/usage.jsonl ledger: run-rate, 30-day
    // projection, and two quantified levers (local routing + model downshift).
    const path = require("path");
    const si = rest.indexOf("--since"); const since = si >= 0 ? rest[si + 1] : null;
    const mi = rest.indexOf("--mechanical"); const frac = mi >= 0 ? parseFloat(rest[mi + 1]) : NaN;
    const recs = loadUsage(process.cwd(), since ? { since } : {});
    const a = analyzeSavings(recs, !isNaN(frac) ? { mechanicalFraction: frac } : {});
    if (rest.includes("--json")) console.log(JSON.stringify(a, null, 2));
    else if (!recs.length) console.log("  " + gray("no usage recorded in .nexus/usage.jsonl" + (since ? " since " + since : "") + " — run some Nexus turns first (darknode nexus)"));
    else console.log("\n" + renderSavings(a, { project: path.basename(process.cwd()) }) + "\n");
  }
  else if (cmd === "changelog") {
    // Release notes from git history, grouped by conventional-commit type.
    const range = rest.filter((a) => !a.startsWith("--"))[0];
    let rng = range;
    if (!rng) { const t = await Git.later(["describe", "--tags", "--abbrev=0"], { cwd: process.cwd() }); const tag = (t.stdout || "").trim(); rng = tag ? tag + "..HEAD" : ""; }
    const lg = await Git.later(["log", "--no-color", "--no-merges", "--pretty=%h%x09%s%x1f%b%x1e"].concat(rng ? [rng] : ["-40"]), { cwd: process.cwd() }); // merge commits are not changes
    if (lg.err) { console.log("  " + red("git log failed" + (rng ? " for " + rng : "") + ": " + String(lg.stderr || lg.err.message).trim().split("\n")[0])); return; }
    const commits = parseCommits(lg.stdout || "");
    if (rest.includes("--json")) console.log(JSON.stringify({ range: rng || "recent", commits }, null, 2));
    else console.log(sanitizeTerm(renderChangelog(commits, { title: "Changelog", range: rng || "recent" }), true)); // commit text is repo-controlled
  }
  else if (cmd === "env") {
    // Headless env-var hygiene. --strict is a config gate: exit 1 if any env var is
    // used in code but absent from a .env template (common runtime vars excluded).
    const { used, files: sf } = scanEnvTree(process.cwd());
    const { declared, files: ef } = readEnvFiles(process.cwd());
    const a = auditEnv({ used, declared });
    if (rest.includes("--json")) { console.log(JSON.stringify(Object.assign(a, { templates: ef, sourceFiles: sf }), null, 2)); }
    else {
      console.log("  " + bold(String(used.length) + " referenced") + " · " + declared.length + " documented" + gray(ef.length ? "  (" + ef.join(", ") + ")" : "  (no .env template)"));
      if (a.undocumented.length) console.log("  " + red("undocumented (" + a.undocumented.length + "):") + " " + a.undocumented.join(", "));
      if (a.unused.length) console.log("  " + yellow("unused (" + a.unused.length + "):") + " " + a.unused.join(", "));
      if (!a.undocumented.length && !a.unused.length) console.log("  " + green("clean") + gray(" — code and .env templates agree"));
    }
    if (rest.includes("--strict") && a.undocumented.length) process.exit(1);
  }
  else if (cmd === "deps") {
    // Headless dependency hygiene. --strict is a supply-chain gate: exit 1 if any
    // package is imported but not declared in package.json.
    const fsx = require("fs"), pathx = require("path");
    let pkg = null; try { pkg = JSON.parse(fsx.readFileSync(pathx.join(process.cwd(), "package.json"), "utf8").replace(/^\uFEFF/, "")); } catch (_) {}
    if (!pkg) { console.log("  " + gray("no package.json in this directory")); process.exit(rest.includes("--strict") ? 1 : 0); }
    const a = auditDeps({ pkg, specifiers: scanImports(process.cwd()) });
    if (rest.includes("--json")) console.log(JSON.stringify(a, null, 2));
    else {
      console.log("  " + bold(String(a.declared.length) + " declared") + " · " + a.used.length + " imported");
      if (a.missing.length) console.log("  " + red("missing (" + a.missing.length + "):") + " " + a.missing.join(", "));
      if (a.unused.length) console.log("  " + yellow("unused (" + a.unused.length + "):") + " " + a.unused.join(", ") + gray("  (may be CLI/config-only)"));
      if (!a.missing.length && !a.unused.length) console.log("  " + green("clean") + gray(" — declared and imported sets match"));
    }
    if (rest.includes("--strict") && a.missing.length) process.exit(1);
  }
  else if (cmd === "stats" || cmd === "loc") {
    // Headless codebase overview — files, lines & languages, largest files.
    const s = summarizeStats(scanStats(process.cwd()));
    if (rest.includes("--json")) { console.log(JSON.stringify(s, null, 2)); }
    else if (!s.totalFiles) { console.log("  " + gray("no recognized source files in this directory")); }
    else { const kb = (n) => n >= 1e6 ? (n / 1e6).toFixed(1) + " MB" : (n / 1e3).toFixed(0) + " KB"; const langs = rankedLangs(s); const w = Math.max.apply(null, langs.map((l) => l[0].length));
      console.log("  " + bold(String(s.totalFiles) + " files") + " · " + bold(s.totalLines.toLocaleString() + " lines") + " · " + kb(s.totalBytes) + " · " + langs.length + " languages");
      langs.slice(0, 15).forEach(([k, v]) => console.log("  " + cyan(k.padEnd(w)) + "  " + String(v.files).padStart(5) + gray(" files ") + String(v.lines).padStart(8) + gray(" lines")));
      console.log("  " + gray("largest:")); s.largest.slice(0, 6).forEach((f) => console.log("    " + gray(String(f.lines).padStart(6) + "  ") + f.file));
    }
  }
  else if (cmd === "guard") {
    // Guardrails gate: evaluate a proposed command or file write against policy +
    // the destructive-command classifier + the secret scanner. Prints the verdict
    // and exits non-zero on deny — usable as an agent pre-flight or a CI gate.
    //   darknode guard "<command>"           darknode guard --write <path> [content…]
    //   --strict  deny (not ask) when a secret would be exposed
    const { POLICY_DEFAULTS } = require("./lib/governance/policy");
    const wi = rest.indexOf("--write");
    const action = wi >= 0
      ? { type: "write", path: rest[wi + 1], content: rest.slice(wi + 2).filter((a) => !a.startsWith("--")).join(" ") }
      : { type: "command", command: rest.filter((a) => !a.startsWith("--")).join(" ") };
    if ((action.type === "command" && !action.command) || (action.type === "write" && !action.path)) {
      console.log(red('  usage: darknode guard "<command>"   |   darknode guard --write <path> [content]')); return;
    }
    const v = guardAction(action, POLICY_DEFAULTS, { denyOnSecret: rest.includes("--strict") });
    const C = { allow: green, ask: yellow, deny: red };
    console.log("  " + (C[v.decision] || gray)(v.decision.toUpperCase()) + gray("   risk: " + v.risk));
    if (v.reasons.length) v.reasons.forEach((r) => console.log("    " + yellow("•") + " " + gray("[" + r.source + "] ") + r.why));
    else console.log("    " + gray("no guardrail triggered"));
    process.exitCode = v.decision === "deny" ? 2 : 0;
  }
  else if (cmd === "capindex" || cmd === "capmap" || cmd === "caps") {
    // Capability index — label every source module with what it can actually DO
    // (process exec, dynamic eval, secret access, network, fs writes…) with
    // line-level evidence and a risk score. A fast security read of a repo
    // before you trust it, ship it, or hand it to an agent. --json / --all.
    const fs = require("fs"), path = require("path");
    const root = rest.find((a) => !a.startsWith("--")) || process.cwd();
    const SKIP = /(^|\/)(\.git|node_modules|dist|build|out|target|\.nexus|\.cache|\.next|coverage|__pycache__|\.venv|venv|vendor)(\/|$)/;
    const EXT = /\.(js|mjs|cjs|ts|tsx|jsx|py|rb|go|php|sh|bash)$/i;
    const files = [];
    const walk = (d) => { if (files.length >= 5000) return; let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; } for (const e of ents) { const fp = path.join(d, e.name); if (SKIP.test(e.name)) continue; if (e.isDirectory()) walk(fp); else if (EXT.test(e.name)) { let code; try { if (fs.statSync(fp).size > 800000) continue; code = fs.readFileSync(fp, "utf8"); } catch (_) { continue; } files.push({ path: path.relative(root, fp), code }); } } };
    try { const st = fs.statSync(root); if (st.isFile()) files.push({ path: path.basename(root), code: fs.readFileSync(root, "utf8") }); else walk(root); } catch (e) { console.log(red("  cannot read " + root + ": " + e.message)); return; }
    const index = capIndexFiles(files);
    if (rest.includes("--json")) { console.log(JSON.stringify(index, null, 2)); return; }
    if (!index.rollup.total) { console.log("  " + gray("no source files found under " + root)); return; }
    const COLOR = { critical: red, high: red, medium: yellow, low: gray, none: gray };
    for (const ln of capRenderIndex(index, { top: rest.includes("--all") ? index.files.length : 40, all: rest.includes("--all") })) {
      const lvl = ln.slice(0, 9).trim().toLowerCase();
      console.log("  " + (COLOR[lvl] ? COLOR[lvl](ln) : ln));
    }
  }
  else if (cmd === "todo" || cmd === "todos") {
    // Headless tech-debt scan — for humans and as a CI gate (--max N exits 1 if exceeded).
    const mi = rest.indexOf("--max"); const max = mi >= 0 ? parseInt(rest[mi + 1], 10) : NaN;
    const args = rest.filter((a, i) => !a.startsWith("--") && !(mi >= 0 && i === mi + 1));
    const tag = (args[0] || "").toUpperCase();
    const { items, files } = scanTodos(process.cwd());
    const list = tag ? items.filter((it) => it.tag === tag) : items;
    if (rest.includes("--json")) { console.log(JSON.stringify({ summary: summarizeTodos(list), items: rankTodos(list) }, null, 2)); }
    else if (!list.length) { console.log("  " + green("clean") + gray(" — no " + (tag || "TODO/FIXME/HACK") + " markers in " + files + " files")); }
    else { const s = summarizeTodos(list); console.log("  " + bold(String(s.total)) + " marker(s) in " + s.files + " file(s)   " + TODO_TAGS.filter((t) => s.byTag[t]).map((t) => yellow(t) + " " + s.byTag[t]).join(gray(" · "))); rankTodos(list).slice(0, 100).forEach((it) => console.log("  " + cyan(sanitizeTerm(it.file + ":" + it.line)) + "  " + yellow(it.tag) + (it.text ? "  " + sanitizeTerm(it.text) : ""))); }
    if (!isNaN(max)) { const n = list.length; if (n > max) { console.log(red("  tech-debt gate: " + n + " > " + max + " allowed")); process.exit(1); } }
  }
  else if (cmd === "compliance") {
    // Enterprise SOC2/audit export: a signed bundle over audit + usage + policy.
    const fs = require("fs");
    if (rest[0] === "verify") {
      const f = rest[1]; if (!f) { console.log(red("usage: darknode compliance verify <bundle.json>")); process.exit(2); }
      try { const b = JSON.parse(stripBom(fs.readFileSync(f, "utf8"))); const key = process.env.DARKNODE_SIGNING_KEY || ""; const v = verifyBundle(b, key || undefined);
        const sig = v.sigOk === null ? (b.signature ? gray("signature present — set DARKNODE_SIGNING_KEY to verify it") : gray("unsigned")) : (v.sigOk ? green("signature valid") : red("signature INVALID"));
        console.log("  integrity  " + (v.hashOk ? green("OK — bundle not altered") : red("TAMPERED")) + "\n  signature  " + sig);
        process.exit(v.hashOk && v.sigOk !== false ? 0 : 1); // CI gate
      } catch (e) { console.log(red("could not read/parse bundle: " + (e && e.message || e))); process.exit(2); }
    }
    const id = resolveOperator({ cwd: process.cwd() });
    const key = process.env.DARKNODE_SIGNING_KEY || "";
    const b = buildBundle(process.cwd(), { operator: id.operator, team: id.team, signingKey: key || undefined });
    if (rest.includes("--json")) console.log(JSON.stringify(b, null, 2));
    else console.log("\n" + renderBundleMd(b) + "\n");
    const oi = rest.indexOf("--out"); if (oi >= 0 && rest[oi + 1]) { try { fs.writeFileSync(rest[oi + 1], JSON.stringify(b, null, 2)); console.log(gray("  written: " + rest[oi + 1])); } catch (e) { console.log(red("  write failed: " + (e && e.message || e))); } }
  }
  else if (cmd === "marketplace") {
    const fs = require("fs"), path = require("path");
    const sub = (rest[0] || "").toLowerCase();
    const globalMp = path.join(os.homedir(), ".darknode", "marketplace");
    if (sub === "list" || sub === "ls" || !sub) {
      try { const pkgs = listPackages(globalMp);
      if (!pkgs.length) console.log("  " + gray("no marketplace packages installed"));
      else { h1("Installed packages"); pkgs.forEach((p) => console.log("  " + cyan((p.name || "?").padEnd(20)) + gray((p.type || "agent").padEnd(10)) + gray("v" + (p.version || "?")))); }
      } catch (_) { console.log("  " + gray("no marketplace packages installed")); }
    } else console.log("  " + gray("usage: darknode marketplace list  — install, remove and init are in the TUI: /marketplace"));
  }
  else if (cmd === "cron") {
    const fs = require("fs"), path = require("path");
    const cronFile = path.join(process.cwd(), ".nexus", "cron.json");
    try { const jobs = JSON.parse(stripBom(fs.readFileSync(cronFile, "utf8")));
    if (!jobs.length) console.log("  " + gray("no scheduled jobs"));
    else { h1("Scheduled jobs"); jobs.forEach((j) => console.log("  " + (j.enabled ? green("●") : gray("○")) + " " + cyan((j.id || "?").padEnd(16)) + gray(j.schedule.padEnd(16)) + (j.goal || "").slice(0, 50))); }
    } catch (_) { console.log("  " + gray("no scheduled jobs — use /cron in the TUI to create some")); }
  }
  else if (cmd === "doctor") {
    const reach = await ollamaReachable(), auth = nexusAuth(), warns = policyWarnings(process.cwd()), v = auditVerify(process.cwd());
    const health = { engines: Object.fromEntries(ENGINE_ORDER.map((e) => [e, engineAvail(e)])), ollamaReachable: reach, signedIn: !!auth, account: auth ? (auth.name || auth.email || "your account") : null, policyValid: warns.length === 0, policyWarnings: warns, audit: v.empty ? "empty" : v.ok ? "intact" : "tampered", auditCount: v.count || 0 };
    const problem = warns.length || (v.ok === false);
    health.healthy = !problem;
    if (rest[0] === "--json") { console.log(JSON.stringify(health, null, 2)); process.exit(problem ? 1 : 0); }
    banner(); h1("Nexus doctor");
    console.log("  " + bold("AI engines") + gray("  (● installed)"));
    for (const e of ENGINE_ORDER) { const on = engineAvail(e); console.log("    " + (on ? green("●") : gray("○")) + " " + e.padEnd(9) + gray(ENGINES[e].label) + (!on && ENGINES[e].install ? gray("  — install: ") + cyan(ENGINES[e].install) : "")); }
    console.log("    " + (reach ? green("●") : yellow("○")) + " " + "ollama".padEnd(9) + gray(reach ? "server reachable" : "server not reachable — start Ollama or run `darknode nexus setup`"));
    console.log("\n  " + bold("Account") + "  " + (auth ? green("signed in ") + gray("as " + health.account) : gray(notSignedIn() || "not signed in — `darknode login`")));
    console.log("\n  " + bold("Security policy") + "  " + (warns.length ? yellow(warns.length + " warning(s)") : green("valid")));
    warns.forEach((w) => console.log("    " + yellow("• " + w)));
    console.log("\n  " + bold("Audit trail") + "  " + (v.empty ? gray("empty (no enforced actions yet)") : v.ok ? green("intact") + gray(" — " + v.count + " records, hash chain verified") : red("TAMPERED") + " — " + v.reason));
    console.log("\n  " + (problem ? yellow("some checks need attention") : green("all systems healthy")) + gray("   (machine-readable: darknode doctor --json)") + "\n");
    process.exit(problem ? 1 : 0);
  }
  else if (cmd === "mcp") { // the Deck's tools as an MCP server for any AI client (lib/nexus/darknode-mcp.js); stdout is the protocol
    const M = require("./lib/nexus/darknode-mcp");
    const fetchText = async (url) => { const r = await httpReq({ url, timeout: 30000 }); if (r.status !== 200) throw new Error("HTTP " + r.status + " for " + url); return r.text; };
    const server = M.createServer({ env: process.env, home: require("os").homedir(), here: __dirname + "/lib/nexus", cwd: process.cwd(), version: require("./package.json").version, fetchText,
      postJson: (url, body, headers) => httpReq({ url, method: "POST", body, headers: Object.assign({ "Content-Type": "application/json" }, headers) }),
      account: { readAuth: nexusAuth, signedOut: nexusSignedOut, again: notSignedIn, api: process.env.DARKNODE_API, getJson: (url, headers) => httpReq({ url, headers }) } });
    if (rest[0] === "--list") { const tools = await server.listTools(); console.log(tools.map((t) => t.name).join("\n")); return; }
    await M.serveStdio(server, process.stdin, process.stdout);
  }
  else if (cmd === "nexus" || cmd === "code" || cmd === "ai") {
    const sub = (rest[0] || "").toLowerCase();
    if (sub === "init") nexusInit();
    else if (sub === "docs" || sub === "doc") nexusDocs(rest[1]);
    else if (sub === "setup") await nexusSetup({ ask, auto: rest.includes("-y") || rest.includes("--yes") });
    else if (sub === "login") { try { await nexusLoginCode(rest[1] || await ask("Paste your code from the Deck (Settings, Nexus CLI):")); } catch (e) { console.log("  " + red(e.message)); } }
    else if (sub === "run" || sub === "supervise" || sub === "loop") await nexusRun(rest.slice(1));
    else if (sub === "overnight") await nexusRun(["--overnight"].concat(rest.slice(1)));
    else if (sub === "agents" || sub === "parallel") await nexusAgents(rest.slice(1));
    // Background sessions (lib/nexus/hub): bg / ls / attach / send / wait / peek / kill / sessions / hub.
    else if (await require("./lib/nexus/hub/cli").claims(sub, rest.slice(1))) {
      const Hub = require("./lib/nexus/hub/cli"), C = { bold, gray, cyan, yellow, green, red };
      try { await (sub === "hub" ? Hub.hubMain(rest.slice(1), C) : Hub.main(sub, rest.slice(1), C)); }
      catch (e) { console.error("  " + red(e.message)); process.exitCode = 1; }
    }
    // Operator-facing headless equivalents of the in-TUI self-check slash commands: they run the
    // exact same tool engines the agent calls (via deviceTool), print the result, and exit non-zero
    // when the check fails so they double as CI gates.
    else if (sub === "invariants" || sub === "difflint") { const r = await deviceTool("invariants", {}, process.cwd()); formatToolLines("invariants", r).forEach((l) => console.log(l)); if (r && (r.error || r.ok === false)) process.exitCode = 1; }
    else if (sub === "attest" || sub === "attestation") { const r = await deviceTool("attest", {}, process.cwd()); formatToolLines("attest", r).forEach((l) => console.log(l)); if (r && (r.error || r.ok === false)) process.exitCode = 1; }
    else if (sub === "bisect") { const r = await deviceTool("bisect", { test: rest.slice(1).join(" ") || undefined }, process.cwd()); formatToolLines("bisect", r).forEach((l) => console.log(l)); if (r && r.error) process.exitCode = 1; }
    else if (sub === "whatbroke" || sub === "explain-break" || sub === "explainbreak") { const r = await deviceTool("explain_break", { test: rest.slice(1).join(" ") || undefined }, process.cwd()); formatToolLines("whatbroke", r).forEach((l) => console.log(l)); if (r && r.error) process.exitCode = 1; }
    else if (sub === "shrink") { const r = await deviceTool("shrink", { test: rest.slice(1).join(" ") || undefined }, process.cwd()); formatToolLines("shrink", r).forEach((l) => console.log(l)); if (r && r.error) process.exitCode = 1; }
    else {
      // First launch on a real terminal: offer the one-time Ollama/Claude setup before the TUI.
      if (process.stdout.isTTY && !rest.includes("--print") && !rest.includes("-p") && firstRunPending()) { try { await nexusSetup({ ask, auto: rest.includes("-y") || rest.includes("--yes") }); } catch (_) {} }
      await aiCoder(rest);
    }
  }
  else {
    // Unknown command: point at the nearest real verb instead of dumping the whole
    // usage screen (the most common new-user stumble). A bare `darknode`/`nexus` with
    // no args never lands here (that opens the menu/TUI), so cmd is a real mistype.
    const near = nearestCommands(cmd, 3);
    console.error("  " + red("unknown command ") + bold("'" + cmd + "'"));
    if (near.length) console.error("  did you mean " + near.map((c) => cyan(c)).join(", ") + "?");
    console.error("  " + gray("run `darknode help` for the full command list"));
    process.exitCode = 1;
  }
}

// ========== global config, sign-in (/login) & first-run setup ==========
// Nexus keeps machine-wide state (the sign-in key, setup marker) in
// ~/.darknode/ so a signed-in session and installed models persist across every
// project, unlike the per-project .nexus/ dir.
function darknodeHome() { const os = require("os"), path = require("path"), fs = require("fs"); const d = path.join(os.homedir(), ".darknode"); try { fs.mkdirSync(d, { recursive: true }); } catch (_) {} if (!fs.existsSync(d)) { const old = path.join(os.homedir(), ".sentinel"); if (fs.existsSync(old)) return old; } return d; }
function readGlobal(name, def) { const fs = require("fs"), path = require("path"); try { return JSON.parse(stripBom(fs.readFileSync(path.join(darknodeHome(), name), "utf8"))); } catch (_) { return def === undefined ? null : def; } }
function writeGlobal(name, obj) { const fs = require("fs"), path = require("path"); try { const p = path.join(darknodeHome(), name); fs.writeFileSync(p, JSON.stringify(obj, null, 2), { mode: 0o600 }); try { fs.chmodSync(p, 0o600); } catch (_) {} return true; } catch (_) { return false; } } // 0600: tokens are secrets

// Minimal dependency-free HTTP(S) JSON client (the whole CLI ships with zero deps).
function httpReq(opts) {
  return new Promise((resolve, reject) => {
    let u; try { u = new URL(opts.url); } catch (e) { return reject(e); }
    const lib = u.protocol === "http:" ? require("http") : require("https");
    const data = opts.body == null ? null : (typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body));
    const headers = Object.assign({}, opts.headers || {});
    if (data != null && headers["Content-Length"] == null) headers["Content-Length"] = Buffer.byteLength(data);
    const req = lib.request({ hostname: u.hostname, port: u.port || (u.protocol === "http:" ? 80 : 443), path: u.pathname + u.search, method: opts.method || "GET", headers }, (res) => {
      let d = ""; res.on("data", (c) => (d += c)); res.on("end", () => { let j = null; try { j = JSON.parse(d); } catch (_) {} resolve({ status: res.statusCode, text: d, json: j }); });
    });
    req.on("error", reject); req.setTimeout(opts.timeout || 30000, () => req.destroy(new Error("request timed out")));
    if (data != null) req.write(data); req.end();
  });
}

// ---- Darknode sign-in (lib/nexus/login-code.js) ----
const readAuthFile = () => readGlobal("auth.json", null);
function nexusAuth() { return require("./lib/nexus/login-code").readSignIn(readAuthFile, (a) => writeGlobal("auth.json", a)); }
function nexusSignedOut() { writeGlobal("auth.json", { again: true }); } // the server no longer knows this key
const notSignedIn = () => { nexusAuth(); return require("./lib/nexus/login-code").signInAgain(readAuthFile); };
const SIGNED_OUT_HERE = "signed out on this computer. To remove it from your account too, open the Deck (darknode.ai): Settings, Nexus CLI.";
function nexusLogout() { const fs = require("fs"), path = require("path"); try { fs.unlinkSync(path.join(darknodeHome(), "auth.json")); return true; } catch (_) { return false; } }
// A line to edit with the suggestion already in it. null = cancelled with Ctrl+C or Ctrl+D.
function askComputerName(suggested) {
  console.log("\n  " + require("./lib/nexus/login-code").NAME_QUESTION);
  return new Promise((res) => { const r = rl(); r.on("close", () => res(null)); r.question(cyan("  Computer name: "), (a) => { res(a); r.close(); }); r.write(suggested); });
}
// The one-time code from the Deck's Settings > Nexus CLI (lib/nexus/login-code.js).
async function nexusLoginCode(code, log, askName) {
  log = log || ((s) => console.log("  " + s));
  const { signInWithCode } = require("./lib/nexus/login-code");
  const user = await signInWithCode(code, { api: process.env.DARKNODE_API, host: os.hostname(), askName: askName || (process.stdin.isTTY ? askComputerName : null), post: (url, body) => httpReq({ url, method: "POST", headers: { "Content-Type": "application/json" }, body }) });
  if (!writeGlobal("auth.json", user)) throw new Error("Signed in, but could not save it in " + darknodeHome() + ". Check that folder and try again with a new code.");
  log(green("signed in as ") + (user.name || user.email || "your account"));
  return { ok: true, user };
}
function loginHelp() {
  banner(); h1("Nexus login");
  console.log("  Connects Nexus to your darknode.ai account:\n");
  console.log("  " + bold("1.") + " Sign in at https://darknode.ai.");
  console.log("  " + bold("2.") + " Open " + bold("Settings → Nexus CLI") + ", create a code and copy it. It works once, for 5 minutes.");
  console.log("  " + bold("3.") + " Here, run " + cyan("darknode login") + gray(" (it will prompt) — or ") + cyan("darknode login <code>") + gray(" — and paste it."));
  console.log("     " + gray("It asks what to call this computer. You can change the name or leave it blank."));
  console.log("     " + gray("In the Nexus TUI: type ") + cyan("/login <code>") + gray(". Check with ") + cyan("darknode whoami") + gray("."));
  console.log();
}

// ---- Ollama auto-install + model pull (first-run "download everything" flow) ----
function ollamaReachable() { return new Promise((res) => { const r = require("http").get({ host: ollamaAddr().host, port: ollamaAddr().port, path: "/api/tags", timeout: 1500 }, () => res(true)); r.on("error", () => res(false)); r.on("timeout", () => { r.destroy(); res(false); }); }); }
function streamCmd(cmdOrBin, args, log, shell) { return new Promise((resolve) => { const cp = require("child_process"); let p; try { p = shell ? cp.spawn("sh", ["-c", cmdOrBin], { stdio: ["ignore", "pipe", "pipe"] }) : cp.spawn(cmdOrBin, args, { stdio: ["ignore", "pipe", "pipe"] }); } catch (e) { log(red(e.message)); return resolve(1); } const onData = (b) => String(b).split(/\r?\n/).forEach((l) => { if (l.trim()) log(gray(l.slice(0, 200))); }); p.stdout.on("data", onData); p.stderr.on("data", onData); p.on("close", (code) => resolve(code || 0)); p.on("error", (e) => { log(red(e.message)); resolve(1); }); }); }
async function ensureOllamaServer(log) { if (await ollamaReachable()) return true; log("starting the Ollama server…"); let missing = false; try { const ch = require("child_process").spawn("ollama", ["serve"], { stdio: "ignore", detached: true }); ch.on("error", () => { missing = true; }); ch.unref(); } catch (_) { missing = true; } /* ollama not installed: spawn emits 'error' (ENOENT), which crashed Nexus when unhandled */ for (let i = 0; i < 20 && !missing; i++) { await new Promise((r) => setTimeout(r, 500)); if (await ollamaReachable()) return true; } return false; }
async function ollamaPull(model, log) { log("pulling " + bold(model) + gray(" — several GB, this can take a while…")); return (await streamCmd("ollama", ["pull", model], log, false)) === 0; }
function firstRunPending() { const st = readGlobal("state.json", null); return !st || !st.setupDone; }
// The local models Nexus ships with — a strong coding model + an agentic/security
// model. Override per-call via opts.models. Kept small so first-run stays sane.
const USEFUL_MODELS = (process.env.DARKNODE_MODELS ? process.env.DARKNODE_MODELS.split(",").map((s) => s.trim()).filter(Boolean) : ["qwen2.5-coder", "hermes3"]);
async function nexusSetup(opts) {
  opts = opts || {}; const log = opts.log || ((s) => console.log("  " + s)); const models = opts.models || USEFUL_MODELS;
  log(bold("Nexus setup"));
  if (hasBin("claude")) log(green("● Claude Code detected") + gray(" — available as a headless engine, or use ") + cyan("/connect claude <key>") + gray(" for real Claude via API (in-process)."));
  else log(gray("○ For Claude: ") + cyan("/connect claude <sk-ant-…>") + gray(" (direct API, no CLI) — or ") + cyan("/connect") + gray(" to pick any local/cloud model."));
  const confirm = async (q) => opts.auto ? true : (opts.ask ? /^\s*(y|yes|)\s*$/i.test((await opts.ask(q)) || "") : true);
  const pullUseful = async () => { const tags = await ollamaTags(); for (const m of models) { if (tags.some((t) => t === m || t.startsWith(m + ":"))) log(green("● " + m + " already installed")); else { await ensureOllamaServer(log); await ollamaPull(m, log); } } };
  if (hasBin("ollama")) {
    log(green("● Ollama detected")); await ensureOllamaServer(log);
    if (await confirm("Pull the useful local models (" + models.join(", ") + ")? [Y/n]")) await pullUseful();
    else log(gray("skipped model download."));
  } else { // Ollama's install script downloads the program without checking it, so Nexus never runs it
    log("Ollama isn't installed. Nexus does not install it for you, because its install script does not check what it downloads.");
    log("Install it from " + cyan("https://ollama.com/download") + ", then run " + cyan("darknode nexus setup") + " again to get the local models.");
  }
  const st = readGlobal("state.json", {}) || {}; st.setupDone = true; st.setupTs = Date.now(); writeGlobal("state.json", st);
  log(green("setup complete."));
}

// ---------- AI coder (terminal AI coding agent, local Ollama, dependency-free) ----------
const { ollamaAddr, NUM_CTX, ollamaChat, ollamaTags, pickCoderModel, apiConfigured, ensureDarknodeModel, ensureCoderModel, chooseCoderToPull, API_BASE, hasAnthropic } = require("./lib/nexus/ollama"); // local/any-model client (lib/ollama.js)
let darknodeAutoTried = false; // module-level guard: attempt the first-run darknode auto-install at most once per process
const CODER_SCHEMA = { type: "object", properties: { thought: { type: "string" }, action: { type: "string", enum: ["tool", "final"] }, tool: { type: "string" }, args: { type: "object" }, final: { type: "string" } }, required: ["thought", "action"] };
// Weak local models routinely mangle the tool schema — packing args into the
// tool name ("list_dir{/home/x}", "run_command{ls -l}", "sysinfo{}", "discover(query:sysinfo)"),
// sending args as a bare string, or dropping args entirely. Without this the tool
// name never matches and EVERY call fails as "unknown tool" — so the model concludes
// it has no tools. normalizeToolCall recovers the real name + args so tools still fire.
const TOOL_ARGKEY = { run_command: "command", run_background: "command", read_file: "path", write_file: "path", edit_file: "path", multi_edit: "path", multiedit: "path", apply_patch: "patch", patch: "patch", list_dir: "path", make_dir: "path", mkdir: "path", delete: "path", delete_file: "path", rm: "path", move: "from", copy: "from", search: "pattern", grep: "pattern", find: "glob", glob: "glob", http_fetch: "url", web_fetch: "url", fetch_url: "url", http: "url", web_search: "query", discover: "query", remember: "text", check_background: "id", stop_background: "id", list_processes: "filter", batch: "ops", batch_read: "ops", browser_read: "target", browser_page: "target", browser_eval: "expression", browser_exec: "expression", browser_screenshot: "path", browser_shot: "path", ask_user: "question", ask_question: "question", ask: "question" };
const KNOWN_ARGKEYS = new Set(["path", "command", "content", "query", "q", "url", "pattern", "glob", "find", "text", "note", "id", "filter", "to", "from", "dest", "name", "tasks", "todos", "items", "method", "replace", "recursive"]);
const KNOWN_TOOLS = new Set(["sessions", "code_search", "read_file", "write_file", "edit_file", "list_dir", "run_command", "run_background", "check_background", "stop_background", "search", "grep", "find", "find_files", "glob", "http_fetch", "web_fetch", "fetch_url", "http", "web_search", "search_web", "google", "todo_write", "todos", "todo_list", "write_todos", "sysinfo", "system_info", "list_processes", "ps", "make_dir", "mkdir", "move", "rename", "move_file", "copy", "copy_file", "delete", "delete_file", "rm", "remember", "discover", "spawn_agents", "repo_map", "repomap", "multi_edit", "multiedit", "apply_patch", "patch", "verify", "run_tests", "test_project", "find_symbol", "symbol", "goto", "find_references", "references", "find_refs", "usages", "callers", "module_graph", "import_graph", "deps_graph", "dependents", "importers", "outline", "file_outline", "symbols", "read_symbol", "read_function", "show_symbol", "json_query", "jq", "read_json", "undo_edit", "replace_in_files", "wait_for", "write_stdin", "batch", "batch_read", "invariants", "check_invariants", "difflint", "attest", "attestation", "capability_attest", "bisect", "regression_bisect", "explain_break", "explainbreak", "blame_turn", "shrink", "minimize_change", "ddmin", "browser_status", "browser_tabs", "browser_list", "browser_read", "browser_page", "browser_eval", "browser_exec", "browser_screenshot", "browser_shot", "ask_user", "ask_question", "ask"]);
// A tool "name" that is really a shell command line — weak models often emit
// {tool:"cat /etc/passwd"} or {tool:"ls /bin/*"} instead of run_command.
const SHELL_CMD = /^(sudo\s+)?(ls|cat|grep|egrep|fgrep|echo|cd|pwd|whoami|id|uname|hostname|ps|top|df|du|free|date|env|printenv|which|type|find|locate|head|tail|awk|sed|cut|tr|sort|uniq|wc|xargs|tee|curl|wget|ping|traceroute|nmap|nc|ncat|dig|host|nslookup|ip|ifconfig|iwconfig|netstat|ss|arp|route|cp|mv|rm|mkdir|rmdir|touch|ln|stat|file|chmod|chown|tar|gzip|gunzip|zip|unzip|git|make|gcc|python3?|node|npm|npx|pip3?|bash|sh|zsh|kill|pkill|killall|systemctl|service|apt|apt-get|dpkg|ssh|scp|rsync|darknode|sentinel|nexus)(\s|$)/i;
function looksLikeCommand(s) { s = String(s || "").trim(); return SHELL_CMD.test(s) || /^\.{0,2}\//.test(s) || (/\s/.test(s) && /[\/*.~|>]/.test(s)); }
const PR = require("./lib/nexus/proto-reply");
const { lineRange } = require("./lib/nexus/line-range");
function normalizeToolCall(o) {
  let name = o && o.tool, a = o && o.args;
  if (name == null) return { name, a: (a && typeof a === "object") ? a : {} };
  const orig = String(name).trim();
  // strip a trailing (...) or {...} that the model packed onto the tool name
  let inner = null, bare = orig;
  const m = orig.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*[\(\{]([\s\S]*)[\)\}]\s*$/);
  if (m) { bare = m[1]; inner = m[2].trim(); }
  name = bare.startsWith("mcp__") ? bare : bare.toLowerCase();
  // a top-level array of args → map onto the tool's list key so it isn't silently dropped
  if (Array.isArray(a)) a = { [name === "spawn_agents" ? "tasks" : name === "todo_write" ? "todos" : "items"]: a };
  const haveArgs = a && typeof a === "object" && !Array.isArray(a) && Object.keys(a).length;
  // unknown tool name that is actually a shell command → route to run_command
  if (!KNOWN_TOOLS.has(name) && !name.startsWith("mcp__")) {
    const cmd = m ? (inner ? bare + " " + inner : bare) : orig;
    const argCmd = haveArgs && typeof (a.command || a.cmd) === "string" ? (a.command || a.cmd) : null;
    if (argCmd) return { name: "run_command", a: { command: argCmd } };
    if (looksLikeCommand(cmd) || looksLikeCommand(name)) return { name: "run_command", a: { command: cmd } };
  }
  if (haveArgs) return { name, a };
  a = {};
  const argStr = (typeof (o && o.args) === "string") ? String(o.args).trim() : "";
  let raw = argStr || (inner || "");
  if (raw) {
    let parsed = null;
    if (raw.startsWith("{")) { try { parsed = JSON.parse(raw); } catch (_) {} }
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return { name, a: parsed };
    if (raw.startsWith("[")) { try { parsed = JSON.parse(raw); } catch (_) {} } // a JSON-encoded list (todo_write / spawn_agents) — same mapping as a real array
    if (Array.isArray(parsed)) return { name, a: { [name === "spawn_agents" ? "tasks" : name === "todo_write" ? "todos" : "items"]: parsed } };
    const unq = (v) => /^(["'])(?:(?!\1)[\s\S])*\1$/.test(v) ? v.slice(1, -1) : v; // strip ONE matching pair around the whole value — not a lone closing quote that belongs to the command (echo "a")
    const kv = raw.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*([\s\S]+)$/);
    const key1 = kv ? kv[1].toLowerCase() : "";
    // only treat "word: value" as a key/value pair when the key is THIS tool's arg key
    // (or the tool has no fixed key) — otherwise a command like "find: /etc" for
    // run_command would wrongly land under `find` instead of `command`.
    if (kv && (key1 === TOOL_ARGKEY[name] || (!TOOL_ARGKEY[name] && KNOWN_ARGKEYS.has(key1)))) a[key1] = unq(kv[2].trim());
    else a[TOOL_ARGKEY[name] || "value"] = unq(raw);
  }
  return { name, a };
}
// A conversational / trivial message (a greeting, thanks, or an identity/capability
// question) needs NO tools — the agent should just reply. Without this gate, the
// "do the real work first" nudge below forces even "hi" into probing the system
// (sysinfo, ls, cat /etc/passwd …), which reads as the AI "hacking" unprompted.
function isChitchat(s) {
  const t = String(s || "").trim().toLowerCase().replace(/^[\s>#*-]+/, "").replace(/[!.?,\s]+$/, "");
  if (!t) return true;
  if (/^(hi+|hey+|hello+|yo+|sup|hiya|heya|howdy|gm|good\s?(morning|afternoon|evening|night)|greetings|hola|namaste|hey there|hello there)$/.test(t)) return true;
  if (/^(thanks|thank you|ty|thx|cheers|ok|okay|kk|cool|nice|great|awesome|perfect|lol|lmao|bye|goodbye|see ya|later|yep|yeah|yes|no|nope|sure|nvm|never mind)$/.test(t)) return true;
  if (/^(who|what)\s+(are|is|can|r|u)\s+(you|nexus|u|this|that)\b/.test(t)) return true;
  if (/^(what can you do|what do you do|how do you work|how does this work|introduce yourself|what is this|what'?s this|who made you|are you (claude|chatgpt|gpt|an ai))\b/.test(t)) return true;
  return false;
}
const { coderShell } = require("./lib/nexus/shell-run");
// ---------- Nexus documentation (shared by `darknode docs` and the TUI /docs browser) ----------
const NEXUS_DOCS = { __proto__: null,
  overview: { title: "Overview", body:
    "Nexus is a terminal AI coding agent built into the Darknode CLI. It drives one of six\nengines from a single dependency-free binary:\n  claude    — the Claude Code CLI (needs `claude` installed + logged in)\n  gemini · codex · opencode · aider — those vendors' CLIs, same interface\n  ollama    — a free, private, local model on your machine (needs Ollama)\n\nIt reads & writes files, runs commands, checkpoints every change, shows real token cost\nlive, saves tokens by delegating cheap work to a weaker/local model, and keeps secrets off\nthe cloud. Launch it with `darknode nexus --tui`. Type / inside for the command menu." },
  quickstart: { title: "Quick start", body:
    "  darknode init                 scaffold .nexus/ (project context Nexus reads each session)\n  darknode nexus --tui          full-screen agent (Claude if installed, else local)\n  darknode nexus --tui -e ollama  drive a 100% local, private, free agent\n  darknode nexus \"add tests to server.js and run them\"   one-shot task\n\nFree local setup:\n  install Ollama from https://ollama.com/download\n  ollama pull qwen2.5-coder      # fast local agent (~5GB); pull gpt-oss:120b for max power (~63GB)" },
  engines: { title: "Engines & models", body:
    "  /engine <name>                   switch AI: claude · gemini · codex · opencode · aider · ollama\n  /model [name]                    show/set the model\n  /models                          list cloud tiers + installed local models\n  /fallback <model>                auto-retry on a cheaper model when rate-limited\n  /cowork <strong> <weak>          strong model codes; weak (cheaper Claude tier OR\n                                   a free local model via ollama:<name>) does cheap work\n  Aliases: opus · sonnet · haiku · fable (or full ids like claude-opus-5-6)" },
  cost: { title: "Saving cost", body:
    "In rough order of impact:\n  /cowork opus ollama:qwen2.5-coder   free local worker does tests/builds/commit msgs\n  /lean                               minimal output (output tokens cost the most)\n  /effort low                         less thinking on mechanical work\n  /index                              local model auto-pulls only relevant files\n  /budget 5                           hard cap for API-billed use (also enforced mid-turn)\n  /estimate <prompt>                  rough cost before you send\n  /savings                            what you saved, across sessions (alias /impact)\n  /cheap                              all lossless savers on, lossy ones off (no quality loss)\n  /tight                              surgical edits — never rewrite a whole line (lossless)" },
  multiengine: { title: "Multi-engine", body:
    "  /race <prompt>       up to three installed engines answer at once (fastest marked)\n  /ensemble <prompt>   up to three engines answer, then one synthesizes the single best\n  /review [engine]     a different engine critiques the last answer\n  /bench <prompt>      speed / tokens / cost table per engine (read-only)" },
  build: { title: "Build & verify", body:
    "  /plan <goal>         editable checklist (/plan run · /plan add · /plan done N)\n  /watch <cmd>         run a command; auto-fix the code and re-run until it passes\n  /test <file>         generate + run unit tests\n  /agents a ;; b ;; c  run independent tasks in parallel (each in an isolated git worktree)" },
  git: { title: "Git & checkpoints", body:
    "A git checkpoint is taken before every file-changing turn.\n  /undo /redo /rewind N   restore only the files Nexus changed (unrelated edits kept)\n  /diff /git /blame /recent  diff vs HEAD · status+log · line authorship · recent files\n  /commit                    AI commit message + commit" },
  safety: { title: "Safety & privacy", body:
    "  /guard enforce|warn|off  preflight destructive shell commands (rm -rf, dd, pipe-to-shell…)\n  /secrets                 scan the repo for leaked credentials\n  /scan <host>             quick TCP port scan\n  /redact                  mask secrets before anything is sent to a cloud engine\n  /sandbox                 fence engines in (Linux): no access to keys or tokens, writes only the project\n  /offline                 local-only lock — nothing leaves the machine" },
  context: { title: "Context", body:
    "  @file        inline a file into your message (Tab completes the path)\n  !cmd         run a shell command inline\n  #note        save a durable memory to .nexus/NEXUS.md\n  /pin <file>  keep a file in context every turn\n  /tree        project file tree\n  /index       build a keyword index for local auto-context\n  /compact /context   shrink & inspect the context window\n  \\ + Enter    continue on a new line" },
  session: { title: "Session", body:
    "  /resume      reload the last saved session (.nexus/session.json)\n  /export      write the conversation to a markdown file\n  /copy        copy the last reply to the clipboard\n  /dream       consolidate the session into NEXUS.md memory\n  /gaps        list TODO/FIXME/HACK markers (/gaps plan → checklist)\n  /status /doctor /impact   session status · health · savings" },
  keys: { title: "Keyboard", body:
    "  Enter          send        \\ then Enter   newline\n  Shift+Tab      cycle mode (normal / accept edits / plan / bypass)\n  Ctrl+O         expand tool detail\n  Ctrl+C         stop the current turn (again to quit)\n  Up / Down      input history      Tab   complete /command or @path\n  wheel · PgUp/PgDn · Home/End   scroll" },
  config: { title: "Project config (.nexus/)", body:
    "  NEXUS.md        project instructions loaded every session (given to ALL engines)\n  config.json     { engine, model }\n  mcp.json        MCP servers: { mcpServers: { name: { command, args } } }\n  hooks.json      shell hooks: UserPromptSubmit · PreToolUse · PostToolUse · Stop\n  commands/*.md   custom /commands (body = prompt, $ARGUMENTS substituted)\n  snippets.json · plan.json · index.json · session.json   (auto-managed; gitignored)" },
  env: { title: "Environment", body:
    "  DARKNODE_MODEL   default local model for the ollama engine\n  OLLAMA_HOST / OLLAMA_PORT   point at a remote Ollama (default 127.0.0.1:11434)\n  OLLAMA_TIMEOUT   local request timeout ms (default 300000)\n  OLLAMA_NUM_CTX   local context window in tokens (default 16384; more = more memory)\n  DARKNODE_API_BASE / DARKNODE_API_KEY   any OpenAI-compatible API (or /api)\n  DARKNODE_TRUST_REPO=1   trust this repo's hooks, MCP servers and API settings\n  NEXUS_SANDBOX / NEXUS_ACP / NEXUS_BUDGET …   override a /settings value for one launch\n  NO_COLOR=1       disable colored output" },
};
const DOC_ORDER = ["overview", "quickstart", "engines", "cost", "multiengine", "build", "git", "safety", "context", "session", "keys", "config", "env"];
function docList() { return DOC_ORDER.map((k) => "  " + k.padEnd(12) + gray(NEXUS_DOCS[k].title)).join("\n"); }
function nexusDocs(topic) {
  banner();
  const key = (topic || "").toLowerCase().replace(/^\//, "");
  if (!key || key === "help") { console.log("  " + bold("Nexus documentation") + "\n\n  " + gray("darknode docs <topic>") + "  ·  topics:\n\n" + docList() + "\n\n  " + gray("or read it all: ") + cyan("darknode docs all") + "\n"); return; }
  if (key === "all") { for (const k of DOC_ORDER) { console.log("\n  " + bold(cyan("▌ " + NEXUS_DOCS[k].title))); console.log("  " + NEXUS_DOCS[k].body.replace(/\n/g, "\n  ") + "\n"); } return; }
  const d = NEXUS_DOCS[key] || Object.entries(NEXUS_DOCS).find(([k, v]) => k.startsWith(key) || v.title.toLowerCase().includes(key))?.[1];
  if (!d) { console.log("  " + red("no doc topic '" + key + "'") + "\n\n  topics:\n" + docList() + "\n"); return; }
  console.log("  " + bold(cyan("▌ " + d.title)) + "\n\n  " + d.body.replace(/\n/g, "\n  ") + "\n");
}
function nexusDocsText(topic) {
  const key = (topic || "").toLowerCase().replace(/^\//, "").trim();
  if (!key || key === "help") return bold("Nexus documentation") + "\n\n" + gray("/docs <topic>") + "  ·  topics:\n\n" + docList() + "\n\n" + gray("read it all: ") + cyan("/docs all");
  if (key === "all") return DOC_ORDER.map((k) => bold(cyan("\u258c " + NEXUS_DOCS[k].title)) + "\n" + NEXUS_DOCS[k].body).join("\n\n");
  const d = NEXUS_DOCS[key] || Object.entries(NEXUS_DOCS).find(([k, v]) => k.startsWith(key) || v.title.toLowerCase().includes(key))?.[1];
  if (!d) return red("no doc topic '" + key + "'") + "\n\ntopics:\n" + docList();
  return bold(cyan("\u258c " + d.title)) + "\n\n" + d.body;
}
function nexusHelp() {
  banner();
  // kept within 80 columns: wrapped help lines in a standard terminal are hard to scan
  console.log("  " + bold("Nexus") + " — terminal AI coding agent. Claude by default; also Gemini, Codex,");
  console.log("  OpenCode, Aider, local Ollama, or any OpenAI-compatible API.\n");
  console.log("  " + bold("USAGE"));
  console.log("    nexus                         full-screen session in this folder");
  console.log("    nexus [options] \"task\"        run one task, then exit");
  console.log("    nexus serve [port]            local HTTP API (loopback only, bearer token)\n");
  console.log("  " + bold("OPTIONS"));
  console.log("    -e, --engine <name>           claude | gemini | codex | opencode | aider |");
  console.log("                                  ollama | api   (default: claude if installed)");
  console.log("    -m, --model <name>            model for this run (engines that take one)");
  console.log("    -y, --yes                     auto-approve every file write and command");
  console.log("    -p, --print                   for scripts: the answer alone on stdout,");
  console.log("                                  progress on stderr; piped input joins the task");
  console.log("                                  (implies -y, but pushes, sudo, rm -r and");
  console.log("                                  global git config need an explicit -y)");
  console.log("                                  It never asks before it acts.");
  console.log("                                  In a folder you haven't trusted (/trust), the");
  console.log("                                  AI runs in the sandbox (Linux)");
  console.log("        --no-sandbox              with a task: run it without the sandbox");
  console.log("        --sandbox                 with a task: always use the sandbox; if that");
  console.log("                                  can't be done, nothing runs");
  console.log("        --lean                    minimal output (also /lean in the session)");
  console.log("        --resume / --new          reopen the last chat (default) / start blank");
  console.log("    -c, --continue                same as --resume");
  console.log("        --                        the rest is the task, even if it starts with -");
  console.log("    -v, --version                 print the version");
  console.log("    -h, --help                    show this help\n");
  console.log("  " + bold("IN THE SESSION"));
  console.log("    /help lists every command · /model · /clear · /undo · /diff · /exit");
  console.log("    shift+tab cycles permissions: ask first · accept edits · plan · bypass");
  console.log("    " + gray("@path attaches a file:  fix the bug in @src/app.js") + "\n");
  console.log("  " + bold("ENVIRONMENT"));
  console.log("    DARKNODE_API_BASE, DARKNODE_API_KEY   any OpenAI-compatible API (or /api)");
  console.log("    DARKNODE_MODEL                        default model");
  console.log("    OLLAMA_HOST, OLLAMA_PORT              a remote Ollama");
  console.log("    DARKNODE_TRUST_REPO                   trust this repo's hooks and MCP");
  console.log("    DARKNODE_NO_DEFAULT_MCP               skip the bundled MCP servers");
  console.log("    DARKNODE_FAST, NO_MOTION              skip the boot animation");
  console.log("    NO_COLOR, FORCE_COLOR                 colour off / on\n");
  console.log("  " + gray("Nexus reads and writes files and runs commands in the current folder."));
  console.log("  " + gray("Prompts go to the engine you pick: -e ollama keeps everything on this machine.") + "\n");
}

const NEXUS_FLAGS = ["--yes", "--skip-permissions", "--dangerously-skip-permissions", "--print", "--sandbox", "--no-sandbox", "--lean", "--tui", "--ui", "--resume", "--continue", "--new", "--fresh", "--model", "--engine", "--help", "--version"];

async function aiCoder(argv) {
  const fs = require("fs"), path = require("path");
  const cwd = process.cwd();
  // ---- parse flags ----
  const arr = [].concat(...(Array.isArray(argv) ? argv.slice() : String(argv || "").split(/\s+/).filter(Boolean)).map((a) => { const m = /^(--model|--engine|-m|-e)=(.*)$/.exec(a); return m ? [m[1], m[2]] : [a]; })); // --model=x / --engine=x == --model x
  let autoApprove = false, explicitYes = false, printMode = false, modelOverride = "", enginePref = "", tuiFlag = false, resumeFlag = false, leanFlag = false, fence = false, noFence = false, parts = [];
  const unknownFlags = [];
  for (let i = 0; i < arr.length; i++) {
    const a = arr[i];
    if (a === "-y" || a === "--yes" || a === "--skip-permissions" || a === "--dangerously-skip-permissions") autoApprove = explicitYes = true;
    else if (a === "--print" || a === "-p") { printMode = true; autoApprove = true; }
    else if (a === "--sandbox") fence = true;
    else if (a === "--no-sandbox") noFence = true;
    else if (a === "--lean") leanFlag = true;
    else if (a === "--tui" || a === "--ui") tuiFlag = true;
    else if (a === "--resume" || a === "--continue" || a === "-c") resumeFlag = true; // --continue / -c: the spelling other coding CLIs use
    else if (a === "--new" || a === "--fresh") resumeFlag = "new";
    else if (a === "-m" || a === "--model" || a === "-e" || a === "--engine") { const v = arr[++i]; if (!v || v[0] === "-") { console.error("  " + red(a + " needs a value") + gray(a[1] === "e" || a === "--engine" ? " — e.g. -e ollama  (" + ENGINE_ORDER.join(", ") + ", api)" : " — e.g. -m gpt-oss:20b")); process.exitCode = 2; return; } if (a === "-m" || a === "--model") modelOverride = v; else enginePref = v; }
    else if (a === "-h" || a === "--help") return nexusHelp();
    else if (a === "--version" || a === "-v" || a === "-V") { console.log("nexus " + VERSION); return; }
    else if (a === "--") { parts.push(...arr.slice(i + 1)); break; } // end of options: what follows is task text even if it starts with "-"
    else { if (a[0] === "-" && a.length > 1 && !/^-\d/.test(a)) unknownFlags.push(a); parts.push(a); } // a flag-looking token is probably a typo (e.g. --modell); it stops below, before any turn is spent
  }
  // A clear misspelling of a real option (--prnt, --modell=x) stops before any turn
  // is spent, with a suggestion.
  const typo = unknownFlags.map((f) => [f, nearestFlag(f, NEXUS_FLAGS)]).find(([, n]) => n);
  if (typo) { console.error("  " + red("unknown option " + typo[0]) + " — did you mean " + cyan(typo[1]) + "?" + gray("  (to send it as task text, put it after --)")); process.exitCode = 2; return; }
  // Any other unrecognized --flag stops too: taken as task text it started a one-shot
  // agent run on the words "--continue" (and spent a turn on it).
  parts = parts.filter((x) => String(x).trim()); // nexus --print "" is no task, not an empty one
  if (unknownFlags.length) { console.error("  " + red("unknown option" + (unknownFlags.length > 1 ? "s " : " ") + unknownFlags.join(", ")) + gray(" — see nexus --help (to send it as task text, put it after --)")); process.exitCode = 2; return; }
  let cfg = {}; try { cfg = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, ".nexus", "config.json"), "utf8"))); } catch (_) {}
  const lean = leanFlag || !!cfg.lean; // minimal-output mode (also used for read/step budgets)
  // Any-model support: an OpenAI-compatible endpoint (from .nexus/config.json or
  // env) turns the local engine into a driver for ANY model. Env wins over config.
  // A repo's apiBase/apiKey would send your prompts, code and API key to whatever server
  // it names, and that server's tool calls would run here, so they wait for /trust.
  if ((cfg.apiBase || cfg.apiKey) && !isRepoTrusted(cwd)) { _heldRepoApi = { apiBase: cfg.apiBase, apiKey: cfg.apiKey }; _untrustedRepoConfig = true; delete cfg.apiBase; delete cfg.apiKey; if (printMode) console.error("  " + yellow("note: ignoring apiBase/apiKey in this repo's .nexus/config.json until you trust it (/trust in the TUI, or DARKNODE_TRUST_REPO=1)")); }
  applyRepoApi(cfg);
  const _instr = require("./lib/nexus/instructions").loadInstructions(cwd, { allowOutside: isRepoTrusted(cwd) }); // AGENTS.md / CLAUDE.md / GEMINI.md / .cursorrules root->cwd, then .nexus/NEXUS.md
  let nexusMd = _instr.text;
  const avail = {}; for (const e of ENGINE_ORDER) avail[e] = engineAvail(e);
  // "api" is an alias for the local tool loop pointed at the configured API.
  if (enginePref === "api") {
    enginePref = "ollama";
    if (!apiConfigured() && !cfg.apiModel) {
      // a script that asked for the API must not quietly get a local model instead
      if (printMode) { console.error("  " + red("-e api: no API configured") + gray(" — set DARKNODE_API_BASE (+ DARKNODE_API_KEY), or apiBase in .nexus/config.json")); process.exitCode = 2; return; }
      console.error("  " + yellow("note: no API configured — set DARKNODE_API_BASE (+ DARKNODE_API_KEY) or run /api <url> [model]"));
    }
  }
  // Default to Claude headless when installed, fall back to Ollama.
  if (enginePref && !ENGINES[enginePref]) { console.error("  " + red("unknown engine '" + enginePref + "'") + gray(" — choose one of: " + ENGINE_ORDER.join(", ") + " (or api)")); process.exitCode = 2; return; }
  let engine = enginePref || cfg.engine || (avail.claude ? "claude" : "ollama");
  if (!ENGINES[engine]) engine = avail.claude ? "claude" : "ollama"; // a stale/invalid config.json engine
  if (printMode && enginePref && engine === enginePref && engine !== "ollama" && !avail[engine]) { console.error("  " + red("the " + engine + " engine isn't installed") + gray(" — install it, or pick another with -e (" + ENGINE_ORDER.filter((e) => avail[e] || e === "ollama").join(", ") + ")")); process.exitCode = 2; return; } // --print -e X runs X or nothing
  if (engine !== "ollama" && !avail[engine]) { const fb = avail.claude ? "claude" : "ollama"; console.error("  " + yellow("note: the " + engine + " engine isn't installed — using " + fb + " instead") + gray(" (install it, or pick one with -e)")); engine = fb; }
  // The full-screen TUI is the default interactive experience now — the old
  // line-based `darknode nexus` REPL has been retired for interactive use. Fall
  // through to the non-TUI path only for a one-shot task (`darknode nexus
  // "..."`), --print, or a non-interactive stdout.
  const oneTask = parts[0] !== "serve" && (parts.length || printMode), asked = fence; let failedInside = () => {};
  if ((fence || noFence) && !oneTask || fence && noFence) {
    console.error("  " + red(fence && noFence ? "--sandbox and --no-sandbox can't be used together" : (fence ? "--sandbox" : "--no-sandbox") + " is for one task: nexus --print " + (fence ? "--sandbox" : "--no-sandbox") + " \"task\"" + (parts.length ? "" : ". On the screen, use /sandbox " + (fence ? "always" : "off")))); process.exitCode = 2; return;
  }
  // --print asks nobody, so in a folder that isn't trusted it gets the sandbox by itself, where there is one.
  // With --sandbox it holds or nothing runs: a script that asked for it must not get an open run.
  if (fence || (printMode && oneTask && !noFence && !isRepoTrusted(cwd))) {
    const why = asked ? "" : _trustChanged ? "the setup in this folder changed since you trusted it" : "this folder isn't trusted";
    fence = Sandbox.demand(cwd, undefined, !asked);
    const run = fence.opts && (fence.opts.run = SandboxRun.start({ cwd, write: nexusSettings.createStore().value.sandboxWrite, deny: Sandbox.HOME_DENY }));
    if (asked && (fence.why || run.why)) { console.error("  " + red("--sandbox can't hold this run, so it didn't start: " + (fence.why || run.why))); process.exitCode = 2; return; }
    if (fence.why) { console.error("  " + yellow(why + ", and the AI can run any command here without asking. The sandbox would limit it, but not here: " + fence.why)); fence = false; }
    else {
      if (!asked) console.error("  " + yellow(why + ", so the AI runs in the sandbox: it can write only here, and can't use your keys, logins or Docker."));
      for (const x of [Sandbox.probe().noSockets, run.why && "git's settings are not protected: " + run.why, Sandbox.probe().abi < 6 && Sandbox.LOOSE]) if (x) console.error("  " + yellow("the sandbox is on, but not complete: " + x));
      const named = new Set(), allow = "run /trust in Nexus here if you trust this folder, or add --no-sandbox.", how = asked ? " It works without --sandbox." : " If this run needs it: " + allow;
      failedInside = () => { if (!asked && !named.size) console.error("  " + gray("It ran in the sandbox. If that is why it failed: " + allow)); };
      fence.opts.unsaved = (why) => console.error("  " + yellow(why + ".")); fence.opts.blocked = (what) => { if (named.has(what)) return; console.error("  " + yellow("the sandbox blocked " + what + ".") + (named.size ? "" : how)); named.add(what); };
      process.on("exit", () => { if (run.child) killGroup(run.child, "SIGKILL"); const back = run.end(); if (back.length) console.error("  " + yellow(GIT_CHANGED + GitGuard.say(back, back.kept))); });
      for (const [sig, n] of [["SIGTERM", 143], ["SIGHUP", 129]]) process.on(sig, () => process.exit(n)); // so that the line above runs
    }
  }
  if (parts[0] === "serve") return nexusServe(parts.slice(1), { engine });
  const readStdin = () => new Promise((res) => { let b = ""; process.stdin.setEncoding("utf8"); process.stdin.on("data", (d) => { b += d; }); process.stdin.on("end", () => res(b)); process.stdin.on("error", () => res(b)); });
  if (printMode && parts.length && !process.stdin.isTTY) {
    // `git diff | nexus -p "review this"`: piped input rides along with the task. Only a shell
    // pipe or a `< file` redirect counts — a parent process's open stdin socket (nexus serve,
    // the API server) never ends and must not be waited on.
    let st = null; try { st = fs.fstatSync(0); } catch (_) {}
    if (st && (st.isFIFO() || st.isFile())) { let piped = (await readStdin()).replace(/\s+$/, ""); const CAP = 100000; // the task travels as one argv entry (128 KB limit on Linux)
      if (piped.trim()) { if (piped.length > CAP) { console.error("  " + yellow("note: piped input is " + piped.length + " chars — sending the first " + CAP)); piped = piped.slice(0, CAP) + "\n[truncated]"; } parts.push("\n\n--- stdin ---\n" + piped + "\n--- end stdin ---"); } }
  }
  if (printMode && !parts.length) {
    if (!process.stdin.isTTY) { const piped = await readStdin(); if (piped.trim()) parts.push(piped.trim()); }
    if (!parts.length) { console.error("  " + red("--print needs a task") + gray(" — e.g. nexus --print \"add tests for utils.js\"  (or pipe it in: echo task | nexus --print)")); process.exitCode = 2; return; }
  }
  const oneShot = parts.length > 0;
  if (tuiFlag && !printMode && (!process.stdout.isTTY || oneShot)) { console.error("  " + red(!process.stdout.isTTY ? "--tui needs an interactive terminal" : "--tui opens the session and takes no task text") + gray(!process.stdout.isTTY ? "" : " — type the task in the session, or drop --tui to run it once")); process.exitCode = 2; return; } // --tui never falls through to a one-shot run
  if (process.stdout.isTTY && !printMode && !oneShot) return nexusTui(engine, cwd, nexusMd, resumeFlag === "new" ? false : (resumeFlag && process.env.NEXUS_SUPERVISED ? "restart" : "launch"), { model: modelOverride, lean: leanFlag, yes: autoApprove }); // like `claude -c`: the last chat comes back on every launch; --new starts blank
  // --print is for scripts: stdout carries only the answer (raw), everything else — header, tool steps, errors — goes to stderr
  const answer = (t) => process.stdout.write(String(t).trim() + "\n");
  if (printMode) console.log = console.error.bind(console);
  let model = null, modelList = [];
  if (engine === "ollama") { modelList = await ollamaTags();
    // First run: auto-build the local "darknode" model when it's the effective default (nothing else chosen/installed) or explicitly requested, instead of erroring out.
    if (!apiConfigured() && !darknodeAutoTried) {
      darknodeAutoTried = true;
      const explicit = modelOverride || cfg.apiModel || cfg.model || process.env.DARKNODE_MODEL;
      const dlog = (s) => { if (!printMode) console.log("  " + gray(s)); };
      // First run: if the user asked for the darknode persona, build it; otherwise if they have no
      // capable coder installed at all, pull the default coder Nexus ships with (qwen2.5-coder).
      if (explicit && /^darknode(:|$)/i.test(explicit)) { if (await ensureOllamaServer(dlog)) { if (await ensureDarknodeModel(dlog)) modelList = await ollamaTags(); } }
      else if (!explicit && chooseCoderToPull(modelList)) { if (await ensureOllamaServer(dlog)) { if (await ensureCoderModel(dlog)) modelList = await ollamaTags(); } }
    }
    if (!modelList.length && !apiConfigured()) { if (!printMode) banner(); const oa = ollamaAddr(); console.log("  " + red(await ollamaReachable() ? "No local model. Run `ollama pull qwen2.5-coder`, or use --engine claude." : "Can't reach Ollama at " + oa.host + ":" + oa.port + ". Start it with `ollama serve` (or set OLLAMA_HOST), or use --engine claude.")); process.exitCode = 1; return; } model = modelOverride || cfg.apiModel || cfg.model || process.env.DARKNODE_MODEL || pickCoderModel(modelList); if (!model) { if (!printMode) banner(); console.log("  " + red(apiConfigured() ? "An API is set but no model — pass -m <model> (e.g. -m gpt-4o-mini) or set apiModel in .nexus/config.json." : "No local model. Install Ollama + `ollama pull qwen2.5-coder`.")); process.exitCode = 1; return; } }
  if (!printMode) {
    const paint = useColor ? { brand: bold, accent: mag, muted: gray, faint: dim, rule: gray, value: cyan } : null;
    const cols = (process.stdout.columns || 80);
    for (const ln of bootHeader({ version: VERSION, engine, engineLabel: (ENGINES[engine] || {}).label, model: model || "", cwd, home: os.homedir(), cols, paint })) console.log(ln);
    if (nexusMd || autoApprove) console.log("  " + gray((nexusMd ? "instructions: " + (_instr.files.map((f) => f.rel).join(", ") || "none loaded") : "") + (nexusMd && autoApprove ? "  ·  " : "") + (autoApprove ? "auto-approve ON" : "")) + "\n");
  }
  const SYS = "Nexus — coding agent in " + cwd + ". One action/step, read observation, repeat. Tools: read_file{path} write_file{path,content} edit_file{path,find,replace} list_dir{path?} run_command{command}. Reply ONE JSON: {\"thought\",\"action\":\"tool\",\"tool\",\"args\"} or {\"thought\",\"action\":\"final\",\"final\"}. Prefer edit_file for changes; read_file a file before editing it. If the task does not name the file, find it first (run_command grep -rn) and change it there: never write a new file in place of code that already exists. Greetings/questions → action:final immediately. Else work until done.\nEfficiency: minimize calls. Chain shell commands with && or ;. Read only needed lines. Never re-read after write. Simple task = 2-5 calls." + (nexusMd ? "\n\nPROJECT:\n" + nexusMd.slice(0, 1000) : "");
  const messages = [{ role: "system", content: SYS }];
  let delegated = false;
  const changed = [];  // session change log for /undo and /diff: {path, before|null, label}
  const seenFiles = new Set(); // files whose text the model has seen (read, attached whole, or written): edits need one of these
  const relp = (p) => path.relative(cwd, p) || p;
  // ---- permission gate: confirm risky actions unless auto-approve ----
  let noTtyNoted = false;
  async function approve(label) {
    if (autoApprove) return true;
    // no terminal to answer (cron, CI, </dev/null): readline would close unanswered and the run would
    // exit 0 mid-task, so deny instead and say how to allow it
    if (!process.stdin.isTTY) { if (!noTtyNoted) { noTtyNoted = true; console.log("  " + yellow("no terminal to approve changes, so they are denied; add -y to allow them")); } return false; }
    const ans = (await ask(cyan("  approve ") + label + gray("  [y]es / [n]o / [a]lways: "))).trim().toLowerCase();
    if (ans === "a" || ans === "always") { autoApprove = true; return true; }
    return ans === "" || ans === "y" || ans === "yes";
  }
  let task = parts.join(" ").trim();
  while (true) {
    if (!task) {
      if (printMode || oneShot) return; // `nexus "task"` runs that task, then exits (as --help says); plain `nexus` is the session
      const t = (await chatInput()).trim();
      if (!t) { task = ""; continue; }
      if (/^\/?(exit|quit|q)$/i.test(t)) { console.log("\n  " + gray("stay sharp.") + "\n"); return; }
      if (t === "/help") { nexusHelp(); continue; }
      if (t === "/auto") { autoApprove = !autoApprove; console.log("  " + gray("auto-approve " + (autoApprove ? "ON" : "OFF"))); continue; }
      if (t === "/clear") { messages.length = 1; console.log("  " + gray("conversation cleared")); continue; }
      if (t.startsWith("/model")) { const m = t.split(/\s+/)[1]; if (m) { model = m; console.log("  " + gray("model -> " + m)); } else console.log("  " + gray("model: " + (model || "(engine default)") + (modelList.length ? gray("  available: " + modelList.join(", ")) : ""))); continue; }
      if (t === "/undo") { const c = changed.pop(); if (!c) console.log("  " + gray("nothing to undo")); else try { if (c.isNew) { fs.unlinkSync(c.path); console.log("  " + gray("undid " + c.label + " (deleted new file)")); } else if (c.before != null) { fs.writeFileSync(c.path, c.before); console.log("  " + gray("undid " + c.label)); } else { console.log("  " + yellow("skipped undo of " + c.label + " — original contents weren't captured (file existed but was unreadable); not deleting it")); } } catch (e) { console.log("  " + red("undo failed: " + e.message)); } continue; }
      if (t === "/diff" || t === "/changed") { if (!changed.length) console.log("  " + gray("no changes this session")); else { console.log("  " + gray("changed this session:")); changed.forEach((c) => console.log("    " + relp(c.path) + (c.isNew ? gray("  (new)") : ""))); } continue; }
      if (t.startsWith("/")) { console.log("  " + gray("unknown command; try /help")); continue; }
      task = t;
    }
    // @path attaches a file's contents to the prompt (e.g. "fix the bug in @src/app.js")
    const userMsg = expandAts(task, { cwd, max: lean ? 3000 : 6000, onRead: (abs) => seenFiles.add(abs) });
    messages.push({ role: "user", content: userMsg }); task = "";
    if (!printMode) console.log(cyan("  ▎ ") + bold("nexus") + gray("  " + engine) + "\n");
    if (engine !== "ollama") {
      // piped --print output is held until the engine exits, so a failure ("Not logged in") never lands on stdout as if it were the answer
      const hold = printMode && !process.stdout.isTTY;
      const er = await runEngineTask(engine, userMsg, cwd, autoApprove, delegated, printMode ? (hold ? () => {} : (c) => process.stdout.write(c)) : null, null, modelOverride || undefined, undefined, fence ? { sandbox: fence.opts } : undefined);
      if (hold && er && er.ok && er.streamed) process.stdout.write(er.output);
      if (er && !er.ok && !er.interrupted) { process.exitCode = 1; const t = er.streamed && !hold && !er.blocked ? "" : (er.output || "").trim(); if (t) console.error("  " + red(t.split("\n").slice(er.blocked ? 0 : -6).join("\n  "))); if (/not logged in|\/login\b/i.test(t)) console.error("  " + gray("sign in by running `" + ENGINES[engine].bin + "` once in a terminal, then retry")); else if (!er.refused) failedInside(); } // a failed engine ran silently with exit 0 before; scripts using --print need the nonzero code
      delegated = true; console.log("");
      if (printMode) return;
      continue;
    }
    // Greeting / trivial message → reply conversationally, never enter the tool loop.
    if (isChitchat(userMsg)) {
      let reply = ""; try { reply = await ollamaChat(model, [{ role: "system", content: "Nexus terminal assistant. Reply briefly. No tools." }, { role: "user", content: userMsg }]); } catch (_) {}
      const r = (reply || "").trim() || "Hi! I'm Nexus — ask me anything, or give me a task and I'll use tools to do it."; if (printMode) answer(r); else console.log("  " + r + "\n");
      if (printMode) return; continue;
    }
    let didTool = false, nudges = 0, noTools = LocalLoop.forbidsTools(userMsg) ? 2 : 0; const protoSt = { bad: 0 }, loopGuard = makeLoopGuard(), editRetry = makeEditRetry(); // same stall breaker as the TUI and sub-agent loops
    for (let step = 1; step <= (lean ? 12 : 25); step++) {
      let raw; try { raw = await ollamaChat(model, messages, CODER_SCHEMA); } catch (e) { console.log("  " + red(e.message)); if (printMode) process.exitCode = 1; break; }
      let o; try { o = JSON.parse(raw); } catch (_) { o = extractJson(raw, null); }  // recover fenced/prose-wrapped JSON from lenient providers
      if (!o || typeof o !== "object") { const br = PR.badProtoReply(raw, messages, protoSt); if (br.stop) { if (printMode) { answer(br.answer || PR.GAVE_UP); if (!br.answer) process.exitCode = 1; } else console.log("\n  " + (br.answer || PR.GAVE_UP) + "\n"); break; } continue; }
      protoSt.bad = 0;
      // Strip thought from context to save tokens — it's displayed, not needed in history
      const compact = { action: o.action };
      if (o.tool) compact.tool = o.tool;
      if (o.args) compact.args = o.args;
      if (o.final) compact.final = o.final;
      messages.push({ role: "assistant", content: JSON.stringify(compact) });
      if (o.thought && !printMode && !(o.action === "final" && LocalLoop.sameText(o.thought, o.final))) console.log(ansiWrap("think: " + oneline(o.thought, 200), Math.max(20, (process.stdout.columns || 80) - 11)).map((l, k) => (k ? "         " : "  ") + gray(l.trim())).join("\n")); // wrapped under the text, not into column 0
      if (o.action === "final") {
        // Only a request that is clearly about the files here is sent back for a look first:
        // "Do the real work first." on every answer made small models invent an edit to satisfy it.
        if (!didTool && LocalLoop.wantsToolWork(userMsg) && nudges++ < 1) { messages.push({ role: "tool", content: LocalLoop.NUDGE }); continue; }
        const fin = (typeof o.final === "string" ? o.final : o.final == null ? "" : JSON.stringify(o.final, null, 2)).trim();
        if (printMode) { if (fin) answer(fin); else { console.error("  " + red("no answer: the model ended without a reply")); process.exitCode = 1; } } else console.log("\n  " + (fin ? bold(fin) : gray("(no answer: the model ended without a reply)")) + "\n"); break; // never the literal "done" as if it were the answer
      }
      const { name, a } = editRetry.fill(normalizeToolCall(o), cwd); let result;
      if (noTools && name && name !== "ask_user") { noTools--; messages.push({ role: "tool", content: LocalLoop.NO_TOOLS_REPLY }); continue; } // the user said not to use tools: the call is not run
      // same gate as the sub-agent runner: .nexus/policy.json and the destructive-command guard apply even when -y / -p auto-approve
      const _pa = isExecTool(name) ? { type: "run", command: execCommand(name, a) } : name === "write_file" ? { type: "write", path: a && a.path } : name === "edit_file" ? { type: "edit", path: a && a.path } : null;
      let _pblk = null;
      const _pol = _pa ? loadPolicy(cwd) : null;
      if (_pa) { const pc = policyCheck(_pol, _pa); if (!pc.allow) _pblk = "policy — " + pc.reason; }
      if (!_pblk && name === "write_file" && _pol.blockSecrets) { const _sec = scanSecrets(a && a.content == null ? "" : a.content); if (_sec.length) _pblk = "policy — file contains " + _sec.join(", ") + " (policy.blockSecrets)"; } // the other loops checked this; here a key could be written with blockSecrets on
      if (!_pblk && isExecTool(name)) { const dg = classifyDanger(execCommand(name, a) || ""); if (dg.level === "block") _pblk = dg.why; else if (dg.level === "warn" && printMode && !explicitYes) _pblk = dg.why + " (nobody is here to approve it in --print mode; add -y to allow)"; } // bisect/shrink run their `test` command too
      if (_pblk) { result = "blocked: " + _pblk; if (!printMode) console.log("  " + red("blocked: ") + _pblk); if (_pol && _pol.audit) try { auditLog(cwd, { engine: "ollama", tool: name, path: _pa.path, cmd: _pa.command, status: "blocked", reason: _pblk }); } catch (_) {} }
      else try {
        if (a.__retryErr) throw new Error(a.__retryErr);
        // Sandbox every file tool to the project root (symlink/dot-dot safe); a throw here is reported as a tool error below.
        if (/^(read_file|list_dir|write_file|edit_file)$/.test(name) && a && a.path != null) Jail.assertInJail(a.path, cwd);
        if (name === "read_file" || name === "list_dir") { // shared impl (as in the other loop): line ranges/offset, a line-boundary cap that says where to continue, binary refusal - this copy cut mid-line at a char count and ignored offset/limit
          const dr = await deviceTool(name, a, cwd); result = dr && typeof dr === "object" ? (dr.error ? "error: " + dr.error : JSON.stringify(dr)) : String(dr);
          if (name === "read_file" && !(dr && dr.error)) seenFiles.add(path.resolve(cwd, a.path));
          if (!printMode) console.log("  " + cyan(name === "read_file" ? "read " : "ls ") + (name === "read_file" ? gray(a.path) : (a.path || ".")));
        }
        else if (name === "write_file") {
          if (!(await approve("write " + a.path))) { result = "denied"; console.log("  " + red("denied ") + a.path); }
          else { const fp = path.resolve(cwd, a.path); let before = null, isNew = false; try { before = fs.readFileSync(fp); } catch (e) { if (e.code === "ENOENT") isNew = true; } /* raw bytes: /undo of an overwritten binary file restored it mangled */ fs.mkdirSync(path.dirname(fp), { recursive: true }); fs.writeFileSync(fp, a.content == null ? "" : a.content); seenFiles.add(fp); changed.push({ path: fp, before, isNew, label: "write " + a.path }); const _rw = before && editRetry.rewrote(a.path, cwd, before.toString("utf8"), a.content); result = "ok" + (_rw ? " — " + _rw : ""); console.log("  " + green("write ") + a.path + gray(" · " + String(a.content || "").split("\n").length + " lines")); }
        }
        else if (name === "edit_file") {
          const fp = path.resolve(cwd, a.path); const _rd = readEditable(fp, a.path), t = _rd.error ? null : _rd.text;
          if (t == null) { result = "error: " + _rd.error; }
          else if (!seenFiles.has(fp)) { result = "error: " + unreadEditError(a.path); }
          else if (typeof a.find !== "string" || !a.find) { result = "error: empty find (give the exact text to replace)"; }
          else { // same edit engine as the other loops (this copy was exact-match only: a CRLF file or an indentation slip just failed)
            const r = applyEditsFlexible(t, [{ find: a.find, replace: a.replace, replaceAll: a.replace_all || a.replaceAll }]);
            const _sec = r.ok && _pol.blockSecrets ? scanSecrets(String(a.replace == null ? "" : a.replace)) : [];
            if (!r.ok) result = "error: " + r.error;
            else if (_sec.length) result = "blocked: policy — edit would introduce " + _sec.join(", ");
            else if (r.content === t) result = "ok (no change — find and replace are identical)";
            else if (!(await approve("edit " + a.path))) { result = "denied"; console.log("  " + red("denied ") + a.path); }
            else { fs.writeFileSync(fp, r.content); seenFiles.add(fp); changed.push({ path: fp, before: t, label: "edit " + a.path }); const cr = changedRegion(t, r.content); result = "ok" + (cr ? " — line " + cr.lines + " now reads:\n" + cr.now : ""); console.log("  " + green("edit ") + gray(a.path)); }
          }
        }
        else if (name === "run_command") {
          const _sg = await ScanGuard.checkCommand(a.command, { entry: "run_command" });
          if (!_sg.allow) { result = ScanGuard.describe(_sg); console.log("  " + red("refused ") + _sg.reason); }
          else if (!(await approve("run: " + a.command))) { result = "denied"; console.log("  " + red("denied ") + a.command); }
          else { console.log("  " + mag("$ ") + a.command.slice(0, 100)); const r = await coderShell(a.command, cwd, fence ? { sandbox: fence.opts } : undefined); result = (r.code ? "exit " + r.code + "\n" : "") + (r.output || "(no output)"); if (r.output && !printMode) console.log(r.output.split("\n").slice(0, 8).map((l) => "    " + gray(l)).join("\n") + (r.output.split("\n").length > 8 ? "\n    " + gray("... +" + (r.output.split("\n").length - 8) + " more lines") : "")); }
        }
        else { result = "error: unknown tool " + name; }
      } catch (e) { result = "error: " + e.message; }
      if (["read_file", "write_file", "edit_file", "list_dir", "run_command"].includes(name)) didTool = true;
      if (/^error: /.test(String(result))) result += editRetry.failed(name, a, cwd, String(result).slice(7)); else if (/^ok/.test(String(result))) editRetry.done(a, cwd);
      messages.push({ role: "tool", content: String(result).slice(0, 8000) });
      const _lg = loopGuard.note(loopGuard.signature(name, a), !/^(error:|blocked:|denied|exit [1-9])/i.test(String(result)), loopGuard.hashStr(String(result)), loopGuard.nearOf(name, a, result));
      if (_lg && _lg.action === "break") { if (printMode) { answer(_lg.message); process.exitCode = 1; } else console.log("\n  " + yellow(_lg.message) + "\n"); break; }
      if (_lg) messages.push({ role: "tool", content: "[loop guard] " + _lg.message });
      if (step >= (lean ? 12 : 25)) { console.log("  " + red("(step limit reached)")); if (printMode) { answer("Stopped: reached the " + step + "-step limit before the task was finished."); process.exitCode = 1; } } // a script must not read an unfinished run as success
    }
    if (printMode) return;
  }
}

// ==================== Nexus autonomous orchestrator (multi-level planning, overnight) ====================
const _cp = require("child_process");
// Detect an installed tool by looking for the executable on PATH (memoized).
// Old impl executed `<bin> --version` — ~85ms each for a Node-based tool like
// claude, run 13× per launch. A PATH stat is ~0.03ms and just as accurate for
// "is it installed", cutting a big chunk off TUI startup.
const _binCache = Object.create(null);
function hasBin(b) {
  if (b in _binCache) return _binCache[b];
  const fs = require("fs"), path = require("path");
  const exts = process.platform === "win32" ? (process.env.PATHEXT || ".EXE;.CMD;.BAT;.COM").split(";") : [""];
  for (const d of (process.env.PATH || "").split(path.delimiter)) {
    if (!d) continue;
    for (const e of exts) { try { fs.accessSync(path.join(d, b + e), fs.constants.X_OK); return (_binCache[b] = true); } catch (_) {} }
  }
  return (_binCache[b] = false);
}

const shellfix = require("./lib/nexus/shellfix"); // E2BIG diagnosis + repair for /fixshell and /doctor
const { osNotify } = require("./lib/nexus/os-notify"); // desktop notification; title/body never become script source

// Copy text to the clipboard and report honestly which path was used. OSC-52 is
// always emitted (the only thing that reaches the real terminal through SSH/tmux),
// but many local terminals ignore it, so when not over SSH we also pipe to the
// platform clipboard tool. Returns a human phrase describing what actually ran.
function copyToClipboard(text, out) {
  try { out.write("\x1b]52;c;" + Buffer.from(text).toString("base64") + "\x07"); } catch (_) {}
  if (process.env.SSH_TTY || process.env.SSH_CONNECTION) return "clipboard (terminal OSC-52)";
  const cands = process.platform === "darwin" ? [["pbcopy", []]]
    : process.platform === "win32" ? [["clip", []]]
    // wl-copy needs a Wayland session and xclip/xsel an X display (as the Ctrl+V reader already checks): one
    // run outside its session exits with an error after spawn succeeded, so "copied" was reported, nothing copied
    : [process.env.WAYLAND_DISPLAY && ["wl-copy", []], process.env.DISPLAY && ["xclip", ["-selection", "clipboard"]], process.env.DISPLAY && ["xsel", ["--clipboard", "--input"]]].filter(Boolean);
  for (const [bin, args] of cands) {
    if (!hasBin(bin)) continue;
    try { const p = _cp.spawn(bin, args, { stdio: ["pipe", "ignore", "ignore"] }); p.on("error", () => {}); p.stdin.end(text); return "clipboard"; } catch (_) {}
  }
  return "terminal (OSC-52 — enable clipboard access in your terminal if nothing pasted)";
}

// Read the system clipboard for Ctrl+V (Claude Code parity): an image first
// (saved as a PNG the engines can open), else text. Terminals don't forward the
// clipboard on Ctrl+V, so this shells out to the platform tool and says which
// one to install when none is present. Returns {image}|{text}|{error}.
function readClipboard() {
  const run = (bin, args, enc) => { try { const r = _cp.spawnSync(bin, args, { timeout: 2000, maxBuffer: 32 * 1024 * 1024, encoding: enc }); return r.status === 0 ? r.stdout : null; } catch (_) { return null; } };
  const plat = process.platform;
  if (plat === "darwin") {
    if (hasBin("pngpaste")) { const b = run("pngpaste", ["-"], "buffer"); if (b && b.length) return { image: b }; }
    const t = run("pbpaste", [], "utf8"); return t ? { text: t } : { error: "clipboard is empty (images need `brew install pngpaste`)" };
  }
  if (plat === "win32") {
    const t = run("powershell", ["-NoProfile", "-Command", "Get-Clipboard -Raw"], "utf8"); return t ? { text: t.replace(/\r\n/g, "\n") } : { error: "clipboard is empty" };
  }
  if (process.env.WAYLAND_DISPLAY && hasBin("wl-paste")) {
    const types = run("wl-paste", ["--list-types"], "utf8") || "";
    if (/^image\/png$/m.test(types)) { const b = run("wl-paste", ["--type", "image/png"], "buffer"); if (b && b.length) return { image: b }; }
    const t = run("wl-paste", ["--no-newline"], "utf8"); return t ? { text: t } : { error: "clipboard is empty" };
  }
  if (hasBin("xclip")) {
    const types = run("xclip", ["-selection", "clipboard", "-t", "TARGETS", "-o"], "utf8") || "";
    if (/^image\/png$/m.test(types)) { const b = run("xclip", ["-selection", "clipboard", "-t", "image/png", "-o"], "buffer"); if (b && b.length) return { image: b }; }
    const t = run("xclip", ["-selection", "clipboard", "-o"], "utf8"); return t ? { text: t } : { error: "clipboard is empty" };
  }
  if (hasBin("xsel")) { const t = run("xsel", ["--clipboard", "--output"], "utf8"); return t ? { text: t } : { error: "clipboard is empty (images need xclip)" }; }
  return { error: "Ctrl+V needs a clipboard tool: sudo apt install " + (process.env.WAYLAND_DISPLAY ? "wl-clipboard" : "xclip") + "  (Ctrl+Shift+V pastes text without one)" };
}

// Run an external tool with inherited stdio (streams its output live). Used by
// the nmap / nuclei wrappers.
function runTool(bin, args) { return new Promise((res) => { let p; try { p = spawn(bin, args, { stdio: bin === "nuclei" ? ["ignore", "inherit", "inherit"] : "inherit" }); } catch (e) { console.log(red(bin + ": " + e.message)); return res(1); } p.on("close", (c) => res(c || 0)); p.on("error", (e) => { console.log(red(bin + ": " + e.message)); res(1); }); }); }

// subrecon probes every subdomain crt.sh lists: keep only the ones covered by a proof of
// ownership (a DNS proof covers subdomains, a file proof only its own host), then the
// engagement scope filter when one is set. -> async (hosts) => { allowed, dropped }
function ownedFilter(scopeFilter, eng) {
  return async (hosts) => {
    const own = require("./lib/governance/default-guard").defaultOwnership(), allowed = [], dropped = [];
    for (const h of hosts) ((await own.check(h)).allow ? allowed : dropped).push(h);
    if (eng && dropped.length) require("./lib/governance/engagement-gate").auditOwnership(eng, { event: "ownership_filter", tool: "subrecon", allowedCount: allowed.length, dropped });
    if (!scopeFilter) return { allowed, dropped };
    const f = await scopeFilter(allowed);
    return { allowed: f.allowed, dropped: dropped.concat(f.dropped) };
  };
}
// Chained recon: passive subdomains (crt.sh) -> resolve A -> live HTTP probe.
// Reuses the existing subs()/headers() primitives; concurrency-capped.
async function subrecon(domain, filter) {
  domain = (domain || "").trim().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  if (!domain) { console.log("usage: darknode subrecon <domain>"); return; }
  console.log(cyan("subrecon " + domain) + gray("  passive subdomains → resolve → live HTTP"));
  let list = [];
  try { const r = await subs(domain); if (Array.isArray(r)) list = r; else if (r && r.err) { console.log(r.err); return; } } catch (e) { console.log(red(String((e && e.message) || e))); return; }
  list = [...new Set(list.map((s) => String(s).trim().toLowerCase()).filter(Boolean))];
  if (filter) { const f = await filter(list); list = f.allowed; if (f.dropped.length) console.log(yellow("  " + f.dropped.length + " discovered host(s) are not covered by your proof of ownership (or the engagement scope) and were NOT probed")); }
  if (!list.length) { console.log(gray("no subdomains you have proven you own were found via crt.sh")); return; }
  const cap = 80, targets = list.slice(0, cap);
  console.log(gray(list.length + " found" + (list.length > cap ? " · probing first " + cap : "") + " …\n"));
  const dnsp = require("dns").promises;
  const check = async (h) => { let ip = ""; try { ip = ((await dnsp.resolve4(h)) || [])[0] || ""; } catch (_) {} let status = ""; if (ip) { for (const scheme of ["https", "http"]) { try { const r = await headers(scheme + "://" + h); if (r && !r.err && r.status) { status = scheme.toUpperCase() + " " + r.status; break; } } catch (_) {} } } return { h, ip, status }; };
  const results = [], q = targets.slice();
  await Promise.all(Array.from({ length: 12 }, async () => { let h; while ((h = q.shift()) !== undefined) results.push(await check(h)); }));
  const live = results.filter((r) => r.status).sort((a, b) => a.h.localeCompare(b.h));
  const resolved = results.filter((r) => r.ip && !r.status);
  const dead = results.filter((r) => !r.ip);
  console.log(green("● live (" + live.length + ")"));
  live.forEach((r) => console.log("  " + r.h.padEnd(42) + gray(r.ip.padEnd(17)) + r.status));
  if (resolved.length) { console.log(gray("\n○ resolves, no HTTP (" + resolved.length + ")")); resolved.slice(0, 40).forEach((r) => console.log("  " + gray(r.h.padEnd(42) + r.ip))); }
  console.log(gray("\n" + dead.length + " did not resolve · " + list.length + " total subdomains"));
}

// Interrupt the WHOLE process tree of an engine child, not just its top process.
// Engine CLIs spawn their own subprocesses (git, model helpers, shells); when the
// child is its own group leader (spawned detached), process.kill(-pid) signals the
// whole group so nothing is orphaned mid-turn. Falls back to the bare pid if the
// group is already gone or on platforms without process groups (Windows).
const killGroup = (child, sig) => Sandbox.stop(child, sig); // one in the sandbox has a parent outside it, which ends all the rest

// What an engine's launch needs so its browser stays out of the user's way (/browser): the browser
// servers set up in the engine itself, replaced for this run, and stand-ins for xdg-open & co.
// `skip`: servers Nexus already passes. Every engine launch goes through here.
async function browserLaunch(engine, cwd, skip, guard) {
  const web = Web.host(), ov = await WebOverrides.forEngine(engine, { cwd, ctx: web.context(cwd), skip: skip || {}, noRepo: guard.on, args: guard.args }).catch(() => null);
  if (ov) for (const p of ov.problems) web.note(p, p);
  return {
    ov,
    args: (a) => (engine === "claude" ? a.concat(guard.args, claudeServerFlags(web, Object.assign({}, guard.servers, ov && ov.servers)), Cheap.launchFlags(false, null, false, Object.assign({}, ov ? browserHook(web) : null, guard.settings)), guard.notes ? ["--append-system-prompt", guard.notes] : []) : engine === "codex" ? a.slice(0, 1).concat(guard.args, ov ? ov.args : [], a.slice(1)) : !ov ? a : engine === "gemini" ? (ov.leftNote && web.note(ov.leftNote, "gemini-left"), ov.args.concat(a)) : a),
    env: (e) => web.env(ov && ov.content ? Object.assign({}, e, guard.env, { OPENCODE_CONFIG_CONTENT: WebOverrides.opencodeContent(e.OPENCODE_CONFIG_CONTENT, ov.content) }) : Object.assign({}, e, guard.env)),
  };
}
const claudeServerFlags = (web, servers) => { if (!Object.keys(servers).length) return []; const text = JSON.stringify({ mcpServers: servers }), f = web.file("claude-" + require("crypto").createHash("sha1").update(text).digest("hex").slice(0, 12) + ".json", text); return f ? ["--mcp-config", f] : []; }; // a server here replaces the user's own of the same name, for this run
const browserHook = (web) => ({ hooks: { PreToolUse: [{ matcher: "Bash|Monitor|PowerShell|mcp__claude-in-chrome__.*", hooks: [{ type: "command", command: web.hook(), timeout: 600 }] }] } }); // openers called by full path never reach the PATH stand-ins
// Delegate a whole task to an external agent binary (claude / opencode). Streams output; returns {ok, output}.
const SBX_HOOK_TIP = "The sandbox stops your hooks too when they write outside the project. Open the folder they write to: /sandbox write <folder> in Nexus.";
async function runEngineTask(engine, prompt, cwd, autonomous, cont, onChunk, ctl, model, effort, extra) {
  const guard = guardLaunch(engine, cwd, extra && extra.sameAs);
  if (guard.refuse) return { ok: false, refused: true, output: heldNotice(engine, guard) };
  if (guard.notes && engine !== "claude" && shellfix.bytes(prompt) + shellfix.bytes(guard.notes) < shellfix.SAFE_STR) prompt = guard.notes + "\n\n" + prompt;
  const web = await browserLaunch(engine, cwd, extra && extra.mcpServers, guard);
  if (ctl && ctl.stopped) return { ok: false, interrupted: true, output: "" };
  return new Promise((resolve) => {
    const m = ENGINES[engine];
    // Only this engine's own args() builds its flags — nothing crosses engines.
    // The "local" (Ollama) engine has no CLI form and is driven separately.
    if (!m || !m.args || m.kind === "local") return resolve({ ok: false, output: "engine '" + engine + "' cannot run as a CLI task" });
    // A prompt starting with "-" would be parsed as an option by every engine's CLI
    // (claude: "unknown option"); a leading space keeps it a value for all of them.
    let cmd = m.bin, args = m.args(/^-/.test(prompt) ? " " + prompt : prompt, { cont, autonomous, model, effort, mcpServers: extra && extra.mcpServers, readonly: !!(extra && extra.readonly) });
    args = web.args(args);
    let out = "";
    let spawnEnv = web.env((extra && extra.env) ? Object.assign({}, process.env, extra.env) : process.env); // e.g. $OPENCODE_CONFIG pointing at the Nexus ask bridge
    const sandbox = (extra && extra.sandbox) || Sandbox.screen(); let see = null, watch = (p) => p, said = () => "";
    if (sandbox && sandbox.run && engine === "claude" && !cont) { const id = require("crypto").randomUUID(); args.push("--session-id", id); said = () => "\n" + Sandbox.claudeSaid(id, null, spawnEnv); }
    if (sandbox) { const w = Sandbox.prepare(cmd, args, spawnEnv, Object.assign({ cwd }, sandbox)); if (sandbox.required && !w.sandbox) return resolve({ ok: false, refused: true, output: "the sandbox can't hold this run: " + w.why }); cmd = w.cmd; args = w.args; spawnEnv = w.env; see = w.see; watch = w.watch; } // Landlock: no secrets, writes only where allowed
    const p = watch(_cp.spawn(cmd, args, { cwd, env: spawnEnv, detached: process.platform !== "win32" })); // own process group so an interrupt kills the whole tree
    const to = idleWatchdog(() => killGroup(p, "SIGKILL"));
    let killed = false, err = "";
    if (ctl && ctl.kids) ctl.kids.push(() => { killed = true; killGroup(p, "SIGINT"); setTimeout(() => killGroup(p, "SIGKILL"), 1200); }); // ctrl+c kills this child and everything it spawned
    try { p.stdin.end(); } catch (_) {} // signal EOF so the CLI doesn't wait on stdin
    p.stdout.setEncoding("utf8"); p.stderr.setEncoding("utf8"); // StringDecoder: a multi-byte char split across chunks isn't mangled into U+FFFD
    p.stdout.on("data", (s) => { to.touch(); out += s; if (out.length > 400000) out = out.slice(-400000); if (onChunk) onChunk(s); else if (!tuiActive) process.stdout.write(gray("    " + s.replace(/\n/g, "\n    "))); });
    p.stderr.on("data", (d) => { to.touch(); err += d; if (err.length > 20000) err = err.slice(-20000); }); // kept apart: stderr chatter ("Loaded cached credentials.") must not corrupt JSON stdout
    p.on("close", (code) => { to.clear(); if (see) see(out + "\n" + err + said()); const stop = code === 0 && !killed && PromptBlock.blocked(engine, m.label, out); if (stop) return resolve({ ok: false, blocked: true, streamed: true, output: stop + (see && /permission denied|EACCES/i.test(stop) ? "\n" + SBX_HOOK_TIP : "") }); resolve({ ok: code === 0 && !killed, interrupted: killed, streamed: !!out.trim(), output: guard.on && engine === "gemini" && code && /not running in a trusted directory/i.test(err) ? "Gemini CLI doesn't answer single prompts in a folder that isn't trusted. Review the files named above, then " + (tuiActive ? "run /trust." : "run /trust in Nexus here, or set DARKNODE_TRUST_REPO=1.") : out.trim() ? out : err.slice(-12000) }); });
    p.on("error", (e) => { to.clear(); resolve({ ok: false, output: "engine spawn error: " + e.message + " (is '" + engine + "' installed & logged in?)" }); });
  });
}
// Claude Code stream-json driver — parses NDJSON events so the TUI can render
// tool cards, live token usage, cost and context size exactly like Claude Code.
const ULTRACODE_DIR = "ULTRACODE is ON for this session: the user turned it on and it stands for every message until they turn it off. Aim for the most thorough, correct result you can produce; token cost is not a constraint. For any substantive task, orchestrate: use the Workflow tool (or Agent subagents) to split the work into parallel pieces, cover it from independent angles, and adversarially verify findings and changes before reporting them. Multi-phase work (understand, design, implement, review) can be several workflows in sequence. Work solo only on conversational replies or trivial mechanical edits.";
const CLAUDE_SIGNED_OUT = "Claude Code is not signed in. Run `claude` in a terminal, sign in there (its /login), then send this again. (Nexus's own /login is your Darknode account and does not sign in Claude.)";
function runClaudeStream(prompt, cwd, cont, h, ctl, opts) {
  opts = opts || {};
  const guard = guardLaunch("claude", cwd);
  if (guard.refuse) return Promise.resolve({ ok: false, refused: true, output: heldNotice("claude", guard) });
  const ultra = opts.effort === "ultracode"; // Nexus level above max: max thinking + standing multi-agent orchestration
  if (ultra && !/^\s*\//.test(prompt)) prompt = "ultracode: " + prompt; // the keyword in the prompt is claude's opt-in for its Workflow tool (skip slash commands)
  return new Promise((resolve) => {
    const viaStdin = shellfix.bytes(prompt) > shellfix.SAFE_STR; // a prompt over 128 KB in argv makes the spawn fail with E2BIG: feed it on stdin instead
    const args = opts.readonly ? ["-p", ...(viaStdin ? [] : [prompt]), "--output-format", "stream-json", "--include-partial-messages", "--verbose", "--permission-mode", "plan"] : ["-p", ...(viaStdin ? [] : [prompt]), "--output-format", "stream-json", "--include-partial-messages", "--verbose", "--dangerously-skip-permissions"]; // partial messages = live text/thinking/token deltas so the counter climbs during a long turn instead of freezing between whole messages
    if (opts.resume) args.push("--resume", opts.resume); // resume a tracked session id (survives intervening one-shot calls that would hijack --continue)
    else if (cont) args.push("--continue");
    if (opts.model) args.push("--model", opts.model);
    if (opts.effort) args.push("--effort", ultra ? "max" : opts.effort);
    const _sys = (opts.appendSystemPrompt || "") + (guard.notes ? "\n" + guard.notes : "") + (ultra ? "\n" + ULTRACODE_DIR : "");
    let sysFile = "";
    if (_sys && shellfix.bytes(_sys) > shellfix.SAFE_STR) { try { sysFile = require("path").join(os.tmpdir(), "nexus-sys-" + process.pid + "-" + Date.now() + ".txt"); require("fs").writeFileSync(sysFile, _sys, { mode: 0o600 }); args.push("--append-system-prompt-file", sysFile); } catch (_) { sysFile = ""; } } // same 128 KB argv limit
    else if (_sys) args.push("--append-system-prompt", _sys);
    if (opts.fallbackModel) args.push("--fallback-model", opts.fallbackModel);
    if (opts.maxBudgetUsd) args.push("--max-budget-usd", String(opts.maxBudgetUsd));
    if (opts.maxTurns) args.push("--max-turns", String(opts.maxTurns));
    if (opts.disallow && opts.disallow.length) args.push("--disallowed-tools", ...opts.disallow);
    if (opts.readonly && opts.mcpConfigPath) args.push("--allowed-tools", "mcp__nexus__ask_user"); // plan mode still lets the model ask the user
    const web = Web.host(), webCtx = web.context(cwd), ours = (() => { try { return JSON.parse(require("fs").readFileSync(opts.mcpConfigPath, "utf8")).mcpServers || {}; } catch (_) { return {}; } })();
    const webOv = webCtx.mode === "visible" ? null : WebOverrides.claude({ cwd, ctx: webCtx, skip: ours, noRepo: guard.on, home: os.homedir(), env: process.env });
    if (webOv && !opts.keepWarm) for (const p of webOv.problems) web.note(p, p);
    args.push(...Cheap.launchFlags(opts.cheap, opts.skillOverrides, opts.keepWarm, Object.assign({}, webOv && !opts.keepWarm ? browserHook(web) : null, guard.settings)), ...guard.args);
    if (opts.keepWarm) args.push(...Cheap.keepWarmFlags()); // one turn on an unsaved fork: reads the cache, leaves the conversation as it was
    if (opts.mcpConfigPath) args.push("--mcp-config", opts.mcpConfigPath); // give claude the Nexus ask bridge (+ any .nexus/mcp.json servers); no --strict so claude keeps its own servers too
    args.push(...claudeServerFlags(web, Object.assign({}, guard.servers, webOv && webOv.servers)));
    let env = opts.small ? Object.assign({}, process.env, { ANTHROPIC_SMALL_FAST_MODEL: opts.small, CLAUDE_CODE_BG_CLASSIFIER_MODEL: opts.small }) : process.env;
    env = web.env(env);
    let bin = "claude";
    const sandbox = Sandbox.screen(); let see = () => {}, watch = (p) => p;
    if (sandbox) { const w = Sandbox.prepare(bin, args, env, Object.assign({ cwd }, sandbox)); bin = w.cmd; args.splice(0, args.length, ...w.args); env = w.env; see = w.see; watch = w.watch; } // Landlock: no secrets, writes only where allowed
    const cp = watch(_cp.spawn(bin, args, { cwd, env, detached: process.platform !== "win32" })); // own process group so an interrupt kills claude and its tool subprocesses
    const to = idleWatchdog(() => killGroup(cp, "SIGKILL"));
    try { cp.stdin.on("error", () => {}); cp.stdin.end(viaStdin ? prompt : undefined); } catch (_) {} // big prompt on stdin, else EOF so claude doesn't wait on stdin
    const dropSys = () => { if (sysFile) { try { require("fs").unlinkSync(sysFile); } catch (_) {} sysFile = ""; } };
    let buf = "", finalText = "", res = null, killed = false;
    const bgT = require("./lib/nexus/bg-cutoff").createBgTracker(); // background agents still working when claude exits
    if (ctl) ctl.kill = () => { killed = true; killGroup(cp, "SIGINT"); setTimeout(() => killGroup(cp, "SIGKILL"), 1500); };
    cp.stdout.setEncoding("utf8");
    cp.stdout.on("data", (d) => {
      to.touch(); buf += d;
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl); buf = buf.slice(nl + 1);
        if (!line.trim()) continue;
        let ev; try { ev = JSON.parse(line); } catch (_) { continue; }
        bgT.event(ev);
        if (ev.type === "system" && ev.subtype === "init") { if (webOv && !opts.keepWarm) for (const n of WebOverrides.uncovered(ev.tools, Object.assign({}, ours, webOv.servers))) web.note(n, n); h.onInit && h.onInit(ev); if (opts.cheap) Cheap.rememberListed(os.homedir(), ev.skills); }
        else if (ev.type === "rate_limit_event") { h.onRateLimit && h.onRateLimit(ev.rate_limit_info || {}); }
        else if (ev.type === "assistant" && ev.message) {
          const pid = ev.parent_tool_use_id || null; // set on a sub-agent's (Task) own messages
          // claude's own "Not logged in · Please run /login" points at ITS /login; in Nexus /login is the Darknode account
          if (ev.error === "authentication_failed") ev.message.content = [{ type: "text", text: CLAUDE_SIGNED_OUT }];
          for (const c of ev.message.content || []) {
            if (c.type === "text" && c.text) { if (!pid) finalText += c.text; h.onText && h.onText(c.text, pid); }
            else if (c.type === "thinking" && c.thinking) { h.onThinking && h.onThinking(c.thinking, pid); }
            else if (c.type === "tool_use") { h.onTool && h.onTool({ id: c.id, name: c.name, input: c.input || {} }, pid); }
          }
          if (ev.message.usage) h.onUsage && h.onUsage(ev.message.usage, ev.message.model, ev.parent_tool_use_id, ev.message.id); // one assistant event per content block — all repeat the SAME message usage; the id lets the host count it once
        }
        else if (ev.type === "stream_event" && ev.event) { // live deltas from --include-partial-messages: feed the token meter mid-message, not just between whole messages
          const se = ev.event, d = se.delta;
          if (se.type === "content_block_delta" && d) { const t = d.type === "text_delta" ? d.text : d.type === "thinking_delta" ? d.thinking : ""; if (t) h.onDelta && h.onDelta(t); }
          else if (se.type === "message_delta" && se.usage && se.usage.output_tokens != null) h.onLiveTokens && h.onLiveTokens(se.usage.output_tokens); // real running output-token count for the message in flight
        }
        else if (ev.type === "user" && ev.message) {
          for (const c of ev.message.content || []) if (c.type === "tool_result") { see(typeof c.content === "string" ? c.content : JSON.stringify(c.content)); h.onToolResult && h.onToolResult({ id: c.tool_use_id, content: c.content, isError: c.is_error }, ev.parent_tool_use_id || null); }
        }
        else if (ev.type === "result") { res = ev; if (ev.is_error && /not logged in/i.test(ev.result || "")) ev.result = CLAUDE_SIGNED_OUT; if (ev.result && !finalText.trim()) finalText = ev.result; h.onResult && h.onResult(ev); }
      }
    });
    cp.stderr.on("data", () => { to.touch(); });
    cp.on("close", (code) => { to.clear(); dropSys(); resolve({ ok: code === 0 && !killed, interrupted: killed, output: finalText, result: res, bgCut: killed ? 0 : bgT.cut() }); });
    cp.on("error", (e) => { to.clear(); dropSys(); resolve({ ok: false, output: "engine spawn error: " + e.message + (e.code === "E2BIG" ? " (the environment is too large to start a process; run /fixshell)" : " (is claude installed & logged in?)") }); });
  });
}
// Safe, non-destructive git checkpoint (captures tracked + untracked into a tree
// object using a temp index; never touches HEAD/index/history). /undo restores
// tracked file contents to the snapshot and never deletes anything.
const ensureDir = (d) => { require("fs").mkdirSync(d, { recursive: true, mode: 0o700 }); return d; };
const rawTrees = (cwd) => { try { return require("fs").readFileSync(require("path").join(os.homedir(), ".nexus", "ckpt", require("crypto").createHash("sha256").update(require("path").resolve(cwd)).digest("hex").slice(0, 24) + ".raw"), "utf8").split("\n"); } catch (_) { return []; } };
function nexusCheckpoint(cwd) {
  try {
    const path = require("path"), fs = require("fs");
    Git.exec(["rev-parse", "--is-inside-work-tree"], { cwd, stdio: "ignore" });
    // In a repo that isn't trusted the filters (git-lfs, git-crypt) don't run, so a snapshot has such files as they
    // are on disk. It gets an index of its own, out of the AI's reach, and isn't seeded from the repo's: that one
    // has them filtered. What was snapshotted so is restored so (rawTrees).
    const raw = Git.held(cwd), own = raw ? path.join(ensureDir(path.join(os.homedir(), ".nexus", "ckpt")), require("crypto").createHash("sha256").update(path.resolve(cwd)).digest("hex").slice(0, 24)) : "", idx = raw ? own + ".index" : path.join(cwd, ".nexus", "ckpt.index");
    ensureNexusDir(cwd);
    // This runs synchronously on every message, so it must be cheap. The temp index is
    // KEPT between turns (seeded once from the repo's own index) so git's stat cache
    // skips unchanged files, and .nexus is excluded up front so a large session.json is
    // never hashed. Recreating the index each time rehashed the whole tree: ~1s per Enter.
    const filters = raw && Git.filters(cwd);
    if (!fs.existsSync(idx) && !filters) { try { const real = Git.exec(["rev-parse", "--git-path", "index"], { cwd, stdio: ["ignore", "pipe", "ignore"] }).toString().trim(); fs.copyFileSync(path.resolve(cwd, real), idx); } catch (_) {} }
    const env = Object.assign({}, process.env, { GIT_INDEX_FILE: idx });
    Git.exec(["add", "-A", "--", ":/", ":(exclude).nexus"], { cwd, env, stdio: "ignore" });
    try { Git.exec(["rm", "-r", "--cached", "--ignore-unmatch", "--quiet", ".nexus"], { cwd, env, stdio: "ignore" }); } catch (_) {} // never snapshot/restore Nexus's own state dir
    const tree = Git.exec(["write-tree"], { cwd, env, stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
    if (filters && tree) { const l = rawTrees(cwd); if (!l.includes(tree)) fs.writeFileSync(own + ".raw", l.concat(tree).slice(-500).join("\n"), { mode: 0o600 }); }
    return tree || null;
  } catch (_) { return null; }
}
// Restore a snapshot. If `paths` is given (repo-relative), restore ONLY those files
// (via a throwaway commit) so unrelated manual edits are never clobbered. Otherwise
// full-tree restore (fallback). Returns true on success.
// An internal throwaway commit still needs an author; fall back to one when git has none set.
function gitIdEnv(cwd) { const e = process.env, id = { GIT_AUTHOR_NAME: "nexus", GIT_AUTHOR_EMAIL: "nexus@localhost", GIT_COMMITTER_NAME: "nexus", GIT_COMMITTER_EMAIL: "nexus@localhost" }; try { Git.exec(["var", "GIT_AUTHOR_IDENT"], { cwd, stdio: "ignore" }); return e; } catch (_) { return Object.assign({}, e, id); } }
function nexusRestore(cwd, tree, paths) {
  try {
    const path = require("path"), fs = require("fs");
    if (!paths || !paths.length) return true; // never full-clobber the tree — only restore files Nexus recorded changing
    if (!tree) return false; // no snapshot: every path would read as "created" and be deleted
    const commit = tree; // files come straight from the snapshot tree: no commit, so it works without a git user.name/email
    const present = [], created = [];
    for (const p of paths) { try { Git.exec(["cat-file", "-e", commit + ":./" + p], { cwd, stdio: "ignore" }); present.push(p); } catch (_) { created.push(p); } }
    // argv: these names come from the model's file writes, so "$(...)" in one must stay a name. restore --worktree
    // leaves the index alone (checkout <tree> -- also stages the files, so an /undo showed up as staged changes
    // and replaced what the user had staged); git before 2.23 has no restore, so fall back to checkout there.
    if (present.length) { try { Git.exec(["restore", "--source=" + commit, "--worktree", "--"].concat(present), { cwd, held: rawTrees(cwd).includes(tree), stdio: "ignore" }); } catch (_) { Git.exec(["checkout", commit, "--"].concat(present), { cwd, held: rawTrees(cwd).includes(tree), stdio: "ignore" }); } }
    // A git-ignored file is never in a snapshot (git add -A skips it), so its absence does not mean the turn
    // created it: a pre-existing .env.local or config the turn edited would be deleted. Keep those and report them.
    const kept = [];
    // A file outside the repo (../x, ~/.bashrc) or inside a nested repo is never in the snapshot either, and
    // check-ignore errors on the first one, so nothing kept them: /undo deleted a file the turn had only edited.
    const outside = created.filter((p) => !inSnapshotScope(cwd, p)); kept.push(...outside);
    const inScope = created.filter((p) => !outside.includes(p));
    if (inScope.length) { const r = Git.run(["check-ignore", "--"].concat(inScope), { cwd, encoding: "utf8" }); for (const l of String(r.stdout || "").split("\n")) if (l) kept.push(l); }
    for (const p of created) { if (kept.includes(p)) continue; try { fs.rmSync(path.resolve(cwd, p), { force: true }); } catch (_) {} } // files the turn created → remove them on undo
    nexusRestore.kept = kept;
    return true;
  } catch (_) { return false; }
}
// Would `git add -A` in cwd have snapshotted this (cwd-relative) path? Only if it is inside the repo's work
// tree and no folder between it and the repo root is a nested repository (those are added as a gitlink, not files).
function inSnapshotScope(cwd, p) {
  const path = require("path"), fs = require("fs");
  let top; try { top = Git.exec(["rev-parse", "--show-toplevel"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch (_) { return false; }
  try { top = fs.realpathSync(top); } catch (_) {}
  let abs = path.resolve(cwd, p), dir = path.dirname(abs);
  try { dir = fs.realpathSync(dir); abs = path.join(dir, path.basename(abs)); } catch (_) {}
  if (!(abs + path.sep).startsWith(top + path.sep) || abs === top) return false;
  for (let d = dir; d.length > top.length; d = path.dirname(d)) { if (fs.existsSync(path.join(d, ".git"))) return false; }
  return true;
}
const keptNote = () => { const k = nexusRestore.kept || []; return k.length ? " — left " + k.slice(0, 3).join(", ") + (k.length > 3 ? " +" + (k.length - 3) + " more" : "") + " as is: git-ignored, outside the repo or in a nested repo, so there is no earlier copy to restore" : ""; };
// ---------- Workspace trust ----------
// A repo's .nexus/mcp.json (MCP servers) and hooks.json BOTH run commands, so merely
// launching Nexus inside an untrusted clone could execute arbitrary code. We only honor
// them for repos the operator has explicitly trusted. Trust lives OUTSIDE the repo
// (~/.darknode/trusted-repos.json) so a malicious repo can't mark itself trusted.
let _untrustedRepoConfig = false;
let _heldRepoApi = null; // a repo's apiBase/apiKey held back until /trust
function applyRepoApi(c) {
  if (c && c.apiBase && !process.env.DARKNODE_API_BASE) process.env.DARKNODE_API_BASE = c.apiBase;
  if (c && c.apiKey && !process.env.DARKNODE_API_KEY) process.env.DARKNODE_API_KEY = c.apiKey;
}
// Trust is bound to the CONTENT of the files that run commands or loosen the guard (lib/nexus/repo-trust.js).
let _trustChanged = false;
const PromptBlock = require("./lib/nexus/prompt-block");
const GitGuard = require("./lib/nexus/git-guard"), GIT_CHANGED = "the AI changed settings so that a program would start, git would push or pull somewhere else, or a rule would be gone. ";
let _recovered = []; // what was put back at this start, for a Nexus that was killed while an AI was at work
const recoveredText = (r) => r.unsaved ? yellow("From the last time: " + r.unsaved + ".") : yellow("Nexus was ended while an AI was working in " + require("./lib/nexus/local-port").clean(r.cwd || "a folder", 300) + ", and " + GIT_CHANGED) + GitGuard.say(r.back, r.kept);
const RepoTrust = require("./lib/nexus/repo-trust").create({ dir: darknodeHome, home: os.homedir() });
const trustState = RepoTrust.state, trustRepo = (d) => { _held.clear(); return RepoTrust.trust(d); };
function isRepoTrusted(cwd, engine) {
  if (process.env.DARKNODE_TRUST_REPO === "1") return true;
  try { const st = trustState(cwd, engine); if (st === "changed") _trustChanged = true; return st === "ok"; } catch (_) { return false; }
}
const _held = new Map(); // folder -> [until, held]: git is asked about often, and the answer takes reading the files it is bound to
Git.when((cwd) => {
  if (Sandbox.on()) return true; if (process.env.DARKNODE_TRUST_REPO === "1") return false;
  const c = _held.get(cwd); if (c && c[0] > Date.now()) return c[1];
  let h = true; try { h = trustState(cwd) !== "ok"; } catch (_) {} _held.set(cwd, [Date.now() + 2000, h]); return h;
});
// What an engine must leave out of this run because the repo isn't trusted. Asked on every launch: a pull or an
// agent can change the files mid-session. The user is told once per version of them.
const _heldTold = new Set();
function repoGuard(engine, cwd, sameAs) {
  _trustChanged = false;
  const g = RepoGuard.plan(engine, cwd, { home: os.homedir(), env: process.env, trusted: isRepoTrusted, sameAs });
  if (g.settings) _untrustedRepoConfig = true;
  return Object.assign(g, { changed: _trustChanged });
}
const heldNotice = (engine, g) => RepoGuard.notice(engine, g, g.changed, tuiActive ? "run /trust" : "run /trust in Nexus here, or set DARKNODE_TRUST_REPO=1,");
function guardLaunch(engine, cwd, sameAs) {
  const g = repoGuard(engine, cwd, sameAs);
  if (g.text && !g.refuse && !g.items.every((x) => _heldTold.has(x))) { g.items.forEach((x) => _heldTold.add(x)); Web.host().note(heldNotice(engine, g)); }
  return g;
}
// Nexus's own edits (/allow, /deny, /mcp add|remove) keep a trusted repo trusted.
function keepTrust(cwd, write) { let was = false; try { was = trustState(cwd) === "ok"; } catch (_) {} const r = write(); if (was) trustRepo(cwd); return r; }
// ---------- MCP (Model Context Protocol): minimal dependency-free JSON-RPC-2.0 stdio client ----------
function loadMcpConfig(cwd) {
  const fs = require("fs"), path = require("path");
  for (const f of [path.join(cwd, ".nexus", "mcp.json"), path.join(cwd, ".mcp.json")]) {
    try { const j = JSON.parse(stripBom(fs.readFileSync(f, "utf8"))); if (j && j.mcpServers && Object.keys(j.mcpServers).length) {
      if (!isRepoTrusted(cwd)) { _untrustedRepoConfig = true; return null; }   // don't spawn servers from an untrusted repo
      return j.mcpServers;
    } } catch (_) {}
  }
  return null;
}
function mcpConnect(name, own, cwd) {
  const spec = prepareServer(name, own, Web.host().context(cwd)); // a browser server: invisible, or asks first (/browser)
  return new Promise((resolve) => {
    let cp; try { cp = _cp.spawn(spec.command, spec.args || [], { cwd, env: Object.assign({}, Web.host().env(), spec.env || {}), stdio: ["pipe", "pipe", "ignore"] }); } catch (e) { return resolve({ name, error: e.message }); }
    let buf = "", idc = 0; const pending = Object.create(null); // null-proto: a server reply with id "__proto__"/"toString" can't resolve an inherited member (crash / silent mis-route)
    cp.stdout.setEncoding("utf8"); cp.stdout.on("data", (d) => { buf += d; let nl; while ((nl = buf.indexOf("\n")) >= 0) { const line = buf.slice(0, nl); buf = buf.slice(nl + 1); if (!line.trim()) continue; let m; try { m = JSON.parse(line); } catch (_) { continue; } if (m && m.method) { if (m.id != null) { try { cp.stdin.write(JSON.stringify(m.method === "ping" ? { jsonrpc: "2.0", id: m.id, result: {} } : { jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "method not found: " + m.method } }) + "\n"); } catch (_) {} } continue; } /* a request FROM the server (ping, roots/list) shares the id space: never route it to our pending call */ if (m.id != null) { const cb = pending[m.id]; if (typeof cb === "function") { delete pending[m.id]; cb(m); } } } });
    cp.on("error", () => {}); cp.stdin.on("error", () => {}); // a server that quits at once: writing to it must not take Nexus down
    // a server that dies mid-call fails its pending calls now, not at the 10-minute tool timeout
    cp.on("exit", (code, sig) => { for (const k of Object.keys(pending)) { const f = pending[k]; delete pending[k]; f({ error: { message: "MCP server " + name + " exited" + (sig ? " (" + sig + ")" : code != null ? " (code " + code + ")" : "") } }); } });
    const call = (method, params, ms) => new Promise((res, rej) => { const id = ++idc; let tm = null; pending[id] = (m) => (clearTimeout(tm), m.error) ? rej(new Error(m.error.message || "mcp error")) : res(m.result); try { cp.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params: params || {} }) + "\n"); } catch (e) { return rej(e); } tm = setTimeout(() => { if (pending[id]) { delete pending[id]; rej(new Error(ms ? "MCP tool did not answer within " + (ms >= 60000 ? Math.round(ms / 60000) + " min" : Math.round(ms / 1000) + " s") : "mcp timeout")); } }, ms || 20000); });
    const notify = (method, params) => { try { cp.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params: params || {} }) + "\n"); } catch (_) {} };
    (async () => {
      try {
        // uvx/npx/bunx download the server on its first run, which can take far longer than a normal start
        const initMs = /^(uvx|npx|pnpx|bunx|pipx)(\.cmd|\.exe)?$/i.test(require("path").basename(String(own.command || ""))) ? 60000 : 20000;
        await call("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "nexus", version: "1.0" } }, initMs).catch((e) => { throw new Error(/did not answer/.test(e.message) ? "did not start within " + initMs / 1000 + "s" : e.message); });
        notify("notifications/initialized", {});
        // tools/list is paginated: follow nextCursor (a server with many tools sent only page one)
        const tools = []; let cursor;
        for (let pg = 0; pg < 50; pg++) { const tl = await call("tools/list", cursor ? { cursor } : {}); tools.push(...((tl && tl.tools) || [])); cursor = tl && tl.nextCursor; if (!cursor) break; }
        resolve({ name, cp, call, tools, own, web: !!isBrowserServer(own) });
      } catch (e) { try { cp.kill(); } catch (_) {} resolve({ name, error: e.message }); }
    })();
  });
}
// ---------- Hooks: run project-defined shell commands around events (Claude-Code style) ----------
// does the repo itself define anything that runs commands (MCP servers or hooks)? read raw, regardless of trust
// a UTF-8 BOM (Windows editors) made JSON.parse throw, and the catch then silently dropped the
// whole file - permissions/policy deny rules included
function stripBom(t) { return String(t).replace(/^\uFEFF/, ""); }
function repoDefinesCommands(cwd) { const fs = require("fs"), path = require("path"); const has = (f, k) => { try { const j = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, f), "utf8"))); const o = k ? j && j[k] : j; return !!(o && typeof o === "object" && Object.keys(o).length); } catch (_) { return false; } }; return has(".nexus/mcp.json", "mcpServers") || has(".mcp.json", "mcpServers") || has(".nexus/hooks.json") || RepoServers.find(cwd, os.homedir()).length > 0 || RepoFiles.find(cwd, os.homedir()).length > 0; }
function loadHooks(cwd) { const fs = require("fs"), path = require("path"); try { const h = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, ".nexus", "hooks.json"), "utf8"))); if (h && Object.keys(h).length && !isRepoTrusted(cwd)) { _untrustedRepoConfig = true; return null; } return h; } catch (_) { return null; } }

// ================= enterprise guardrails: policy + audit =================
// A declarative, per-project security policy the agent is HELD TO — protected
// paths it can't touch, commands it can't run, a per-turn write ceiling, secret-
// write blocking, and a tamper-evident audit trail. Local-agent tool calls are
// enforced hard (we execute them); the cloud engine gets the policy injected into
// its system prompt plus the existing plan-mode / disallowed-tools controls.
const { POLICY_DEFAULTS, policyCheck, auditLog, auditVerify } = require("./lib/governance/policy"); // guardrails engine (lib/policy.js)
const { appendUsage, loadUsage, summarize, renderReport, analyzeSavings, renderSavings } = require("./lib/governance/usage"); // cost/usage ledger + chargeback report + savings analysis (lib/usage.js)
const { resolveOperator } = require("./lib/governance/identity"); // operator/team attribution — SSO env → config → OS user (lib/identity.js)
const { buildBundle, verifyBundle, renderBundleMd } = require("./lib/governance/compliance"); // signed audit+usage compliance bundle (lib/compliance.js)
const { validatePolicy, validateTeam } = require("./lib/cli/validate"); // config validation (lib/validate.js)
// Read + validate the raw .nexus/policy.json and ~/.darknode/policy.json; returns warning strings.
function policyWarnings(cwd) { const fs = require("fs"), path = require("path"); const w = []; for (const [label, p] of [["local .nexus/policy.json", path.join(cwd, ".nexus", "policy.json")], ["org ~/.darknode/policy.json", path.join(darknodeHome(), "policy.json")]]) { let raw; try { raw = stripBom(fs.readFileSync(p, "utf8")); } catch (_) { continue; } let obj; try { obj = JSON.parse(raw); } catch (e) { w.push(label + ": invalid JSON (" + e.message + ")"); continue; } for (const m of validatePolicy(obj)) w.push(label + ": " + m); } return w; }
// Two-tier policy: an ORG floor at ~/.darknode/policy.json (set by an admin) that a
// local .nexus/policy.json can only make STRICTER, never weaken — protected paths and
// denied commands union, boolean guards ratchet on, and the file limit takes the min.
function loadPolicy(cwd) {
  const fs = require("fs"), path = require("path");
  const read = (p) => { try { return JSON.parse(stripBom(fs.readFileSync(p, "utf8"))) || {}; } catch (_) { return {}; } };
  const org = read(path.join(darknodeHome(), "policy.json"));
  const local = read(path.join(cwd, ".nexus", "policy.json"));
  const uniq = (a) => [...new Set(a.filter(Boolean))];
  const p = Object.assign({}, POLICY_DEFAULTS, local, org); // org wins on any scalar it sets
  p.protectedPaths = uniq([].concat(POLICY_DEFAULTS.protectedPaths, local.protectedPaths || [], org.protectedPaths || []));
  p.deniedCommands = uniq([].concat(local.deniedCommands || [], org.deniedCommands || []));
  p.requireApprovalPaths = uniq([].concat(local.requireApprovalPaths || [], org.requireApprovalPaths || []));
  const relax = isRepoTrusted(cwd); // an untrusted (cloned) repo's policy may tighten blockSecrets/audit, never switch them off
  if (!relax && (local.blockSecrets === false || local.audit === false)) _untrustedRepoConfig = true;
  const floorBool = (key) => org[key] === true ? true : (local[key] !== undefined && (relax || local[key] === true) ? local[key] : POLICY_DEFAULTS[key]);
  p.blockSecrets = floorBool("blockSecrets"); p.audit = floorBool("audit");
  p.allowNetwork = org.allowNetwork === false ? false : (local.allowNetwork !== undefined ? local.allowNetwork : POLICY_DEFAULTS.allowNetwork);
  const lm = local.maxFilesPerTurn || 0, om = org.maxFilesPerTurn || 0; p.maxFilesPerTurn = om > 0 ? (lm > 0 ? Math.min(om, lm) : om) : lm;
  p.org = Object.keys(org).length > 0; // org policy present → shown in /policy, can't be relaxed here
  return p;
}
function runHooks(hooks, event, env, cwd) {
  const list = (hooks && hooks[event]) || [];
  for (const h of list) {
    if (!h || !h.command) continue;
    try { if (h.matcher && env.TOOL_NAME && !(new RegExp(h.matcher).test(env.TOOL_NAME))) continue; } catch (_) { continue; } // bad matcher regex must not crash the turn
    // Linux refuses a single env var over 128 KB (E2BIG) and the hook would never start: cap each var,
    // hand the full event to the hook on stdin, and block when a hook cannot be started at all
    const capped = {}; for (const k of Object.keys(env)) { const v = String(env[k] == null ? "" : env[k]); capped[k] = v.length > 100000 ? v.slice(0, 100000) : v; }
    try { const r = _cp.spawnSync(h.command, { shell: true, cwd, env: Object.assign({}, process.env, capped), input: JSON.stringify(Object.assign({ hook_event_name: event }, env)), encoding: "utf8", maxBuffer: 1024 * 1024, timeout: (h.timeout || 15) * 1000 });
      if (r.error && r.error.code !== "ETIMEDOUT" && r.error.code !== "EPIPE") return { block: true, out: "hook could not run (" + (r.error.code || r.error.message) + "): " + h.command };
      if (r.status && r.status !== 0) return { block: true, out: ((r.stdout || "") + (r.stderr || "")).trim().slice(0, 400) }; } catch (_) {} }
  return { block: false };
}
// build an AbortSignal wired to a ctl's kill list (so ctrl+c aborts in-flight ollama requests)
function ctlSignal(ctl) { if (!ctl || !ctl.kids) return undefined; const ac = new AbortController(); ctl.kids.push(() => { try { ac.abort(); } catch (_) {} }); return ac.signal; }
// ---------- Parallel sub-agents: fan a list of independent tasks out across the current engine ----------
// A file from an agent's copy of the project. A link stays a link: what it points to was never the agent's to
// read, and a link that is already there is replaced, not followed out of the project.
function bringOver(src, dst, root) {
  const path = require("path"), fs = require("fs"), st = fs.lstatSync(src), top = fs.realpathSync(root); let up = path.dirname(dst); while (!fs.existsSync(up)) up = path.dirname(up);
  if (!(fs.realpathSync(up) + path.sep).startsWith(top + path.sep) || (!st.isFile() && !st.isSymbolicLink())) return;
  fs.mkdirSync(path.dirname(dst), { recursive: true }); let was = null; try { was = fs.lstatSync(dst); } catch (_) {} if (was && (was.isSymbolicLink() || st.isSymbolicLink())) fs.rmSync(dst, { force: true });
  if (st.isSymbolicLink()) fs.symlinkSync(fs.readlinkSync(src), dst); else fs.copyFileSync(src, dst);
}
async function runSubagents(engine, tasks, cwd, model, onProgress, ctl, pickModel, agentCtls) {
  const path = require("path"), fs = require("fs"), os = require("os");
  const results = new Array(tasks.length);
  // Isolate each concurrent agent in its own git worktree so parallel writers can't
  // corrupt each other; merge their changes back sequentially at the end.
  let baseCommit = null, isGit = false;
  try { Git.exec(["rev-parse", "--is-inside-work-tree"], { cwd, stdio: "ignore" }); isGit = true; } catch (_) {}
  if (isGit) { try { const tree = nexusCheckpoint(cwd); if (tree) baseCommit = Git.exec(["commit-tree", tree, "-m", "nexus-agents-base"], { cwd, encoding: "utf8", env: gitIdEnv(cwd), stdio: ["ignore", "pipe", "pipe"] }).trim(); } catch (_) {} }
  const useWt = !!(isGit && baseCommit);
  const worktrees = new Array(tasks.length).fill(null);
  const stamp = Date.now().toString(36);
  const removeWt = (wt) => { try { Git.exec(["worktree", "remove", "--force", wt], { cwd, stdio: "ignore" }); } catch (_) { try { fs.rmSync(wt, { recursive: true, force: true }); } catch (__) {} } };
  const runOne = async (i) => {
    // Each agent may carry its own controller so it can be stopped individually;
    // link it to the shared controller so a global interrupt still cascades.
    const actl = (agentCtls && agentCtls[i]) || ctl;
    if (actl && actl !== ctl && ctl && ctl.kids) ctl.kids.push(() => { try { actl.kill(); } catch (_) {} });
    if ((ctl && ctl.stopped) || (actl && actl.stopped)) { results[i] = "(interrupted)"; if (onProgress) onProgress(i, "done", results[i]); return; }
    if (onProgress) onProgress(i, "run");
    let dir = cwd;
    if (useWt) { const wt = path.join(os.tmpdir(), "nexus-agent-" + stamp + "-" + i); try { Git.exec(["worktree", "add", "--detach", wt, baseCommit], { cwd, stdio: "ignore" }); worktrees[i] = dir = wt; } catch (_) { dir = cwd; } }
    let out;
    try { if (engine === "ollama") { const r = await ollamaExec(model, tasks[i], "", dir, ctlSignal(actl)); out = (r.output || "").trim(); } else { const r = await runEngineTask(engine, tasks[i], dir, true, false, null, actl, pickModel ? pickModel(tasks[i]) : undefined, undefined, dir === cwd ? undefined : { sameAs: cwd }); out = (r.output || "").trim(); } }
    catch (e) { out = "error: " + e.message; }
    results[i] = out; if (onProgress) onProgress(i, "done", out);
  };
  // With isolation, agents run concurrently; without it (no git, or ollama), serialize to avoid corrupting the shared dir.
  const conc = useWt ? Math.max(1, Math.min(4, tasks.length)) : 1;
  let idx = 0; async function worker() { while (idx < tasks.length) { await runOne(idx++); } }
  try { await Promise.all(Array.from({ length: conc }, worker)); }
  finally {
    if (useWt) {
      const claimed = new Map(), conflicts = [];
      for (let i = 0; i < tasks.length; i++) { const wt = worktrees[i]; if (!wt) continue;
        try { const status = Git.exec(["-C", wt, "status", "--porcelain", "-uall"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
          for (const line of status.split("\n")) { if (!line.trim()) continue; const st = line.slice(0, 2); let p = line.slice(3); if (p.includes(" -> ")) { const old = p.split(" -> ")[0].replace(/^"|"$/g, ""); try { fs.rmSync(path.join(cwd, old), { force: true }); } catch (_) {} p = p.split(" -> ")[1]; } p = p.replace(/^"|"$/g, "");
            if (claimed.has(p)) { conflicts.push(p); continue; }
            claimed.set(p, i); const src = path.join(wt, p), dst = path.join(cwd, p);
            try { if (/D/.test(st) && !fs.existsSync(src)) fs.rmSync(dst, { force: true }); else bringOver(src, dst, cwd); } catch (_) {}
          }
        } catch (_) {}
      }
      for (const wt of worktrees) if (wt) removeWt(wt);
      if (conflicts.length) { const u = [...new Set(conflicts)]; const note = "\n\n[merge: " + u.length + " file(s) were edited by more than one agent — kept the first writer, skipped the rest: " + u.slice(0, 8).join(", ") + "]"; const last = results.length - 1; results[last] = (results[last] || "") + note; }
    }
  }
  return results;
}
// Secret scanner — flags common leaked credentials in text/files (Nexus is a security tool).
const { scanSecrets, maskSecrets, classifyDanger, compactOutput } = require("./lib/governance/security"); // security utils (lib/security.js)
// Capability gates for the dispatch loop: EVERY shell-running tool (not just
// run_command) must pass the danger guard, the policy and HARD_DENY, and plan
// mode must block everything mutating/executing/egressing — by membership.
const { isExecTool, isPlanBlocked, execCommand } = require("./lib/nexus/tool-gates");
// SSRF guard for http_fetch — reuse the default-posture local-target classifier.
const { isLocalTarget: _ssrfLocal } = require("./lib/governance/default-guard");
// scanners started from a shell (run_command and every exec tool, the ! escape) need proof of ownership
const ScanGuard = require("./lib/governance/shell-scan-guard");
// ---- permission rules (allow/deny) — a Claude-Code-style allowlist for the local agent ----
// A rule is "tool", "tool:glob" (glob on the command/path/url), or "Bash(glob)" (= run_command),
// plus "*" wildcard. deny wins over allow; an allow rule auto-approves & bypasses the Darknode guard.
// synonym → canonical tool name, so a rule written for any alias matches the tool
// the agent actually invokes (e.g. rule "web_fetch" matches the invoked "http_fetch").
const PERM_CANON = { run_command: "run_command", run_background: "run_command", bash: "run_command", shell: "run_command", cmd: "run_command", write_file: "write_file", write: "write_file", edit_file: "edit_file", edit: "edit_file", read_file: "read_file", read: "read_file", delete: "delete", delete_file: "delete", rm: "delete", http_fetch: "web_fetch", web_fetch: "web_fetch", fetch_url: "web_fetch", http: "web_fetch", web_search: "web_search", search_web: "web_search", google: "web_search" };
const permCanon = (t) => PERM_CANON[String(t || "").toLowerCase()] || String(t || "").toLowerCase();
// Split a shell command into the simple commands it actually runs, so a rule is
// tested against each one: `cd . && git push` must hit a `git push*` deny, and an
// allow for `echo hi` must not also wave through `echo hi; git reset --hard`.
// Leading VAR=value assignments are dropped. `hidden` flags command/process
// substitution, which can run anything and so is never auto-allowed.
function cmdSegments(cmd) {
  const c = String(cmd || "");
  const hidden = /\$\(|`|<\(|>\(/.test(c);
  const segs = c.split(/\r?\n|;|&&|\|\||\||&/).map((x) => x.trim().replace(/^(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+)+/, "").trim()).filter(Boolean);
  return { segs, hidden };
}
function permMatch(rule, name, a, kind) {
  let r = String(rule || "").trim(); if (!r) return false;
  const bm = /^Bash\((.*)\)$/i.exec(r); if (bm) r = "run_command:" + bm[1];
  const ix = r.indexOf(":"); const rtool = ix < 0 ? r : r.slice(0, ix); const rpat = ix < 0 ? "" : r.slice(ix + 1);
  let tool = name;
  // a run_command deny also covers every other tool that reaches a shell (verify, bisect, sessions...),
  // judged on the command it will actually run - else a denied `git push` slips through as verify {command}
  if (kind === "deny" && permCanon(rtool) === "run_command" && permCanon(name) !== "run_command" && isExecTool(name)) { const c = execCommand(name, a); if (c == null) return !rpat || rpat === "*"; tool = "run_command"; a = { command: c }; }
  if (rtool.trim() !== "*" && permCanon(rtool) !== permCanon(tool)) return false;
  if (!rpat || rpat === "*") return true;
  const target = String(a.command || a.path || a.file || a.to || a.dest || a.destination || a.from || a.src || a.source || a.url || a.query || "");
  if (a.command && permCanon(tool) === "run_command") {
    const { segs, hidden } = cmdSegments(a.command);
    const glob = rpat.includes("*") ? (() => { try { return new RegExp("^" + rpat.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$"); } catch (_) { return null; } })() : null;
    const lp = rpat.toLowerCase();
    if (kind === "allow") { // EVERY simple command must be one the rule allows (exact, or the rule plus arguments)
      if (hidden || !segs.length) return false;
      return segs.every((g) => glob ? glob.test(g) : (g.toLowerCase() === lp || g.toLowerCase().startsWith(lp + " ")));
    }
    // deny: ANY simple command (or the whole line) hitting the rule denies it
    return segs.concat([target]).some((g) => glob ? glob.test(g) : g.toLowerCase().includes(lp));
  }
  if (rpat.includes("*")) { try { return new RegExp("^" + rpat.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")).test(target); } catch (_) { return false; } }
  return target.toLowerCase().includes(rpat.toLowerCase());
}
function permDecision(perms, name, a) {
  if (!perms) return null;
  for (const r of (perms.deny || [])) if (permMatch(r, name, a, "deny")) return "deny";
  for (const r of (perms.allow || [])) if (permMatch(r, name, a, "allow")) return "allow";
  return null;
}
const { allStyles } = require("./lib/cli/styles"); // output styles, built-in + .nexus/styles/*.md (lib/styles.js)
const { mergeMemory } = require("./lib/nexus/memory"); // agent `remember` dedup (lib/memory.js)
const { TOOL_CATALOG, discoverTools } = require("./lib/nexus/tools"); // agent tool catalog + discover (lib/tools.js)
const { buildRepoMap, renderRepoMap, findSymbol, rankRepoMap, renderRanked } = require("./lib/nexus/repo-map");
const bm25 = require("./lib/nexus/bm25"); // chunk-level BM25 code search behind /index (lib/nexus/bm25.js) // ranked file tree + symbol outline (lib/repo-map.js)
const { applyEditsFlexible, parsePatch, applyHunks, changedRegion, readEditable } = require("./lib/nexus/edit"); // atomic multi-edit + flexible match + patch (lib/edit.js)
const { detectProjectCommands, pickVerify } = require("./lib/nexus/verify"); // detect test/build/lint commands (lib/verify.js)
const { persistCheckpoint: bisectPersist } = require("./lib/nexus/bisect"); // persist the per-turn checkpoint timeline for `bisect` (lib/nexus/bisect.js)
const { scanProject: radarScan } = require("./lib/nexus/code-radar"); // codebase complexity/hotspot radar
const { autoReview } = require("./lib/nexus/code-review-auto"); // fast rule-based reviewer (no LLM)
const CR = require("./lib/nexus/code-review"); // /codereview multi-agent pipeline (pure parts)
const { explainDiff } = require("./lib/nexus/code-diff-explain"); // semantic diff explainer
const { generateTests } = require("./lib/nexus/smart-test"); // structure-aware test scaffolder
const { MCP_CATALOG, catalogGet, isBundled, bundledSpecs, addServerToConfig, removeServerFromConfig } = require("./lib/nexus/mcp-catalog"); // one-command + bundled MCP servers (lib/mcp-catalog.js)
const { fitWindow, squeezeContext, cacheKey, cacheGet, cachePut, cacheClear, cacheStats, supersedeReread, collapseToolOutput, createToolMemo, collapseRepeats } = require("./lib/nexus/costsave"); // extra cost savers (lib/costsave.js)
const LocalLoop = require("./lib/nexus/local-loop"); // observation cap + /compact keep-tail for the local loop
const CACHE_TTL = 24 * 3600 * 1000; // response-cache entries expire after 24h
const { TAGS: TODO_TAGS, scanTree: scanTodos, summarizeTodos, rankTodos } = require("./lib/nexus/todos"); // tech-debt marker scanner (lib/nexus/todos.js)
const { summarizeStats, rankedLangs, scanStats } = require("./lib/nexus/codestats"); // codebase overview (lib/nexus/codestats.js)
const { indexFiles: capIndexFiles, renderIndex: capRenderIndex } = require("./lib/nexus/capindex"); // capability/requirements index (lib/nexus/capindex.js)
const { evaluateAction: guardAction } = require("./lib/nexus/guardrails"); // unified action gate: policy+danger+secrets (lib/nexus/guardrails.js)
const { auditDeps, scanImports } = require("./lib/nexus/deps"); // dependency hygiene audit (lib/nexus/deps.js)
const { auditEnv, readEnvFiles, scanEnvTree } = require("./lib/nexus/envaudit"); // env-var hygiene audit (lib/nexus/envaudit.js)
const { buildReviewPrompt, countBySeverity, SEVERITY } = require("./lib/nexus/review"); // multi-lens /ultrareview (lib/nexus/review.js)
const { parseCommits, renderChangelog } = require("./lib/nexus/changelog"); // release-notes generator (lib/nexus/changelog.js)
const { createBgJobs } = require("./lib/nexus/bgjobs"); // background command jobs (lib/bgjobs.js)
const { makeEditRetry } = require("./lib/nexus/edit-retry"); // a failed edit is kept: the model resends only the wrong part
const { makeLoopGuard } = require("./lib/nexus/loopguard"); // detect & break stuck repeat/oscillation loops (lib/nexus/loopguard.js)
const { makeFileState, unreadEditError } = require("./lib/nexus/filestate"); // stale-write guard: don't clobber on-disk changes (lib/nexus/filestate.js)
const { diagnose, annotate: diagAnnotate } = require("./lib/nexus/diagnose"); // classify command/test failures into an actionable hint (lib/nexus/diagnose.js)
const { describe: describeSettings } = require("./lib/cli/settings"); // /settings panel schema (lib/settings.js)
// Extended device tools for the local agent: content search, file find, HTTP fetch,
// system info, process list, and filesystem management. Returns a result object,
// or null if `name` isn't a device tool (so the caller can fall through).
const BROWSER_OFF = "The browser runs outside the sandbox, so it is off while the sandbox is on. Don't retry; tell the user.";
const AGENT_TODOS = []; // the agent's live task checklist (todo_write), like Claude Code's TodoWrite
async function deviceTool(name, a, cwd, sh) { // sh: coderShell options for the commands a tool runs
  const fs = require("fs"), path = require("path"), os = require("os");
  const rp = (p) => Jail.assertInJail(p == null ? "." : p, cwd); // sandbox all device-tool file ops to cwd (symlink/dot-dot safe)
  const SKIP = /(^|\/)(\.git|node_modules|dist|build|\.nexus|\.cache)(\/|$)/;
  if (name === "search" || name === "grep") return require("./lib/nexus/search").searchTool(a, cwd, rp);
  if (name === "find" || name === "find_files" || name === "glob") return require("./lib/nexus/search").findTool(a, cwd, rp);
  if (name === "http_fetch" || name === "web_fetch" || name === "fetch_url" || name === "http") return await require("./lib/nexus/http-fetch").httpFetchTool(a, { isLocal: _ssrfLocal }); // redirects re-checked by the SSRF guard on every hop
  if (name === "sysinfo" || name === "system_info") {
    let disk = ""; try { disk = _cp.execFileSync("df", ["-h", cwd], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim().split("\n").slice(-1)[0]; } catch (_) {}
    const c = os.cpus()[0] || {};
    return { platform: os.platform(), arch: os.arch(), release: os.release(), hostname: os.hostname(), cpus: os.cpus().length + " x " + (c.model || "?"), memory: (os.totalmem() / 1e9).toFixed(1) + "GB total, " + (os.freemem() / 1e9).toFixed(1) + "GB free", loadavg: os.loadavg().map((n) => n.toFixed(2)).join(" "), uptime: (os.uptime() / 3600).toFixed(1) + "h", cwd, node: process.version, disk };
  }
  if (name === "list_processes" || name === "ps") return require("./lib/nexus/procs").listProcessesTool(a);
  if (name === "make_dir" || name === "mkdir") { try { const fp = rp(a.path); const had = fs.existsSync(fp); fs.mkdirSync(fp, { recursive: true }); return had ? { ok: true, note: "already existed" } : { ok: true }; } catch (e) { return { error: e.message }; } }
  if (name === "move" || name === "rename" || name === "move_file") return require("./lib/nexus/fs-tools").moveTool(a, cwd, rp);
  if (name === "copy" || name === "copy_file") return require("./lib/nexus/fs-tools").copyTool(a, cwd, rp);
  if (name === "delete" || name === "delete_file" || name === "rm") return require("./lib/nexus/fs-tools").deleteTool(a, cwd, rp);
  if (name === "web_search" || name === "search_web" || name === "google") return await require("./lib/nexus/web-search").webSearchTool(a);
  if (name === "todo_write" || name === "todos" || name === "todo_list" || name === "write_todos") {
    const items = Array.isArray(a.todos) ? a.todos : Array.isArray(a.items) ? a.items : Array.isArray(a.tasks) ? a.tasks : [];
    AGENT_TODOS.length = 0;
    for (const t of items) {
      const content = typeof t === "string" ? t : (t.content || t.task || t.title || t.text || "");
      const st = typeof t === "object" ? String(t.status || t.state || "pending") : "pending";
      if (content) AGENT_TODOS.push({ content: String(content).slice(0, 200), status: /\b(?:done|complete|completed|finish|finished)\b/i.test(st) ? "done" : /prog|doing|active|current/i.test(st) ? "in_progress" : "pending" });
    }
    try { ensureNexusDir(rp(".")); fs.writeFileSync(rp(".nexus/todos.json"), JSON.stringify(AGENT_TODOS)); } catch (_) {}
    const rendered = AGENT_TODOS.map((t) => (t.status === "done" ? "[x] " : t.status === "in_progress" ? "[~] " : "[ ] ") + t.content).join("\n");
    return { ok: true, count: AGENT_TODOS.length, done: AGENT_TODOS.filter((t) => t.status === "done").length, todos: AGENT_TODOS, rendered };
  }
  if (name === "todo_read" || name === "read_todos" || name === "get_todos") return { todos: AGENT_TODOS, count: AGENT_TODOS.length };
  if (name === "read_file" || name === "read") { // line range first, then a cap at a line boundary that SAYS so (a silent cut invites a rewrite from a partial read)
    try {
      const _txt = fs.readFileSync(rp(a.path || a.file), "utf8");
      if (_txt.slice(0, 8000).indexOf("\u0000") >= 0) return { error: (a.path || a.file) + " is a binary file - not read as text (an image: view_image; otherwise run_command file / xxd | head)" };
      const ls = _txt.split("\n"); if (ls.length > 1 && ls[ls.length - 1] === "") ls.pop(); const _rg = lineRange(a), off = _rg.off;
      const last = Math.min(ls.length, _rg.lim ? off - 1 + _rg.lim : ls.length);
      let body = ls.slice(off - 1, last).join("\n"), shownTo = last, note;
      if (body.length > 16000) { const cut = body.slice(0, 16000), nl = cut.lastIndexOf("\n"); body = nl > 0 ? cut.slice(0, nl) : cut; shownTo = off - 1 + body.split("\n").length; }
      if (shownTo < last) note = "showing lines " + off + "-" + shownTo + " of " + ls.length + " — read again with offset " + (shownTo + 1) + " for the rest; do NOT rewrite this file from a partial read";
      else if (off > 1 || last < ls.length) note = "lines " + off + "-" + last + " of " + ls.length;
      return Object.assign({ content: body, from: off }, note ? { note } : {});
    } catch (e) { return { error: e.message }; }
  }
  if (name === "list_dir" || name === "list" || name === "ls") return require("./lib/nexus/fs-tools").listDirTool(a, cwd, rp);
  // batch: run several READ-ONLY lookups (read_file/search/find/list_dir) in ONE call, routed
  // through this same dispatcher, so the agent investigates in one round-trip instead of many
  // (lib/nexus/batch.js). Read-only by construction — writes/exec cannot slip through a batch.
  if (name === "batch" || name === "batch_read") return await require("./lib/nexus/batch").batchTool(a, cwd, (n, args) => deviceTool(n, args, cwd, sh));
  // invariants: lint the agent's OWN pending diff (working tree vs HEAD + untracked) against the
  // repo's declared deterministic rules in .nexus/invariants.json — stray debug lines, new TODOs,
  // new deps, forbidden-path edits, test-ratchet. A self-review finish gate (lib/nexus/invariants.js).
  if (name === "invariants" || name === "check_invariants" || name === "difflint") return require("./lib/nexus/invariants").invariantsTool(a, cwd);
  // attest: from the hash-chained audit log, emit a capability manifest (what paths/commands/
  // network/tools this run touched) + verify declared claims a reviewer can trust, e.g. "zero
  // network calls", "only wrote src/**", "never deleted" (lib/nexus/attest.js).
  if (name === "attest" || name === "attestation" || name === "capability_attest") return require("./lib/nexus/attest").attestTool(a, cwd);
  // bisect: binary-search the agent's OWN per-turn checkpoint timeline, restoring and testing each
  // probed snapshot, to pinpoint the exact turn that broke the test — git bisect below the commit
  // level, over the agent's actions (lib/nexus/bisect.js).
  if (name === "bisect" || name === "regression_bisect") {
    return await require("./lib/nexus/bisect").bisectTool(a, cwd, {
      restore: (tree, paths) => nexusRestore(cwd, tree, paths),
      snapshot: () => nexusCheckpoint(cwd),
      runTest: async (cmd) => { const r = await coderShell(cmd, cwd, sh); return { code: r.code, output: r.output }; },
      detectTest: () => { let entries = []; try { entries = fs.readdirSync(cwd); } catch (_) {} const files = {}; for (const n of ["package.json", "Makefile", "makefile", "GNUmakefile"]) if (entries.includes(n)) { try { files[n] = fs.readFileSync(path.join(cwd, n), "utf8"); } catch (_) {} } const picked = pickVerify(detectProjectCommands(entries, files)); return picked ? picked.cmd : null; },
    });
  }
  // explain-break: instant, no-execution "git blame for the agent's turns" — correlate a failing
  // test to the turn whose changes most likely caused it, from the checkpoint timeline. Pairs with
  // bisect (which proves it by re-running the test) (lib/nexus/explainbreak.js).
  if (name === "explain_break" || name === "explainbreak" || name === "blame_turn") {
    return await require("./lib/nexus/explainbreak").explainBreakTool(a, cwd, {
      runTest: async (cmd) => { const r = await coderShell(cmd, cwd, sh); return { code: r.code, output: r.output }; },
      detectTest: () => { let entries = []; try { entries = fs.readdirSync(cwd); } catch (_) {} const files = {}; for (const n of ["package.json", "Makefile", "makefile", "GNUmakefile"]) if (entries.includes(n)) { try { files[n] = fs.readFileSync(path.join(cwd, n), "utf8"); } catch (_) {} } const picked = pickVerify(detectProjectCommands(entries, files)); return picked ? picked.cmd : null; },
    });
  }
  // shrink: delta-debug (ddmin) the agent's OWN edits down to the minimal subset of changed files
  // that still reproduces the break — restoring each candidate version-mix from the checkpoint
  // timeline and testing it, then restoring the working tree (lib/nexus/shrink.js).
  if (name === "shrink" || name === "minimize_change" || name === "ddmin") {
    return await require("./lib/nexus/shrink").shrinkTool(a, cwd, {
      restore: (tree, paths) => nexusRestore(cwd, tree, paths),
      snapshot: () => nexusCheckpoint(cwd),
      runTest: async (cmd) => { const r = await coderShell(cmd, cwd, sh); return { code: r.code, output: r.output }; },
      detectTest: () => { let entries = []; try { entries = fs.readdirSync(cwd); } catch (_) {} const files = {}; for (const n of ["package.json", "Makefile", "makefile", "GNUmakefile"]) if (entries.includes(n)) { try { files[n] = fs.readFileSync(path.join(cwd, n), "utf8"); } catch (_) {} } const picked = pickVerify(detectProjectCommands(entries, files)); return picked ? picked.cmd : null; },
    });
  }
  // Agentic browser: attach to the user's already-open (debuggable) browser and see/act on their
  // real tabs, instead of launching a fresh one. Talks CDP over a zero-dep WebSocket (lib/nexus/browser.js).
  if (name === "browser_screenshot" || name === "browser_shot") { try { for (const k of ["path", "file"]) if (a[k] != null && a[k] !== "") a[k] = rp(a[k]); } catch (e) { return { error: e.message }; } } // the PNG is written to this path
  if (/^browser_(?!status$)/.test(name) && Sandbox.on()) { Sandbox.screen().blocked("the AI's browser"); return { error: BROWSER_OFF }; }
  if (/^browser_(?!status$)/.test(name) && Web.host().mode !== "visible" && !(await Web.host().consent("tabs"))) return { error: "The user did not agree to the AI using their own browser. Don't try again; ask them if you need a page they have open." };
  if (String(name).startsWith("browser_")) { const r = await require("./lib/nexus/browser").browserTool(name, a, cwd); if (r !== null) return r; }
  // view_image: base64-encode a local image into a provider vision block so a multimodal model
  // can SEE it (screenshots/diagrams/mockups). rp() is handed in as the path-escape guard — the
  // agent loop lifts result.__vision out to forward the image, then drops it (lib/nexus/view-image.js).
  if (name === "view_image" || name === "view_img" || name === "show_image") return require("./lib/nexus/view-image").viewImageTool(a, cwd, rp);
  // git_tool: READ-ONLY structured git (status/log/diff/show/blame/branch). coderShell is injected
  // as the shell runner (already scoped to cwd); mutating verbs are refused inside the module
  // (lib/nexus/git-tool.js).
  if (name === "git_tool" || name === "git") return await require("./lib/nexus/git-tool").gitTool(a, cwd, { run: (cmd) => coderShell(cmd, cwd, sh) });
  // lint_format: auto-detect the project formatter/linter and FIX in place (complements `verify`,
  // which only reports). A formatter that isn't installed is skipped gracefully (lib/nexus/lint-format.js).
  if (name === "lint_format" || name === "lint" || name === "format" || name === "fmt") return await require("./lib/nexus/lint-format").lintFormatTool(a, cwd, { run: (cmd) => coderShell(cmd, cwd, sh) });
  // notebook_edit: read/edit/insert/delete Jupyter .ipynb cells structurally. rp() is handed in as
  // the path-escape guard, exactly like view_image (lib/nexus/notebook-edit.js).
  if (name === "notebook_edit" || name === "notebook" || name === "ipynb") return require("./lib/nexus/notebook-edit").notebookEditTool(a, cwd, rp);
  // find_references: the reverse of find_symbol — every USAGE/caller of a symbol across the repo,
  // grouped by file with line numbers and a def/import/usage classification. A mini language-server
  // "find all references" any model gets for free, for impact analysis before changing a symbol.
  // Pure logic lives in lib/nexus/code-intel.js; this walks the tree and hands it file contents.
  if (name === "find_references" || name === "references" || name === "find_refs" || name === "usages" || name === "callers") {
    const ci = require("./lib/nexus/code-intel");
    const sym = a.name || a.symbol || a.query || a.q || "";
    const CODE = /\.(js|jsx|ts|tsx|mjs|cjs|py|rb|go|rs|java|kt|kts|c|h|cpp|cc|hpp|hh|cs|php|swift|scala|lua|sh|bash|zsh|vue|svelte|dart|ex|exs|r|pl|pm|m)$/i;
    const files = []; let total = 0;
    const walk = (d) => { if (files.length >= 6000) return; let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; } for (const e of ents) { const fp = path.join(d, e.name); if (SKIP.test(e.name)) continue; if (e.isDirectory()) walk(fp); else if (CODE.test(e.name)) { let st; try { st = fs.statSync(fp); } catch (_) { continue; } if (st.size > 600000) continue; if (total > 48 * 1024 * 1024) return; try { const txt = fs.readFileSync(fp, "utf8"); total += txt.length; files.push({ path: path.relative(cwd, fp), content: txt }); } catch (_) {} } if (files.length >= 6000) return; } };
    walk(rp(a.path || "."));
    return ci.findReferences(files, sym, { context: Number(a.context) || 0 });
  }
  // module_graph: the import/dependency graph — what imports a file and what it imports (whole-file
  // impact analysis, the level above find_references). With a path: that file's imports + importers;
  // without one: a project summary (most-imported files + likely entry points). Read-only, best-effort
  // (JS/TS relative specifiers resolved precisely; pure logic in lib/nexus/code-intel.js).
  if (name === "module_graph" || name === "import_graph" || name === "deps_graph" || name === "dependents" || name === "importers") {
    const ci = require("./lib/nexus/code-intel");
    const CODE = /\.(js|jsx|ts|tsx|mjs|cjs|py|go|vue|svelte)$/i; // languages whose imports we parse
    const files = []; let total = 0;
    const walk = (d) => { if (files.length >= 8000) return; let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; } for (const e of ents) { const fp = path.join(d, e.name); if (SKIP.test(e.name)) continue; if (e.isDirectory()) walk(fp); else if (CODE.test(e.name)) { let st; try { st = fs.statSync(fp); } catch (_) { continue; } if (st.size > 600000) continue; if (total > 48 * 1024 * 1024) return; try { const txt = fs.readFileSync(fp, "utf8"); total += txt.length; files.push({ path: path.relative(cwd, fp), content: txt }); } catch (_) {} } if (files.length >= 8000) return; } };
    walk(cwd);
    const tgt = a.path || a.file || a.target || "";
    return ci.moduleGraph(files, tgt ? path.relative(cwd, path.resolve(cwd, tgt)) : "", { top: Number(a.top) || 15 });
  }
  // outline: the structural symbol outline of ONE file (functions/classes/types in source order with
  // line numbers) — jump around a big unfamiliar file fast. Reuses the repo-map symbol extractor.
  if (name === "read_symbol" || name === "read_function" || name === "show_symbol") return require("./lib/nexus/read-symbol").readSymbolTool(a, cwd, rp);
  if (name === "code_search" || name === "semantic_search" || name === "search_code") return require("./lib/nexus/code-search").codeSearchTool(a, cwd);
  if (name === "json_query" || name === "jq" || name === "read_json") return require("./lib/nexus/json-query").jsonQueryTool(a, cwd, rp);
  if (name === "outline" || name === "file_outline" || name === "symbols") {
    if (!(a.path || a.file)) return { error: "outline needs path (one file) — for the whole project use repo_map" };
    const fp = rp(a.path || a.file); let txt;
    try { if (fs.statSync(fp).isDirectory()) return { error: a.path + " is a folder — outline takes one file (use repo_map or list_dir for folders)" }; txt = fs.readFileSync(fp, "utf8"); } catch (e) { return { error: e.message }; }
    const syms = require("./lib/nexus/repo-map").extractSymbols(path.basename(fp), txt, { max: 400, all: true });
    const res = { file: path.relative(cwd, fp), count: syms.length, lines: txt.split("\n").length, symbols: syms.map((s) => ({ kind: s.kind, name: s.name, line: s.line })) };
    if (syms.length >= 400) res.note = "first 400 symbols only (up to line " + syms[399].line + ") — use search or read_symbol for the rest";
    if (!syms.length) res.note = /\.jsonc?$/i.test(fp) ? "JSON has no symbols — use json_query {path, query, keys_only:true} to see its structure" : "no functions/classes recognized in this file type — use read_file or search";
    return res;
  }
  if (name === "sessions" && Sandbox.on()) return { error: "background sessions run outside the sandbox, so they are off while it is on" };
  if (name === "sessions") return require("./lib/nexus/hub/tool").sessionsTool(a, cwd); // background agent sessions (lib/nexus/hub)
  return null;
}
// Render one of the agentic self-check tools' result objects (invariants/attest/bisect/
// whatbroke/shrink) into plain ASCII lines, shared by the TUI slash commands and the
// headless `nexus <verb>` dispatch so both present identical output. Pure: no I/O, no color.
function formatToolLines(name, res) {
  const lines = [];
  if (!res) { lines.push(name + ": no result"); return lines; }
  if (res.error) { lines.push(res.error); return lines; }
  if (res.summary) lines.push(res.summary);
  if (name === "invariants") {
    if (Array.isArray(res.violations) && res.violations.length) {
      for (const v of res.violations.slice(0, 40)) lines.push("  " + v.rule + (v.path ? "  " + v.path + (v.line ? ":" + v.line : "") : "") + "  " + v.message);
      if (res.violations.length > 40) lines.push("  ... +" + (res.violations.length - 40) + " more");
    }
  } else if (name === "attest") {
    const m = res.manifest;
    if (m) {
      if (Array.isArray(m.writes) && m.writes.length) lines.push("  wrote: " + m.writes.slice(0, 12).join(", ") + (m.writes.length > 12 ? " +" + (m.writes.length - 12) + " more" : ""));
      if (Array.isArray(m.deletes) && m.deletes.length) lines.push("  deleted: " + m.deletes.join(", "));
      if (Array.isArray(m.commands) && m.commands.length) lines.push("  commands: " + m.commands.slice(0, 8).map((c) => c.cmd).join(" ; ") + (m.commands.length > 8 ? " ..." : ""));
    }
    if (res.claims && Array.isArray(res.claims.claims)) for (const c of res.claims.claims) lines.push("  [" + (c.pass ? "PASS" : "FAIL") + "] " + c.claim + (c.detail ? " - " + c.detail : ""));
  } else if (name === "whatbroke") {
    if (Array.isArray(res.suspects) && res.suspects.length) for (const s of res.suspects.slice(0, 3)) lines.push("  " + s.turn + "  (score " + s.score + ")" + (s.reasons && s.reasons[0] ? " - " + s.reasons[0] : ""));
  } else if (name === "shrink") {
    if (Array.isArray(res.minimal) && res.minimal.length) lines.push("  minimal breaking set: " + res.minimal.join(", "));
    if (Array.isArray(res.innocent) && res.innocent.length) lines.push("  not needed to reproduce: " + res.innocent.join(", "));
  }
  if (!lines.length) lines.push(name + ": done");
  return lines;
}
// Compact large tool output (keep head+tail, drop the middle) to save context tokens.
// ---------- cost-aware model tiering for /cowork ----------
// Rough Claude price table ($ per 1M tokens: input, output). Used only to ESTIMATE
// whether delegating a task to a cheaper model saves more than the delegation overhead.
const { priceOf, costOf, usageBuckets, pricingTable, PRICING_SOURCE, PRICING_CHECKED, isMechanical, shouldDelegate } = require("./lib/nexus/pricing"); // cost model (lib/pricing.js)
// Darknode preflight — classify a shell command's destructive intent (inspired by common
// Darknode guard: names the matched rule, covers pipe-to-shell + fork bombs, 3 levels).
const { oneline, extractJson, completePath, parseUsd, isIsoSince } = require("./lib/cli/text"); // pure text helpers (lib/text.js)
async function planGoal(engine, model, goal, memory) {
  const prompt = "Break the GOAL into 5-15 concrete verifiable tasks. Return ONLY a JSON array of short task strings.\n\nGOAL: " + goal + (memory ? "\nCONTEXT:\n" + memory : "");
  let text;
  if (engine === "ollama") text = await ollamaChat(model, [{ role: "user", content: prompt }], { type: "array", items: { type: "string" } });
  else text = (await runEngineTask(engine, prompt, process.cwd(), false)).output;
  let tasks = extractJson(text, null);
  if (!Array.isArray(tasks) || !tasks.length) tasks = [goal];
  return tasks.slice(0, 40).map((t, i) => ({ id: i + 1, title: String(t).slice(0, 300), done: false, failed: false, tries: 0 }));
}
async function verifyTask(engine, model, goal, task, res) {
  if (engine !== "ollama") { const refused = /\b(could ?n['’]?t|could not|unable to|failed to complete|can['’]?t complete|cannot complete|was not able to|were unable to|i (?:can['’]?t|cannot))\b/i.test((res.output || "").slice(-1200)); return { done: res.ok && !refused, reason: !res.ok ? "agent exited non-zero" : (refused ? "agent reported it could not complete the task" : "completed") }; }
  const prompt = "Given the GOAL, a TASK, and the AGENT OUTPUT, decide if the task is genuinely complete. Return ONLY JSON {\"done\":true|false,\"reason\":\"...\"}.\nGOAL: " + goal + "\nTASK: " + task + "\nOUTPUT (truncated):\n" + String(res.output || "").slice(-2500);
  const v = extractJson(await ollamaChat(model, [{ role: "user", content: prompt }], { type: "object", properties: { done: { type: "boolean" }, reason: { type: "string" } }, required: ["done"] }), null);
  return (v && typeof v.done === "boolean") ? { done: v.done, reason: v.reason || "" } : { done: true, reason: "unverifiable" };
}
// Compact single-task tool loop for the local Ollama engine.
async function ollamaExec(model, task, ctx, cwd, signal) {
  const fs = require("fs"), path = require("path");
  const policy = loadPolicy(cwd); // enterprise guardrails (.nexus/policy.json) — enforced here too, not just the in-process loop
  const messages = [{ role: "system", content: "Nexus sub-agent. Complete ONLY the TASK using tools, one action/step, then final. Tools: read_file{path,offset?,limit?} search{pattern,path?} write_file{path,content} edit_file{path,find,replace} list_dir{path?} run_command{command,timeout_s?}. JSON: {\"thought\",\"action\":\"tool\",\"tool\",\"args\"} or {\"thought\",\"action\":\"final\",\"final\"}. Minimize calls; chain commands.\n" + ctx }, { role: "user", content: "TASK: " + task }];
  let didTool = false, log = ""; const protoSt = { bad: 0 };
  const seenFiles = new Set(); // files this sub-agent has read or written: edits need one of these
  const loopGuard = makeLoopGuard(), editRetry = makeEditRetry();
  for (let step = 1; step <= 15; step++) {
    if (signal && signal.aborted) return { ok: false, output: log + "\n(interrupted)" };
    let raw; try { raw = await ollamaChat(model, messages, CODER_SCHEMA, signal); } catch (e) { return { ok: signal && signal.aborted ? false : false, output: (signal && signal.aborted) ? log + "\n(interrupted)" : "model error: " + e.message }; }
    let o; try { o = JSON.parse(raw); } catch (_) { o = extractJson(raw, null); }  // recover fenced/prose-wrapped JSON from lenient providers
    if (!o || typeof o !== "object") { const br = PR.badProtoReply(raw, messages, protoSt); if (br.stop) return br.answer ? { ok: true, output: log + "\n" + br.answer } : { ok: false, output: log + "\n" + PR.GAVE_UP }; continue; }
    protoSt.bad = 0;
    const compact = { action: o.action }; if (o.tool) compact.tool = o.tool; if (o.args) compact.args = o.args; if (o.final) compact.final = o.final;
    messages.push({ role: "assistant", content: JSON.stringify(compact) });
    if (o.thought) console.log("    " + gray("think: " + (o.thought || "").slice(0, 120)));
    if (o.action === "final") { if (!didTool && LocalLoop.wantsToolWork(task) && step < 2) { messages.push({ role: "tool", content: LocalLoop.NUDGE }); continue; } return { ok: true, output: log + "\n" + (o.final || "") }; }
    const { name, a } = editRetry.fill(normalizeToolCall(o), cwd); let result;
    // enterprise policy guardrails (.nexus/policy.json) — the same gate the in-process loop applies, so a
    // sub-agent / local engine can't write a protected path, plant a secret, run a denied command or fetch off-net.
    const _pa = isExecTool(name) ? { type: "run", command: execCommand(name, a) }
      : ["http_fetch", "web_fetch", "fetch_url", "http"].includes(name) ? { type: "fetch" }
      : name === "write_file" ? { type: "write", path: a && a.path }
      : ["browser_screenshot", "browser_shot"].includes(name) ? { type: "write", path: a && (a.path || a.file) }
      : name === "edit_file" ? { type: "edit", path: a && a.path }
      : ["delete", "delete_file", "rm"].includes(name) ? { type: "delete", path: a && (a.path || a.file), cwd }
      : ["move", "move_file", "rename", "copy", "copy_file"].includes(name) ? { type: "move", path: a && (a.to || a.dest || a.destination || a.path), from: a && (a.from || a.src || a.source) }
      : ["notebook_edit", "notebook", "ipynb"].includes(name) && a && !/^(read|view|show)$/i.test(String(a.op || a.action || "read")) ? { type: "edit", path: a.path || a.file || a.notebook }
      : null;
    let _pblk = null;
    if (_pa) { let pc = policyCheck(policy, _pa); if (pc.allow && _pa.from) pc = policyCheck(policy, { type: "move", path: _pa.from, cwd }); if (!pc.allow) _pblk = pc.reason; }
    if (!_pblk && isExecTool(name) && name !== "run_command") { const dg = classifyDanger(execCommand(name, a) || ""); if (dg.level === "block") _pblk = dg.why; }
    if (!_pblk && isExecTool(name)) { const _sg = await ScanGuard.checkCommand(execCommand(name, a) || "", { entry: name === "run_command" ? "run_command" : "agent:" + name }); if (!_sg.allow) _pblk = ScanGuard.describe(_sg); } // scanners need proof of ownership // run_command is checked in its branch below; bisect/shrink/verify run a command too
    if (!_pblk && name === "write_file" && policy.blockSecrets) { const _sec = scanSecrets(a && a.content == null ? "" : a.content); if (_sec.length) _pblk = "file contains " + _sec.join(", ") + " (policy.blockSecrets)"; }
    if (_pblk) { result = "blocked: policy — " + _pblk; console.log("    " + red("blocked: ") + _pblk); if (policy.audit) try { auditLog(cwd, { engine: "ollama", tool: name, path: _pa.path, cmd: _pa.command, status: "blocked", reason: _pblk }); } catch (_) {} }
    else try {
      if (a.__retryErr) throw new Error(a.__retryErr);
      // sandbox file tools to cwd (same invariant deviceTool/apply_patch enforce)
      if (/^(read_file|list_dir|write_file|edit_file)$/.test(name) && a && a.path != null) Jail.assertInJail(a.path, cwd);
      if (name === "read_file" || name === "list_dir") { const dr = await deviceTool(name, a, cwd); if (name === "read_file" && !(dr && dr.error)) seenFiles.add(path.resolve(cwd, a.path)); result = dr && typeof dr === "object" ? (dr.error ? "error: " + dr.error : JSON.stringify(dr)) : String(dr); } // shared impl: line ranges, line-boundary cap with a note, folder sizes
      else if (name === "write_file") { const fp = path.resolve(cwd, a.path); let _was = null; try { _was = fs.readFileSync(fp, "utf8"); } catch (_) {} seenFiles.add(fp); fs.mkdirSync(path.dirname(fp), { recursive: true }); fs.writeFileSync(fp, a.content == null ? "" : a.content); const _rw = editRetry.rewrote(a.path, cwd, _was, a.content); result = "ok" + (_rw ? " — " + _rw : ""); log += "\nwrote " + a.path; console.log("    " + green("write ") + gray(a.path)); }
      else if (name === "edit_file") { const fp = path.resolve(cwd, a.path); if (fs.existsSync(fp) && !seenFiles.has(fp)) throw new Error(unreadEditError(a.path)); const _rd = readEditable(fp, a.path); if (_rd.error) throw new Error(_rd.error); const t = _rd.text; const r = applyEditsFlexible(t, [{ find: a.find, replace: a.replace, replaceAll: a.replace_all || a.replaceAll }]); const _sec = (r.ok && policy.blockSecrets) ? scanSecrets(String(a.replace == null ? "" : a.replace)) : []; if (!r.ok) result = "error: " + r.error; else if (_sec.length) result = "blocked: policy — edit would introduce " + _sec.join(", "); else if (r.content === t) result = "ok (no change — find and replace are identical)"; else { fs.writeFileSync(fp, r.content); const cr = changedRegion(t, r.content); result = "ok" + (cr ? " — line " + cr.lines + " now reads:\n" + cr.now : ""); log += "\nedited " + a.path; console.log("    " + green("edit ") + gray(a.path)); } } // same edit engine as the main loop: whitespace-tolerant match, miss hints, secret check on the new text
      else if (name === "run_command") { const dg = classifyDanger(a.command); if (dg.level === "block") { result = "blocked: " + dg.why; console.log("    " + red("blocked: ") + dg.why); } else { console.log("    " + mag("$ ") + a.command.slice(0, 100)); const r = await coderShell(a.command, cwd, { ctl: { get stopped() { return !!(signal && signal.aborted); } }, timeoutMs: (require("./lib/nexus/wait-for").parseSecs(a.timeout_s) * 1000) || undefined }); const _rc = { output: compactOutput(r.output, 4000) }; collapseToolOutput(_rc); const _rout = _rc.output; const _rd = diagnose(_rout, r.code, a.command); result = (r.code ? "exit " + r.code + "\n" : "") + _rout + diagAnnotate(_rd); log += "\n$ " + a.command + "\n" + r.output.slice(0, 1200); } }
      else { const dr = await deviceTool(name, a, cwd); if (dr && dr.__vision) delete dr.__vision; result = dr !== null ? (typeof dr === "object" ? JSON.stringify(dr) : String(dr)) : "error: unknown tool " + name; }
    } catch (e) { result = "error: " + e.message; }
    if (!(typeof result === "string" && result.startsWith("error: unknown tool"))) didTool = true;
    if (/^error: /.test(String(result))) result += editRetry.failed(name, a, cwd, String(result).slice(7)); else if (/^ok/.test(String(result))) editRetry.done(a, cwd);
    messages.push({ role: "tool", content: String(result).slice(0, 8000) });
    const _lg = loopGuard.note(loopGuard.signature(name, a), !/^(error:|blocked:|exit [1-9])/i.test(String(result)), loopGuard.hashStr(String(result)), loopGuard.nearOf(name, a, result));
    if (_lg) {
      messages.push({ role: "tool", content: "[loop guard] " + _lg.message });
      if (_lg.action === "break") return { ok: true, output: log + "\n" + _lg.message };
    }
  }
  return { ok: true, output: log + "\n(step limit)" };
}
function parseUntil(s) {
  const now = new Date(); let m;
  if ((m = /^(\d{1,2}):(\d{2})$/.exec(s))) { const d = new Date(now); d.setHours(+m[1], +m[2], 0, 0); if (d <= now) d.setDate(d.getDate() + 1); return d.getTime(); }
  if ((m = /^(\d+)h$/.exec(s))) return now.getTime() + (+m[1]) * 3600000;
  if ((m = /^(\d+)m$/.exec(s))) return now.getTime() + (+m[1]) * 60000;
  return 0;
}
function nexusRunHelp() {
  banner(); console.log("  " + bold("Nexus run") + " — autonomous, multi-level goal execution\n");
  console.log("  " + bold("USAGE") + "\n    darknode nexus run \"<goal>\" [options]\n    darknode nexus overnight \"<goal>\"   (alias for run --overnight)\n");
  console.log("  " + bold("OPTIONS"));
  console.log("    -e, --engine <name>   claude (default) | hybrid (local does the easy work, Claude the hard — cheapest) | ollama | opencode");
  console.log("    -n, --overnight       keep working the plan with retries until done or --until");
  console.log("        --until <t>       stop at HH:MM, or after 6h / 90m");
  console.log("        --resume          continue the last run in this folder (.nexus/run.json)");
  console.log("    -m, --model <name>    ollama model (ollama engine only)");
  console.log("\n  " + gray("Plan, progress and report live in ./.nexus/ (run.json, report.md, memory.md).") + "\n  " + gray("claude/opencode run with full autonomy (--dangerously-skip-permissions) — use in a trusted repo.") + "\n");
}
// `nexus agents "task1" "task2" …` — run independent tasks in parallel across the current engine.
async function nexusAgents(argv) {
  const fs = require("fs"), path = require("path");
  const arr = (Array.isArray(argv) ? argv.slice() : [String(argv || "")]);
  let engine = ""; const tasks = [];
  for (let i = 0; i < arr.length; i++) { if (arr[i] === "-e" || arr[i] === "--engine") engine = arr[++i] || ""; else tasks.push(arr[i]); }
  const cwd = process.cwd();
  if (!tasks.length) { banner(); console.log("  " + bold("Nexus agents") + " — run independent tasks in parallel\n\n  " + gray("usage: ") + cyan("darknode nexus agents \"add tests\" \"write docs\" \"fix lint\"") + gray("  [-e claude|gemini|codex|opencode|aider|ollama]") + "\n"); return; }
  let cfg = {}; try { cfg = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, ".nexus", "config.json"), "utf8"))); } catch (_) {}
  engine = engine || cfg.engine || (hasBin("claude") ? "claude" : "ollama");
  let model = cfg.model || process.env.DARKNODE_MODEL || "";
  if (engine === "ollama" && !model) { const ms = await ollamaTags(); model = pickCoderModel(ms); }
  banner(); console.log("  " + bold(tasks.length + " agents") + gray("  ·  engine " + engine + (model ? " (" + model + ")" : "")) + "\n");
  tasks.forEach((t, i) => console.log("  " + cyan("agent " + (i + 1)) + gray("  " + t)));
  console.log("");
  const outs = await runSubagents(engine, tasks, cwd, model, (i, phase) => { if (phase === "run") console.log("  " + yellow("> agent " + (i + 1) + " started")); else console.log("  " + green("● agent " + (i + 1) + " done")); });
  console.log("");
  outs.forEach((o, i) => { console.log("  " + bold(cyan("── agent " + (i + 1) + " ── ")) + gray(tasks[i])); console.log(gray("  " + String(o || "(no output)").replace(/\n/g, "\n  ")) + "\n"); });
}
async function nexusRun(argv) {
  const fs = require("fs"), path = require("path");
  const arr = Array.isArray(argv) ? argv.slice() : String(argv || "").split(/\s+/).filter(Boolean);
  let enginePref = "", overnight = false, resume = false, until = "", modelOverride = "", goalParts = [];
  for (let i = 0; i < arr.length; i++) { const a = arr[i];
    if (a === "--engine" || a === "-e") enginePref = arr[++i] || "";
    else if (a === "--overnight" || a === "-n") overnight = true;
    else if (a === "--resume") resume = true;
    else if (a === "--until") until = arr[++i] || "";
    else if (a === "-m" || a === "--model") modelOverride = arr[++i] || "";
    else if (a === "-h" || a === "--help") return nexusRunHelp();
    else goalParts.push(a);
  }
  const cwd = process.cwd(), NEXUS = path.join(cwd, ".nexus"); ensureNexusDir(cwd); secureNexus(cwd);
  const stateFile = path.join(NEXUS, "run.json"), reportFile = path.join(NEXUS, "report.md"), memFile = path.join(NEXUS, "memory.md");
  const memory = (() => { try { return fs.readFileSync(memFile, "utf8"); } catch (_) { return ""; } })();
  const avail = {}; for (const e of ENGINE_ORDER) avail[e] = engineAvail(e);
  let engine = enginePref || (avail.claude ? "claude" : "ollama");
  if (engine !== "hybrid" && !avail[engine]) { console.log("  " + red("engine '" + engine + "' unavailable; using ollama")); engine = "ollama"; }
  if (engine === "hybrid" && !avail.claude) { console.log("  " + red("hybrid needs Claude Code installed; using ollama")); engine = "ollama"; }
  let model = null;
  if (engine === "ollama" || engine === "hybrid") {
    const ms = await ollamaTags();
    if (!ms.length) { if (engine === "hybrid") { console.log("  " + gray("no local model; hybrid falling back to Claude only")); engine = "claude"; } else { console.log("  " + red("no local model; install Ollama or use --engine claude")); return; } }
    else model = modelOverride || process.env.DARKNODE_MODEL || pickCoderModel(ms);
  }
  let state;
  if (resume && fs.existsSync(stateFile)) { try { state = JSON.parse(stripBom(fs.readFileSync(stateFile, "utf8"))); } catch (_) { console.log("  " + red("can't resume — the saved run state is unreadable")); return; } banner(); h1("Nexus — resuming run"); }
  else {
    const goal = goalParts.join(" ").trim();
    if (!goal) { console.log("  " + red("provide a goal:  darknode nexus run \"build X\"")); return; }
    // A greeting / trivial message isn't a goal to decompose — just answer, don't plan or run tools.
    if (isChitchat(goal)) {
      banner(); let reply = "";
      try {
        if (engine === "ollama" || engine === "hybrid") { if (model) reply = await ollamaChat(model, [{ role: "system", content: "Nexus terminal assistant. Reply briefly. No tools." }, { role: "user", content: goal }]); }
        else { reply = (await runEngineTask(engine, goal, cwd, false)).output; }
      } catch (_) {}
      console.log("  " + bold("nexus") + "  " + ((reply || "").trim() || "Hi! I'm Nexus. Give me a goal — e.g. `darknode nexus run \"add tests to server.js\"` — and I'll plan and do it.") + "\n");
      return;
    }
    banner(); h1("Nexus — planning");
    console.log("  " + gray("engine ") + mag(engine) + (model ? gray("  model " + model) : "") + gray("  workdir " + cwd));
    console.log("  " + gray("decomposing the goal...\n"));
    const tasks = await planGoal(engine === "hybrid" ? "claude" : engine, model, goal, memory);
    state = { goal, engine, model, tasks, started: Date.now() };
    console.log("  " + bold("Plan (" + tasks.length + " tasks):"));
    tasks.forEach((t) => console.log("    " + gray(t.id + ". ") + t.title));
    console.log("");
    fs.writeFileSync(stateFile, JSON.stringify(state, null, 2));
  }
  const save = () => { try { fs.writeFileSync(stateFile, JSON.stringify(state, null, 2)); } catch (_) {} };
  const deadline = until ? parseUntil(until) : 0, maxTries = overnight ? 3 : 1;
  while (true) {
    const t = state.tasks.find((x) => !x.done && !x.failed);
    if (!t) break;
    if (deadline && Date.now() > deadline) { console.log("  " + gray("time limit reached; pausing. Resume with:  darknode nexus run --resume")); break; }
    console.log("  " + cyan("[" + t.id + "/" + state.tasks.length + "] ") + bold(t.title)); t.tries++;
    const ctx = "GOAL: " + state.goal + "\nDone so far: " + (state.tasks.filter((x) => x.done).map((x) => x.title).join("; ") || "(none)") + (memory ? "\nPROJECT MEMORY:\n" + memory : "");
    const taskPrompt = "Work in the current project directory. " + ctx + "\n\nComplete ONLY this task, then briefly report what you did:\nTASK: " + t.title;
    let res, usedEngine = engine;
    if (engine === "ollama") { res = await ollamaExec(model, t.title, ctx, cwd); usedEngine = "ollama"; }
    else if (engine === "hybrid") {
      // Cost-saver: do the work on the free local model first; only spend Claude if it can't finish.
      console.log("    " + gray("local model first…"));
      res = await ollamaExec(model, t.title, ctx, cwd); usedEngine = "ollama";
      const v = await verifyTask("ollama", model, state.goal, t.title, res);
      if (!v.done) { console.log("    " + gray("escalating to claude…")); res = await runEngineTask("claude", taskPrompt, cwd, true); usedEngine = "claude"; }
    }
    else { res = await runEngineTask(engine, taskPrompt, cwd, true); usedEngine = engine; }
    const verdict = await verifyTask(usedEngine, model, state.goal, t.title, res);
    if (verdict.done) { t.done = true; t.by = usedEngine; console.log("  " + green("done ") + gray(t.title) + gray("  [" + usedEngine + "]")); }
    else if (t.tries >= maxTries) { t.failed = true; console.log("  " + red("gave up ") + gray(t.title + " — " + verdict.reason)); }
    else console.log("  " + gray("not verified (" + verdict.reason + "); retrying"));
    save();
  }
  const okN = state.tasks.filter((t) => t.done).length, failN = state.tasks.filter((t) => t.failed).length;
  try { fs.writeFileSync(reportFile, "# Nexus run report\n\n- Goal: " + state.goal + "\n- Engine: " + engine + "\n- Completed: " + okN + "/" + state.tasks.length + (failN ? " (" + failN + " failed)" : "") + "\n\n## Tasks\n" + state.tasks.map((t) => "- [" + (t.done ? "x" : " ") + "] " + t.title + (t.failed ? "  (failed)" : "")).join("\n") + "\n"); } catch (_) {}
  const localN = state.tasks.filter((t) => t.by === "ollama").length, claudeN = state.tasks.filter((t) => t.by === "claude").length;
  console.log("\n  " + green("run complete: ") + okN + "/" + state.tasks.length + " tasks done" + (failN ? gray(", " + failN + " failed") : ""));
  if (engine === "hybrid") console.log("  " + gray("engine mix: ") + localN + gray(" done locally (free) · ") + claudeN + gray(" needed Claude — that's ") + Math.round(100 * localN / Math.max(1, localN + claudeN)) + gray("% off your Claude usage"));
  console.log("  " + gray("report: .nexus/report.md") + "\n");
}

// Full-screen chat TUI (alt-screen, scrolling transcript, fixed bottom input box). No deps.
// Whimsical status verbs — Claude Code's set PLUS Nexus-originals (marked below).
// The working line names what the turn is doing (activityLabel), not a random verb.
// Feature tips shown while a turn is running. NEXUS_TIPS are engine-agnostic (Nexus's own
// features); ENGINE_TIPS list ONLY what that specific AI actually offers — never mixed.
const NEXUS_TIPS = [
  "/undo reverts the last turn's file changes — a checkpoint is taken before each turn",
  "drop a file into your message with @path (e.g. fix @src/app.js)",
  "!cmd runs a shell command inline (its output is shared with the AI) · #note saves a memory to .nexus/NEXUS.md",
  "scroll back with the mouse wheel or PgUp/PgDn · End jumps to the latest",
  "shift+tab cycles mode · ctrl+o expands tool detail · ctrl+c stops a turn",
  "/budget 5 caps your spend · /compact shrinks the context when it fills up",
  "type / to see every command · /engine switches which AI runs",
];
const { ENGINES, ENGINE_ORDER, engineCap, ENGINE_TIPS } = require("./lib/nexus/engines"); // multi-AI registry (lib/engines.js)
const engineAvail = (e) => { const m = ENGINES[e]; if (!m) return false; return m.kind === "local" ? true : hasBin(m.bin); }; // stays here — needs hasBin
const { geminiParse, codexParse } = require("./lib/nexus/parsers"); // structured-output parsers (lib/parsers.js)
// Use the local Codex CLI's own default model and model list (~/.codex) instead of the static catalog,
// and note whether it is signed in with a ChatGPT plan (billed by the plan, not per token).
const CODEX_LOCAL = require("./lib/nexus/codex-local").codexLocal();
if (CODEX_LOCAL.model) ENGINES.codex.model = CODEX_LOCAL.model;
if (CODEX_LOCAL.models.length) ENGINES.codex.models = CODEX_LOCAL.models;
const onPlan = (e) => (e === "claude" && !process.env.ANTHROPIC_API_KEY) || (e === "codex" && CODEX_LOCAL.authMode === "chatgpt"); // flat plan, not per-token billing
function nexusTui(engine, cwd, nexusMd, autoResume, launch) {
  launch = launch || {}; // command-line flags for this launch only (never saved)
  return new Promise((resolve) => {
    const out = process.stdout, ESC = "\x1b";
    setWrapMarks(true); const osc8 = hyperlinksOk(process.env);
    // Terminal-mode registry: every mode the TUI enables is recorded here so it
    // is always restored — on normal exit and, synchronously, on a hard crash.
    const term = Term.createRegistry({ fd: 1 });
    const registerModes = () => {
      term.register("alt-screen", ESC + "[?1049h", ESC + "[?1049l");
      term.register("focus-arrows", ESC + "[?1007h", ESC + "[?1007l");
      term.register("mouse", "", ESC + "[?1000l" + ESC + "[?1006l"); // enabled on demand by setMouse
      term.register("bracketed-paste", ESC + "[?2004h", ESC + "[?2004l");
      term.register("hide-cursor", ESC + "[?25l", ESC + "[?25h");
      // Ask for a blinking block cursor (DECSCUSR 1) so the composer caret blinks on
      // terminals whose default cursor doesn't; restored to the terminal default (0) on exit.
      term.register("blink-cursor", ESC + "[1 q", ESC + "[0 q");
      term.register("title", ESC + "[22;2t", ESC + "[23;2t"); // save the shell's window title on entry (XTPUSHTITLE) and restore it on exit/crash (XTPOPTITLE), rather than blanking the tab
      // modifyOtherKeys level 1: lets supporting terminals report otherwise-
      // ambiguous combos (notably Shift+Enter) as CSI sequences the composer
      // recognizes, so Shift+Enter inserts a newline. Level 1 leaves plain keys
      // and the C0 control bindings (Ctrl+A..Z) untouched; unsupporting terminals
      // ignore it. Reset to the default on teardown. Toggle with /terminal-setup.
      if (S.modkeys !== false) term.register("modify-keys", ESC + "[>4;1m", ESC + "[>4;0m");
    };
    const cols = () => out.columns || 80, rows = () => out.rows || 24;
    const PAID = {}, CTXW = {}; for (const e of ENGINE_ORDER) { PAID[e] = ENGINES[e].paid; CTXW[e] = ENGINES[e].ctx; } // derived from the registry — never drifts
    const transcript = [{ role: "art" }];
    // Register the real secret values from security-named env vars so they are
    // redacted exactly (not just by pattern) at every sink (NSAFE-062). Values
    // stay in memory only; collection is best-effort and never fails startup.
    try { Redact.setKnownSecrets(Redact.buildKnownSecrets(process.env, [])); } catch (_) {}
    const sess = { model: engine, ctxWindow: CTXW[engine] || 200000, ctxUsed: 0, inTok: 0, outTok: 0, cost: 0, liveOut: 0, byModel: {} }; // byModel: exact per-bucket token totals, priced with lib/nexus/pricing.js
    // Claude Code result -> per-model buckets. modelUsage lists every model the
    // turn used (incl. subagents); its cache writes are split 5m/1h with the
    // ratio the turn's usage.cache_creation reports (all 5m when absent).
    const money = (n) => n == null ? "-" : "$" + (Number.isInteger(n) ? String(n) : n.toFixed(3).replace(/(\.\d\d)0$/, "$1")); // exact rate: $0.125 stays $0.125, $2.5 shows $2.50
    const padR = (t, w) => { t = String(t); return t.length >= w ? t + " " : t + " ".repeat(w - t.length); };
    // Model to show before the engine reports one: the resolved id once a turn
    // ran, else the claude CLI's configured default (~/.claude/settings.json
    // "model"), else the engine's own default.
    let _cliModel; const cliDefaultModel = () => { if (_cliModel === undefined) { _cliModel = ""; if (engine === "claude") { try { _cliModel = String(JSON.parse(require("fs").readFileSync(require("path").join(os.homedir(), ".claude", "settings.json"), "utf8")).model || ""); } catch (_) {} } } return _cliModel; };
    const shownModel = () => (sess.model && sess.model !== engine) ? sess.model : (cliDefaultModel() || (ENGINES[engine] || {}).model || "");
    const addUsage = (modelUsage, u, mainModel) => {
      const b = usageBuckets(u); const w = b.cacheWrite5m + b.cacheWrite1h; const r1h = w ? b.cacheWrite1h / w : 0;
      if (w || b.cacheRead) { cacheWarm.ttl = CacheWarm.ttlFromWrites(b.cacheWrite5m, b.cacheWrite1h, cacheWarm.ttl); cacheWarm.lastAt = Date.now(); } // any cache touch refreshes the TTL clock
      const add = (name, x) => { const t = sess.byModel[name] || (sess.byModel[name] = { input: 0, output: 0, cacheWrite5m: 0, cacheWrite1h: 0, cacheRead: 0, reported: 0 }); for (const k of ["input", "output", "cacheWrite5m", "cacheWrite1h", "cacheRead"]) t[k] += x[k] || 0; t.reported += x.reported || 0; };
      const names = modelUsage && typeof modelUsage === "object" ? Object.keys(modelUsage) : [];
      if (names.length) for (const n of names) { const m = modelUsage[n] || {}; const cw = m.cacheCreationInputTokens || 0; add(n, { input: m.inputTokens || 0, output: m.outputTokens || 0, cacheWrite1h: Math.round(cw * r1h), cacheWrite5m: cw - Math.round(cw * r1h), cacheRead: m.cacheReadInputTokens || 0, reported: m.costUSD || 0 }); }
      else add(mainModel || engine, b);
    };
    const ident = resolveOperator({ cwd }); // operator/team for chargeback attribution + audit provenance
    const oMsgs = nexusMd ? [{ role: "system", content: "Nexus coding assistant.\n" + nexusMd }] : [{ role: "system", content: "Nexus coding assistant." }];
    let input = "", curPos = 0, busy = false, cont = false, busyStart = 0, busyWord = "", tick = null, activeBlock = null; // activeBlock: the nexus block currently streaming (the typewriter targets it even if an async note moved the transcript tail)
    let _escHold = false, _escTimer = null, _escFlushing = false; // reassemble an escape/report sequence a terminal split across stdin reads (ESC alone, body next)
    // Carried across a compaction of the claude engine. Claude's context lives
    // server-side and is resumed with --continue; to actually shrink it we must
    // DROP --continue (cont=false) and re-seed the next prompt with a summary,
    // or the next turn silently resumes the whole pre-compaction conversation.
    // The old code pruned only the local transcript and left --continue on, so
    // compaction did nothing for claude and a chat grew unbounded (one session
    // reached 726 turns / 794K context / one context that never reset).
    let carryNote = "";
    let localReplay = []; // ollama history rebuilt from a restored transcript (oMsgs itself is never persisted)
    let expanded = false, mode = 1, runningShells = 0, activeAgents = 0, scroll = 0, menuSel = 0, mouseOn = false; let _lastEscTs = 0, _stopTs = 0;
    // ---- Agents panel (lib/cli/agents.js): a live list of sub-agents under the
    // prompt bar. `agents` is the registry (one entry per sub-agent, kept after
    // it finishes); `agentSel` is the focused row while the panel has the
    // keyboard (-1 = composer has focus); `agentView` is the open transcript
    // overlay { i, scroll } or null. addAgent/finishAgent feed the registry.
    let agents = [], agentSel = -1, agentView = null;
    let clearedTurns = 0; // turns wiped by /clear: the dashboard's Turns stays session-wide like its token and cost totals
    let turnLog = []; // one entry per finished paid/local turn this session — feeds /turns + /costtips (never persisted, no prompt text beyond a short label)
    const cacheWarm = { lastAt: 0, ttl: 0 }; // when a claude call last touched the prompt cache + which TTL it wrote (status chip + /warm)
    let bypassCacheOnce = false; // /retry sets this so the next send skips the exact-repeat cache and really re-runs
    let aliases = {}; // loaded from ~/.nexus/settings.json once the settings store exists (below)
    const AGENTS_MAX = 24; // cap the registry; drop the oldest FINISHED agents past this
    // A finished agent shows its done / failed / stopped badge for a few seconds, then leaves the
    // panel on its own (its result is already in the chat). Not while the panel has keyboard focus
    // or an agent is open: the list and agentView.i must not shift under the user.
    const AGENT_LINGER_MS = 5000;
    const pruneAgents = () => {
      if (agentSel >= 0 || agentView || !agents.length) return;
      const t = Date.now();
      const keep = agents.filter((a) => a.status === "run" || !a.end || t - a.end < AGENT_LINGER_MS);
      if (keep.length !== agents.length) agents = keep;
    };
    const addAgent = (task, opts) => { const a = Object.assign({ id: "ag_" + Date.now().toString(36) + "_" + agents.length, task: String(task || "").slice(0, 300), status: "run", start: Date.now(), result: "", native: true }, opts || {}); agents.push(a); if (agents.length > AGENTS_MAX) { const keep = agents.filter((x) => x.status === "run"); const fin = agents.filter((x) => x.status !== "run"); agents = fin.slice(Math.max(0, fin.length - (AGENTS_MAX - keep.length))).concat(keep).sort((x, y) => x.start - y.start); } return a; };
    // An agent's conversation as chat messages (rendered by bodyLines like the
    // main chat): its brief as the user turn, then its own text/thinking/tool
    // items — or, for an agent that only reports a final result, that result.
    const agentMsgs = (a) => {
      if (!a._msgs) a._msgs = [{ role: "user", text: String(a.prompt || a.task || "") }, { role: "nexus", items: [] }];
      const m = a._msgs[1];
      if (a.items && a.items.length) m.items = a.items;
      else { const r = String(a.result || ""); if (!m.items.length || m.items[0].full !== r) m.items = r ? [{ type: "text", full: r, shown: r.length }] : []; }
      const st = Agents.statusOf(a, { green: (x) => x, red: (x) => x, dim: (x) => x, yellow: (x) => x });
      m._live = a.status === "run";
      m.summary = m._live ? yellow(Agents.spinGlyph(Date.now()) + " working · " + Agents.fmtDur(Agents.elapsed(a, Date.now()))) : gray(st.badge + " · " + Agents.fmtDur(Agents.elapsed(a, Date.now())));
      return a._msgs;
    };
    const subAgentOf = (pid) => pid ? agents.find((x) => x.toolId === pid && x.items) || null : null; // Claude Task sub-agent by its tool_use id
    const finishAgent = (a, status, result) => { if (!a || a.status !== "run") return; a.status = status || "ok"; a.end = Date.now(); if (a.items) for (const it of a.items) if (it.type === "tool" && it.status === "run") { it.status = a.status === "ok" ? "ok" : "err"; it.interrupted = a.status !== "ok"; it.end = a.end; } if (result != null) a.result = String(result); { const tm = setTimeout(() => { try { render(); } catch (_) {} }, AGENT_LINGER_MS + 50); if (tm.unref) tm.unref(); } };
    // Stop one running agent. Native sub-agents carry their own controller (a.ctl);
    // a Claude-engine Task runs inside the main turn and can't be killed on its own,
    // so point the user at the turn interrupt instead.
    const stopAgent = (a) => {
      if (!a || a.status !== "run") return;
      if (a.ctl && a.ctl.kill) { try { a.ctl.kill(); } catch (_) {} finishAgent(a, "stopped", a.result || "(stopped by you)"); }
      else transcript.push({ role: "system", text: "can't stop a single Claude sub-agent — press Esc to interrupt the whole turn" });
    }; // double-Esc (rewind) detector // mode: 0 normal, 1 auto-accept, 2 plan, 3 bypass (waives the destructive-command guard); scroll = lines up from bottom; menuSel = highlighted slash-menu row; mouseOn = capture the mouse (wheel scroll) vs. release it so the terminal can select/copy text
    let gitBranch = ""; // cached "branch" (+ "*" when the tree is dirty), shown in the status bar
    const refreshGit = async () => { try { const b = await Git.later(["rev-parse", "--abbrev-ref", "HEAD"], { cwd: process.cwd() }); if (b.err) { gitBranch = ""; return; } const st = await Git.later(["status", "--porcelain"], { cwd: process.cwd() }); const next = (b.stdout || "").trim() + ((st.stdout || "").trim() ? "*" : ""); if (next !== gitBranch) { gitBranch = next; try { render(); } catch (_) {} } } catch (_) { gitBranch = ""; } };
    // One-shot project pulse (last commit, commit count, tracked file count) for
    // the idle home screen. Lazy + memoized so it runs once, not every frame.
    let idleInfo = null, idleInfoBusy = false;
    const loadIdleInfo = () => {
      if (idleInfo || idleInfoBusy) return; idleInfoBusy = true;
      (async () => {
        const info = {};
        try { const l = await Git.later(["log", "-1", "--pretty=%s"], { cwd }); if (!l.err) { const s = (l.stdout || "").trim(); if (s) info.last = s; } } catch (_) {}
        try { const c = await Git.later(["rev-list", "--count", "HEAD"], { cwd }); if (!c.err) { const n = parseInt((c.stdout || "").trim(), 10); if (n) info.commits = n; } } catch (_) {}
        try { const f = await Git.later(["ls-files"], { cwd }); if (!f.err) info.files = (f.stdout || "").split("\n").filter(Boolean).length; } catch (_) {}
        idleInfo = info; try { render(); } catch (_) {}
      })();
    };
    const MODES = [{ k: "normal", c: gray }, { k: "auto-accept", c: green }, { k: "plan", c: cyan }, { k: "bypass", c: red }];
    // ---- per-engine feature compatibility ------------------------------------
    // Nexus runs six AI backends; a few cross-engine features only apply to some.
    // We never HIDE them (that would make Nexus look smaller) — we mark the ones
    // the current model can't use, in red, so the surface is always honest.
    const CAP_ENGINES = (cap) => ENGINE_ORDER.filter((e) => engineCap(e, cap)); // which engines support a capability
    const CMD_CAP = { "/effort": "effort", "/fallback": "fallbackModel", "/cowork": "cowork", "/style": "appendSystemPrompt" };
    const cmdOkFor = (name) => { const c = CMD_CAP[name]; return !c || engineCap(engine, c); }; // is this command usable on the current engine?
    const CAP_DESC = [ // human labels for /compat, in display order
      ["model", "model selection", "/model · /models"],
      ["effort", "thinking effort", "/effort · /god-prompt"],
      ["fallbackModel", "fallback model on rate-limit", "/fallback"],
      ["cowork", "cheap-worker delegation", "/cowork · /cheap"],
      ["appendSystemPrompt", "system-prompt injection (styles, policy, project memory)", "/style"],
      ["maxBudget", "hard budget cap enforced by the engine", "/budget"],
      ["disallowedTools", "tool restriction for plan-mode enforcement", "plan mode (shift+tab)"],
    ];
    const compact = { on: false, start: 0, tok: 0, cur: null };
    // Persistent, off-by-default settings (~/.nexus/settings.json): every default
    // that LIMITS the user starts off; env/CLI > saved file > default. A setting
    // the user toggles with a slash command is written back the moment it changes.
    const NHOME = require("os").homedir();
    const settingsStore = nexusSettings.createStore(NHOME);
    const S = settingsStore.value, Ssrc = settingsStore.source;
    const saveSetting = (k, v) => { try { settingsStore.set(k, v); } catch (_) {} };
    // ACP transport (/acp) and the Landlock engine sandbox (/sandbox): both persisted like every other toggle.
    let acpMode = S.acp === "off" ? "off" : "auto", sandboxMode = Sandbox.normMode(S.sandbox) || "auto";
    const web = Web.host(); web.setMode(S.browser); // /browser: silent | ask | visible
    let pendingLink = null; // an address an AI's command wanted to open; the user opens it with "o"
    const acpBroken = {}; // engine -> why: its ACP handshake failed this session, so it stays on the classic path
    const sbxWrite = () => (S.sandboxWrite || []).map((p) => SandboxRun.writable(p, NHOME, Sandbox.HOME_DENY).path).filter(Boolean); // for the user's own hooks
    const sbxOpts = () => (sandboxMode === "off" ? null : { setting: sandboxMode, plan: mode === 2, untrusted: !!_untrustedRepoConfig, home: NHOME, unix: false, extraWrite: sbxWrite().concat(mode === 2 ? [] : [cwd]), project: cwd, started: onSandbox, blocked: onBlocked, changed: onGitChanged, unsaved: (why) => sbxNote("unsaved:" + why, yellow(why + ".")) }); // extraWrite: sub-agents work in a copy that shares this project's .git
    const sbxNoted = new Set();
    const sbxNote = (key, text) => { // once a session
      if (sbxNoted.has(key)) return; sbxNoted.add(key);
      let at = activeBlock ? transcript.lastIndexOf(activeBlock) : -1; if (at > 0 && transcript[at - 1] && transcript[at - 1].role === "user") at--; // above this turn's prompt, not under its answer (and an interrupted empty turn still pops cleanly)
      transcript.splice(at >= 0 ? at : transcript.length, 0, { role: "system", text }); renderSoon();
    };
    const onSandbox = (w) => { // the user sees when (and why) the engine is fenced in
      const sb = w.sandbox;
      if (!sb) { if (w.why && sandboxMode === "always") sbxNote("why:" + w.why, yellow("sandbox unavailable: " + w.why) + gray(" — this engine runs unsandboxed. /sandbox off hides this note.")); return; } // auto falls back quietly where Landlock is missing (macOS, Windows); only an explicit "always" warns
      sbxNote("on:" + sb.reason + ":" + sb.writable, "sandbox on (" + sb.reason + "): the engine can't read ~/.ssh, cloud/CLI tokens, browser profiles or shell history" + (sb.writable ? ", and writes only this project, the temp dir and what its own session needs." : ", and can't write this project.") + (sb.sockets ? "" : " It can't reach Docker, ssh-agent, gpg-agent, systemd or D-Bus.") + gray(" Network stays open. /sandbox to change."));
      if (engine === "codex" && !sb.writable) sbxNote("codex", yellow("Codex can't run commands in plan mode while the sandbox is on: ") + "its own sandbox doesn't start inside this one, and Codex doesn't say so. To allow them: leave plan mode (shift+tab)."); // mount() is refused under Landlock
      if (sb.loose) sbxNote("loose", yellow("the sandbox is on, but not complete: " + sb.loose + "."));
      if (sb.unguarded) sbxNote("unguarded", yellow("git's settings are not protected here: " + sb.unguarded + ". ") + "An AI could change them so that your next git command starts a program. Open Nexus in a project's folder.");
      if (sb.warn) sbxNote("warn", yellow("the sandbox is on, but not complete: " + sb.warn + ". The AI can still reach Docker, ssh-agent, gpg-agent, systemd and D-Bus, which act outside the sandbox."));
    };
    let putBacks = 0; const onGitChanged = (back, kept) => sbxNote("git:" + ++putBacks, yellow(GIT_CHANGED) + GitGuard.say(back, kept));
    const onBlocked = (what) => {
      const steps = [mode === 2 ? "leave plan mode (shift+tab)" : "", _untrustedRepoConfig ? "run /trust if you trust this repo" : "", sandboxMode === "always" ? "set /sandbox auto" : ""].filter(Boolean);
      sbxNote("blocked:" + what, yellow("the sandbox blocked " + what + ".") + " It works outside the sandbox, so the AI can't use it here." + (steps.length ? " To allow it: " + steps.join(", and ") + "." : ""));
    };
    Sandbox.screen(sbxOpts);
    for (const r of _recovered) transcript.push({ role: "system", text: recoveredText(r) });
    { const again = notSignedIn(); if (again) { transcript.push({ role: "system", text: again }); nexusLogout(); } } // said once
    if (settingsStore.corrupt) transcript.push({ role: "system", text: "your settings file (~/.nexus/settings.json) was unreadable, so Nexus started with defaults. The old file was kept as " + settingsStore.corrupt + " — fix it and copy it back to restore your settings." });
    // Signed in to Darknode: let the site owner's admin panel count this account as a Nexus user
    // (version + OS, at most every 6 hours; /shareusage off). Fire and forget.
    setTimeout(() => { try { require("./lib/nexus/usage-ping").pingUsage({ readAuth: nexusAuth, signedOut: nexusSignedOut, post: (url, body, headers) => httpReq({ url, method: "POST", body, headers, timeout: 8000 }), readState: () => readGlobal("usage-ping.json", {}), writeState: (st) => writeGlobal("usage-ping.json", st), version: VERSION, platform: process.platform, env: process.env, enabled: S.shareUsage !== false }).catch(() => {}); } catch (_) {} }, 3000).unref();
    try { const _a = settingsStore.getSaved("aliases"); if (_a && typeof _a === "object" && !Array.isArray(_a)) aliases = _a; } catch (_) {}
    // Per-project command history, loaded from disk (dedup + capped) and driven
    // by the pure ComposerModel. `history`/`hIdx` stay as compatibility mirrors.
    const history = Composer.loadHistory(cwd, Composer.HISTORY_CAP, NHOME); let hIdx = history.length;
    const composer = new Composer.ComposerModel({ history, vim: !!S.vim });
    composer.history = history; composer.histIndex = history.length; // share the live array so submit() keeps both in sync
    let pasteNotice = ""; // one-shot paste preflight warning shown in the hint bar, cleared on the next key
    let ctl = null, costCap = S.budgetCap || 0, rate = null, warned50 = false, notify = !!S.notify, redact = !!S.redact, offline = false, guard = "enforce", lean = !!S.lean, effort = S.effort || "", fallback = "", style = S.style || "default";
    // Off-by-default governance toggles (opt in via /settings or their own command).
    let minimizeCalls = !!S.minimizeCalls, stepCap = !!S.stepCap, trimOutput = !!S.trimOutput, autoCompact = !!S.autoCompact;
    // auto-compact threshold override: 0 = "auto" (Nexus picks the point), >0 = a
    // manual token amount the user set via /autocompact <amount>. Only applies when
    // autoCompact is on; clamped below the real window for local-engine safety.
    let autoCompactAt = Math.max(0, Math.floor(Number(S.autoCompactAt) || 0));
    let tightEdits = S.tightEdits !== false; // surgical minimal edits — lossless (verified: edit.js errors on ambiguous finds, never mis-applies), so default ON
    let clearPending = false; // /clear asks once before wiping a non-empty conversation (reset by any other input)
    if (S.mode != null && typeof S.mode === "number" && S.mode >= 0 && S.mode <= 2) mode = S.mode; // restore last mode (shift+tab)
    if (S.model && engine === "claude") { sess.model = S.model; sess.userModel = true; } // restore the saved /model choice (the init event replaces it with the resolved id)
    if (launch.model) { sess.model = launch.model; sess.userModel = true; } // -m/--model on the command line wins for this launch (not saved)
    if (launch.lean) lean = true; // --lean, this launch only
    if (launch.yes) transcript.push({ role: "system", text: "-y / --skip-permissions applies to one-shot runs; here the permission mode is shift+tab (accept edits · plan · bypass)." });
    const READONLY_TOOLS = ["Write", "Edit", "MultiEdit", "NotebookEdit", "Bash"]; // disallowed to enforce read-only (plan mode / /bench)
    const impact = { localTurns: 0, cloudTurns: 0, localTok: 0, cloudInTok: 0, cloudOutTok: 0, cloudCost: 0, ctxSavedTok: 0, coworkSaved: 0, delegated: 0, cachedHits: 0, cachedSaved: 0, squeezeTok: 0, repeatTok: 0, memoTok: 0, retryTok: 0, sideSkipped: 0, keepWarm: 0, keepWarmCost: 0 }; // Impact Receipt tallies
    const editUndo = require("./lib/nexus/edit-undo").createEditUndo(); // undo_edit: the agent's own per-file changes this session
    const SyntaxGate = require("./lib/nexus/syntax-gate"); // after an edit: warn if it introduced a syntax error (settings.syntaxGate)
    const sessStart = Date.now();             // wall-clock start of this TUI session (dashboard uptime)
    const sessFiles = new Set();              // every repo-relative file the agent touched this session (for the dashboard)
    const toolUse = Object.create(null);      // tool name -> call count this session (for the dashboard)
    let cheapPrev = settingsStore.getSaved("cheapPrev") || null, modelHold = null, lastClaudeOpts = null, lastAskAt = 0, warming = false, warmSkipAt = 0; // lastClaudeOpts/lastAskAt/warming: keep-warm reuses the last real launch exactly; settings to restore on /cheap off; a model switch waiting for its confirming repeat
    let cacheOn = !!S.cache; // response cache: serve exact-repeat read-only answers for free (off by default — opt in with /cache on)
    let cowork = { on: false, strong: "", weak: "", weakKind: "claude" }; // strong codes, weak does cheap work; weakKind: claude|ollama(local, free)
    const auxModel = () => (cowork.on && cowork.weakKind === "claude" && engine === "claude") ? cowork.weak : undefined; // weak CLAUDE model for aux calls
    // run a cheap job on the weak worker — a cheaper Claude model OR a free local Ollama model (ctl is the current turn's controller)
    const weakTask = async (prompt) => { if (cowork.weakKind === "ollama") { const m = cowork.weak || pickCoderModel(await ollamaTags()); return (await ollamaExec(m, prompt, "", cwd, aSignal(ctl))).output; } return (await runEngineTask("claude", prompt, cwd, true, false, null, ctl, cowork.weak)).output; };
    const weakChat = async (prompt) => { if (cowork.weakKind === "ollama") { const m = cowork.weak || pickCoderModel(await ollamaTags()); return await ollamaChat(m, [{ role: "user", content: prompt }], undefined, aSignal(ctl)); } return (await runEngineTask("claude", prompt, cwd, false, false, null, ctl, cowork.weak)).output; };
    const wantWeak = (text) => cowork.on && engine === "claude" && isMechanical(text) && (cowork.weakKind === "ollama" || shouldDelegate(Math.ceil(text.length / 4) + 800, (Math.ceil(text.length / 4) + 800) * 4, cowork.strong, cowork.weak)); // local weak is free → always delegate mechanical; claude weak → only when it pays
    const checkpoints = [], redoStack = [], pinned = new Set();       // { tree, label, ts }; pinned = sticky context files
    // interrupt controller: .stopped is polled by loops; .kids are killers (child procs / aborts) fired on ctrl+c
    const makeCtl = () => ({ stopped: false, kids: [], kill() { this.stopped = true; for (const k of this.kids.splice(0)) { try { k(); } catch (_) {} } } });
    const aSignal = (c) => { const ac = new AbortController(); if (c && c.kids) c.kids.push(() => { try { ac.abort(); } catch (_) {} }); return ac.signal; };
    const fs = require("fs"), path = require("path");
    // ---- Nexus intelligence modules (darknode-ai, security-rag, learning-engine) ----
    let nexusAI = null, secRAG = null;
    const NEXUS_LIB = path.join(__dirname, "..", "nexus", "src");
    try {
      const { SecurityRAG } = require(path.join(NEXUS_LIB, "security-rag"));
      secRAG = new SecurityRAG(); secRAG.loadBuiltins(); try { secRAG.load(cwd); } catch (_) {}
    } catch (_) {}
    let learnMod = null;
    try { learnMod = require(path.join(NEXUS_LIB, "learning-engine")); } catch (_) {}
    const nexusAugment = (query, base) => {
      let p = base;
      if (learnMod) try { p = learnMod.augmentWithLearning(cwd, query, p); } catch (_) {}
      if (secRAG && /secur|vuln|owasp|cve|exploit|inject|xss|csrf|auth|perm|priv|pentest|ctf|attack|threat|hack|scan|port|nmap/i.test(query)) {
        try { const ctx = secRAG.retrieve(query, 3); if (ctx.length) p += "\n\n[Security knowledge]\n" + ctx.map((c) => c.content).join("\n---\n").slice(0, 1500); } catch (_) {}
      }
      return p;
    };
    const nexusLearn = (query, answer) => { if (learnMod) try { learnMod.learnFromInteraction(cwd, query, answer, {}); } catch (_) {} };
    // @path inlines a file's contents into the prompt sent to the engine (display keeps the @mention)
    const inlineAts = (t) => expandAts(t, { cwd, max: 6000, onRead: (abs, c) => fileGuard.recordRead(abs, c) }); // regular text files only; a cut file says so; "@a.js." still attaches
    // !cmd runs a shell command directly (Claude-Code-style passthrough); output shown inline
    // ! bash escape. Output is shown to the user AND buffered (bangLog) so the
    // next prompt carries it into the model's context — like Claude Code's bash
    // mode, where what you run with ! becomes something the agent can act on.
    let bangLog = [];
    // a scanner typed after ! needs proof of ownership like any other run
    const runBang = (c) => { ScanGuard.checkCommand(c, { entry: "!" }).then((sg) => { if (sg.allow) return runBangNow(c); transcript.push({ role: "system", text: "$ " + c + "\n" + ScanGuard.describe(sg) }); scroll = 0; render(); }, () => { transcript.push({ role: "system", text: "$ " + c + "\nrefused: the scanner check failed" }); render(); }); };
    const runBangNow = (c) => { const dg = classifyDanger(c); if (dg.level !== "ok" && guard !== "off") transcript.push({ role: "system", text: "Darknode: this looks destructive (" + dg.why + ") — running it because you typed it directly" }); const blk = { role: "system", text: "$ " + c + "\nrunning…" }; transcript.push(blk); busy = true; ctl = makeCtl(); scroll = 0; render(); const lt = Tail.createTail(); coderShell(c, cwd, { ctl, user: true, onData: (d) => { Tail.pushTail(lt, d); blk.text = "$ " + c + "\n" + (Tail.tailLines(lt, 6).join("\n") || "running…"); renderSoon(); } }).then((r) => { const o = (r.output || "").replace(/[ \t\r\n]+$/, "").split("\n").map((l) => { l = l.replace(/\r+$/, ""); const k = l.lastIndexOf("\r"); return k >= 0 ? l.slice(k + 1) : l; }).join("\n"); /* a \r progress bar keeps its last frame */ blk.text = "$ " + c + "\n" + (o || "(no output)") + (r.code ? "\n[exit " + r.code + "]" : ""); bangLog.push({ cmd: c, output: o.length > 2000 ? o.slice(0, 2000) + "\n…[truncated]" : o, code: r.code }); if (bangLog.length > 10) bangLog.splice(0, bangLog.length - 10); busy = false; ctl = null; render(); }).catch((e) => { const msg = "error: " + (e && e.message || e); blk.text = "$ " + c + "\n" + msg; bangLog.push({ cmd: c, output: msg, code: 1 }); if (bangLog.length > 10) bangLog.splice(0, bangLog.length - 10); busy = false; ctl = null; render(); }); };
    // #note appends a durable memory to .nexus/NEXUS.md
    const addMemory = (line) => { try { const dir = ensureNexusDir(cwd); const md = path.join(dir, "NEXUS.md"); let c = ""; try { c = fs.readFileSync(md, "utf8"); } catch (_) {} const nx = addNote(c, line); if (nx === c) { transcript.push({ role: "system", text: "already in .nexus/NEXUS.md: " + line }); return; } fs.writeFileSync(md, nx); /* into the ## Notes section, wherever it sits */ transcript.push({ role: "system", text: "remembered → .nexus/NEXUS.md: " + line }); } catch (e) { transcript.push({ role: "system", text: "could not save note: " + e.message }); } };
    // ---- ansi-aware width helpers ----
    const stripA = (s) => String(s).replace(/\x1b\[[0-9;]*m/g, "");
    const clip = (s, n) => { if (n <= 0) return ""; let o = "", v = 0, hasColor = false; for (const part of String(s).split(/(\x1b\[[0-9;]*m)/)) { if (/^\x1b/.test(part)) { o += part; hasColor = true; continue; } for (const ch of part) { const cw = charWidth(ch); if (v + cw > n) return o + (hasColor ? "\x1b[0m" : ""); o += ch; v += cw; } } return o; };
    const fmtK = (n) => n >= 100000 ? (n / 1000).toFixed(0) + "k" : n >= 1000 ? (n / 1000).toFixed(1) + "k" : "" + (n | 0);
    const fmtElapsed = (sec) => { if (sec < 60) return sec + "s"; if (sec < 3600) return Math.floor(sec / 60) + "m " + (sec % 60) + "s"; if (sec < 86400) return Math.floor(sec / 3600) + "h " + Math.floor((sec % 3600) / 60) + "m"; return Math.floor(sec / 86400) + "d " + Math.floor((sec % 86400) / 3600) + "h"; };
    const fmtDur = (sec) => sec < 60 ? sec.toFixed(1) + "s" : fmtElapsed(Math.round(sec)); // a measured duration: keep the decimal under a minute, roll into m/h above it
    const base = (pth) => String(pth || "").split("/").pop() || String(pth || "");
    // ---- NEXUS logo (gradient) + slash-command menu ----
    // Each theme = a 6-stop logo/boot gradient + an accent hue that recolors the
    // whole UI (prompt, borders, highlights) by rebinding A.cyan, the de-facto accent.
    const THEMES = { __proto__: null, // null prototypes: "/theme toString" must not find a theme
      aurora: { grad: ["38;5;51", "38;5;45", "38;5;81", "38;5;75", "38;5;135", "38;5;171"], accent: "38;5;51" },
      matrix: { grad: ["38;5;46", "38;5;40", "38;5;34", "38;5;28", "38;5;40", "38;5;46"], accent: "38;5;46" },
      sunset: { grad: ["38;5;226", "38;5;220", "38;5;214", "38;5;208", "38;5;202", "38;5;196"], accent: "38;5;208" },
      ocean: { grad: ["38;5;45", "38;5;39", "38;5;38", "38;5;44", "38;5;33", "38;5;27"], accent: "38;5;39" },
      violet: { grad: ["38;5;141", "38;5;135", "38;5;99", "38;5;105", "38;5;171", "38;5;177"], accent: "38;5;135" },
      mono: { grad: ["38;5;252", "38;5;248", "38;5;245", "38;5;242", "38;5;240", "38;5;238"], accent: "38;5;250" },
      ember: { grad: ["38;5;196", "38;5;202", "38;5;208", "38;5;166", "38;5;124", "38;5;160"], accent: "38;5;202" },
      rose: { grad: ["38;5;218", "38;5;213", "38;5;212", "38;5;206", "38;5;170", "38;5;177"], accent: "38;5;213" },
      gold: { grad: ["38;5;230", "38;5;229", "38;5;228", "38;5;227", "38;5;221", "38;5;220"], accent: "38;5;220" },
      ice: { grad: ["38;5;195", "38;5;159", "38;5;153", "38;5;117", "38;5;111", "38;5;153"], accent: "38;5;159" },
      forest: { grad: ["38;5;41", "38;5;35", "38;5;29", "38;5;22", "38;5;28", "38;5;34"], accent: "38;5;35" },
      neon: { grad: ["38;5;201", "38;5;165", "38;5;51", "38;5;45", "38;5;207", "38;5;99"], accent: "38;5;201" },
    };
    let GRAD = THEMES.aurora.grad;
    const applyTheme = (name) => { const t = THEMES[name]; if (!t) return false; GRAD = t.grad; A.cyan = "\x1b[" + t.accent + "m"; return true; };
    try { const st = readGlobal("state.json", {}); const th = (S.theme && THEMES[S.theme]) ? S.theme : (st && st.theme); if (th && THEMES[th]) applyTheme(th); } catch (_) {} // restore last-used theme (settings.json wins over legacy state.json)
    // Named accent colors for /color, plus standalone accent/gradient overrides
    // (independent of a full /theme). colorCode() also accepts a 0-255 code or
    // #rrggbb (truecolor). Both overrides persist to state.json and are restored
    // AFTER the theme below, so they win over the theme's own accent/gradient.
    const COLORS = { __proto__: null, red: "38;5;196", orange: "38;5;208", amber: "38;5;214", yellow: "38;5;226", gold: "38;5;220", lime: "38;5;118", green: "38;5;46", teal: "38;5;44", cyan: "38;5;51", sky: "38;5;117", blue: "38;5;39", indigo: "38;5;63", violet: "38;5;135", purple: "38;5;129", magenta: "38;5;201", pink: "38;5;213", rose: "38;5;211", white: "38;5;252", gray: "38;5;245" };
    const colorCode = (v) => { if (!v) return null; if (COLORS[v]) return COLORS[v]; if (/^\d{1,3}$/.test(v) && +v <= 255) return "38;5;" + v; const h = v.replace(/^#/, ""); if (/^[0-9a-fA-F]{6}$/.test(h)) return "38;2;" + parseInt(h.slice(0, 2), 16) + ";" + parseInt(h.slice(2, 4), 16) + ";" + parseInt(h.slice(4, 6), 16); return null; };
    const setAccent = (code) => { A.cyan = "\x1b[" + code + "m"; };
    try { const st = readGlobal("state.json", {}) || {}; if (st.accent) setAccent(st.accent); if (Array.isArray(st.gradient) && st.gradient.length) GRAD = st.gradient; } catch (_) {}
    const CMDS = [
      ["/help", "commands, input prefixes & keys · /help <word> searches them"], ["/clear", "start a fresh chat"], ["/chat-clear", "clear the screen, keep the conversation memory"], ["/compact", "summarize & shrink the context"],
      ["/trust", "trust this repo: its hooks, MCP servers, allow rules + setup for each engine"],
      ["/connect", "connect an AI: local model · Claude (API) · any provider"],
      ["/context", "show token / context usage"], ["/cost", "session cost at exact list prices"], ["/turns", "per-turn cost ledger for this session"], ["/costtips", "tips only: how this session could cost less, changes nothing"], ["/warm", "prompt-cache countdown + warm-vs-cold follow-up cost"], ["/tokens", "estimate what @-attaching a file/dir costs"], ["/alias", "make a shortcut: /alias name = text|/cmd"], ["/retry", "re-run your last prompt (fresh, no cache)"], ["/pricing", "exact per-model prices (USD per million tokens)"], ["/budget", "set a spend cap in USD"],
      ["/report", "cost & usage report for chargeback (/report json|save|since <date>)"],
      ["/compliance", "write a signed audit+usage compliance bundle (SOC2/review)"],
      ["/undo", "revert the last turn's file changes"], ["/rewind", "restore a specific checkpoint (/rewind N)"], ["/checkpoints", "list undo checkpoints"],
      ["/invariants", "diff-lint the pending diff against .nexus/invariants.json"], ["/attest", "capability manifest from the hash-chained audit log"], ["/bisect", "find the turn that broke the test (/bisect [test cmd])"], ["/whatbroke", "instant blame: which turn most likely broke a failing test"], ["/shrink", "delta-debug the edits to the minimal breaking file set (/shrink [test cmd])"],
      ["/resume", "reload the last saved session"], ["/branch", "fork & switch conversation branches (/branch new <name>)"], ["/export", "save the conversation to markdown (/export <file> to pick where)"], ["/copy", "copy the last reply to the clipboard"],
      ["/status", "session engine, model, tokens & cost"], ["/session", "this session's uptime, files changed & tools used"], ["/doctor", "check engines & tools are available"], ["/fixshell", "repair a shell that won't start (E2BIG), keeps the chat · /fixshell check|all"], ["/init", "scaffold .nexus/ in this project"],
      ["/model", "pick the model — lists the engine catalog; /model <name|number>"], ["/engine", "switch AI: claude · gemini · codex · opencode · aider · ollama"], ["/commands", "list custom project commands"],
      ["/agents", "run tasks in parallel: /agents a ;; b ;; c"], ["/mcp", "list / connect MCP servers"], ["/hooks", "show configured tool hooks"],
      ["/race", "run a prompt on up to three installed engines at once"], ["/review", "second opinion from a different engine"], ["/codereview", "multi-agent bug review: parallel reviewers, each finding verified · /codereview [low|medium|high|xhigh|max] [file|branch|PR#] [--fix] [--comment] [--max-findings n|all]"], ["/redo", "reapply an undone change"],
      ["/ultrareview", "rigorous multi-lens review of the working diff (severity-ranked)"], ["/changelog", "release notes from git history, grouped by type"],
      ["/secrets", "scan the repo for leaked credentials"], ["/scan", "quick TCP port scan of this machine or a domain you proved you own"], ["/notify", "bell + desktop alert on long turns and questions · /notify on|off"], ["/shareusage", "tell Darknode this account uses Nexus (version + OS) · /shareusage on|off"],
      ["/watch", "run a cmd; auto-fix & re-run until it passes"], ["/commit", "AI commit message + commit the diff"], ["/diff", "colored word-level diff · /diff <file> · /diff --staged"],
      ["/pin", "keep a file in context every turn"], ["/pins", "list pinned files"], ["/unpin", "remove a pinned file"], ["/redact", "mask secrets before cloud sends"],
      ["/ensemble", "up to three engines answer, then synthesize the best"], ["/settings", "all options, neatly arranged (alias /options /config)"], ["/jobs", "background commands the agent started (run_background)"], ["/loop", "autonomous goal loop: /loop [-n rounds] <goal> until GOAL-DONE"], ["/team", "multi-model workspace: architect + builder + reviewer, loops to PASS"], ["/policy", "show the enterprise security policy (org + local)"], ["/audit", "audited tool actions · /audit verify (tamper check)"], ["/bench", "speed / tokens / cost table per engine"], ["/explain", "explain the diff or a file in plain English"], ["/test", "generate & run unit tests for a file"], ["/refactor", "restructure code for clarity without changing behavior"], ["/migrate", "migrate code: /migrate <from> to <to>"], ["/pr", "AI-write a PR title+body from the diff and open it (gh)"],
      ["/index", "index the repo for code search; /index <question> finds the code it is about"], ["/map", "show the repo map; /map <task> ranks it for a task; /map on|off"], ["/verify", "detect + run this project's tests/build"], ["/radar", "codebase complexity + hotspot map"], ["/review-fast", "fast rule-based review of changed code (no AI)"], ["/diffexplain", "explain the current git diff"], ["/testgen", "scaffold tests for a function/file"], ["/snippet", "save / use a prompt macro"], ["/snippets", "list saved prompt macros"],
      ["/plan", "make & run an editable task checklist"], ["/git", "branch, status & recent commits"], ["/blame", "who last changed a file's lines"],
      ["/cowork", "strong model codes, weak model does cheap work"], ["/cheap", "lossless savers + measured spend · /cheap status · /cheap off"], ["/tight", "surgical edits — change only what differs (lossless)"], ["/lean", "ask for minimal output (saves output tokens) · /lean on|off"], ["/style", "output style: concise·explanatory·review·tdd·secure·teacher"], ["/effort", "claude thinking level — interactive slider (or low|medium|high|xhigh|max|ultracode)"], ["/estimate", "rough token/cost of a prompt before sending"], ["/fallback", "auto-switch model on rate-limit"],
      ["/guard", "preflight destructive commands (enforce|warn|off)"], ["/sandbox", "fence engines in (Landlock): no secrets, writes only the project · /sandbox auto|always|off · write <path>"], ["/browser", "the AI's browser stays invisible · /browser silent|ask|visible · show · stop · log"], ["/acp", "ACP engines (opencode, gemini): live tool cards, they ask before acting · /acp auto|off"], ["/permissions", "allow/deny tool rules — /allow /deny <rule>"], ["/impact", "same as /savings — cost-savings analysis"], ["/savings", "cross-session cost-savings analysis + 30d projection"], ["/cache", "serve exact-repeat read-only answers free (on/off/clear)"], ["/models", "list cloud & local models"], ["/api", "drive ANY model via an OpenAI-compatible API (OpenRouter, Groq, …)"], ["/recent", "recently changed files"], ["/keys", "keyboard shortcuts"], ["/docs", "Nexus docs: /docs <topic> or /docs <words> to search every command & key"], ["/gaps", "list TODO/FIXME markers · /gaps plan"], ["/dream", "consolidate the session into NEXUS.md memory"],
      ["/tree", "show the project file tree"], ["/theme", "change the color theme"],
      ["/color", "set the accent color · /color <name|0-255|#hex> · /color reset"], ["/colors", "list accent colors"], ["/gradient", "set the logo gradient · /gradient <theme|reset>"], ["/mouse", "toggle mouse capture · /mouse off to select & copy text"],
      ["/ai-prompt", "AI rewrites & sharpens your prompt, then loads it to edit/send"],
      ["/offline", "local-only privacy lock · /offline on|off"],
      ["/todo", "scan the project for TODO/FIXME/HACK markers (/todo <TAG> filters)"],
      ["/stats", "codebase overview: files, lines & languages, largest files"],
      ["/deps", "dependency hygiene: unused + undeclared package imports"],
      ["/env", "env-var audit: used-but-undocumented vs .env.example"],
      ["/login", "sign in to Darknode: /login <code from the Deck, Settings, Nexus CLI>"], ["/logout", "sign out of Nexus"], ["/whoami", "show the signed-in account"], ["/setup", "install Ollama + pull a local model"],
      ["/restart", "save session, restart Nexus with latest code, resume where you left off"],
      ["/update", "check for & install a newer Nexus (/update apply to install now)"],
      ["/autoupdate", "auto-update on launch: /autoupdate on | check | off"],
      ["/next", "queue a prompt after the current turn (Ctrl+X / Ctrl+S runs it now; clear / rm <n> to manage)"],
      ["/btw", "side question — answered from context, never saved to history"],
      ["/find", "search the whole conversation, tool output included: /find <text> (n/N step through matches, q closes)"], ["/pager", "read the last reply in full, or a tool output: /pager [n] (j/k, space, g/G, / search, q)"],
      ["/compat", "which features this model supports (nothing is hidden)"],
      ["/mode", "capability preset: /mode power|cost|speed|reset (model-compatible only)"],
      ["/god-prompt", "arm max-quality mode for your NEXT message only (gold border, auto-reverts)"],
      ["/autocompact", "auto-shrink the context when it fills up · /autocompact auto|off|<tokens>"],
      ["/recap", "recap this session now · /recap [on|off] toggles the after-task recap"],
      ["/title", "name the terminal tab for this session's topic · /title [text|on|off]"],
      ["/feature", "add/remove your own commands: /feature create <name> <what it does> · /feature remove <name>"],
      ["/open", "live browser view of everything Nexus does: chat, tool calls, terminal, files, agents, cost · /open <tab>"],
      ["/dashboard", "start/stop the localhost web UI — live pipelines, jobs & cowork agents"],
      ["/marketplace", "scaffold a shareable agent/skill package, or install one from a local folder"],
      ["/cron", "scheduled pipeline runs — /cron add \"0 9 * * *\" <goal> · /cron list · /cron remove <id>"],
      ["/expand", "toggle tool-call detail"], ["/vim", "toggle vim modal editing in the input box · /vim on|off"], ["/terminal-setup", "make Shift+Enter insert a newline (per-terminal setup) · /terminal-setup off"], ["/exit", "quit Nexus"],
    ];
    // /help and /keys tables — also feed the Nexus reference the model reads (lib/cli/nexus-docs.js)
    const HELP_SECTIONS = [
      { title: "Session", rows: [["/clear","start a new conversation"],["/chat-clear","clear the screen but keep the conversation in memory"],["/compact","summarize the conversation to free up context"],["/fixshell","repair the engine shell when commands fail with E2BIG, without /clear (check = report only, all = clear every snapshot)"],["/resume","reload the last saved session"],["/export","save the conversation to markdown (/export <file> to pick where)"],["/copy","copy the last reply to the clipboard"],["/undo","revert the last turn's file changes"],["/status","engine, model, tokens & cost"],["/recap","recap the session so far (/recap [on|off] for after-task recaps)"],["/title","name the terminal tab for this topic (/title [text|on|off])"],["/exit","quit Nexus"]] },
      { title: "Model & cost", rows: [["/model","pick the model (lists the catalog)"],["/engine","switch AI backend"],["/effort","thinking level: low … max | ultracode"],["/cost","session cost at exact list prices"],["/budget","set a spend cap in USD"],["/cheap","lossless token savings, zero quality loss"],["/tight","surgical minimal edits (lossless)"],["/cowork","strong model codes, weak model assists"],["/impact","tokens & cost you've saved"]] },
      { title: "Code & repo", rows: [["/diff","colored word-level diff of your changes"],["/commit","write a commit message & commit"],["/review","second opinion from another engine"],["/codereview","parallel reviewers + a verifier per finding, ranked by severity (--fix applies, --comment posts to a PR)"],["/test","generate & run tests for a file"],["/explain","explain the diff or a file in plain English"],["/plan","make & run an editable task checklist"],["/scan","quick TCP port scan of this machine or a domain you proved you own"],["/secrets","scan the repo for leaked credentials"]] },
      { title: "Extend", rows: [["/feature","add your own command: /feature create <name> <what it does>"],["/commands","list your custom project commands"],["/open","live browser view of everything Nexus does · /open <tab>"],["/dashboard","start/stop the localhost web UI"],["/browser","keep the AI's browser invisible (/browser silent|ask|visible), see it with /browser show"],["/settings","all options, neatly arranged"],["/theme","change the color theme"],["/keys","the full keyboard-shortcut list"]] },
      { title: "Input prefixes", rows: [["/command","run a command (type / to browse)"],["@file","attach a file or image (Tab completes the path)"],["!command","run a shell command (output goes to the AI)"],["#note","save a note to memory"]] },
    ];
    const KEY_SECTIONS = [
      { title: "Send & edit", rows: [["Enter","send the message"],["Alt+Enter / Shift+Enter / Ctrl+J","insert a newline"],["Home / End","start / end of the line"],["Ctrl+A / Ctrl+E","start / end of the line"],["Ctrl+← / → · Alt+B / F","jump a word"],["Alt+Backspace · Ctrl+W","delete the word before the cursor"],["Ctrl+U / Ctrl+K","kill to start / end of line"],["Ctrl+Y","yank back what was killed"],["Ctrl+_","undo the last edit"]] },
      { title: "History", rows: [["Ctrl+P / Ctrl+N","previous / next command (your draft is kept)"],["Up / Down (while typing)","step through history"],["Ctrl+R","reverse-search history"]] },
      { title: "Session", rows: [["Shift+Tab","cycle mode: normal / accept edits / plan / bypass"],["Ctrl+O","expand or collapse tool detail"],["Esc","interrupt a running turn"],["Ctrl+X / Ctrl+S","send a typed/queued prompt now (interrupts the current turn)"],["Esc Esc","rewind: undo last turn's file changes + edit the prompt (/redo re-applies)"],["Esc Esc","clear the input (idle)"],["Ctrl+C","interrupt, then clear, then exit"],["Ctrl+D","exit on an empty line"],["Ctrl+G","edit the message in $EDITOR"],["Ctrl+L","redraw the screen"]] },
      { title: "Scroll, select & copy", rows: [["Mouse wheel","scroll the transcript"],["Up / Down (empty input)","recall earlier prompts (the wheel scrolls)"],["PgUp / PgDn","scroll a page"],["Home","jump to the oldest"],["End","jump to the latest"],["Select with the mouse","just drag to select, then copy — the mouse is yours by default"],["/mouse on","re-enable click + wheel capture (selection then needs Shift+drag)"]] },
    ];
    // Custom project slash commands (Claude-Code style): each .md file in
    // .nexus/commands/ or .claude/commands/ becomes /<name>; its body is the prompt,
    // with $ARGUMENTS / $1 $2… substituted from what you type after the command.
    const customCmds = {};
    for (const dir of [path.join(cwd, ".nexus", "commands"), path.join(cwd, ".claude", "commands")]) {
      try { for (const f of fs.readdirSync(dir)) { if (!/\.md$/.test(f)) continue; const nm = "/" + f.replace(/\.md$/, ""); if (customCmds[nm]) continue; const body = fs.readFileSync(path.join(dir, f), "utf8"); const desc = ((body.split("\n").find((l) => l.trim()) || "custom command").replace(/^#+\s*/, "") + " (custom)").slice(0, 52); customCmds[nm] = { body, desc }; } } catch (_) {}
    }
    const _refs = {}; let _refKey = "";
    const nexusRef = (brief) => { const k = Object.keys(customCmds).join(",") + "|" + Object.keys(aliases).join(","); if (_refKey !== k) { _refKey = k; _refs.full = _refs.brief = null; } const slot = brief ? "brief" : "full"; if (!_refs[slot]) { _refs[slot] = NexusDocs.buildReference({ brief: !!brief, cmds: CMDS, help: HELP_SECTIONS, keys: KEY_SECTIONS, side: [...SIDE_CMDS], topics: NEXUS_DOCS, topicOrder: DOC_ORDER, custom: Object.keys(customCmds).map((n) => [n, customCmds[n].desc]).concat(Object.keys(aliases).map((n) => [n, "your alias for: " + aliases[n]])) }); } return _refs[slot]; };
    const allCmds = () => { const base = CMDS.concat(Object.keys(customCmds).map((k) => [k, customCmds[k].desc])); const have = new Set(base.map((c) => c[0])); return base.concat(Object.keys(aliases).filter((k) => !have.has(k)).map((k) => [k, "alias → " + aliases[k]])); }; // aliases show in the menu, so typing one + Enter runs it (not a fuzzy neighbour)
    // Re-scan .nexus/commands + .claude/commands into customCmds (used after /feature
    // create|remove so a new feature is usable immediately, without a restart).
    const reloadCustomCmds = () => {
      for (const k of Object.keys(customCmds)) delete customCmds[k];
      for (const dir of [path.join(cwd, ".nexus", "commands"), path.join(cwd, ".claude", "commands")]) {
        try { for (const f of fs.readdirSync(dir)) { if (!/\.md$/.test(f)) continue; const nm = "/" + f.replace(/\.md$/, ""); if (customCmds[nm]) continue; const body = fs.readFileSync(path.join(dir, f), "utf8"); const desc = ((body.split("\n").find((l) => l.trim()) || "custom command").replace(/^#+\s*/, "") + " (custom)").slice(0, 52); customCmds[nm] = { body, desc }; } } catch (_) {}
      }
      try { cmdSet.clear(); for (const c of allCmds()) cmdSet.add(c[0]); } catch (_) {}
    };
    // ---- MCP servers + hooks (loaded from .nexus/) ----
    const hooks = loadHooks(cwd);
    const policy = loadPolicy(cwd); // enterprise guardrails (.nexus/policy.json)
    const styleMap = allStyles(path.join(cwd, ".nexus", "styles")); // built-in + custom output styles
    const styleDir = (n) => styleMap[n] || "";
    if (style !== "default" && styleMap[style] === undefined) style = "default"; // a saved style this project doesn't have (or an old bad value) would show in the status bar while doing nothing
    // Surgical-edit directive — a LOSSLESS token saver (no quality cost: the edit
    // engine errors on an ambiguous find rather than mis-applying, so a too-short
    // anchor just retries). Keeps diffs minimal instead of rewriting whole lines.
    const ASK_ENGINE_NOTE = "\nYou can ask the operator a question via the mcp__nexus__ask_user tool — it opens a real popup in the Nexus terminal and returns at once: end your turn after asking, and their answer arrives as the next message (pick-one: pass options; pick-many: options + multi:true; free-text: input:true). Use it ONLY when a decision is genuinely theirs (an ambiguous requirement, a destructive/irreversible choice, picking among approaches) — never for something you can decide or look up yourself.";
    const TIGHT_DIR = "Surgical edits (saves tokens, no quality loss): when editing, make the old/find text the SHORTEST span that is still unique — change only what differs; never reproduce a whole line, block or function just to alter a few characters, but keep enough surrounding context to stay unambiguous. Don't paste file contents or long command output back into your reply. When something fails, find the cause and change only that part: never send the same edit, script or command again with a few words different. Put a script longer than about 20 lines in a file and edit the file.";
    const fencedJobs = new Set(); // started in the sandbox: what an AI started there ends with its turn
    const endFenced = () => { const l = [...fencedJobs].filter((id) => (bgJobs.get(id) || {}).status === "running"); fencedJobs.clear(); for (const id of l) bgJobs.stop(id); if (l.length) transcript.push({ role: "system", text: "stopped " + l.join(", ") + ": in the sandbox nothing the AI starts keeps running after its turn. To keep a server running, start it yourself in a terminal." }); };
    const bgJobs = createBgJobs(); // long-running background commands (run_background/check_background)
    const fileGuard = makeFileState(); // stale-write guard: don't let a full overwrite clobber on-disk changes (persists across turns)
    const policyPrompt = () => { const pp = []; if (policy.protectedPaths && policy.protectedPaths.length) pp.push("Never create, edit, move or delete these protected paths: " + policy.protectedPaths.join(", ") + "."); if (policy.deniedCommands && policy.deniedCommands.length) pp.push("Never run commands matching: " + policy.deniedCommands.join(", ") + "."); if (policy.maxFilesPerTurn) pp.push("Change at most " + policy.maxFilesPerTurn + " file(s) per turn."); if (!policy.allowNetwork) pp.push("Do not make network requests."); return pp.length ? "\n\nSECURITY POLICY (enforced — follow exactly):\n- " + pp.join("\n- ") : ""; };
    let mcpServers = []; // connected { name, call, tools } (or { name, error })
    const dropMcp = () => { for (const m of mcpServers) { try { m.cp && m.cp.kill(); } catch (_) {} } mcpServers = []; }; // a reconnect starts new processes: end the old ones, browsers included
    const mcpToolList = () => mcpServers.filter((s) => !s.error).flatMap((s) => (s.tools || []).map((t) => ({ full: "mcp__" + s.name + "__" + t.name, srv: s, name: t.name, desc: t.description || "" })));
    // saved prompt macros (.nexus/snippets.json) + a lightweight local codebase index (.nexus/index.json)
    let snippets = {}; try { snippets = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, ".nexus", "snippets.json"), "utf8"))) || {}; } catch (_) {}
    const saveSnippets = () => { try { ensureNexusDir(cwd); fs.writeFileSync(path.join(cwd, ".nexus", "snippets.json"), JSON.stringify(snippets, null, 2)); } catch (_) {} };
    let plan = []; try { const pj = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, ".nexus", "plan.json"), "utf8"))); if (Array.isArray(pj)) plan = pj; } catch (_) {}
    const savePlan = () => { try { ensureNexusDir(cwd); fs.writeFileSync(path.join(cwd, ".nexus", "plan.json"), JSON.stringify(plan, null, 2)); } catch (_) {} };
    // .nexus/index.json: a BM25 index over ~60-line chunks (lib/nexus/bm25.js). An index from an
    // older Nexus (a per-file keyword list) is ignored until /index is run again.
    let index = null; try { const raw = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, ".nexus", "index.json"), "utf8"))); if (raw && raw.version === bm25.VERSION && raw.docs) index = raw; } catch (_) {}
    const buildIndex = () => { index = require("./lib/nexus/code-search").buildAndSave(cwd); return index.files; };
    // the chunks most relevant to the prompt by BM25, skipping files already pinned or @-mentioned
    // (they are in the prompt anyway): [{ path, start, end, score }]
    const retrieve = (text, k) => { if (!index) return []; return bm25.search(index, text, { k: (k || 3) + 4 }).filter((h) => !pinned.has(h.path) && !text.includes("@" + h.path)).slice(0, k || 3); };
    // ---- repository map: ranked file tree + per-file symbol outline, injected once to orient
    // ANY engine (not just the local one). Built lazily, cached for the session, and invalidated
    // whenever the agent changes the tree. Bounded so a huge repo can't blow the token budget.
    let repoMapCache = null, repoMapBuilt = false, repoMapSent = false, repoMapOn = !!S.map; // repo-map auto-injection off by default (opt in with /map on)
    const buildRepoMapText = (opts) => {
      const SKIP = /(^|\/)(\.git|node_modules|\.nexus|dist|build|out|target|\.cache|\.next|\.nuxt|coverage|__pycache__|\.venv|venv|vendor)(\/|$)/;
      const files = []; let total = 0;
      const walk = (d) => { let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; } for (const e of ents) { const fp = path.join(d, e.name); if (SKIP.test(e.name + (e.isDirectory() ? "/" : ""))) continue; if (e.isDirectory()) { if (files.length < 1200) walk(fp); } else { let st; try { st = fs.statSync(fp); } catch (_) { continue; } if (st.size > 262144) { files.push({ path: path.relative(cwd, fp), size: st.size }); continue; } if (total > 6 * 1024 * 1024) { files.push({ path: path.relative(cwd, fp), size: st.size }); continue; } try { const txt = fs.readFileSync(fp, "utf8"); total += txt.length; files.push({ path: path.relative(cwd, fp), content: txt, size: st.size }); } catch (_) {} } if (files.length >= 1200) return; } };
      walk(cwd);
      const map = buildRepoMap(files, { refs: true, symbolsPerFile: 200 }); // refs: for the task-ranked view
      return { map, text: renderRepoMap(map, { maxFiles: (opts && opts.maxFiles) || 45, maxSymbols: (opts && opts.maxSymbols) || 12 }) };
    };
    const getRepoMap = (opts) => { if (!repoMapBuilt || (opts && opts.fresh)) { try { repoMapCache = buildRepoMapText(opts); } catch (_) { repoMapCache = null; } repoMapBuilt = true; } return repoMapCache; };
    const invalidateRepoMap = () => { repoMapBuilt = false; repoMapCache = null; };
    // The map ranked for one task: personalized PageRank biased to the files read or edited this
    // session and the names and paths in `query`, cut to fit a token budget.
    const rankedRepoMap = (query, opts) => {
      const rm = getRepoMap(opts); if (!rm || !rm.map || !rm.map.fileCount) return null;
      const focus = [...fileGuard._seen.keys()].map((p) => path.relative(cwd, path.resolve(cwd, p)));
      return { map: rm.map, text: renderRanked(rm.map, rankRepoMap(rm.map, { query, focus }), { tokens: 1024 }) };
    };
    // ---- verify: detect this project's own test/build/lint commands from its root files.
    const detectVerify = () => { let entries = []; try { entries = fs.readdirSync(cwd); } catch (_) {} const files = {}; for (const n of ["package.json", "Makefile", "makefile", "GNUmakefile"]) if (entries.includes(n)) { try { files[n] = fs.readFileSync(path.join(cwd, n), "utf8"); } catch (_) {} } return detectProjectCommands(entries, files); };
    // ---- inline markdown / command coloring ----
    const paintCode = (c) => (/(^|\s)(node|npm|npx|git|python3?|pip3?|bash|sh|cd|ls|cat|make|cargo|go|docker|curl|grep|sed|rm|mkdir|chmod|sudo)\b/.test(c) || /\s--?\w/.test(c)) ? blue(c) : mag(c);
    const colorMd = (line, inCode) => { if (inCode) return blue(line); const hm = line.match(/^(#{1,6})\s+(.*)/); if (hm) { const lvl = hm[1].length; const txt = hm[2].replace(/\*\*([^*]+)\*\*/g, "$1").replace(/`([^`]+)`/g, (_, c) => paintCode(c)); return (lvl <= 2 ? bold(cyan("▍ ")) : "  ") + bold(cyan(txt)); } let s = line.replace(/\*\*([^*]+)\*\*/g, (_, c) => "\x1b[1m" + c.replace(/`([^`]+)`/g, (__, ic) => "\x1b[0m" + paintCode(ic) + "\x1b[1m") + "\x1b[0m").replace(/`([^`]+)`/g, (_, c) => paintCode(c)); s = s.replace(/^(\s*)(\d+[.)])(\s)/, (_, sp, n, w) => sp + cyan(n) + w); return s.replace(/^(\s*[-*+]\s)/, (_, b) => cyan(b.replace(/[-*+]/, "•"))); }; // ordered lists keep their numbers
    // Rendered answer rows, memoised per text item: the frame redraws on every
    // keystroke and spinner tick, so re-highlighting unchanged answers is waste.
    const MDC = { inline: (l) => colorMd(l, false), gray, dim, mag, green, yellow, cyan, red, bold, italic: (x) => p("\x1b[3m", x), underline: (x) => p("\x1b[4m", x) };
    const _mdMemo = new WeakMap();
    const mdLines = (owner, text, w) => { const c = owner && _mdMemo.get(owner); if (c && c.w === w && c.text === text) return c.lines; const lines = renderMd(text, w, MDC); if (owner) _mdMemo.set(owner, { w, text, lines }); return lines; };
    // A body row wider than the window is wrapped, never cut at the edge: continuation rows
    // hang under the row's text (past its indent, ╰─ connector, status glyph or diff gutter).
    const FIT_PRE = /^\s*(?:(?:[╰└├│]─*|\d+ [+\- ]|[^\w\s"'`([{<]\s)\s*)*/; // indent, connectors, a diff gutter, or one leading glyph (✓ ✗ ▪ a spinner frame, a bullet)
    const fitRows = (L, from) => {
      const W = Math.max(8, cols() - 2);
      for (let i = from; i < L.length; i++) {
        const s = L[i];
        if (typeof s !== "string" || s.length <= W >> 1) continue; // too short to be wider than W even at 2 cells a char
        const plain = stripA(s);
        if (strWidth(plain) <= W) continue;
        const ind = Math.min(strWidth((plain.match(FIT_PRE) || [""])[0]), W >> 1);
        const rows = ansiWrap(s, W - ind).map((x, k) => (k ? " ".repeat(ind) : "") + x);
        L.splice(i, 1, ...rows);
        i += rows.length - 1;
      }
    };
    const wrap = (text, pre = 2) => ansiWrap(text, Math.max(1, cols() - 2 - pre)); // pre = visible width of the row prefix; body rows hold cols()-2 cells. // ANSI-aware: measures visible width, never slices a color escape, carries color across lines
    // Rendered like Claude Code: gray ※, bold "recap:", italic body, then the disable hint.
    const recapLines = (t) => { const it = (x) => "\x1b[3m" + gray(x) + "\x1b[23m"; return wrap("recap: " + t + " (disable recaps in /config)", 3).map((ln, j) => j ? "  " + it(ln) : gray("※") + " " + bold(gray("recap:")) + it(ln.slice(6))); };
    // ---- tool-card labels (Claude-Code style) ----
    // ---- edit diff: a unified +/- preview for Write/Edit/MultiEdit, the way
    // Claude Code shows an Update card (line counts + red/green lines) instead of
    // raw JSON. Pure + structured here; coloured at render time. ----
    const pairDiff = (oldS, newS) => {
      const a = String(oldS).split("\n"), b = String(newS).split("\n");
      const n = a.length, m = b.length;
      const dp = []; for (let i = 0; i <= n; i++) dp.push(new Array(m + 1).fill(0));
      for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
      const rows = []; let i = 0, j = 0, added = 0, removed = 0;
      while (i < n && j < m) {
        if (a[i] === b[j]) { rows.push({ t: " ", text: a[i] }); i++; j++; }
        else if (dp[i + 1][j] >= dp[i][j + 1]) { rows.push({ t: "-", text: a[i] }); removed++; i++; }
        else { rows.push({ t: "+", text: b[j] }); added++; j++; }
      }
      while (i < n) { rows.push({ t: "-", text: a[i++] }); removed++; }
      while (j < m) { rows.push({ t: "+", text: b[j++] }); added++; }
      return { added, removed, rows };
    };
    // Anchor an edit in the file as it is on disk (the tool event arrives before the edit lands):
    // widen old_string to whole lines, diff those, add 3 context lines each side and number every
    // row (old numbers for -/context, new numbers for +), as Claude Code's Update card does.
    // null when the text isn't found; the caller falls back to an unnumbered diff.
    const hunk = (text, oldS, newS) => {
      const idx = oldS ? text.indexOf(oldS) : -1;
      if (idx < 0) return null;
      const ls = text.lastIndexOf("\n", idx - 1) + 1;
      let le = text.indexOf("\n", idx + oldS.length); if (le < 0) le = text.length;
      const pre = text.slice(ls, idx), post = text.slice(idx + oldS.length, le);
      const d = pairDiff(pre + oldS + post, pre + newS + post);
      const before = text.slice(0, ls).split("\n"); before.pop();
      const after = le < text.length ? text.slice(le + 1).split("\n") : [];
      if (after.length && after[after.length - 1] === "") after.pop();
      const ctxB = before.slice(-3), ctxA = after.slice(0, 3);
      let o = before.length + 1 - ctxB.length, nw = o;
      const rows = ctxB.map((t) => ({ t: " ", text: t, ln: o++ })); nw = o;
      for (const r of d.rows) { if (r.t === " ") { rows.push({ ...r, ln: o++ }); nw++; } else if (r.t === "-") rows.push({ ...r, ln: o++ }); else rows.push({ ...r, ln: nw++ }); }
      for (const t of ctxA) rows.push({ t: " ", text: t, ln: o++ });
      return { added: d.added, removed: d.removed, rows, next: text.slice(0, ls) + pre + newS + post + text.slice(le) };
    };
    const readForDiff = (fp) => { try { const p = require("path").resolve(cwd, String(fp)); if (fs.statSync(p).size > 4e6) return null; return fs.readFileSync(p, "utf8"); } catch (_) { return null; } };
    const editDiff = (name, a) => {
      a = a || {};
      try {
        if (name === "Write") { const ls = String(a.content || "").split("\n"); if (ls.length > 1 && ls[ls.length - 1] === "") ls.pop(); return { added: ls.length, removed: 0, rows: ls.map((text, k) => ({ t: "+", text, ln: k + 1 })) }; }
        const edits = name === "Edit" ? [a] : name === "MultiEdit" && Array.isArray(a.edits) ? a.edits : null;
        if (!edits) return null;
        let text = readForDiff(a.file_path);
        const rows = []; let added = 0, removed = 0;
        for (const e of edits) {
          const h = text != null ? hunk(text, e.old_string || "", e.new_string || "") : null;
          const d = h || pairDiff(e.old_string || "", e.new_string || "");
          if (h) text = h.next; else text = null; // once an edit can't be anchored, later line numbers would be guesses
          if (rows.length) rows.push({ t: "~", text: "" }); rows.push(...d.rows); added += d.added; removed += d.removed;
        }
        return { added, removed, rows };
      } catch (_) {}
      return null;
    };
    const relP = (p) => { p = String(p || ""); try { const r = path.relative(cwd, path.resolve(cwd, p)); return !r || r.startsWith("..") || path.isAbsolute(r) ? p : r; } catch (_) { return p; } };
    const toolLabel = (name, a) => {
      a = a || {};
      if (name === "Write") return "Write(" + relP(a.file_path) + ")";
      if (name === "Edit" || name === "MultiEdit") return "Update(" + relP(a.file_path) + ")";
      if (name === "NotebookEdit") return "Notebook(" + relP(a.notebook_path) + ")";
      if (name === "Read") return "Read(" + relP(a.file_path) + ")";
      if (name === "Bash") return "Bash(" + oneline(a.command, Math.max(40, cols() - 30)) + ")" + (a.run_in_background ? gray(" &") : "");
      if (name === "Grep" || name === "Glob") return "Search(pattern: \"" + oneline(a.pattern, 40) + "\"" + (a.path ? ", path: \"" + relP(a.path) + "\"" : "") + ")";
      if (name === "Task" || name === "Agent") return name + "(" + oneline(a.subagent_type || a.description || "agent", 30) + ")";
      if (name === "Workflow") return "Workflow(" + oneline(a.name || (String(a.script || "").match(/name:\s*['"]([^'"]+)/) || [])[1] || "script", 30) + ")";
      if (name === "WebFetch") return "Fetch(" + oneline(a.url, 36) + ")";
      if (name === "WebSearch") return "Search(" + oneline(a.query, 34) + ")";
      if (name === "TodoWrite") return "Update Todos";
      if (name === "TaskCreate" || name === "TaskUpdate") return "Plan(update)";
      if (String(name).startsWith("mcp__")) return String(name).replace(/^mcp__/, "").replace(/__/, ":") + "()";
      const v = Object.values(a)[0]; return name + "(" + (v != null ? oneline(String(v), 34) : "") + ")";
    };
    const resultText = (c) => { if (c == null) return ""; if (typeof c === "string") return c; if (Array.isArray(c)) return c.map((x) => (x && x.text) || (typeof x === "string" ? x : "")).join(" "); return String(c); };
    // ---- transcript block accessors ----
    const cur = () => transcript[transcript.length - 1];
    const ensureText = (b) => { if (!b) b = cur(); if (!b.items) b.items = []; let last = b.items[b.items.length - 1]; if (!last || last.type !== "text") { last = { type: "text", full: "", shown: 0 }; b.items.push(last); } return last; };
    // ---- render body ----
    // Darknode logo — the official 2x2 mark (four navy rounded boxes, one yellow).
    //   index 0 1   (TL TR)
    //         2 3   (BL BR)   clockwise from BR: 3 -> 2 -> 0 -> 1 -> 3
    // Darknode logo for the terminal — the official 2x2 mark, drawn with NO
    // background tile (a black border would be invisible on a dark terminal, so
    // the outlines are a light grey that reads on any background). Four rounded,
    // square boxes; the bottom-right one is the solid brand-amber square. Each
    // box is 6 cells wide x 3 tall so it looks square (terminal cells are ~1:2).
    // #ffaa00 is the brand amber.
    // Working animation — a twinkling star that spins up from a faint point to a
    // full eight-point burst and back, its colour riding the active theme's logo
    // gradient (dim end -> bright end) so it always matches /theme and /gradient.
    // Wall-clock driven so the cadence stays steady and frameDiff rewrites only
    // the one cell that changes each tick.
    // Working animation: the Darknode 2x2 mark in one cell, its lit quadrant walking
    // clockwise in the accent colour. Wall-clock driven, so frameDiff rewrites one cell.
    const workGlyph = () => cyan(orbitGlyph(Date.now(), 110));
    // Launch intro: the amber box walks once round the mark in the welcome header, then
    // settles bottom-right where the real logo has it. markLit is part of the body signature.
    let markLit = 3;
    // One welcome tip chosen once per session (stable across every render so the
    // card never flickers), rotated by start time for a little variety.
    const _welcomeTip = NEXUS_TIPS[Math.floor(Date.now() / 1000) % NEXUS_TIPS.length];
    // Memoize the fully-rendered transcript while idle. bodyLines re-wraps every
    // message (ANSI, diffs, tool cards) on each paint — O(transcript) — and every
    // keystroke paints, so a long session (common after /restart resumes one) made
    // held-key input lag: each repeat paid a full rebuild. Typing never changes the
    // transcript, so when !busy we reuse the cached lines and only the composer
    // repaints. We skip the cache while busy/compacting (live spinners, streaming
    // text, running-tool timers) and key the cache on everything bodyLines reads.
    const _bodySig = () => {
      const m = transcript[transcript.length - 1];
      let last = "";
      if (m) { last = (m.role || "") + ":" + (m.text ? m.text.length : 0); if (m.items) { last += ":" + m.items.length; for (const it of m.items) last += "," + (it.status || "") + "." + (it.label ? it.label.length : 0) + "." + (it.detail ? it.detail.length : 0) + "." + (it.result ? String(it.result).length : 0) + "." + (it.diff ? it.diff.length : 0) + (it.type === "text" ? "." + String(it.full || "").length + "/" + (it.shown | 0) : ""); } } // text progress too: an async command (/commit, /review ...) fills its reply after the turn ends, and a stale cache hid it
      return markLit + "|" + transcript.length + "|" + cols() + "|" + (expanded ? 1 : 0) + "|" + (useColor ? 1 : 0) + "|" + effort + "|" + engine + "|" + shownModel() + "|" + guard + "|" + (gitBranch || "") + "|" + mcpServers.filter((s) => s && !s.error).length + "|" + (_welcomeTip || "") + "|" + nextQueue.length + "/" + nextQueue.join("\u0001").length + "|" + last;
    };
    let _blCache = null, _blSig = "";
    // Per-message memo for the BUSY path. The whole-transcript cache above is off
    // while a turn runs (spinners, streaming), so each keystroke re-wrapped every
    // message — ~240ms/key on a long session. A finished message renders the same
    // until the width/colours/expand state change, so cache its lines per object
    // and re-render only live ones (the running turn, running tools, text still
    // revealing). WeakMap: dropped messages free their lines.
    const _msgCache = new WeakMap();
    const _itemRows = require("./lib/cli/item-rows.js").createItemRows(); // the same memo per item, for the reply still being written
    let _pre = null; // settled-prefix lines reused while a turn runs (see bodyLines)
    const _scrollAnchor = { n: 0, cols: 0 };
    // Serialized size of a finished tool's input, memoized: re-stringifying every
    // tool call's input on every frame was most of a busy render on a long session.
    const _inLen = new WeakMap();
    const inputLen = (o) => { if (!o || typeof o !== "object") return o ? String(o).length : 0; let n = _inLen.get(o); if (n === undefined) { n = JSON.stringify(o).length; _inLen.set(o, n); } return n; };
    const _msgSig = (m, g) => {
      if (!m || m._live || m.role === "art" || m.role === "plan" || (busy && m === cur())) return null;
      let sg = g + "|" + (m.role || "") + "|" + (m.text == null ? -1 : String(m.text).length) + "|" + (Array.isArray(m.lines) ? m.lines.length + ":" + m.lines.join("").length : "") + "|" + (m.summary ? String(m.summary).length : 0) + "|" + (m.recap ? JSON.stringify(m.recap).length : 0) + "|" + (m.auto ? 1 : 0) + "|" + (m.before || 0);
      if (m.items) for (const it of m.items) {
        if (it.status === "run" || it.status === "wait" || (it.type === "text" && it.full != null && (it.shown | 0) < String(it.full).length)) return null; // still live (only text items typewrite; thinking has no `shown`)
        sg += "," + (it.type || "") + "." + (it.status || "") + "." + (it.full != null ? String(it.full).length : 0) + "." + (it.label ? it.label.length : 0) + "." + (it.detail ? String(it.detail).length : 0) + "." + (it.result ? String(it.result).length : 0) + "." + (it.diff ? it.diff.length : 0) + "." + (it.end || 0) + "." + (it.interrupted ? 1 : 0) + "." + inputLen(it.input);
      }
      return sg;
    };
    const bodyLines = (list) => {
      const _sig = (list || busy || compact.on) ? null : _bodySig();
      if (_sig !== null && _blCache && _sig === _blSig) return _blCache;
      const _g = cols() + "|" + (expanded ? 1 : 0) + "|" + (useColor ? 1 : 0) + "|" + A.cyan + "|" + GRAD.join(",") + "|" + effort + "|" + engine + "|" + guard;
      let _pend = null; // the message rendered last iteration: store its lines once we know where they end (branches `continue`)
      let _fitFrom = 0; // rows before this index are already fitted to the window (fitRows)
      const _fit = () => { fitRows(L, _fitFrom); _fitFrom = L.length; };
      const _flush = () => { if (_pend) { _msgCache.set(_pend.m, { sig: _pend.sig, lines: L.slice(_pend.from) }); _pend = null; } };
      // A running turn re-renders ~20x a second, and re-signing every message of a
      // long (restored) session each frame starved the key handler: typing and
      // Backspace lagged. While busy, the settled messages before the last few
      // reuse their joined lines, re-checked against their signatures once a second.
      const _src = list || transcript, _now = Date.now(), _hot = _src.length - 4;
      let _reuse = busy && !list && _pre && _pre.g === _g && _pre.n <= _hot;
      if (_reuse && _now - _pre.at >= 1000) { for (let i = 0; i < _pre.n && _reuse; i++) if (_src[i] !== _pre.msgs[i] || _msgSig(_src[i], _g) !== _pre.sigs[i]) _reuse = false; if (_reuse) _pre.at = _now; }
      else if (_reuse && _src[_pre.n - 1] !== _pre.msgs[_pre.n - 1]) _reuse = false;
      const L = _reuse ? _pre.lines.slice() : [];
      _fitFrom = L.length; // a reused prefix was fitted when it was built
      let _preOk = !_reuse; // a full pass may save the prefix only if every message in it was cacheable (nothing live)
      const _pms = [], _psg = [];
      for (let _mi = _reuse ? _pre.n : 0; _mi < _src.length; _mi++) {
        const m = _src[_mi];
        _fit(); // the previous message's rows, before they are cached
        _flush();
        if (_preOk && busy && !list && _mi === _hot) _pre = { g: _g, n: _mi, msgs: _pms, sigs: _psg, lines: L.slice(), at: _now };
        const _ms = _msgSig(m, _g);
        if (_mi < _hot) { if (_ms === null) _preOk = false; else { _pms.push(m); _psg.push(_ms); } }
        if (_ms !== null) { const c = _msgCache.get(m); if (c && c.sig === _ms) { for (const x of c.lines) L.push(x); _fitFrom = L.length; continue; } _pend = { m, sig: _ms, from: L.length }; }
        if (m.role === "art") {
          // Welcome card: product + tagline + version, a labelled session summary
          // (model/engine/project/context), and a two-column quick-start grid that
          // also surfaces the customization commands (/settings, /theme). One
          // accent colour, no gradients.
          const paint = useColor ? { brand: (t) => bold(t), border: gray, muted: gray, faint: (t) => dim(gray(t)), accent: (t) => cyan(t), label: (t) => gray(t), key: (t) => cyan(t), box: (t) => "\x1b[38;5;250m" + t + "\x1b[0m", lit: (t) => "\x1b[38;5;214m" + t + "\x1b[0m" } : null;
          const _liveMcp = mcpServers.filter((s) => s && !s.error).length;
          const cardLines = welcomeCard({
            version: VERSION, model: modelLabel(shownModel()), engineLabel: (ENGINES[engine] || {}).label || engine,
            cwd, branch: gitBranch, home: os.homedir(), cols: cols(), paint,
            effort: (ENGINES[engine] && ENGINES[engine].kind === "stream" && effort) ? effortLabel(effort) : "",
            contextLabel: Math.round((sess.ctxWindow || 200000) / 1000) + "K",
            guard: guard === "enforce" ? "on" : guard,
            mcp: _liveMcp, tip: _welcomeTip, lit: markLit,
          });
          for (const ln of cardLines) L.push(ln);
          continue;
        }
        if (m.role === "diff") {
          const raw = sanitizeTerm(String(m.text).replace(/\r/g, ""), true).split("\n"); // repo file text: escapes would also throw off the width math
          let k = 0;
          while (k < raw.length) {
            const ln = raw[k];
            if (/^diff --git /.test(ln)) { const f = ln.replace(/^diff --git a\/(\S+).*$/, "$1"); L.push(""); L.push(bold(cyan("╭─ " + f))); k++; continue; }
            if (/^(index |new file|deleted file|similarity|rename |old mode|new mode|Binary )/.test(ln)) { L.push(dim(gray(ln))); k++; continue; }
            if (/^\+\+\+ |^--- /.test(ln)) { k++; continue; }          // file markers folded into the header above
            if (/^@@/.test(ln)) { L.push(bold(cyan(ln))); k++; continue; }
            if (/^-/.test(ln)) {
              const dels = []; while (k < raw.length && /^-/.test(raw[k]) && !/^--- /.test(raw[k])) dels.push(raw[k++]);
              const adds = []; while (k < raw.length && /^\+/.test(raw[k]) && !/^\+\+\+ /.test(raw[k])) adds.push(raw[k++]);
              if (dels.length && adds.length && dels.length === adds.length) {
                for (let p = 0; p < dels.length; p++) { const [ms, ps] = wordHi(dels[p].slice(1), adds[p].slice(1)); L.push(red("-") + ms); L.push(green("+") + ps); } // paired edit: highlight the changed words
              } else { for (const d of dels) L.push(red(d)); for (const a of adds) L.push(green(a)); }
              continue;
            }
            if (/^\+/.test(ln)) { L.push(green(ln)); k++; continue; }
            L.push(dim(gray(ln))); k++;                        // context: dimmed so +/- pop
          }
          L.push(""); continue;
        }
        if (m.role === "plan") { const done = plan.filter((t) => t.done).length; L.push(bold(cyan("plan")) + gray("  " + done + "/" + plan.length + " done  ·  /plan run to execute")); if (!plan.length) L.push(gray("│ ") + gray("(empty)")); for (let i = 0; i < plan.length; i++) { const t = plan[i]; const box = t.running ? yellow("[~]") : t.done ? green("[x]") : gray("[ ]"); const _pw = wrap((i + 1) + ". " + t.text); for (let j = 0; j < _pw.length; j++) L.push(gray("│ ") + (j === 0 ? box + " " : "    ") + colorMd(_pw[j], false)); } L.push(""); continue; }
        // A multi-line info panel (/mcp, /status, /doctor, /cost, /context, help …) is framed with
        // a left rail so it reads as a card, cohesive with the welcome card and the scroll rail; a
        // short one-line notice stays an indented dim line. The rail is the same 2 columns the old
        // indent used, so wrap/clip widths are unchanged.
        if (m.role === "compacted") {
          L.push(CompactAnim.doneRow({ before: m.before, auto: m.auto, hasSummary: !!m.summary, expanded, colors: { cyan, gray, bold, dim, mag } })); // the condenser's closed frame ┣╋┫
          if (expanded && m.summary) for (const ln of wrap(m.summary)) L.push(mag("┃ ") + gray(ln));
          L.push(""); continue;
        }
        if (m.role === "recap") { recapLines(m.text).forEach((x) => L.push(x)); L.push(""); continue; }
        if (m.role === "system") { if (m.lines) for (const ln of m.lines) L.push(gray("│ ") + ln); else for (const ln of wrap(m.text)) L.push("  " + ln); L.push(""); continue; }
        if (m.role === "user") {
          const w = wrap(m.text);
          // the submitted prompt: an accent bar down its left edge, text in bold
          L.push(cyan("▌") + " " + bold(w[0] || ""));
          for (let i = 1; i < w.length; i++) L.push(cyan("▌") + " " + bold(w[i]));
          L.push(""); continue;
        }
        // nexus turn: ordered items. Each text block opens with a plain bullet,
        // each tool call with a status dot and a one-line result summary below it.
        { let prevType = "";
        for (let ii = 0; ii < (m.items || []).length; ii++) { const it = m.items[ii];
          _fit(); // the rows before this item, so the ones kept for it are its own
          const _ig = _g + "|" + (prevType ? 1 : 0), _kept = _ms === null ? _itemRows.get(it, _ig) : null; // only a live message needs this: a settled one is kept whole
          if (_kept) { for (const x of _kept.lines) L.push(x); _fitFrom = L.length; prevType = _kept.prev; continue; }
          const _itFrom = L.length;
          if (it.type === "text") {
            if (prevType) L.push("");
            const vis = it.full.slice(0, it.shown);
            let first = true;
            for (const ln of mdLines(it, vis, Math.max(1, cols() - 4))) { const lead = first && stripA(ln).trim() ? cyan("▪") + " " : "  "; if (stripA(ln).trim()) first = false; L.push(lead + ln); }
            prevType = "text";
          } else if (it.type === "thinking") {
            if (prevType) L.push("");
            L.push(dim(gray("· thinking" + (expanded ? "" : "  ctrl+o to read"))));
            if (expanded) for (const ln of wrap(it.full).slice(0, 24)) L.push("  " + dim(gray(ln)));
            prevType = "thinking";
          } else if (it.type === "note") { // a dim in-turn notice (loop guard)
            if (prevType) L.push("");
            for (const ln of wrap(it.text, 3)) L.push("  " + dim(gray(ln)));
            prevType = "note";
          } else if (it.type === "tool") {
            if (prevType) L.push("");
            const dot = it.status === "run" || it.status === "wait" ? workGlyph() : it.status === "err" ? red("✗") : green("✓");
            const rawSec = it.end ? (it.end - it.start) / 1000 : (Date.now() - it.start) / 1000;
            const secs = rawSec < 0.1 ? "<0.1s" : fmtDur(rawSec);
            const _lp = it.label.indexOf("(");
            L.push(dot + " " + (_lp > 0 && /\)$/.test(stripA(it.label)) ? bold(it.label.slice(0, _lp)) + it.label.slice(_lp) : bold(it.label)) + gray("  " + secs));
            const done = it.status === "ok" || it.status === "err";
            // Edit/Write: a red/green diff card (Claude Code's Update look) instead of raw JSON.
            if (it.diff && it.status !== "err") {
              const d = it.diff, dw = Math.max(12, Math.min(cols() - 7, 120));
              const _pl = (n, w) => n + " " + w + (n === 1 ? "" : "s"), _fn = (it.label.match(/\((.*)\)$/) || [])[1] || "file";
              const cnt = /^Write\(/.test(it.label) ? "Wrote " + _pl(d.added, "line") + " to " + bold(_fn) : !(d.added + d.removed) ? "No changes to " + bold(_fn) : "Updated " + bold(_fn) + " with " + [d.added ? _pl(d.added, "addition") : "", d.removed ? _pl(d.removed, "removal") : ""].filter(Boolean).join(" and ");
              L.push("  " + gray("╰─") + " " + cnt);
              const cap = expanded ? 200 : 16;
              const rows = d.rows.slice(0, cap);
              const gw = rows.reduce((w, r) => Math.max(w, r.ln ? String(r.ln).length : 0), 0); // line-number gutter (0 = no numbers known)
              const tx = (r) => String(r.text).replace(/\t/g, "  ");
              // Pair a run of k removed lines with the k added lines right after it, so the
              // words that changed inside each pair get a brighter background.
              const hiw = new Map();
              if (useColor) for (let p = 0; p < rows.length;) {
                if (rows[p].t !== "-") { p++; continue; }
                let q = p; while (q < rows.length && rows[q].t === "-") q++;
                let e = q; while (e < rows.length && rows[e].t === "+") e++;
                if (e - q === q - p) for (let k = 0; k < q - p; k++) { const f = wordFlags(tx(rows[p + k]), tx(rows[q + k])); if (f) { hiw.set(p + k, [f.at, f.af]); hiw.set(q + k, [f.bt, f.bf]); } }
                p = e;
              }
              rows.forEach((r, ri) => {
                if (r.t === "~") { L.push("     " + gray("⋯")); return; }
                const head = (gw ? (r.ln ? String(r.ln) : "").padStart(gw) + " " : "") + r.t + " ";
                const base = r.t === "+" ? CC_DIFF.add : CC_DIFF.del, word = r.t === "+" ? CC_DIFF.addWord : CC_DIFF.delWord;
                const hw = hiw.get(ri);
                const txt = hw ? hw[0].map((tok, k) => hw[1][k] ? base + tok : word + tok).join("") + base : tx(r);
                // a code line longer than the card wraps under the gutter instead of being cut at the edge
                const segs = head.length + strWidth(tx(r)) > dw ? ansiWrap(txt, Math.max(4, dw - head.length)) : [txt];
                segs.forEach((sg, k) => {
                  const vis = head.length + strWidth(stripA(sg));
                  const padded = (k ? " ".repeat(head.length) : head) + sg + (useColor && r.t !== " " ? base : "") + " ".repeat(Math.max(0, dw - vis));
                  if (!useColor) { L.push("     " + padded); return; }
                  if (r.t === "+" || r.t === "-") L.push("     " + base + padded + "\x1b[0m");
                  else L.push("     " + gray(padded));
                });
              });
              if (d.rows.length > cap) L.push(gray("     … +" + (d.rows.length - cap) + " more line" + (d.rows.length - cap > 1 ? "s" : "") + " (ctrl+o to expand)"));
            } else if (done && (it.result !== undefined || it.input || it.interrupted)) {
              // Claude Code's result line: "Read 42 lines", first lines of output, "Found 3 files",
              // a todo checklist, red "Error: …" — not the raw tool JSON.
              const v = toolResultView(it.name, it.input, it.result !== undefined ? it.result : it.detail, { isError: it.status === "err" && !it.interrupted, interrupted: it.interrupted, expanded, secs });
              let first = true;
              const pre = () => { const p = first ? "  " + gray("╰─") + " " : "     "; first = false; return p; };
              for (const ln of v.lines) {
                if (ln.k === "todo") { L.push(pre() + (ln.s === "done" ? gray("☒ ") + dim(strike(ln.text)) : ln.s === "active" ? bold("☐ " + ln.text) : "☐ " + ln.text)); continue; }
                const _ws = wrap(stripA(ln.text), 5), _cap = expanded ? 40 : ln.k === "err" ? 4 : 2, _shown = _ws.slice(0, _cap);
                if (_ws.length > _cap) { const _l = _shown[_cap - 1]; _shown[_cap - 1] = (strWidth(_l) + 2 <= Math.max(1, cols() - 7) ? _l : _l.slice(0, -2)) + " …"; } // a line cut by the collapsed view says so (ctrl+o shows it all)
                for (const w of _shown) L.push(pre() + (ln.k === "err" ? red(w) : ln.k === "out" ? w : gray(w)));
              }
              if (v.more) L.push(gray("     … +" + v.more + " line" + (v.more > 1 ? "s" : "") + " (ctrl+o to expand · /pager to read all)"));
            } else if (it.status === "run" && (it.name === "Bash" || it.name === "run_command")) {
              // live tail: the last lines the command printed, so you can see what it is doing right now
              const tl = it.live ? Tail.tailLines(it.live, expanded ? 12 : 3) : [];
              if (!tl.length) L.push("  " + gray("╰─") + " " + gray("Running…"));
              tl.forEach((x, k) => wrap(x, 5).slice(0, expanded ? 6 : 2).forEach((w, j) => L.push((k || j ? "     " : "  " + gray("╰─") + " ") + dim(w)))); // a long output line wraps (2 rows; ctrl+o shows more)
              const seen = it.live ? Tail.lineCount(it.live) : 0;
              if (seen > tl.length) L.push(gray("     " + seen.toLocaleString("en-US") + " lines so far · /pager to read all"));
            } else if (it.detail && (done || expanded)) {
              const dl = wrap(stripA(it.detail), 5).filter((x) => x.trim());
              const n = expanded ? 8 : 1;
              dl.slice(0, n).forEach((x, k) => L.push((k ? "     " : "  " + cyan("╰─") + " ") + gray(x)));
              if (dl.length > n) L.push(gray("     … +" + (dl.length - n) + " line" + (dl.length - n > 1 ? "s" : "") + " (ctrl+o to expand)"));
            }
            prevType = "tool";
          }
          if (_ms === null) { _fit(); _itemRows.keep(it, _ig, L.slice(_itFrom), prevType); }
        } }
        // live status line while this turn is running
        if (busy && m === cur()) {
          const el = Math.round((Date.now() - busyStart) / 1000);
          const tok = sess.liveOut ? " · " + fmtK(sess.liveOut) + " tokens" : "";
          const et = ENGINE_TIPS[engine] || [], tips = [];
          for (let k = 0; k < Math.max(NEXUS_TIPS.length, et.length); k++) { if (et[k]) tips.push(et[k]); if (NEXUS_TIPS[k]) tips.push(NEXUS_TIPS[k]); } // interleave so an engine-specific tip shows first
          L.push("");
          L.push(workGlyph() + " " + cyan(fitWidth(busyWord || activityLabel(m.items), 160)) + gray("   " + fmtElapsed(el) + tok + "  ·  esc to stop"));
          if (tips.length) wrap("tip  " + tips[Math.floor(el / 6) % tips.length], 5).forEach((x, k) => L.push((k ? "     " : "  " + gray("╰─ ")) + dim(gray(x)))); // wrapped, not cut, on a narrow window
        } else if (m.summary) {
          wrap(m.summary, 6).forEach((x, k) => L.push((k ? "     " : "  " + cyan("╰─") + " ") + gray(x))); // 6, not 5: a column of air before the scroll rail
        }
        if (m.recap && !(busy && m === cur())) recapLines(m.recap).forEach((x) => L.push(x));
        L.push("");
      }
      _fit();
      _flush();
      if (list) return L; // an agent's conversation: just its messages, no live turn status
      // Idle home: while the chat is still empty (only the welcome card), fill the
      // screen below it with a gradient NEXUS wordmark, a few real starter prompts
      // and a live project pulse — so a fresh session reads as a product, not a void.
      if (transcript.length === 1 && transcript[0].role === "art" && !busy) {
        loadIdleInfo();
        const paint = useColor ? { accent: (t) => cyan(t), muted: gray, faint: (t) => dim(gray(t)), key: (t) => cyan(t) } : null;
        const project = gitBranch ? { name: base(cwd), branch: gitBranch.replace(/\*$/, ""), dirty: /\*$/.test(gitBranch), files: idleInfo ? idleInfo.files : undefined, commits: idleInfo ? idleInfo.commits : undefined, last: idleInfo ? idleInfo.last : undefined } : null;
        for (const ln of idleHome({ cols: cols(), paint, project })) L.push(ln);
      }
      // Live task panel (todo_write) — a persistent checklist like Claude Code's
      // TodoWrite, shown at the bottom of the transcript while any task is open.
      if (AGENT_TODOS.length && AGENT_TODOS.some((t) => t.status !== "done")) {
        const doneN = AGENT_TODOS.filter((t) => t.status === "done").length;
        L.push(""); L.push(bold(cyan("Tasks")) + gray("  " + doneN + "/" + AGENT_TODOS.length + " done"));
        const cap = 8;
        AGENT_TODOS.slice(0, cap).forEach((t) => {
          const box = t.status === "done" ? green("[x]") : t.status === "in_progress" ? yellow("[~]") : gray("[ ]");
          const paint = t.status === "done" ? gray : t.status === "in_progress" ? bold : (s) => s;
          const w = wrap(t.content, 6);
          L.push(gray("│ ") + box + " " + paint(w[0] || ""));
          for (let i = 1; i < w.length; i++) L.push(gray("│ ") + "    " + paint(w[i]));
        });
        if (AGENT_TODOS.length > cap) L.push(gray("│ ") + gray("… +" + (AGENT_TODOS.length - cap) + " more"));
        L.push("");
      }
      // Queued prompts — pinned at the very bottom of the body (so they always sit
      // directly under the current work, in order, even across a compaction) rather
      // than injected into the transcript history. Dimmed grey block + a queued tag.
      if (nextQueue.length) {
        L.push("");
        const _uw = Math.max(0, cols() - 3);
        const qhl = (c) => "\x1b[48;5;236m" + String(c).replace(/\x1b\[0m/g, "\x1b[0m\x1b[48;5;236m") + " ".repeat(Math.max(0, _uw - strWidth(c))) + " \x1b[0m";
        nextQueue.forEach((q, i) => {
          const w = wrap(q);
          const tag = gray("  · queued" + (nextQueue.length > 1 ? " " + (i + 1) + "/" + nextQueue.length : ""));
          const fits = 2 + strWidth(w[w.length - 1] || "") + strWidth(tag) <= _uw; // a tag that would run past the edge gets its own row instead of being clipped
          L.push(qhl(dim(cyan("❯ ")) + gray(w[0] || "") + (w.length === 1 && fits ? tag : "")));
          for (let k = 1; k < w.length; k++) L.push(qhl("  " + gray(w[k]) + (k === w.length - 1 && fits ? tag : "")));
          if (!fits) L.push(qhl("  " + gray(stripA(tag).trim())));
        });
        if (busy) L.push(gray("  Ctrl+X / Ctrl+S runs " + (nextQueue.length > 1 ? "the next one" : "it") + " now"));
      }
      // live compaction: the Nexus "condenser" — a bar squeezed from both ends into a core (lib/cli/compact-anim.js)
      if (compact.on) {
        L.push("");
        for (const r of CompactAnim.compactRows({ now: Date.now(), start: compact.start, tok: compact.tok, before: compact.cur && compact.cur.before, width: cols() - 2, colors: { cyan, gray, bold, dim, mag } })) L.push(r);
      }
      _fit();
      if (_sig !== null) { _blCache = L; _blSig = _sig; }
      return L;
    };
    // ---- status + hint bars ----
    const statusBar = (asParts) => {
      const ctxW = sess.ctxWindow || 200000;
      const pct = Math.min(100, Math.round((sess.ctxUsed / ctxW) * 100));
      const pc = pct >= 80 ? red : pct >= 50 ? yellow : gray;
      // Quiet by design: model (with version) and effort, context use, spend on
      // API billing. Everything else appears only while it is switched on.
      const parts = [];
      const mLabel = modelLabel(shownModel()) || engine;
      parts.push(mLabel + (mLabel && ENGINES[engine] && ENGINES[engine].kind === "stream" && effort ? gray(" · ") + effortLabel(effort) : ""));
      parts.push(pc(pct + "% context"));
      { const _ca = compactAt(); if (_ca > 0 && sess.ctxUsed != null) { const _u = Math.max(0, Math.min(100, Math.round((1 - sess.ctxUsed / _ca) * 100))); if (_u < 100) parts.push((_u <= 15 ? yellow : gray)(_u + "% until auto-compact")); } } // hide the redundant "100% until auto-compact" chip on a fresh/near-empty session (it duplicates "N% context")
      if (PAID[engine]) { const isSubscription = engine === "codex" && CODEX_LOCAL.authMode ? onPlan(engine) : (onPlan(engine) || (!process.env.ANTHROPIC_API_KEY && !process.env.OPENAI_API_KEY)); if (isSubscription) { /* subscription: nothing to show */ } else { const c = costCap && sess.cost >= costCap ? red : green; const est = !ENGINES[engine] || ENGINES[engine].kind !== "stream"; parts.push(sess.cost ? c((est ? "~$" : "$") + sess.cost.toFixed(4)) + (costCap ? gray("/" + costCap.toFixed(2)) : "") : gray("subscription")); } }
      
      if (web.chip()) parts.push(cyan(web.chip()));
      if (gitBranch) parts.push(gray(gitBranch));
      if (nextQueue.length) parts.push(cyan(nextQueue.length + " queued"));
      if (runningShells) parts.push(yellow(runningShells + " shell" + (runningShells > 1 ? "s" : "")));
      if (bgJobs.running()) parts.push(cyan(bgJobs.running() + " bg"));
      if (activeAgents) parts.push(mag(activeAgents + " agent" + (activeAgents > 1 ? "s" : "")));
      if (engine === "claude") { const wc = CacheWarm.chip(CacheWarm.cacheState({ lastAt: cacheWarm.lastAt, ttl: cacheWarm.ttl, now: Date.now() }), { green, yellow, dim: gray }); if (wc) parts.push(wc); }
      if (rate && rate.status && rate.status !== "allowed") parts.push(red("rate-limited"));
      else if (rate && rate.isUsingOverage) parts.push(yellow("overage"));
      if (pinned.size) parts.push(cyan(pinned.size + " pinned"));
      if (redact) parts.push(yellow("redact"));
      if (offline) parts.push(green("offline"));
      if (guard !== "enforce") parts.push((guard === "off" ? red : yellow)("guard:" + guard));
      if (cowork.on) parts.push(mag("cowork " + cowork.strong.replace(/^claude-|-\d.*$/g, "") + "→" + cowork.weak.replace(/^claude-|-\d.*$/g, "")));
      if (lean) parts.push(green("lean"));
      if (style && style !== "default") parts.push(cyan("style:" + style));
      if (fallback) parts.push(gray("fb:" + fallback.replace(/^claude-|-\d.*$/g, "")));
      return asParts ? parts : parts.join(gray("  ·  "));
    };
    let hintIsMode = false; // set by hint() when the left footer is showing the permission mode
    const hint = (room) => {
      hintIsMode = false;
      if (composer.searchMode) return yellow("reverse search: ") + bold(composer.searchQuery) + gray("   ctrl+r older · enter accept · esc cancel");
      if (pasteNotice) return yellow("paste: ") + pasteNotice;
      if (linkNotice) return (linkNotice.ok ? green : yellow)(linkNotice.text);
      if (pendingLink && !input) return yellow("press o to open ") + oneline(pendingLink.url, Math.max(20, (room || cols()) - 18));
      if (slashMatches().length || argMatches().length) { const full = "↑↓ select · tab complete · enter run · esc dismiss"; return gray(room != null && strWidth(full) > room ? "↑↓ select · enter run · esc" : full); }
      // persistent vim-mode tag whenever /vim is on (NORMAL is attention-grabbing)
      const vtag = composer.vim ? (composer.vimMode === "normal" ? bold(yellow("-- NORMAL --")) : green("-- INSERT --")) + gray(" · ") : "";
      if (scroll > 0) return vtag + yellow(scroll + " line" + (scroll > 1 ? "s" : "") + " below") + gray("  ·  pgup/pgdn scroll · end jump to latest");
      // the mode is safety state: on a narrow terminal the "(shift+tab…)" tip goes first, never the mode itself
      const md = (lab) => (hintIsMode = true, vtag + lab) + (room == null || strWidth(stripA(vtag + lab)) + 22 <= room ? gray("  (shift+tab to cycle)") : "");
      if (mode === 1) return md(green("⏵ accept edits on"));
      if (mode === 2) return md(cyan("⏸ plan mode on"));
      if (mode === 3) return md(bold(red("⏵⏵ bypass permissions on")));
      return vtag + gray(composer.vim ? "esc: normal · i: insert · ? for shortcuts" : "? for shortcuts");
    };
    // matching slash commands for the popup menu (active when the input is a bare /command being typed)
    // Fuzzy command matching: prefer prefix hits, then subsequence (e.g. /cmt -> /commit,
    // /lgn -> /login), ranked by how tightly the typed letters cluster in the name.
    const fuzzyCmds = (q) => {
      q = q.toLowerCase(); const cmds = allCmds();
      const pre = cmds.filter((c) => c[0].startsWith(q));
      if (pre.length) return pre.sort((a, b) => (b[0] === q) - (a[0] === q)); // an exact name always wins (typing /cheap must not run /cheaper, the old /costtips alias)
      const needle = q.replace(/^\//, ""); if (!needle) return [];
      const scored = [];
      for (const c of cmds) {
        const name = c[0].slice(1); let i = 0, first = -1, last = -1;
        for (let k = 0; k < name.length && i < needle.length; k++) if (name[k] === needle[i]) { if (first < 0) first = k; last = k; i++; }
        if (i === needle.length) scored.push([(last - first) + first * 0.5, c]); // tighter + earlier = better
      }
      return scored.sort((a, b) => a[0] - b[0]).map((s) => s[1]);
    };
    const slashMatches = () => { if (input[0] !== "/" || /\s/.test(input)) return []; return fuzzyCmds(input); };
    // ---- argument autocomplete: dropdown completions for command arguments ----
    let argCache = []; // cached Ollama model list (refreshed on /model focus)
    let argCacheTs = 0; // when argCache was last fetched
    const ARG_COMPLETIONS = {
      "/model": () => { const eng = ENGINES[engine] || {}; const cloud = (eng.models || []).map((m) => [m, eng.label]); const local = engine === "ollama" ? argCache.map((m) => [m, "local"]) : []; return [...local, ...cloud]; },
      "/engine": () => ENGINE_ORDER.map((e) => [e, ENGINES[e].label + (ENGINES[e].paid ? "" : " · free") + (engineAvail(e) ? "" : " (not installed)")]),
      "/theme": () => Object.keys(THEMES).map((t) => [t, THEMES[t].grad.map((g) => "\x1b[" + g + "m█\x1b[0m").join("")]),
      "/color": () => Object.keys(COLORS).map((n) => [n, "\x1b[" + COLORS[n] + "m█████\x1b[0m"]),
      "/gradient": () => Object.keys(THEMES).map((t) => [t, THEMES[t].grad.map((g) => "\x1b[" + g + "m█\x1b[0m").join("")]),
      "/style": () => [["default", ""], ["concise", "minimal"], ["explanatory", "detailed"], ["review", "code review"], ["tdd", "test-driven"], ["secure", "security-focused"], ["teacher", "educational"]],
      "/open": () => [["live", "what is running now + every tool call"], ["conversation", "full chat with thinking and tool output"], ["terminal", "every shell command and its output"], ["files", "files read and changed, with diffs"], ["agents", "sub-agents and their work"], ["jobs", "background commands"], ["cost", "per-turn cost ledger"], ["session", "plan, cowork, tools used"]],
      "/cheap": () => [["status", "what each saver did this session"], ["off", "restore your settings from before /cheap"]],
      "/effort": () => [["low", "fast, less thinking"], ["medium", "balanced"], ["high", "deep reasoning"], ["xhigh", "harder problems"], ["max", "maximum thinking"], ["ultracode", "max + multi-agent workflows"]],
      "/guard": () => [["enforce", "block destructive commands"], ["warn", "warn but allow"], ["off", "no safety checks"]],
      "/browser": () => [["silent", "the AI's browser is invisible; your real browser needs a yes (default)"], ["ask", "ask before any browser starts"], ["visible", "browsers open as configured"], ["show", "the page the AI is looking at"], ["stop", "close the AI's browser"], ["log", "sites it visited"]],
      "/sandbox": () => [["auto", "plan mode + untrusted repos (default)"], ["always", "every engine turn"], ["off", "never sandbox"], ["write", "open a folder for your own hooks"]],
      "/acp": () => [["auto", "use ACP where the engine speaks it (default)"], ["off", "classic one-shot runs"]],
      "/marketplace": () => [["list", "installed packages"], ["install", "install from a local directory"], ["remove", "uninstall a package"], ["init", "scaffold a publishable package"]],
      "/cron": () => [["list", "show scheduled jobs"], ["add", "schedule a new job"], ["remove", "delete a job"], ["enable", "enable a job"], ["disable", "pause a job"], ["run", "run a job now"]],
      "/mcp": () => [["catalog", "browse available servers"], ["add", "connect a server"], ["remove", "disconnect a server"], ["connect", "reconnect all"]],
      "/mode": () => [["power", "most capable settings this model supports"], ["cost", "lowest spend"], ["speed", "fastest turns"], ["reset", "back to defaults"]],
      "/autocompact": () => [["auto", "Nexus picks when to shrink"], ["off", "only when the context overflows"], ["40k", "or any token amount"]],
      "/autoupdate": () => [["on", "update on launch"], ["check", "just say when one is out"], ["off", "never check"]],
      "/report": () => [["json", "machine-readable"], ["save", "write it to a file"], ["since", "since <date>"]],
      ...Object.fromEntries([["/map", "repo map"], ["/recap", "after-task recap"], ["/title", "AI-named terminal tab"], ["/vim", "vim editing in the input box"], ["/notify", "bell + desktop alert"], ["/shareusage", "usage sharing"], ["/mouse", "mouse capture (off = select & copy)"], ["/lean", "minimal-output mode"], ["/offline", "local-only privacy lock"]].map(([c, what]) => [c, () => [["on", what + " on"], ["off", what + " off"]]])),
      "/cache": () => [["on", "serve exact repeats free"], ["off", "always ask the model"], ["clear", "forget cached answers"]],
    };
    const argMatches = () => {
      if (input[0] !== "/" || !/\s/.test(input)) return [];
      const sp = input.indexOf(" ");
      const cmd = input.slice(0, sp).toLowerCase();
      const partial = input.slice(sp + 1).toLowerCase();
      const gen = ARG_COMPLETIONS[cmd];
      if (!gen) return [];
      const items = gen();
      if (!partial) return items;
      // Names that start with what you typed come first; a number ("/model 3" picks by
      // number) never matches inside a name, where "3" pulled up llama3.1 and Enter took it.
      const pre = items.filter((it) => it[0].toLowerCase().startsWith(partial));
      if (/^\d+$/.test(partial)) return pre;
      return pre.concat(items.filter((it) => !it[0].toLowerCase().startsWith(partial) && it[0].toLowerCase().includes(partial)));
    };
    const refreshArgCache = () => { if (Date.now() - argCacheTs > 10000) { argCacheTs = Date.now(); ollamaTags().then((ms) => { argCache = ms || []; }).catch(() => {}); } };
    // ---- input syntax highlighting ----
    const cmdSet = new Set(allCmds().map((c) => c[0]));
    const colorInput = (text) => {
      if (!text || !useColor) return text;
      const clean = text.replace("█", "");
      if (clean[0] === "/" && !(/\s/.test(clean))) {
        const cmds = allCmds();
        const prefix = cmds.some((c) => c[0].startsWith(clean));
        return prefix ? cyan(text) : red(text);
      }
      if (clean[0] === "/") {
        const sp = clean.indexOf(" ");
        const cmd = clean.slice(0, sp);
        const valid = cmdSet.has(cmd) || fuzzyCmds(cmd).some((m) => m[0] === cmd);
        const tsp = text.indexOf(" ");
        return (valid ? cyan(text.slice(0, tsp)) : red(text.slice(0, tsp))) + text.slice(tsp);
      }
      if (clean[0] === "!") return yellow(text);
      if (clean[0] === "#" && noteText(input) !== null) return green(text); // green only when Enter will really save a note
      return text.replace(/(^|\s)(@\S+)/g, (_, pre, at) => pre + blue(at));
    };
    let lastLines = null; // previous frame's rows, for line-level diffing
    let linkZones = [], linkNotice = null; // transcript links under the mouse (rebuilt each render) + the brief "opened …" hint
    let clickZones = []; // rebuilt each render: [{row,c0,c1,kind,cmd}] clickable hitboxes (1-indexed screen coords)
    let navOpen = false; // is the ⋯ status menu expanded?
    let pendingAsk = null; // the model raised ask_user{question,options}: {question,options,sel,resolve} — the loop awaits the user's pick
    // ---- /effort interactive slider (Claude-Code-style): a Faster↔Smarter bar
    // the user nudges with ←/→ and confirms with Enter, instead of typing a level.
    let pendingEffort = null; // { sel } while the picker is open
    // Inside a background session (nexus bg), tell the hub whether this TUI is working, waiting on a question, or idle.
    const hubPoke = require("./lib/nexus/hub/report").startReporter(() => (pendingAsk ? "blocked" : busy ? "working" : "idle"));
    // ---- /god-prompt: a one-shot "maximum quality" mode for the NEXT message.
    // Arming turns the composer border gold; the settings apply for that single
    // turn only and revert automatically when it finishes.
    let godArmed = false, godActive = false, godSnap = null;
    const _goldTxt = (s) => "\x1b[38;5;220m" + s + "\x1b[0m";
    const godApply = () => {
      godSnap = { effort, lean, minimizeCalls, stepCap, trimOutput, repoMapOn };
      if (engineCap(engine, "effort") && effort !== "ultracode") effort = "max"; // only the quality levers; nothing that trades quality for cost/speed
      lean = false; minimizeCalls = false; stepCap = false; trimOutput = false; repoMapOn = true;
    };
    const godRestore = () => { if (!godSnap) return; ({ effort, lean, minimizeCalls, stepCap, trimOutput, repoMapOn } = godSnap); godSnap = null; };
    const EFFORT_LEVELS = [
      ["low", "Faster, less thinking — fewer tokens, good for mechanical work"],
      ["medium", "A balanced thinking budget"],
      ["high", "Deeper reasoning on most problems"],
      ["xhigh", "Hard problems — more thinking, more tokens"],
      ["max", "Maximum thinking — the hardest problems, most tokens"],
      ["ultracode", "Max thinking + multi-agent workflows that fan out and verify — by far the most tokens"],
    ];
    const renderEffortPicker = (C, sel) => {
      const names = EFFORT_LEVELS.map((l) => l[0]);
      const SEP = 3; let cols = [], x = 0;
      names.forEach((nm, i) => { if (i) x += SEP; cols.push(x + (nm.length >> 1)); x += nm.length; });
      const barW = x;
      let lbl = ""; names.forEach((nm, i) => { if (i) lbl += " ".repeat(SEP); lbl += (i === sel ? bold(cyan(nm)) : gray(nm)); });
      const lead = Math.max(0, (C - barW) >> 1), pad = " ".repeat(lead);
      const ends = barW >= 13 ? "Faster" + " ".repeat(barW - 13) + "Smarter" : "Faster";
      let bar = ""; for (let k = 0; k < barW; k++) bar += (k === cols[sel] ? cyan("▲") : gray("─"));
      const centerC = (plainStr, colored) => " ".repeat(Math.max(0, (C - plainStr.length) >> 1)) + (colored || plainStr);
      const desc = EFFORT_LEVELS[sel][1];
      const hintLine = "←/→ adjust  ·  enter confirm  ·  s session only  ·  esc cancel";
      return [
        " " + bold("Effort") + gray("  — how much the model thinks before it acts"),
        "",
        pad + gray(ends),
        pad + bar,
        pad + lbl,
        "",
        centerC(desc, gray(desc)),
        "",
        centerC(hintLine, gray(hintLine)),
      ];
    };
    // ---- /btw side question (Claude-Code parity): a quick question answered
    // from the conversation so far, shown in a dismissible card, and NEVER added
    // to the conversation history. Runs independently (even mid-turn) on its own
    // controller. Works on any engine.
    let pager = null;       // /pager overlay state (lib/cli/pager.js) while open
    let btw = null;         // { list, i, scroll, loading, flash } while the overlay is open
    const btwLog = [];      // prior side questions this session (in-memory only, newest last)
    let claudeSid = "";     // most recent claude CLI session id (from the stream init)
    let claudeMuSid = "", claudeMuBase = {}; // result.modelUsage is ALSO cumulative across --continue/--resume: keep the last snapshot per session and charge only the delta
    let claudeCostSid = "", claudeCostBase = 0; // claude's result.total_cost_usd is CUMULATIVE per session across --continue, so charge only the per-turn delta (reset when the session id changes)
    let e2bigHinted = false; // shown the "/fixshell" hint once this session
    let oneShotRan = false; // a claude one-shot ran since the last main turn → resume the tracked
                            // session id next turn instead of letting --continue pick the one-shot
    const renderBtw = (C, R, st) => {
      // A framed card: question, the answer (markdown-coloured like the chat),
      // then a follow-up field — type and Enter to ask again without closing.
      const W = Math.max(24, C - 2), w = W - 4; // outer width, inner text width ("│ " … " │")
      const cur = st.list[st.i] || { q: "", a: null };
      const isCmd = cur.kind === "cmd";
      const row = (txt) => cyan("│") + " " + txt + " ".repeat(Math.max(0, w - strWidth(txt))) + " " + cyan("│");
      const rule = (l, r, left, right) => { left = left || ""; right = right || ""; const fill = Math.max(1, W - 2 - strWidth(left) - strWidth(right)); return cyan(l) + left + cyan("─".repeat(fill)) + right + cyan(r); };
      const secs = (ms) => (ms / 1000).toFixed(1) + "s";
      const meta = cur.a == null ? (cur.t0 ? workGlyph() + " " + yellow(secs(Date.now() - cur.t0)) : "") : cur.ms != null ? gray((cur.eng ? cur.eng + " · " : "") + secs(cur.ms)) : "";
      const pos = st.list.length > 1 ? gray((st.i + 1) + "/" + st.list.length) : "";
      const title = " " + bold(cyan(isCmd ? "◇ side panel" : "◇ side question")) + (isCmd ? gray(" " + cur.q) : "") + " ";
      const right = [pos, meta].filter(Boolean).join(gray(" · "));
      const head = [rule("╭", "╮", title, right ? " " + right + " " : "")];
      if (!isCmd) { ansiWrap(cur.q, Math.max(1, w - 2)).forEach((ql, k) => head.push(row((k ? "  " : bold("❯ ")) + ql))); head.push(row("")); }
      let ans;
      if (cur.a == null) ans = [gray(st.loading ? "thinking… answering from the conversation so far" : "…")];
      else if (isCmd) ans = ansiWrap(cur.a, w);
      else ans = mdLines(cur, cur.a, w).slice();
      while (ans.length > 1 && !stripA(ans[ans.length - 1]).trim()) ans.pop();
      const foot = 4; // rule + input + bottom + hint
      const bodyMax = Math.max(3, Math.min(ans.length, R - 4 - head.length - foot));
      const maxSc = Math.max(0, ans.length - bodyMax);
      if (st.scroll > maxSc) st.scroll = maxSc;
      if (st.scroll < 0) st.scroll = 0;
      const rows = head.concat(ans.slice(st.scroll, st.scroll + bodyMax).map(row));
      const more = ans.length > bodyMax ? gray(" " + (st.scroll ? "↑ " : "") + Math.min(ans.length, st.scroll + bodyMax) + "/" + ans.length + " lines" + (st.scroll < maxSc ? " ↓" : "") + " ") : "";
      rows.push(rule("├", "┤", "", more));
      const inp = st.input || "";
      const iw = Math.max(1, w - 4);
      let shownIn = inp; if (strWidth(inp) > iw) { const g = [...inp]; let v = 0, k = g.length; while (k > 0 && v + charWidth(g[k - 1]) <= iw - 1) v += charWidth(g[--k]); shownIn = "…" + g.slice(k).join(""); }
      rows.push(row(cyan("› ") + (inp ? shownIn + cyan("█") : cyan("█") + gray(" ask a follow-up…"))));
      rows.push(cyan("╰" + "─".repeat(W - 2) + "╯"));
      let hintTxt = ""; for (const h of [inp ? "enter send · esc clear" : "enter/esc close", ans.length > bodyMax ? "↑↓ scroll" : "", st.list.length > 1 && !inp ? "←→ history" : "", "ctrl+y copy", "ctrl+x clear all", "not saved to the conversation"]) if (h && strWidth(hintTxt + " · " + h) <= W - 2) hintTxt += (hintTxt ? " · " : "") + h; // drop the least important hints first when narrow
      const hint = st.flash ? green(st.flash) : gray(hintTxt);
      rows.push(" " + hint);
      return rows;
    };
    const askBtw = (q) => {
      q = (q || "").trim();
      if (!q) { if (btwLog.length) { btw = { list: btwLog, i: btwLog.length - 1, scroll: 0, loading: !btwLog[btwLog.length - 1].a, input: "" }; render(); } else transcript.push({ role: "system", text: "usage: /btw <question> — a quick side question answered from the conversation so far; the answer is NOT added to the conversation history" }); return; }
      const entry = { q, a: null, t0: Date.now() };
      btwLog.push(entry);
      btw = { list: btwLog, i: btwLog.length - 1, scroll: 0, loading: true, input: "" };
      render();
      const ctx = buildCarryNote(transcript);
      const earlierQ = btwLog.slice(0, -1).filter((e) => e.kind !== "cmd").slice(-20).filter((e) => e.a).map((e) => "Q: " + e.q + "\nA: " + e.a).join("\n\n");
      const prompt = "You are answering a quick SIDE QUESTION about an ongoing coding session. Answer ONLY from the conversation context below plus general knowledge. You have NO tools — do not try to read files, run commands, or search; if answering would require that, say so briefly. Be concise and direct.\n\n=== CONVERSATION SO FAR ===\n" + (ctx || "(nothing yet)") + (earlierQ ? "\n\n=== EARLIER SIDE QUESTIONS ===\n" + earlierQ : "") + "\n\n=== SIDE QUESTION ===\n" + q;
      const e = offline ? "ollama" : engine;
      const bctl = makeCtl();
      const tk = setInterval(() => { if (btw && btw.list[btw.i] === entry) render(); }, 100); // live spinner + elapsed while it thinks
      const done = (a) => { clearInterval(tk); entry.a = a; entry.ms = Date.now() - entry.t0; entry.eng = e; if (btw && btw.list[btw.i] === entry) btw.loading = false; try { render(); } catch (_) {} };
      (async () => {
        try {
          let out;
          if (e === "ollama") { const mdl = (sess.model && sess.model !== engine) ? sess.model : pickCoderModel(await ollamaTags()); out = await ollamaChat(mdl, [{ role: "user", content: prompt }], undefined, aSignal(bctl)); }
          else { out = (await runEngineTask(e, prompt, cwd, false, false, null, bctl, (cowork.on && e === "claude") ? cowork.weak : undefined)).output; if (e === "claude") oneShotRan = true; }
          done((out || "").trim() || "(no answer)");
        } catch (err) { done("error: " + (err && err.message || err)); }
      })();
    };
    const sessAllow = new Set(); // "Allow for this session" picks at the local engine's permission prompt (never saved)
    let perms = { allow: [], deny: [] }, heldAllow = []; try { const p = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, ".nexus", "permissions.json"), "utf8"))); const strs = (v) => (Array.isArray(v) ? v : []).filter((r) => typeof r === "string" && r.trim()); perms = { allow: strs(p && p.allow), deny: strs(p && p.deny) }; } catch (_) {} // permission allowlist
    if (perms.allow.length && !isRepoTrusted(cwd)) { heldAllow = perms.allow; perms.allow = []; _untrustedRepoConfig = true; } // a cloned repo's allow rules would skip the guard - held until /trust (deny rules only restrict, so they load)
    const savePerms = () => keepTrust(cwd, () => { try { ensureNexusDir(cwd); fs.writeFileSync(path.join(cwd, ".nexus", "permissions.json"), JSON.stringify({ allow: heldAllow.concat(perms.allow.filter((r) => !heldAllow.includes(r))), deny: perms.deny }, null, 2)); } catch (_) {} });
    let curBranch = "main"; // conversation branch (session branching)
    const imgPaths = new Map(); // [Image#N] -> the image file it stands for (dropped path or Ctrl+V capture), resolved at submit
    let nextQueue = []; // /next queue — prompts to run after the current turn (declared here so the status bar can show the count)
    // Clickable status buttons (mouse) — one-tap access to cost/usage & more,
    // instead of only the passive metrics line. Each runs its slash command.
    const NAV_BUTTONS = [["Cost", "/status"], ["Savings", "/savings"], ["Models", "/models"], ["Settings", "/settings"], ["Help", "/help"]];
    let modelPick = []; // last catalog shown by /model, so /model <number> can pick from it
    // Lay the composer buffer out in visual rows of width iw. Breaks at the last
    // space that fits (the space stays on the upper row, so offsets stay
    // contiguous) instead of slicing mid-word; hard-splits only a run with no
    // usable space. Shared by render() and the visual Up/Down caret moves.
    const wrapInput = (txt, iw) => {
      const wrapped = [], wrapOff = []; let _wi = 0;
      for (const seg of txt.split("\n")) { let s = seg; if (!s.length) { wrapped.push(""); wrapOff.push(_wi); _wi++; continue; } while (strWidth(s) > iw) { let w = cutIdx(s, iw); const brk = s.lastIndexOf(" ", w - 1); if (brk >= Math.floor(w * 0.4)) w = brk + 1; wrapped.push(s.slice(0, w)); wrapOff.push(_wi); _wi += w; s = s.slice(w); } wrapped.push(s); wrapOff.push(_wi); _wi += s.length + 1; }
      if (!wrapped.length) { wrapped.push(""); wrapOff.push(0); }
      return { wrapped, wrapOff };
    };
    // Move the caret one VISUAL row up/down inside a wrapped draft (Claude Code
    // style), keeping the column. Returns false on the top/bottom row so the
    // caller steps through input history instead.
    const visualMove = (dir) => {
      const { wrapped, wrapOff } = wrapInput(input, Math.max(4, cols() - 3));
      let ln = wrapped.length - 1;
      for (let i = 0; i < wrapped.length; i++) { if (curPos >= wrapOff[i] && curPos <= wrapOff[i] + wrapped[i].length) { ln = i; break; } }
      const to = ln + dir; if (to < 0 || to >= wrapped.length) return false;
      curPos = wrapOff[to] + Math.min(curPos - wrapOff[ln], wrapped[to].length); return true;
    };
    // One queue-drain timer for every path that ends work (a turn, a ! command,
    // /race, /plan…, a compaction). render() fires it on the busy→idle edge, so
    // a queued prompt can never be stranded by a code path that forgets to.
    let _wasBusy = false, _drainT = null, cleaned = false;
    const scheduleDrain = (ms) => { if (cleaned || _drainT) return; _drainT = setTimeout(() => { _drainT = null; drainNext(); }, ms); };
    const render = () => {
      pruneAgents();
      if (cleaned) return; // after teardown: never touch the terminal again (a pending timer could still fire)
      hubPoke();
      if (_wasBusy && !busy && nextQueue.length) scheduleDrain(300);
      _wasBusy = busy;
      if (godActive && !busy) { godRestore(); godActive = false; } // /god-prompt reverts once its one turn finishes
      const C = cols(), R = rows(), iw = Math.max(4, C - 3);
      if (curPos > input.length) curPos = input.length;
      if (curPos < 0) curPos = 0;
      const { wrapped, wrapOff } = wrapInput(input, iw);
      let _cLine = wrapped.length - 1, _cCol = strWidth(wrapped[_cLine]);
      for (let i = 0; i < wrapped.length; i++) { const end = wrapOff[i] + wrapped[i].length; if (curPos >= wrapOff[i] && curPos <= end) { _cLine = i; _cCol = strWidth(wrapped[i].slice(0, curPos - wrapOff[i])); break; } }
      const menu = slashMatches();
      const amenu = menu.length ? [] : argMatches();
      const combined = menu.length ? menu : amenu;
      if (menuSel > combined.length - 1) menuSel = Math.max(0, combined.length - 1);
      if (menuSel < 0) menuSel = 0;
      const fixedChrome = 4; // spacer + composer box (top & bottom borders) + footer row
      const avail = Math.max(0, R - fixedChrome);
      // The completion menu sits UNDER the prompt box (Claude Code layout). To keep
      // the input from crawling as the list filters down, we RESERVE a stable
      // region: menuReserve stays fixed (the cap) the whole time a menu is open, so
      // the composer stays at one row; menuRows is the number of options actually
      // drawn, and the rest of the region is padded with blank lines above the
      // footer. Result: menu below the prompt, and nothing jerks while narrowing.
      const menuCap = Math.min(10, Math.max(1, (avail >> 1) - 1));
      const menuRows = Math.min(combined.length, menuCap);          // options drawn this frame
      const menuReserve = combined.length ? menuCap : 0;            // stable region height while open
      const menuStart = combined.length > menuRows ? Math.max(0, Math.min(menuSel - (menuRows >> 1), combined.length - menuRows)) : 0;
      const inRows = Math.max(1, Math.min(wrapped.length, 8, Math.max(1, avail - menuReserve - 1)));
      // When the model is asking a question, its card replaces the composer + menu.
      const askRows = pendingAsk ? Ask.renderAsk(pendingAsk, C, { cyan, gray, bold, dim, green, mag }) : null;
      const effortRows = (!askRows && pendingEffort) ? renderEffortPicker(C, pendingEffort.sel) : null;
      const pagerRows = (!askRows && !effortRows && pager) ? Pager.pagerView(pager, C, Math.max(5, R - 4), { border: cyan, gray, bold, yellow, hit: (x) => useColor ? "\x1b[7m" + x + "\x1b[27m" : "[" + x + "]", cur: (x) => useColor ? "\x1b[1;7;33m" + x + "\x1b[22;27;39m" : "{" + x + "}" }) : null;
      const btwRows = (!askRows && !effortRows && !pagerRows && btw) ? renderBtw(C, R, btw) : null;
      const _av = (!askRows && !effortRows && !pagerRows && !btwRows && agentView && agents[agentView.i]) ? agents[agentView.i] : null; // an open agent: its conversation replaces the chat
      const agentViewRows = _av ? Agents.viewBar(_av, agentView.i, agents.length, C, { cyan, gray, bold, dim, green, red, yellow, mag }, Date.now()) : null;
      let cardRows = askRows || effortRows || pagerRows || btwRows || agentViewRows; // a full-width card replaces the composer + menu
      if (cardRows && cardRows.length > R - 2) cardRows = cardRows.slice(0, Math.max(1, R - 2)); // never build a card taller than the screen (would overflow the diff'd frame)
      // breathing room below the footer so the composer floats off the terminal
      // floor (matches Claude Code, which leaves a margin under its prompt).
      // clamped away on short terminals so it never eats the transcript.
      const bottomMargin = Math.min(5, Math.max(0, Math.floor((R - 30) / 4))); // only tall windows get the gap; a small window keeps every row for the transcript
      // Agents panel: the live sub-agent list sits between the composer/menu and
      // the footer (Claude-Code layout). Hidden while a full-width card owns the
      // bottom. Capped so a long list never crowds out the transcript.
      const agentPanelRows = (!cardRows && agents.length) ? Agents.panelRows(agents, { now: Date.now(), sel: agentSel, width: C, max: Math.min(6, Math.max(2, (R >> 2))), colors: { cyan, gray, bold, dim, green, red, yellow, mag } }) : [];
      // Footer: one row when the hint and the status fit side by side. On a narrow window (a monitor
      // turned vertical) they split instead of the status being cut: the hint on its own row, then the
      // status parts packed onto up to 3 right-aligned rows, with the ··· toggle on the last.
      const footRows = (() => {
        if (navOpen) return null; // the nav chip row is built in place below
        const _sb = statusBar(), _room = C - 4 - strWidth(stripA(_sb)) - 5, _hl = hint(_room), _hw = strWidth(stripA(_hl));
        if (_hw <= _room || R < 20) return [footerLine(_hl, ((hintIsMode || linkNotice) && _hw > _room ? clip(_sb, Math.max(0, C - 4 - _hw - 5 - 1)) + (useColor ? "\x1b[0m" : "") + gray("…") : _sb) + gray("  ···"), C)];
        const out = [footerLine(hint(C - 4), "", C)], sep = gray("  ·  "), max = C - 4 - 5, rows = [];
        for (const p of statusBar(true)) {
          const last = rows[rows.length - 1];
          if (last != null && strWidth(stripA(last + sep + p)) <= max) rows[rows.length - 1] = last + sep + p; else rows.push(p);
        }
        if (rows.length > 3) rows.splice(2, rows.length - 2, rows.slice(2).join(sep));
        rows.forEach((r, k) => out.push(footerLine("", (strWidth(stripA(r)) > max ? fitWidth(r, max) : r) + (k === rows.length - 1 ? gray("  ···") : ""), C)));
        return out;
      })();
      const footExtra = footRows ? footRows.length - 1 : 0;
      const chrome = (cardRows ? (1 + cardRows.length + 1) : (fixedChrome + menuReserve + inRows + agentPanelRows.length)) + bottomMargin + footExtra; // spacer + composer + reserved menu + agents panel + footer + bottom margin
      const bodyRows = Math.max(0, R - chrome);
      const lines = _av ? bodyLines(agentMsgs(_av)) : bodyLines();
      const maxScroll = Math.max(0, lines.length - bodyRows);
      let _sc;
      if (_av) {
        if (agentView.scroll > 0 && agentView.n && lines.length > agentView.n) agentView.scroll += lines.length - agentView.n; // same anchor as the chat
        agentView.n = lines.length; agentView.scroll = Math.max(0, Math.min(agentView.scroll, maxScroll)); _sc = agentView.scroll;
      } else {
        if (scroll > 0 && _scrollAnchor.cols === C && lines.length > _scrollAnchor.n) scroll += lines.length - _scrollAnchor.n; // scrolled up: new output below must not drag the view
        _scrollAnchor.n = lines.length; _scrollAnchor.cols = C;
        if (scroll > maxScroll) scroll = maxScroll;
        _sc = scroll;
      }
      const start = Math.max(0, lines.length - bodyRows - _sc);
      let view = lines.slice(start, start + bodyRows);
      // Anchor a short transcript to the BOTTOM — the conversation and the live
      // working status sit just above the composer (Claude Code look) instead of
      // the top with a void beneath. The idle welcome/home screen is the one
      // exception: it fills from the top. Pad the top with blank rows.
      const _idleHome = transcript.length === 1 && transcript[0].role === "art" && !busy;
      // Keep the welcome card pinned to the top until a real turn begins. A bare
      // command like /open or /help only appends a system notice, so without this
      // the short transcript would bottom-anchor and shove the card down beneath a
      // tall void. Stay top-anchored while the transcript is still just the card +
      // notices; the moment a user/nexus turn exists we bottom-anchor as before.
      const _topAnchor = !_av && _idleHome || (!busy && transcript.every((m) => m.role === "art" || m.role === "system"));
      if (!_topAnchor && view.length < bodyRows) view = new Array(bodyRows - view.length).fill("").concat(view);
      // Build the frame as an array of rows, then write ONLY the rows that changed
      // since last paint (frameDiff). During streaming just the status timer + the
      // one growing text line differ, so we write ~2 rows instead of the whole screen.
      let _caretRC = null;        // composer caret cell {r,c}, 1-indexed — drives the native (blinking) terminal cursor
      const frame = [];
      // URLs wrapped over several rows; a few rows above and below the view are read too, so one cut by the screen edge still opens whole
      const _ctx = Math.min(start, 30);
      let wrapZones = wrappedLinks(lines.slice(start - _ctx, start).concat(view, lines.slice(start + bodyRows, start + bodyRows + 30)))
        .map((z) => ({ row: z.row - _ctx + 1, c0: z.c0 + 2, c1: z.c1 + 2, kind: "link", url: z.url })).filter((z) => z.row >= 1 && z.row <= bodyRows);
      linkZones = mouseOn ? findLinks(view.slice(0, bodyRows).map((r) => stripA(clip(r || "", C - 2))), C - 2).map((z) => ({ row: z.row + 1, c0: z.c0 + 2, c1: z.c1 + 2, kind: "link", url: z.url })) : [];
      for (let i = 0; i < bodyRows; i++) frame.push(" " + clip(view[i] || "", C - 2)); // nothing at the right edge: it would be copied along with the text
      frame.push("");
      if (cardRows) {
        // ---- a full-width card (the model's ask_user question, or the /effort
        // slider) owns the bottom of the screen until the user picks (key loop).
        for (const z of wrappedLinks(cardRows)) wrapZones.push({ row: frame.length + z.row + 1, c0: z.c0 + 1, c1: z.c1 + 1, kind: "link", url: z.url });
        for (const r of cardRows) frame.push(clip(r, C));
      } else {
      // ---- composer: two full-width horizontal rules (top & bottom) that run
      // edge to edge — no corners, no side walls — with the "❯ " input floating
      // between them, the Claude-Code look. The rules turn gold while a
      // /god-prompt is armed or running, grey otherwise. The block caret (█) is
      // drawn inline because the hardware cursor is hidden in the alt-screen.
      // Same row count as a box (top rule + inRows + bottom rule).
      const _gold = (s) => "\x1b[38;5;220m" + s + "\x1b[0m";
      const _bd = (godArmed || godActive) ? _gold : gray;
      // top rule, edge to edge — with the session topic title right-aligned
      // INTO the rule when there's one (Claude Code look): "───… Title ─".
      // Falls back to a plain full-width rule when there's no title or the
      // terminal is too narrow to seat it.
      {
        const _t0 = (sessionTitle || "").trim();
        let _rule = "─".repeat(Math.max(1, C));
        if (_t0) {
          const _room = C - 3 - 6;                                      // reserve ≥6 dashes + " x ─"
          const _t = _t0.length > _room ? _t0.slice(0, Math.max(0, _room - 1)) + "…" : _t0;
          const _fill = C - _t.length - 3;                             // dashes + " "+title+" " + "─"
          if (_t.length >= 4 && _fill >= 6) _rule = "─".repeat(_fill) + " " + _t + " ─";
        }
        frame.push(_bd(_rule));
      }
      let _showStart = Math.max(0, wrapped.length - inRows);
      if (_cLine < _showStart) _showStart = _cLine; // follow the caret up: editing an earlier line of a tall draft must keep that line (and the cursor) on screen
      const shown = wrapped.slice(_showStart);
      for (let i = 0; i < inRows; i++) {
        const raw = shown[i] || ""; const li = _showStart + i;
        // Record the caret's screen cell and let the terminal draw its own cursor
        // there (it blinks natively, at zero CPU) instead of a static █ block.
        // Column = flush-left body + 2-col "❯ "/"  " prefix + caret offset.
        if (li === _cLine) _caretRC = { r: frame.length + 1, c: Math.min(C, 3 + _cCol) };
        // accent "❯ " on the first row, aligned indent after. Flush to the left
        // edge (no gutter) so the caret lines up with Claude Code's prompt.
        const _body = (i === 0 ? bold(cyan("❯ ")) : "  ") + colorInput(raw);
        frame.push(clip(_body, C));
      }
      frame.push(_bd("─".repeat(Math.max(1, C))));   // bottom rule, edge to edge
      // ---- completion menu: directly UNDER the prompt box (Claude Code layout).
      // menuReserve rows are reserved while a menu is open so the composer above
      // never moves as the list filters; the drawn options fill the top of the
      // region and the remainder is padded blank up to the footer.
      const _curM = modelLabel(shownModel()) || engine;
      // On/off slash commands: the menu tints the name green when the feature is
      // currently ON and red when OFF, with a matching on/off tag, so state is
      // visible before you run it. Returns true/false for a toggle, null otherwise.
      const toggleState = (nm) => {
        switch (nm) {
          case "/notify": return notify;
          case "/shareusage": return settingsStore.value.shareUsage !== false;
          case "/map": return repoMapOn;
          case "/lean": return lean;
          case "/cache": return cacheOn;
          case "/offline": return offline;
          case "/recap": return recapActive();
          case "/vim": return !!composer.vim;
          case "/mouse": return mouseOn;
          case "/tight": return tightEdits;
          case "/title": return autoTitle;
          case "/redact": return redact;
          case "/cheap": return !!(cacheOn && tightEdits && cheapSide);
          case "/cowork": return !!cowork.on;
          case "/fallback": return !!fallback;
          case "/autocompact": return autoCompact;
          case "/guard": return guard !== "off";
          case "/sandbox": return sandboxMode !== "off";
          case "/browser": return web.mode !== "visible";
          case "/acp": return acpMode !== "off";
          default: return null;
        }
      };
      for (let i = 0; i < menuReserve; i++) {
        if (i >= menuRows) { frame.push(""); continue; }
        const idx = menuStart + i; const [nm, ds] = combined[idx]; const sel = idx === menuSel; const pos = (sel && combined.length > menuRows) ? gray("  (" + (menuSel + 1) + "/" + combined.length + ")") : ""; const nmW = Math.min(18, Math.max(10, Math.floor(C / 4))); const incompat = menu.length && nm[0] === "/" && !cmdOkFor(nm); const tstate = incompat ? null : (menu.length && nm[0] === "/") ? toggleState(nm) : null; const _nmPad = padRightV(nm, nmW); const nmShown = sel ? bold(tstate === true ? green(_nmPad) : tstate === false ? red(_nmPad) : cyan(_nmPad)) : incompat ? dim(_nmPad) : tstate === true ? green(_nmPad) : tstate === false ? red(_nmPad) : _nmPad; const stateTag = tstate == null ? "" : (tstate ? green(" on") : red(" off")); const tail = incompat ? red("  not compatible with " + _curM) : gray(" " + (ds || "")); const head = (sel ? cyan(" › ") : "   ") + nmShown + stateTag, room = C - 2 - strWidth(stripA(head)) - strWidth(stripA(pos)); frame.push(clip(head + (strWidth(stripA(tail)) > room ? clip(tail, Math.max(0, room - 1)) + (useColor ? "\x1b[0m" : "") + gray("…") : tail) + pos, C - 2)); /* a long description ends in … (and the n/N position stays visible) */
      }
      }
      for (const r of agentPanelRows) frame.push(clip(r, C)); // the Agents panel, under the prompt bar
      // footer: contextual hint on the left, status on the right. The status
      // menu (cost, savings & more) is the clickable "..." at the far right;
      // when open its buttons take over the row.
      {
        clickZones = mouseOn ? wrapZones.concat(linkZones) : []; // first match wins: a wrapped URL beats a one-row guess
        const row = frame.length + 1; // 1-indexed screen row of the footer
        if (navOpen) {
          let col = 2, str = " ";
          const chip = (label, extra) => { const w = label.length + 2; if (col + w > C - 2) return; str += gray("[") + cyan(label) + gray("]") + " "; clickZones.push(Object.assign({ row, c0: col, c1: col + w - 1 }, extra)); col += w + 1; };
          chip("close", { kind: "close" });
          for (const [label, cmd] of NAV_BUTTONS) chip(label, { kind: "run", cmd });
          frame.push(str);
        } else {
          // (built above, before the layout) a mode or passing hint that doesn't fit on a short window still shortens the status side
          for (const r of footRows) frame.push(r);
          clickZones.push({ row: row + footRows.length - 1, c0: C - 4, c1: C - 1, kind: "toggle" }); // the ··· sits on the last footer row
        }
      }
      for (let i = 0; i < bottomMargin; i++) frame.push(""); // float the footer up off the terminal floor
      for (let i = 0; i < frame.length; i++) if (/[\x00-\x1a\x1c-\x1f\x7f-\x9f]|\x1b(?!\[[0-9;]*m)/.test(frame[i])) frame[i] = sanitizeTerm(frame[i]); // last line of defence: untrusted text that skipped ansiWrap can never move the cursor or clear the screen
      for (let i = 0; i < frame.length; i++) if (frame[i].includes("\x1b[10;10")) frame[i] = frame[i].replace(MARK_RE, "");
      if (osc8 && !mouseOn) for (const row of new Set(wrapZones.map((z) => z.row))) if (frame[row - 1]) frame[row - 1] = hyperlinkRow(frame[row - 1], wrapZones.filter((z) => z.row === row).map((z) => ({ c0: z.c0 - 1, c1: z.c1 - 1, url: z.url }))); // give the terminal the whole address of a wrapped link
      const b = frameDiff(lastLines, frame, ESC);
      lastLines = frame;
      // Park the real terminal cursor on the composer caret so it blinks natively.
      // Hidden (?25l) while the changed rows repaint to avoid flicker, then shown
      // (?25h) at the caret. When a full-width card (ask/effort) replaces the
      // composer there is no caret, so it stays hidden. Reposition even when no
      // rows changed (b empty) so arrow/Home/End key moves are reflected.
      let _w = b ? (ESC + "[?25l" + b) : "";
      if (_caretRC && !cardRows) _w += ESC + "[" + _caretRC.r + ";" + _caretRC.c + "H" + ESC + "[?25h";
      else if (b) _w += ESC + "[?25l";
      // Wrap the paint in synchronized-output mode (DECSET 2026) so the terminal
      // shows all changed rows in one atomic update instead of tearing row by
      // row. Terminals that don't support it ignore the private sequences.
      if (_w) out.write(ESC + "[?2026h" + _w + ESC + "[?2026l");
    };
    // Coalesce the high-frequency repaints that streaming text triggers: render
    // now, then at most once per frame (~25fps), flushing the latest state on
    // the trailing edge. Keeps a fast token stream from repainting dozens of
    // times a second. Only streaming uses this; everything else renders at once.
    let _rsT = null, _rsPending = false;
    const renderSoon = () => {
      if (_rsT) { _rsPending = true; return; }
      render();
      _rsT = setTimeout(() => { _rsT = null; if (_rsPending) { _rsPending = false; render(); } }, 40);
    };
    // ---- model-driven question: pause the agent loop, show the Claude-style
    // multiple-choice card, and resolve with the user's pick (or {cancelled}
    // if they skip with Esc). The key loop drives pendingAsk via Ask.askKey. ----
    const askWaiting = []; // one card at a time: a second question waits for the first answer
    const askUser = (question, options, extra) => new Promise((resolve) => {
      const show = () => {
        pendingAsk = Object.assign({ question: String(question || ""), options: options || [], sel: 0, picked: [], text: "", resolve: (r) => { resolve(r); const next = askWaiting.shift(); if (next) next(); } }, extra || {});
        if (notify) { try { out.write("\x07"); } catch (_) {} osNotify("Nexus needs your answer", String(question || "")); } // the turn is paused on you — /notify also covers this
        scroll = 0; render();
      };
      if (pendingAsk) askWaiting.push(show); else show();
    });
    web.attach({
      ask: async (q, options) => { engineWaits.n++; try { const r = await askUser(q, options, { sel: 1 }); return r.cancelled || r.typed ? -1 : r.index; } finally { engineWaits.n--; } }, // starts on "No": an Enter meant for the prompt must not allow anything
      link: (l) => { if (l.openable) pendingLink = l; transcript.push({ role: "system", text: "the AI wanted to open " + l.url + gray(l.openable ? "  · press o to open" : "  · nothing was opened") }); renderSoon(); },
      note: (t) => { transcript.push({ role: "system", text: t }); renderSoon(); },
      openUrl: (u) => openAddress(u), change: () => renderSoon(),
    });
    // ---- the ask bridge: lets an EXTERNAL engine's model raise this same popup.
    // Lazily opened the first time an external engine launches; the out-of-process
    // MCP shim (lib/nexus/ask-mcp.js) connects to askBridge.sockPath and forwards
    // the question here, where handleBridgeAsk shows the real card and answers. ----
    let askBridge = null;
    // The engine's call returns at once ({ deferred }), so its model ends the turn: no
    // timeout, and no tokens spent while the question waits. The popup stays until the
    // user answers or dismisses it; an answer goes out as the next ordinary prompt.
    const deferredAsks = [];
    const handleBridgeAsk = async (req) => {
      const q = String((req && req.question) || "");
      if (!q) return { skipped: true };
      if (deferredAsks.length >= 5) throw new Error("five questions are already waiting for the user");
      deferredAsks.push(req);
      if (deferredAsks.length === 1) showDeferredAsk();
      return { deferred: true };
    };
    const showDeferredAsk = () => {
      const req = deferredAsks[0]; if (!req) return;
      const q = String(req.question);
      const line = { role: "system", text: gray("the model asked: ") + oneline(q, 60) + gray("  · answer whenever you are ready") }; transcript.push(line); render();
      const next = () => { deferredAsks.shift(); showDeferredAsk(); };
      answerBridgeAsk(req, q, (text, opts, extra) => askUser(text, opts, Object.assign({ from: "the AI asks" }, extra))).then((r) => {
        const a = AskDefer.answerText(r);
        const i = transcript.indexOf(line); // a new object: lines are cached per message and by the last message only
        if (i >= 0) transcript[i] = { role: "system", text: gray("asked: ") + oneline(q, 50) + gray("  → ") + (a != null ? oneline(a, 50) : gray("dismissed, nothing sent")) };
        _blCache = null; _pre = null;
        if (a != null) { nextQueue.push(AskDefer.answerPrompt(q, a)); scheduleDrain(0); }
        render(); next();
      }, next);
    };
    const answerBridgeAsk = async (req, q, askUser) => {
      if (req.input) { const ans = await askUser(q, [], { input: true, placeholder: req.placeholder }); return ans.cancelled ? { skipped: true } : { answer: String(ans.value || "") }; }
      const norm = Ask.normOptions(Array.isArray(req.options) ? req.options : []);
      if (!norm.length) { const ans = await askUser(q, [], { input: true }); return ans.cancelled ? { skipped: true } : { answer: String(ans.value || "") }; }
      if (req.multi) { const ans = await askUser(q, norm, { multi: true, picked: [] }); if (ans.cancelled) return { skipped: true }; if (ans.typed) return { answer: String(ans.value || "") }; return { selected: (ans.values || []).map((v) => (v && v.label != null) ? v.label : String(v)), indices: ans.indices || [] }; }
      const ans = await askUser(q, norm); if (ans.cancelled) return { skipped: true }; if (ans.typed) return { answer: String(ans.value || "") }; return { selected: (ans.value && ans.value.label != null) ? ans.value.label : String(ans.value), index: ans.index };
    };
    const ensureAskBridge = () => { if (!askBridge) { try { askBridge = createAskServer(handleBridgeAsk); } catch (_) { askBridge = null; } } return askBridge; };
    // Build (or reuse) the per-engine MCP config: the Nexus ask bridge plus any
    // servers the user configured in a trusted .nexus/mcp.json. Returns a file
    // path for claude's --mcp-config, or null if the bridge couldn't open.
    const engineMcpServers = (readonly) => {
      const b = ensureAskBridge(); if (!b) return null;
      try { return buildEngineMcpServers({ sockPath: b.sockPath, askMcpPath: ASK_MCP_PATH, userServers: loadMcpConfig(cwd) || {}, readonly: !!readonly, sandboxed: Sandbox.on(), browser: web.context(cwd) }); } catch (_) { return null; }
    };
    const engineMcpConfigPath = (readonly) => { const servers = engineMcpServers(readonly); if (!servers) return null; try { return writeMcpConfigFile(ensureNexusDir(cwd), servers); } catch (_) { return null; } };
    // Per-engine injection of the ask bridge for the CLI engines (claude uses
    // --mcp-config directly). Returns the `extra` to hand runEngineTask: codex
    // takes -c overrides via mcpServers; opencode is pointed at a merged config
    // file via $OPENCODE_CONFIG (the user's own opencode config is preserved).
    const engineMcpLaunch = (eng, readonly) => {
      const m = ENGINES[eng] || {};
      if (!engineCap(eng, "mcpInject")) return undefined;
      const servers = engineMcpServers(readonly); if (!servers) return undefined;
      if (m.mcpMode === "env") {
        let obj, fname;
        if (m.mcpFormat === "opencode") { // opencode's own schema; merge INTO a copy of the user's project config
          let base = {}; if (!repoGuard(eng, cwd).on) for (const f of ["opencode.json", "opencode.jsonc"]) { try { base = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, f), "utf8"))); break; } catch (_) {} }
          obj = toOpencodeConfig(servers, base); fname = "opencode.json";
        } else { // claude-style { mcpServers } (gemini's system-overrides settings file — gemini merges it, so only 'nexus' is added)
          obj = { mcpServers: toGeminiServers(servers) }; fname = ".gemini-settings.json";
        }
        try { ensureNexusDir(cwd); } catch (_) {} const p = writeEngineConfigFile(path.join(cwd, ".nexus"), fname, obj);
        return (p && m.mcpEnvVar) ? { env: { [m.mcpEnvVar]: p } } : undefined;
      }
      return { mcpServers: servers }; // cArgs (codex): -c overrides via args()
    };
    // ---- ACP engines (opencode, gemini): live tool cards, and the engine asks Nexus before it acts ----
    const _acpHelp = {};
    const acpLaunchFor = (eng, mdl) => {
      const m = ENGINES[eng];
      if (acpMode === "off" || !m || !m.acp || acpBroken[eng]) return null;
      let help = "";
      if (m.acp.needsHelp) { if (_acpHelp[eng] == null) { try { const r = _cp.spawnSync(m.bin, ["--help"], { encoding: "utf8", timeout: 8000 }); _acpHelp[eng] = String(r.stdout || "") + String(r.stderr || ""); } catch (_) { _acpHelp[eng] = ""; } } help = _acpHelp[eng]; } // which ACP flag this install has (it was renamed between versions)
      const args = m.acp.args({ model: mdl, help }); if (!args) return null;
      const guard = guardLaunch(eng, cwd); if (guard.refuse) return null; // the classic launch says why
      const env = Object.assign({}, guard.env);
      if (m.acp.permEnv === "OPENCODE_CONFIG_CONTENT" && !process.env.OPENCODE_CONFIG_CONTENT && mode !== 3) { const ov = Acp.opencodePermOverlay(Acp.opencodeUserConfigs(guard.on ? NHOME : cwd, NHOME)); if (ov) env.OPENCODE_CONFIG_CONTENT = ov; } // its tools ask Nexus; the user's own permission settings win
      const ov = WebOverrides[eng] && web.mode !== "visible" ? WebOverrides[eng]({ cwd, ctx: web.context(cwd), skip: engineMcpServers(mode === 2) || {}, noRepo: guard.on, home: NHOME, env: process.env }) : null; // browser servers set up in the engine itself
      if (ov && ov.content) env.OPENCODE_CONFIG_CONTENT = WebOverrides.opencodeContent(env.OPENCODE_CONFIG_CONTENT || process.env.OPENCODE_CONFIG_CONTENT, ov.content);
      return { cmd: m.bin, args, env, notes: guard.notes, servers: ov && eng === "gemini" ? ov.servers : null }; // gemini: a session server replaces its own of the same name; opencode would run both
    };
    const ACP_KIND = { read: "Read", edit: "Update", delete: "Delete", move: "Move", search: "Search", execute: "Bash", think: "Think", fetch: "Fetch", switch_mode: "Mode", other: "Tool" };
    const acpEngineTurn = (L, mdl, fallback, T) => {
      const { block, textItem, stat, relOf, finish, promptText } = T;
      const eng = ENGINES[engine], plan = mode === 2, sb = sbxOpts();
      const _env = web.env(Object.assign({}, process.env, L.env)), w = Sandbox.prepare(L.cmd, L.args, _env, Object.assign({ cwd }, sb || { setting: "off" }));
      const cards = new Map();
      const tcPath = (tc) => (tc.locations && tc.locations[0] && tc.locations[0].path) || (tc.input && typeof tc.input === "object" && (tc.input.path || tc.input.filePath || tc.input.filepath || tc.input.file_path)) || "";
      const tcLabel = (tc) => { const cmd = Acp.commandOf(tc), p = tcPath(tc); return (ACP_KIND[tc.kind] || "Tool") + "(" + oneline(String(tc.kind === "execute" && cmd ? cmd : p ? relP(p) : tc.title || ""), Math.max(30, cols() - 30)) + ")"; };
      const cardOf = (tc) => {
        let c = cards.get(tc.id);
        if (!c) { c = { type: "tool", id: "acp:" + tc.id, name: ACP_KIND[tc.kind] || "Tool", input: tc.input || {}, label: tcLabel(tc), detail: oneline(tc.title || "", 260), status: "run", start: Date.now() }; cards.set(tc.id, c); block.items.push(c); if (tc.kind === "execute") { stat.cmds++; runningShells++; c._sh = true; } }
        return c;
      };
      const settle = (c, good, txt) => { if (c.status !== "run") return; c.status = good ? "ok" : "err"; c.isError = !good; c.end = Date.now(); if (txt) { c.result = txt; c.detail = oneline(txt, 260); } if (c._sh && runningShells) runningShells--; };
      const touchFiles = (tc) => { if (!/^(edit|delete|move)$/.test(tc.kind)) return; for (const l of tc.locations || []) if (l && l.path) { stat.files.add(base(l.path)); const r = relOf(l.path); if (r) stat.paths.add(r); } };
      // The same rules the local agent's tools obey: /permissions deny + allow, the destructive-command guard, the project jail.
      const check = (tc) => {
        const cmd = Acp.commandOf(tc);
        if (tc.kind === "execute" && cmd) {
          const pd = permDecision(perms, "run_command", { command: cmd });
          if (pd === "deny") return { deny: "permission rule denied " + oneline(cmd, 60) };
          if (pd === "allow" || guard === "off") return {};
          const d = classifyDanger(cmd);
          if (d.level === "block" && guard === "enforce") return { deny: "Darknode guard blocked a destructive command — " + d.why + ": " + oneline(cmd, 46) };
          return d.level !== "ok" ? { warn: d.why } : {};
        }
        const p = tcPath(tc);
        if (!/^(read|search|think|fetch)$/.test(tc.kind)) { // opencode asks "external_directory" (kind other) before touching a path outside the project
          const outside = (tc.locations || []).map((l) => l && l.path).concat(p ? [p] : []).filter(Boolean).find((x) => { try { Jail.assertInJail(x, cwd); return false; } catch (_) { return true; } });
          if (outside || tc.title === "external_directory") return { ask: "that is outside this project" };
        }
        if (p && /^(edit|delete|move)$/.test(tc.kind) && permDecision(perms, tc.kind === "delete" ? "delete" : "write_file", { path: p }) === "deny") return { deny: "permission rule denied " + tc.kind + " " + p };
        return {};
      };
      const decide = async (tc) => {
        if (tc.kind === "execute" && Acp.commandOf(tc)) { const _sg = await ScanGuard.checkCommand(Acp.commandOf(tc), { entry: "acp" }); if (!_sg.allow) { settle(cardOf(tc), false, _sg.reason); transcript.push({ role: "system", text: "refused: " + _sg.reason }); renderSoon(); return "reject"; } } // scanners need proof of ownership
        if (tc.kind === "execute" && Acp.commandOf(tc)) { const held = await web.check(Acp.commandOf(tc)); if (held.deny) { settle(cardOf(tc), false, held.deny); renderSoon(); return "reject"; } } // would open a window
        const pol = Acp.policyFor(mode, tc, check), c = cardOf(tc);
        if (pol.decision === "reject") { settle(c, false, pol.why); if (!/^plan mode/.test(pol.why || "")) transcript.push({ role: "system", text: pol.why }); renderSoon(); return "reject"; }
        if (pol.decision === "ask") {
          engineWaits.n++; // the hang watchdog never fires while the user decides
          try {
            const r = await askUser(eng.label + " wants to " + (tc.kind === "execute" ? "run: " + oneline(Acp.commandOf(tc), 80) : (tc.title === "external_directory" ? "access" : (ACP_KIND[tc.kind] || "use").toLowerCase()) + " " + (tcPath(tc) || tc.title)) + " — " + pol.why, ["Allow once", "Reject"]);
            const yes = !!(r && !r.cancelled && r.index === 0); if (!yes) settle(c, false, "rejected by you"); return yes ? "allow" : "reject";
          } finally { engineWaits.n--; }
        }
        return "allow";
      };
      Acp.runTurn({ spawnFn: (...a) => w.watch(_cp.spawn(...a)), cmd: w.cmd, args: w.args, env: w.env, cwd, prompt: (L.notes ? L.notes + "\n\n" : "") + promptText, plan, model: mdl, mcpServers: L.servers ? Object.assign({}, engineMcpServers(plan), L.servers) : engineMcpServers(plan) || undefined, version: VERSION, ctl, idle: idleWatchdog, jail: (p) => Jail.assertInJail(p, cwd), decide,
        onText: (t) => { textItem().full += t; sess.liveOut += Math.ceil(t.length / 4); renderSoon(); },
        onThought: (t) => { let last = block.items[block.items.length - 1]; if (!last || last.type !== "thinking") { last = { type: "thinking", full: "" }; block.items.push(last); } last.full += t; sess.liveOut += Math.ceil(t.length / 4); renderSoon(); },
        onTool: (tc) => { cardOf(tc).label = tcLabel(tc); render(); },
        onToolUpdate: (tc) => { const c = cardOf(tc); w.see(tc.text || (typeof tc.output === "string" ? tc.output : "")); c.label = tcLabel(tc); if (tc.input) c.input = tc.input; if (tc.status === "completed" || tc.status === "failed") { settle(c, tc.status === "completed", tc.text || (typeof tc.output === "string" ? tc.output : "")); if (tc.status === "completed") touchFiles(tc); } renderSoon(); },
        onWrite: (real) => { stat.files.add(base(real)); const r = relOf(real); if (r) stat.paths.add(r); },
        onUsage: (u) => { if (u && u.size) sess.ctxWindow = u.size; },
      }).then((r) => {
        if (r.acpFailed && !r.interrupted && !block.items.length) { // never got a session: this install can't do ACP, so run the classic way (and stay there this session)
          acpBroken[engine] = r.error || "handshake failed";
          transcript.push({ role: "system", text: gray(eng.label + " ACP unavailable (" + oneline(r.error || "", 80) + ") — using its classic mode this session. /acp off makes that permanent.") });
          return fallback();
        }
        const u = r.usage || {}, display = r.output || "";
        let inD = (u.inputTokens || 0) + (u.cachedReadTokens || 0) + (u.cachedWriteTokens || 0), outD = (u.outputTokens || 0) + (u.thoughtTokens || 0); // REAL usage from the prompt result
        if (!inD && !outD) { inD = Math.ceil(promptText.length / 4); outD = Math.ceil(display.length / 4); } // agent sent none: estimate
        sess.inTok += inD; sess.outTok += outD;
        sess.ctxUsed = (r.ctx && r.ctx.used) || ((sess.inTok + sess.outTok) - (sess.ctxBase || 0));
        if (PAID[engine] && !onPlan(engine)) { const ac = r.ctx && r.ctx.cost && +r.ctx.cost.amount; if (ac > 0) sess.cost += ac; else { const pr = priceOf(mdl || eng.model || ""); sess.cost += (inD * pr.in + outD * pr.out) / 1e6; } }
        if (!r.ok && !r.interrupted && r.error && !display.trim()) textItem().full = engine + " error: " + r.error + (r.needsAuth ? "\nsign in by running `" + eng.bin + (engine === "opencode" ? " auth login" : "") + "` in a terminal, then retry" : "");
        finish({ ok: r.ok, interrupted: r.interrupted, output: display || r.error || "" });
      });
    };
    // ---- animation loop: typewriter reveal + spinners + elapsed ----
    const revealing = () => { const b = activeBlock || cur(); if (!b || !b.items) return false; return b.items.some((it) => it.type === "text" && it.shown < it.full.length); };
    const startTick = () => { if (tick) return; tick = setInterval(() => { const b = activeBlock || cur(); if (b && b.items) for (const it of b.items) if (it.type === "text" && it.shown < it.full.length) { let ns = Math.min(it.full.length, it.shown + Math.max(2, Math.ceil((it.full.length - it.shown) / 22))); const cc = it.full.charCodeAt(ns - 1); if (cc >= 0xD800 && cc <= 0xDBFF && ns < it.full.length) ns++; it.shown = ns; } render(); if (!busy && !revealing() && !compact.on) { clearInterval(tick); tick = null; } }, 45); };
    // idle refresh for the prompt-cache chip: re-render only when its text changes (minute steps, then seconds in the last minute)
    // Everything a claude launch depends on besides the prompt. Keep-warm rebuilds it to check
    // that the next real message would still match the cached prefix it is about to refresh.
    const claudeOpts = (resume) => ({ resume, model: cowork.on ? cowork.strong : ((sess.userModel && sess.model && sess.model !== engine) ? sess.model : undefined), small: cowork.on && cowork.weakKind === "claude" ? cowork.weak : undefined, effort: effort || undefined, cheap: !!(cacheOn && tightEdits && cheapSide), skillOverrides: cacheOn && tightEdits && cheapSide ? Cheap.overridesFor(NHOME, cwd) : null, appendSystemPrompt: require("./lib/nexus/bg-cutoff").HOST_NOTE + "\n" + ((nexusMd && !repoGuard("claude", cwd).on ? "Project (.nexus/NEXUS.md):\n" + nexusMd.slice(0, 1000) : "") + (tightEdits ? "\n" + TIGHT_DIR : "") + (minimizeCalls ? "\nMinimize tool calls: chain shell commands, read only needed lines, never re-read after write. 2-5 calls for simple tasks." : "") + (lean ? "\nTerse output, no preamble." : "") + (styleDir(style) ? "\n" + styleDir(style) : "") + policyPrompt() + ASK_ENGINE_NOTE) || undefined, mcpConfigPath: engineMcpConfigPath(mode === 2), readonly: mode === 2, fallbackModel: fallback || undefined, maxBudgetUsd: costCap ? Math.max(0.01, costCap - sess.cost).toFixed(2) : undefined, disallow: mode === 2 ? READONLY_TOOLS : undefined });
    // /cheap keep-warm: refresh a 1-hour cache just before it expires while you are away
    const keepWarm = () => {
      if (warming || !lastClaudeOpts || !Cheap.keepWarmDue({ cheap: !!(cacheOn && tightEdits && cheapSide), engine, sid: claudeSid, busy, lastAt: cacheWarm.lastAt, ttl: cacheWarm.ttl, now: Date.now(), lastHumanAt: lastAskAt, ctxTok: sess.ctxUsed })) return;
      if (warmSkipAt === cacheWarm.lastAt) return; // already decided for this cache window
      if (Cheap.prefixKey(claudeOpts(claudeSid)) !== Cheap.prefixKey(lastClaudeOpts)) { warmSkipAt = cacheWarm.lastAt; return; } // model, effort or a setting changed since: the next message will not read this cache, so refreshing it is wasted
      warming = true; const sid = claudeSid, model = sess.resolvedModel || sess.model;
      runClaudeStream(Cheap.KEEP_WARM_PROMPT, cwd, false, { onResult: (ev) => {
        if (claudeSid !== sid) return; // the chat was cleared meanwhile
        const u = ev.usage || {}, c = costOf(model, usageBuckets(u)); // usage is this run's own; modelUsage and total_cost_usd carry the resumed session's running totals
        addUsage(null, u, model); sess.cost += c; impact.keepWarmCost += c;
        impact.keepWarm++;
      } }, null, Object.assign({}, lastClaudeOpts, { resume: sid, keepWarm: true, maxBudgetUsd: undefined })).then(() => { warming = false; render(); }, () => { warming = false; });
    };
    let lastWarmChip = ""; const warmTimer = setInterval(() => { if (busy || engine !== "claude" || !cacheWarm.lastAt) return; keepWarm(); const c = CacheWarm.chip(CacheWarm.cacheState({ lastAt: cacheWarm.lastAt, ttl: cacheWarm.ttl, now: Date.now() })); if (c !== lastWarmChip) { lastWarmChip = c; render(); } }, 5000); if (warmTimer.unref) warmTimer.unref();
    // Flatten the kept transcript tail into a short plain-text summary, so a
    // claude turn that has just dropped --continue still knows what came before.
    // User lines and the model's own answers only — no tool spew, capped so the
    // seed itself cannot become the next thing that bloats the context.
    const buildCarryNote = (keep) => {
      const parts = [];
      for (const b of keep || []) {
        if (!b) continue;
        if (b.role === "compacted" && b.summary) parts.push("Summary of earlier conversation: " + b.summary.trim());
        else if (b.role === "user" && b.text) parts.push("User: " + b.text.trim());
        else if (b.role === "nexus" && Array.isArray(b.items)) {
          const txt = b.items.filter((i) => i.type === "text" && i.full)
                             .map((i) => i.full.trim()).join(" ").trim();
          if (txt) parts.push("Assistant: " + txt.slice(0, 1500));
        }
      }
      return parts.join("\n").slice(-6000);
    };
    // ---- context compaction ----
    // Like Claude Code: ask the model itself to write a detailed summary of the
    // conversation, then continue in a fresh context seeded with that summary.
    // claude resumes its own session (full context, mostly cache reads) for the
    // summary; the local engine summarizes its message list. If the summary call
    // fails or the engine can't do it, fall back to the plain transcript note.
    // Esc cancels and leaves the conversation untouched.
    const COMPACT_PROMPT = "Your task is to write a detailed summary of this conversation so far. It will REPLACE the conversation, so the work must be able to continue from it with nothing important lost. Do NOT use any tools — answer from the conversation alone.\n\nCover, in this order:\n1. The user's requests and intent, in order (quote exact wording where it matters).\n2. Key technical decisions, concepts and constraints.\n3. Files read, created or changed (full paths) and what changed in each.\n4. Errors hit and how they were fixed.\n5. User feedback or corrections on how to work.\n6. What is done, and what is still pending.\n7. The exact task in progress right now and the next step.\n\nBe specific: names, paths, commands, values. Reply with the summary only.";
    const doCompact = (auto) => {
      if (compact.on) return;
      if (busy) { transcript.push({ role: "system", text: "a turn is still running — /compact once it finishes" }); render(); return; }
      if (!auto && !transcript.some((m) => m.role === "user")) { transcript.push({ role: "system", text: "nothing to compact yet — the conversation is empty" }); render(); return; }
      const c = { auto: !!auto, before: sess.ctxUsed || 0, ctl: makeCtl(), cancelled: false };
      compact.on = true; compact.start = Date.now(); compact.tok = 0; compact.cur = c; startTick(); render();
      const finish = (summary) => {
        if (c.cancelled) return; // cancelCompact already reset the state (a newer compaction may be running)
        compact.cur = null;
        const keep = transcript.slice(-6).filter((m) => m.role !== "art");
        const note = summary || buildCarryNote(transcript);
        transcript.length = 0;
        for (const k of keep) transcript.push(k);
        transcript.push({ role: "compacted", auto: c.auto, before: c.before, summary: summary || "" }); // last, so it is the line on screen (the summary already covers the kept tail)
        sess.readCache = {}; if (sess.fileSnap) sess.fileSnap.clear(); // reads older than the kept tail are gone from context — reset the dedup cache + file-snapshot index so they never reference pruned (re-indexed) messages
        if (engine === "ollama") {
          // keep the system message + the last few exchanges, with the summary in front of them
          // (after /resume the history is still queued in localReplay, not in oMsgs — compact that instead)
          const src = localReplay.length ? [oMsgs[0]].concat(localReplay) : oMsgs;
          const sys = oMsgs[0]; const tail = LocalLoop.compactTail(src, lean ? 4 : 6); // never starts on a tool result whose call was dropped
          const head = summary ? [{ role: "user", content: "[Earlier conversation was compacted. Summary of what happened so far:]\n" + summary }, { role: "assistant", content: "Understood — continuing from that summary." }] : [];
          if (localReplay.length) localReplay = head.concat(tail);
          else { oMsgs.length = 0; oMsgs.push(sys, ...head, ...tail); }
          sess.ctxUsed = oMsgs.concat(localReplay).reduce((n, m) => n + Math.ceil((typeof m.content === "string" ? m.content.length : JSON.stringify(m.content || "").length) / 4), 0);
        } else if (PAID[engine]) {
          // Claude keeps its context server-side, so drop --continue and seed the
          // next turn with the summary — that is what makes the compaction real.
          cont = false; carryNote = note; claudeSid = ""; oneShotRan = false;
          sess.ctxUsed = Math.ceil(note.length / 4);
        } else {
          sess.ctxUsed = Math.floor(sess.ctxUsed * 0.25); sess.ctxBase = Math.floor(0.75 * (sess.inTok + sess.outTok) + 0.25 * (sess.ctxBase || 0)); // advance the CLI-engine baseline so the trim sticks (next turn's ctxUsed starts at ~25%, not the cumulative total)
        }
        warned50 = false;
        compact.on = false; lastLines = null; try { out.write(ESC + "[2J"); } catch (_) {} try { saveSession(); } catch (_) {} render(); if (nextQueue.length && !busy) scheduleDrain(50); // force a full clean repaint — the transcript height just collapsed, so the line-diff baseline is stale
      };
      (async () => {
        let summary = "";
        try {
          if (engine === "claude" && !offline && (claudeSid || cont)) {
            const r = await runClaudeStream(COMPACT_PROMPT, cwd, cont, { onText: (t) => { compact.tok += Math.ceil(t.length / 4); } }, c.ctl, { resume: claudeSid || undefined, readonly: true, disallow: READONLY_TOOLS, maxTurns: 1 });
            oneShotRan = true;
            if (r && r.ok && (r.output || "").trim()) summary = r.output.trim();
          } else if (engine === "ollama" && (oMsgs.length > 2 || localReplay.length)) {
            const mdl = (sess.model && sess.model !== engine) ? sess.model : pickCoderModel(await ollamaTags());
            const msgs = (localReplay.length ? [oMsgs[0]].concat(localReplay) : oMsgs).map((m) => ({ role: m.role === "tool" ? "user" : m.role, content: typeof m.content === "string" ? m.content : JSON.stringify(m.content || "") }));
            summary = String(await ollamaChat(mdl, msgs.concat([{ role: "user", content: COMPACT_PROMPT }]), undefined, aSignal(c.ctl)) || "").trim();
            compact.tok = Math.ceil(summary.length / 4);
          }
        } catch (_) { summary = ""; }
        finish(summary);
      })();
    };
    const cancelCompact = () => {
      const c = compact.cur; if (!c) return;
      c.cancelled = true; try { c.ctl.kill(); } catch (_) {}
      compact.on = false; compact.cur = null;
      transcript.push({ role: "system", text: "compaction interrupted — the conversation was left as it was" }); render();
      if (nextQueue.length && !busy) scheduleDrain(50);
    };
    // Run the next queued prompt once the agent is free AND no compaction is
    // animating. Shift only when we actually dispatch, so a prompt is never lost.
    const drainNext = () => {
      if (busy || compact.on || !nextQueue.length) return;
      const nxt = nextQueue.shift();
      if (nxt.startsWith("/")) { let cmd = nxt; if (!/\s/.test(nxt)) { const mm = fuzzyCmds(nxt); if (mm.length) cmd = mm[0][0]; } handleSlash(cmd); render(); }
      else if (nxt[0] === "!" && nxt.length > 1) { runBang(nxt.slice(1).trim()); render(); }
      else if (noteText(nxt) !== null) { addMemory(noteText(nxt)); render(); }
      else { submit(nxt); return; }
      // A command, ! or # entry finishes without a turn, so nothing else would
      // wake the queue: keep draining (drainNext itself waits if the command
      // started a turn or a compaction, which re-drain when they finish).
      if (nextQueue.length) scheduleDrain(50);
    };
    // Cap the carried context before a rate limit does it for you. For claude
    // the cost that empties a 5-hour bucket is the ABSOLUTE tokens re-read every
    // turn, not a fraction of a (possibly 1M) window — a 600K context on a 1M
    // window is only 60% but is still 600K re-read on every single turn. So
    // claude compacts at a fixed absolute line (the same 200K tokendog flags as
    // a large context), while the local engine keeps its fraction-of-window
    // rule. Was: claude excluded entirely, on the wrong assumption that a
    // headless `-p --continue` run self-compacts. It does not.
    // Auto-compaction is OPT-IN now (it drops detail, so it's a limit, not a
    // safety feature). Default OFF: compact ONLY to keep the request from
    // failing when the real context window is nearly full — the minimal safe
    // version. When the user turns it on (/settings autoCompact on, or the
    // legacy DARKNODE_COMPACT_AT env), it compacts aggressively to save spend:
    // claude at a fixed absolute line (300K, or the env value), local at 60%.
    // (Was 40K, which sits barely above claude's own system prompt + tools, so it
    // compacted after nearly every turn.)
    const COMPACT_ENV = process.env.DARKNODE_COMPACT_AT ? Number(process.env.DARKNODE_COMPACT_AT) : null;
    // the context size (tokens) at which the conversation auto-compacts. Shared
    // by maybeAutoCompact (the trigger) and the status bar ("% until auto-compact").
    const compactAt = () => {
      // Manual amount (/autocompact <amount>): honor it, but never above the window's
      // 90% so a local engine can't overflow before it fires.
      if (autoCompact && autoCompactAt > 0) {
        const win = sess.ctxWindow || (PAID[engine] ? 1000000 : 200000);
        return Math.max(1, Math.min(autoCompactAt, Math.floor(0.9 * win)));
      }
      const aggressive = autoCompact || COMPACT_ENV != null; // env presence = opt in
      if (PAID[engine]) return aggressive ? (COMPACT_ENV != null ? COMPACT_ENV : 300000) : Math.max(1, Math.floor(0.9 * (sess.ctxWindow || 1000000)));
      // local must compact before the window overflows (correctness), so even off-by-default it fires at 90%
      return Math.max(1, Math.floor((aggressive ? 0.6 : 0.9) * (sess.ctxWindow || 200000)));
    };
    const maybeAutoCompact = () => {
      if (compact.on) return;
      if (sess.ctxUsed > compactAt()) doCompact(true);
    };
    const onResize = () => { lastLines = null; if (!loading) render(); }; // geometry changed — force a full repaint
    let sizePoll = null; // re-reads the window size: a missed SIGWINCH otherwise leaves every row drawn for the old width, and the terminal wraps them
    const cleanup = () => { if (cleaned) return; cleaned = true; tuiActive = false; try { saveChat(); } catch (_) {} /* notes since the last turn (settings, theme, rewinds) survive a resume */ if (tick) { clearInterval(tick); tick = null; } if (_rsT) { clearTimeout(_rsT); _rsT = null; } if (sizePoll) { clearInterval(sizePoll); sizePoll = null; } if (_drainT) { clearTimeout(_drainT); _drainT = null; } if (_escTimer) { clearTimeout(_escTimer); _escTimer = null; } if (compact.cur) { try { compact.cur.ctl.kill(); } catch (_) {} } if (ctl && ctl.kill) try { ctl.kill(); } catch (_) {} try { bgJobs.killAll(); } catch (_) {} try { Sandbox.close(); } catch (_) {} try { if (dashServer) dashServer.close(); } catch (_) {} for (const s of mcpServers) { try { s.cp && s.cp.kill(); } catch (_) {} } try { askBridge && askBridge.close(); } catch (_) {} try { web.close(); } catch (_) {} try { process.stdin.setRawMode(false); } catch (_) {} process.stdin.pause(); process.stdin.removeAllListeners("data"); out.removeListener("resize", onResize); process.removeListener("exit", cleanup); process.removeListener("SIGINT", onSigint); process.removeListener("SIGTERM", onSigterm); process.removeListener("SIGHUP", onHup); process.removeListener("uncaughtException", onFatal); process.removeListener("unhandledRejection", onRejection); try { term.teardown(); } catch (_) {} };
    tuiActive = true;
    const onFatal = (e) => { const sig = e === "SIGINT" || e === "SIGTERM"; try { term.teardown(); } catch (_) {} try { cleanup(); } catch (_) {} if (e && e instanceof Error) { try { process.stderr.write("\nNexus exited on error: " + e.message + "\n"); } catch (_) {} } try { resolve(); } catch (_) {} if (sig) process.exit(0); };
    const onSigint = () => onFatal("SIGINT"), onSigterm = () => onFatal("SIGTERM");
    // The terminal is gone: process.exit() would make Node reset the dead tty and abort on a failed
    // assertion (a core dump / crash report on every closed window). Clean up, then end by SIGKILL.
    const onHup = () => { try { term.teardown(); } catch (_) {} try { cleanup(); } catch (_) {} try { process.kill(process.pid, "SIGKILL"); } catch (_) { process.exit(129); } };
    // a rejected turn promise must never leave the UI wedged with busy=true
    const onRejection = (e) => { if (busy || (ctl)) { busy = false; ctl = null; try { transcript.push({ role: "system", text: "recovered from an internal error: " + (e && e.message || e) }); } catch (_) {} try { render(); } catch (_) {} } };
    process.on("exit", cleanup); process.on("SIGINT", onSigint); process.on("SIGTERM", onSigterm); process.on("SIGHUP", onHup); process.on("uncaughtException", onFatal); process.on("unhandledRejection", onRejection); // SIGHUP = terminal closed: still stop background jobs (they run in their own process groups)
    // ---- engine turn ----
    // Automatic resumes after Claude Code stopped background agents (lib/nexus/bg-cutoff.js):
    // capped per message the user typed; a prompt Nexus queued itself does not reset the count.
    let bgResumes = 0; const bgResumeTexts = new Set();
    const submit = (text) => {
      if (compact.on) { nextQueue.push(text); render(); return; } // runs once the compaction finishes
      if (!bgResumeTexts.delete(text)) bgResumes = 0;
      pendingLink = null;
      clearPending = false; // sending a message cancels a pending /clear confirmation
      // Only enforce budget cap on API-billed engines, not Claude Max subscription
      const isSubEngine = onPlan(engine);
      if (costCap && sess.cost >= costCap && !isSubEngine) { transcript.push({ role: "system", text: "budget reached ($" + sess.cost.toFixed(4) + " ≥ cap $" + costCap.toFixed(2) + ") — raise it with /budget <amount> to continue" }); render(); return; }
      if (hooks) { const hr = runHooks(hooks, "UserPromptSubmit", { NEXUS_ENGINE: engine, NEXUS_PROMPT: text }, cwd); if (hr.block) { transcript.push({ role: "user", text }); transcript.push({ role: "system", text: "blocked by UserPromptSubmit hook" + (hr.out ? ": " + hr.out : "") }); render(); return; } }
      if (godArmed) { godApply(); godArmed = false; godActive = true; } // /god-prompt: max-quality settings for just this turn; render() reverts them when it finishes
      if (history[history.length - 1] !== text) { history.push(text); if (history.length > Composer.HISTORY_CAP) history.splice(0, history.length - Composer.HISTORY_CAP); Composer.appendHistory(text, cwd, NHOME); } // per-project history, dedup consecutive, capped, persisted
      hIdx = history.length; composer.histIndex = history.length; composer.draft = ""; scroll = 0;
      transcript.push({ role: "user", text });
      // Vision: pull image @mentions out as real attachments (base64) BEFORE @file
      // text-inlining would read them as garbage. Local/API engines get them natively;
      // claude/cli engines get a file-path reference they can Read.
      const imgAttach = [];
      const preText = text.replace(/\[Image#(\d+)\]/g, (mm, n) => {
        const fp = imgPaths.get(+n); if (!fp) return mm;
        try { if (fs.statSync(fp).size > 6 * 1024 * 1024) return fp; const ext = fp.split(".").pop().toLowerCase(); const name = path.relative(cwd, fp).startsWith("..") ? fp : path.relative(cwd, fp); if (ext !== "svg") imgAttach.push({ b64: fs.readFileSync(fp).toString("base64"), mime: "image/" + (ext === "jpg" ? "jpeg" : ext), name }); return "[attached image: " + name + "]"; } catch (_) { return mm; }
      }).replace(/(^|\s)@(?:"([^"]+\.(?:png|jpe?g|gif|webp|bmp))"|(\S+\.(?:png|jpe?g|gif|webp|bmp))\b)/gi, (mm, pre, pq, pu) => { const p = pq || pu;
        try { const fp = path.resolve(cwd, p); if (fs.statSync(fp).size > 6 * 1024 * 1024) return mm; const ext = p.split(".").pop().toLowerCase(); imgAttach.push({ b64: fs.readFileSync(fp).toString("base64"), mime: "image/" + (ext === "jpg" ? "jpeg" : ext), name: p }); return pre + "[attached image: " + p + "]"; } catch (_) { return mm; }
      });
      if (imgAttach.length) transcript.push({ role: "system", text: "attached " + imgAttach.length + " image" + (imgAttach.length > 1 ? "s" : "") });
      let sendText = inlineAts(preText);
      if (pinned.size) { let pre = ""; for (const f of pinned) { try { pre += "\n\n--- pinned: " + f + " ---\n" + fs.readFileSync(path.resolve(cwd, f), "utf8").slice(0, 4000) + "\n--- end " + f + " ---"; } catch (_) {} } if (pre) sendText = pre + "\n\n" + sendText; }
      // Shell commands the user ran with ! since the last turn become context for
      // this one (Claude-Code bash-mode parity), then the buffer is cleared.
      if (bangLog.length) { let pre = "[Shell commands the user ran with ! since your last turn, with their output — use as context:]\n"; for (const b of bangLog) pre += "\n$ " + b.cmd + "\n" + (b.output ? collapseRepeats(b.output).text : "(no output)") + (b.code ? "\n[exit " + b.code + "]" : "") + "\n"; sendText = pre + "\n" + sendText; bangLog = []; }
      if (index && engine === "ollama") { const rel = retrieve(text, 3); if (rel.length) { let pre = ""; const got = []; for (const h of rel) { try { const ls = fs.readFileSync(path.resolve(cwd, h.path), "utf8").split("\n"); const end = Math.min(ls.length, h.end); pre += "\n\n--- context: " + h.path + " lines " + h.start + "-" + end + " ---\n" + ls.slice(h.start - 1, end).join("\n") + "\n--- end " + h.path + " ---"; got.push(h.path + ":" + h.start + "-" + end); } catch (_) {} } if (pre) { sendText = pre + "\n\n" + sendText; transcript.push({ role: "system", text: "auto-context: pulled " + got.join(", ") + " from the index" }); } } }
      // Orient the agent once per session with a ranked repo map (every engine, not just local).
      // Skipped for trivial greetings and when repo-map is toggled off (/map off).
      if (!repoMapSent && repoMapOn && text.trim().length > 8 && !/^\s*(hi|hey|hello|yo|thanks|thank you|ok|okay|sup|help)\b/i.test(text)) {
        const rm = rankedRepoMap(text); repoMapSent = true;
        if (rm && rm.map && rm.map.fileCount) { sendText = "[Codebase orientation — the definitions in this repository most relevant to the request, ranked by how the code depends on them. Use it to navigate; read files before editing.]\n" + rm.text + "\n\n" + sendText; transcript.push({ role: "system", text: "repo map: oriented with " + rm.map.fileCount + " files, " + rm.map.symbolCount + " symbols" }); }
      }
      if (redact && (PAID[engine] || apiConfigured())) { const masked = maskSecrets(sendText); if (masked !== sendText) { const n = (masked.match(/\[redacted:/g) || []).length; transcript.push({ role: "system", text: "redacted " + n + " secret(s) before sending to " + (apiConfigured() ? "the remote API" : engine) + " (privacy mode on)" }); sendText = masked; } }
      if (lean) sendText = "[Be concise: minimal output, no preamble/recap/explanation unless asked, short code only.] " + sendText; // cut expensive output tokens
      { const sq = squeezeContext(sendText); if (sq.saved >= 40) impact.squeezeTok += sq.saved; sendText = sq.text; } // dedupe inlined files + collapse whitespace → fewer INPUT tokens every turn
      let promptText = mode === 2 ? "Think step by step and produce a concise PLAN of what you would do. Do NOT modify any files yet.\n\n" + sendText : sendText;
      // First turn after a claude compaction: --continue is off (cont=false), so
      // the server context is gone. Seed this one prompt with the summary of what
      // came before, then clear it — later turns resume normally via --continue.
      if (carryNote && engine === "claude" && !cont) {
        promptText = "[Earlier conversation was compacted to save context. Summary of what happened so far:]\n"
          + carryNote + "\n\n[Now continue. The user's next message:]\n" + promptText;
        carryNote = "";
      }
      // gemini/codex/opencode/aider run one stateless process per turn (no --continue),
      // so hand them the conversation so far — follow-ups and restored sessions keep memory.
      if (ENGINES[engine] && ENGINES[engine].kind === "cli") {
        let ui = transcript.length - 1; while (ui >= 0 && transcript[ui].role !== "user") ui--;
        const hist = buildCarryNote(transcript.slice(0, Math.max(0, ui)));
        if (hist) promptText = "[Conversation so far:]\n" + hist + "\n\n[The user's next message:]\n" + promptText;
        carryNote = "";
      }
      promptText = nexusAugment(text, promptText);
      if (NexusDocs.isNexusQuestion(text, new Set(allCmds().map((c) => c[0]).concat(Object.keys(aliases))))) promptText = NexusDocs.forPrompt(nexusRef(true)) + promptText; // a question about Nexus itself: hand the model the real reference (this turn only)
      // Response cache: an EXACT repeat of a READ-ONLY answer is served FREE. The key
      // includes the inlined context, so a changed file yields a new key and re-runs
      // (never a stale answer). /cache off to disable, /cache clear to wipe.
      // Only cache what is a pure function of the prompt: CLI engines act on files
      // we can't see, and a continuing claude conversation answers from history
      // (a bare "yes" means something different every time) — neither is cached.
      const _cacheable = cacheOn && !bypassCacheOnce && (ENGINES[engine] || {}).kind !== "cli" && !(engine === "claude" && cont);
      const ckey = _cacheable ? cacheKey(engine, shownModel() || engine, promptText) : null; bypassCacheOnce = false;
      if (ckey) { const hit = cacheGet(cwd, ckey, CACHE_TTL); if (hit && hit.readonly && hit.text) {
        const blk = { role: "nexus", items: [{ type: "text", full: hit.text, shown: hit.text.length }] };
        blk.summary = green("cache hit — free") + gray("  ·  saved " + ((PAID[engine] && hit.cost) ? "$" + hit.cost.toFixed(4) + " · " : "") + "↑" + fmtK(hit.inTok || 0) + " ↓" + fmtK(hit.outTok || 0) + " tok  ·  /cache off to disable");
        transcript.push(blk); impact.cachedHits++; impact.cachedSaved += (hit.cost || 0); hit.hits = (hit.hits || 0) + 1; try { cachePut(cwd, ckey, hit); } catch (_) {}
        cont = true; render(); try { saveSession(); } catch (_) {} return;
      } }
      const block = { role: "nexus", items: [] }; transcript.push(block); activeBlock = block;
      // Append streamed text to THIS turn's block, not cur() — an async slash-command
      // result (/scan, /verify…) can push a system message mid-turn and move the tail,
      // which would otherwise attach the model's reply to that unrelated block.
      const textItem = () => { let last = block.items[block.items.length - 1]; if (!last || last.type !== "text") { last = { type: "text", full: "", shown: 0 }; block.items.push(last); } return last; };
      const stat = { files: new Set(), paths: new Set(), cmds: 0, inTok0: sess.inTok, outTok0: sess.outTok, cost0: sess.cost, cacheRead0: (sess.byModel && Object.values(sess.byModel).reduce((a, m) => a + (m.cacheRead || 0), 0)) || 0, t0: Date.now() };
      const relOf = (p) => { try { return path.relative(cwd, path.resolve(cwd, p)); } catch (_) { return null; } };
      const ckTree = nexusCheckpoint(cwd); // every engine can now modify files, so always checkpoint (null if not a git repo)
      let ckObj = null; if (ckTree) { ckObj = { tree: ckTree, label: oneline(text, 40), ts: Date.now() }; checkpoints.push(ckObj); }
      busy = true; busyStart = Date.now(); busyWord = ""; sess.liveOut = 0; setTitle("● " + (sessionTitle || "Nexus"));
      ctl = makeCtl(); // local engine checks .stopped; claude overrides .kill with a process kill
      startTick(); render();
      const finish = (res) => {
        for (const it of block.items) if (it.type === "tool" && it.status === "run") { it.status = res && res.interrupted ? "err" : "ok"; it.interrupted = !!(res && res.interrupted); it.end = Date.now(); }
        const sentNow = !!(ctl && ctl.sendNow); // stopped by Ctrl+X / Ctrl+S to run the next prompt
        runningShells = 0; activeAgents = 0; ctl = null;
        if (res && res.interrupted) web.stop(); // no browser keeps running for a stopped turn
        const bgCut = (res && !res.interrupted && res.bgCut) || 0; // Claude Code exited with background agents mid-task
        for (const rg of agents) if (rg.status === "run" && rg.native === false) finishAgent(rg, (res && res.interrupted) || bgCut ? "stopped" : "ok"); // any Claude sub-agent still open when the turn ends
        if (!block.items.length || !block.items.some((i) => i.type === "text" && i.full.trim())) { const t = textItem(); if (!t.full.trim()) t.full = res && res.interrupted ? "(interrupted)" : (res && res.output) || "(no output)"; }
        const dt = ((Date.now() - stat.t0) / 1000).toFixed(1);
        const din = sess.inTok - stat.inTok0, dout = sess.outTok - stat.outTok0, dcost = sess.cost - stat.cost0;
        try { const _cr = (sess.byModel && Object.values(sess.byModel).reduce((a, m) => a + (m.cacheRead || 0), 0)) || 0; turnLog.push({ t: Date.now(), inTok: Math.max(0, din), outTok: Math.max(0, dout), cost: Math.max(0, dcost), dt: +dt || 0, model: sess.model || engine, engine, label: oneline(text || "", 64), paid: !!PAID[engine], cacheRead: Math.max(0, _cr - (stat.cacheRead0 || 0)) }); if (turnLog.length > 300) turnLog.shift(); } catch (_) {}
        if (PAID[engine]) { impact.cloudTurns++; impact.cloudInTok += Math.max(0, din); impact.cloudOutTok += Math.max(0, dout); impact.cloudCost += Math.max(0, dcost); } else { impact.localTurns++; impact.localTok += Math.max(0, din + dout); }
        // Chargeback ledger: one non-sensitive metrics line per turn (no prompt text, no paths).
        try { appendUsage(cwd, { ts: new Date().toISOString(), operator: ident.operator, team: ident.team, engine, model: sess.model || engine, mode: ["normal", "auto", "plan", "bypass"][mode] || "normal", inTok: Math.max(0, din), outTok: Math.max(0, dout), cost: Math.max(0, dcost), seconds: +dt, files: stat.files.size, commands: stat.cmds, interrupted: !!(res && res.interrupted) }); } catch (_) {}
        for (const p of stat.paths) if (p) sessFiles.add(p); // accumulate session-wide file + tool activity for the dashboard
        for (const it of block.items) if (it.type === "tool" && it.name) toolUse[it.name] = (toolUse[it.name] || 0) + 1;
        const bits = [];
        const recap = [];
        if (stat.files.size) { recap.push((res && res.interrupted ? "Touched" : "Wrote") + " " + [...stat.files].slice(0, 4).join(", ") + (stat.files.size > 4 ? " +" + (stat.files.size - 4) + " more" : "")); }
        if (stat.cmds) { recap.push("Ran " + stat.cmds + " command" + (stat.cmds > 1 ? "s" : "")); }
        bits.push("↑" + fmtK(din) + " ↓" + fmtK(dout) + " tok");
        if (+dt > 0 && dout > 0) bits.push(fmtK(Math.round(dout / +dt)) + " tok/s");
        if (PAID[engine] && !onPlan(engine) && dcost > 0) bits.push("$" + dcost.toFixed(dcost >= 1 ? 2 : 4)); // a subscription is not billed per turn (the status bar shows no cost either); /cost has the list-price equivalent
        bits.push(fmtDur(+dt));
        { const cw = sess.ctxWindow || 200000; bits.push(Math.min(100, Math.round((sess.ctxUsed / cw) * 100)) + "% ctx"); }
        if (ckObj) { ckObj.paths = [...stat.paths].filter(Boolean); if (ckObj.paths.length) bits.push("undo #" + checkpoints.length); else { const _i = checkpoints.indexOf(ckObj); if (_i >= 0) checkpoints.splice(_i, 1); } try { bisectPersist(cwd, ckObj); } catch (_) {} } // a turn that changed no file leaves nothing to undo: keep it off the stack so /undo reverts the last real change // persist the turn snapshot so `bisect` can search the timeline later
        const clock = new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }).toLowerCase();
        block.summary = (recap.length ? recap.join(". ") + "." + gray(" · ") : "") + bits.join(" · ") + gray(" · " + (res && res.interrupted ? "interrupted " : res && res.ok === false ? "failed " : "done ") + clock);
        // Cache read-only answers (no file/command side-effects) so an exact repeat is free.
        // no tool at all: an answer built from a Read/grep goes stale when the file changes
        if (ckey && !(res && (res.interrupted || res.ok === false)) && stat.files.size === 0 && stat.cmds === 0 && !block.items.some((i) => i.type === "tool")) { try { const ft = block.items.filter((i) => i.type === "text").map((i) => i.full).join("\n").trim(); if (ft && ft !== "(no output)") cachePut(cwd, ckey, { text: ft, inTok: Math.max(0, din), outTok: Math.max(0, dout), cost: Math.max(0, dcost), readonly: true, hits: 0, ts: Date.now() }); } catch (_) {} }
        if (!(res && (res.interrupted || res.ok === false))) { try { const answerText = block.items.filter((i) => i.type === "text").map((i) => i.full).join("\n").slice(0, 2000); nexusLearn(text, answerText); } catch (_) {} }
        for (const it of block.items) if (it.type === "text") it.shown = it.full.length; // turn's done: show the whole reply at once (typewriter is for live streaming only)
        activeBlock = null;
        cont = true; busy = false; lastLines = null; if (costCap && sess.cost >= costCap) transcript.push({ role: "system", text: "budget cap reached ($" + sess.cost.toFixed(4) + ") — /budget <amount> to raise" });
        if (!warned50 && sess.ctxUsed > 0.5 * (sess.ctxWindow || 200000)) { warned50 = true; transcript.push({ role: "system", text: "context is over 50% — quality can dip on very long sessions; use /compact or /clear when it makes sense" }); }
        try { saveSession(); } catch (_) {}
        if (hooks) try { runHooks(hooks, "Stop", { NEXUS_ENGINE: engine }, cwd); } catch (_) {}
        if (notify && (Date.now() - stat.t0) > 15000) { out.write("\x07"); osNotify("Nexus", "turn finished (" + ((Date.now() - stat.t0) / 1000 | 0) + "s)"); }
        // Claude-style interrupt: drop the transient "interrupting…" note, and if the
        // turn was stopped before it produced any real output, pull the prompt back
        // into the composer (editable, ready to resend) and remove the empty exchange
        // from the transcript instead of leaving it parked in the chat.
        if (res && res.interrupted) {
          _stopTs = Date.now();
          while (transcript.length && transcript[transcript.length - 1].role === "system" && /^interrupting current turn/.test(transcript[transcript.length - 1].text || "")) transcript.pop();
          const producedReal = stat.files.size > 0 || stat.cmds > 0
            || block.items.some((i) => i.type === "tool")
            || block.items.some((i) => i.type === "text" && i.full && i.full.trim() && !/^\((interrupted|no output)\)$/.test(i.full.trim()));
          if (!producedReal && !sentNow && !input.trim()) { // after a send-now the box stays empty: the next Ctrl+X would send this prompt again
            const bi = transcript.lastIndexOf(block);
            if (bi >= 0) {
              transcript.splice(bi, 1);
              if (bi - 1 >= 0 && transcript[bi - 1] && transcript[bi - 1].role === "user" && transcript[bi - 1].text === text) transcript.splice(bi - 1, 1);
            }
            input = text; curPos = input.length; composer.text = input; composer.cursor = curPos; composer.draft = ""; hIdx = history.length; composer.histIndex = history.length;
          }
        }
        if (bgCut) {
          const BG = require("./lib/nexus/bg-cutoff"), what = bgCut === 1 ? "a background agent" : bgCut + " background agents";
          if (bgResumes < BG.RESUME_LIMIT) {
            bgResumes++; const rp = BG.resumePrompt(bgCut); bgResumeTexts.add(rp); nextQueue.unshift(rp);
            transcript.push({ role: "system", text: yellow("Claude Code ended its session while " + what + " " + (bgCut === 1 ? "was" : "were") + " still working, which stops them.") + gray(" Resuming them automatically (" + bgResumes + " of " + BG.RESUME_LIMIT + "). Esc stops it.") });
          } else transcript.push({ role: "system", text: yellow("Claude Code ended its session while " + what + " " + (bgCut === 1 ? "was" : "were") + " still working, which stops them.") + gray(" Nexus already resumed " + BG.RESUME_LIMIT + " times for this message; type continue to resume again.") });
        }
        const _realReply = block.items.some((i) => i.type === "text" && i.full && i.full.trim() && !/^\((interrupted|no output)\)$/.test(i.full.trim()));
        if (!(res && res.interrupted) && (_realReply || stat.files.size) && (stat.files.size || stat.cmds || +dt >= 20 || block.items.filter((i) => i.type === "tool").length >= 3)) maybeRecap(block, text, { files: [...stat.files], cmds: stat.cmds }); // nothing to recap from an empty or stopped turn: a model asked to recap nothing invents it
        endFenced(); maybeAutoCompact(); maybeAutoTitle(); idleTitle(); render(); refreshGit();
        if (engine === "claude" && cacheOn && tightEdits && cheapSide) Cheap.refreshUse(NHOME).catch(() => {}); // keeps the unused-skill list current (at most daily); it only ran when /cheap was typed
        if (nextQueue.length && !busy && !compact.on) scheduleDrain(300);
      };
      let lastCtx = 0; // context size from the latest main-thread API call this turn
      // Live token counter (same contract as every other engine: climbs while the
      // reply streams). real output tokens are locked in per finished message (outById);
      // estOut = rough estimate for the message still streaming. liveOut = both.
      // Real output is keyed by message id: Claude Code repeats a message's usage
      // on every content-block event (thinking, text, tool_use), so summing each
      // event double/triple-counted it, and zeroing the estimate on each one made
      // the meter drop. The shown value never goes backwards within a turn.
      const outById = new Map(); let estOut = 0, shownLive = 0, anyDelta = false, anonUse = 0;
      const setLive = () => { let c = 0; for (const v of outById.values()) c += v; shownLive = Math.max(shownLive, c + estOut); sess.liveOut = shownLive; };
      const bumpLive = (t) => { estOut += Math.ceil(t.length / 4); setLive(); };
      const _resumeSid = (engine === "claude" && claudeSid) ? claudeSid : undefined; // always resume OUR session by id: bare --continue takes the folder's newest Claude session (a one-shot, or the user's own `claude` run)
      oneShotRan = false;
      if (engine === "claude") {
        lastAskAt = Date.now();
        runClaudeStream(promptText, cwd, cont, {
          onInit: (ev) => { if (ev.model) sess.model = ev.model; if (ev.session_id) claudeSid = ev.session_id; },
          onRateLimit: (info) => { rate = info; },
          onThinking: (t, pid) => { const sa = subAgentOf(pid), tg = sa ? sa.items : block.items; let last = tg[tg.length - 1]; if (!last || last.type !== "thinking") { last = { type: "thinking", full: "" }; tg.push(last); } last.full += t; if (!anyDelta) bumpLive(t); renderSoon(); },
          onText: (t, pid) => { const sa = subAgentOf(pid); if (sa) { let last = sa.items[sa.items.length - 1]; if (!last || last.type !== "text") { last = { type: "text", full: "", shown: 0 }; sa.items.push(last); } last.full += t; last.shown = last.full.length; } else textItem().full += t; if (!anyDelta) bumpLive(t); renderSoon(); },
          onDelta: (t) => { anyDelta = true; bumpLive(t); renderSoon(); }, // mid-message delta: advance the live token estimate only (the whole text/thinking still lands via onText/onThinking)
          onLiveTokens: (n) => { estOut = Math.max(estOut, n); setLive(); renderSoon(); }, // real running output tokens for the in-flight message — overrides the char estimate (never let it yank the counter backwards if the estimate ran ahead)
          onTool: (tu, pid) => {
            const _item = { type: "tool", id: tu.id, name: tu.name, input: tu.input, label: toolLabel(tu.name, tu.input), detail: JSON.stringify(tu.input).slice(0, 400), status: "run", start: Date.now() };
            if (["Write", "Edit", "MultiEdit"].includes(tu.name)) _item.diff = editDiff(tu.name, tu.input);
            const _sa = subAgentOf(pid); (_sa ? _sa.items : block.items).push(_item); // a sub-agent's own tool calls live in its conversation, not the main reply
            if (tu.name === "Bash") { runningShells++; stat.cmds++; }
            if (tu.name === "Task" || tu.name === "Agent") { activeAgents++; const _ag = addAgent((tu.input && (tu.input.description || tu.input.subagent_type || tu.input.prompt)) || "agent", { native: false, engine, toolId: tu.id, prompt: (tu.input && tu.input.prompt) || "", items: [] }); _item._agId = _ag.id; } // mirror a Claude-engine sub-agent into the Agents panel
            if (["Write", "Edit", "MultiEdit", "NotebookEdit"].includes(tu.name) && (tu.input.file_path || tu.input.notebook_path)) { const fp = tu.input.file_path || tu.input.notebook_path; stat.files.add(base(fp)); const r = relOf(fp); if (r) stat.paths.add(r); }
            render();
          },
          onToolResult: (tr, pid) => {
            const _sa = subAgentOf(pid), it = (_sa ? _sa.items : block.items).find((x) => x.type === "tool" && x.id === tr.id);
            if (it) { it.status = tr.isError ? "err" : "ok"; it.end = Date.now(); it.result = tr.content; it.isError = !!tr.isError; it.detail = oneline(resultText(tr.content), 260); if (it.name === "Bash" && runningShells) runningShells--; if (it.name === "Bash" && tr.isError && !e2bigHinted && shellfix.isE2big(resultText(tr.content))) { e2bigHinted = true; transcript.push({ role: "system", text: yellow("the engine's shell can't start (E2BIG: argument list too long).") + gray(" Run /fixshell: it repairs the shell and keeps this conversation, no /clear needed.") }); } if ((it.name === "Task" || it.name === "Agent") && activeAgents) activeAgents--; if (it._agId) { const rg = agents.find((x) => x.id === it._agId); if (rg && rg.status === "run") finishAgent(rg, tr.isError ? "fail" : "ok", resultText(tr.content)); } }
            render();
          },
          onUsage: (u, _m, sub, mid) => { const k = mid || ("anon" + (++anonUse)); outById.set(k, Math.max(outById.get(k) || 0, u.output_tokens || 0)); estOut = 0; setLive(); if (!sub) { const c = (u.input_tokens || 0) + (u.cache_creation_input_tokens || 0) + (u.cache_read_input_tokens || 0); if (c > 0) lastCtx = c + (u.output_tokens || 0); } }, // lock in the real output tokens for the message that just finished (each agentic tool round is its own assistant message) and clear the streaming estimate; the next message's estimate climbs on top of this. lastCtx tracks the latest main-thread call's prompt = the real context size
          onResult: (ev) => {
            const u = ev.usage || {};
            const newIn = (u.input_tokens || 0) + (u.cache_creation_input_tokens || 0);
            const cacheIn = u.cache_read_input_tokens || 0;
            sess.inTok += newIn;
            sess.outTok += u.output_tokens || 0;
            sess.ctxUsed = lastCtx || (newIn + cacheIn + (u.output_tokens || 0)); // result usage is SUMMED over every call in the turn (30 tool calls = 30x the context), so prefer the last call's
            if (typeof ev.total_cost_usd === "number") { const sid = ev.session_id || claudeSid; if (sid !== claudeCostSid) { claudeCostSid = sid; claudeCostBase = _resumeSid ? null : 0; } sess.cost += claudeCostBase == null ? Math.min(ev.total_cost_usd, costOf(sess.resolvedModel || sess.model, usageBuckets(u))) : Math.max(0, ev.total_cost_usd - claudeCostBase); claudeCostBase = ev.total_cost_usd; } // a RESUMED session with no saved baseline (first turn after a restart, or a session saved before baselines were kept): price this run's own usage, never the session's whole running total // total_cost_usd is the session's running total; add only what this turn added
            let _mu = ev.modelUsage;
            if (_mu && typeof _mu === "object") { const sid = ev.session_id || claudeSid; if (sid !== claudeMuSid) { claudeMuSid = sid; claudeMuBase = _resumeSid ? null : {}; } if (!claudeMuBase) { claudeMuBase = JSON.parse(JSON.stringify(_mu)); _mu = null; /* no baseline: count this run's own usage (u) below */ } else { const d = {}; for (const n of Object.keys(_mu)) { const m = _mu[n] || {}, b = claudeMuBase[n] || {}; d[n] = {}; for (const k of ["inputTokens", "outputTokens", "cacheReadInputTokens", "cacheCreationInputTokens"]) d[n][k] = Math.max(0, (m[k] || 0) - (b[k] || 0)); claudeMuBase[n] = Object.assign({}, m); } _mu = d; } }
            addUsage(_mu, u, sess.resolvedModel || sess.model);
            const mu = ev.modelUsage && ev.modelUsage[sess.model]; if (mu && mu.contextWindow) sess.ctxWindow = mu.contextWindow;
          },
        }, ctl, lastClaudeOpts = claudeOpts(_resumeSid)).then(finish);
      } else if (ENGINES[engine] && ENGINES[engine].kind === "cli") { // gemini / codex / opencode / aider
        const eng = ENGINES[engine];
        const mdl = sess.model && sess.model !== engine ? sess.model : undefined; // only pass a model the user actually chose
        const classicTurn = () => {
        const jsonProto = eng.proto === "gemini-json" || eng.proto === "codex-json";
        // JSON-mode engines emit machine output (not human text), so don't render the
        // raw chunks. For the live token counter, show the REAL running count, never
        // an estimate of protocol bytes: codex streams JSONL events, so parse each
        // completed line and read the latest usage.output_tokens; gemini emits one JSON
        // blob only at the end, so there's no honest mid-stream signal — leave the
        // counter alone (the spinner shows elapsed; the real total lands in the summary).
        let jbuf = "";
        const onChunk = jsonProto
          ? ((chunk) => {
              if (eng.proto === "codex-json") { jbuf += chunk; let nl; while ((nl = jbuf.indexOf("\n")) >= 0) { const s = jbuf.slice(0, nl).trim(); jbuf = jbuf.slice(nl + 1); if (s[0] === "{") { try { const e = JSON.parse(s); const u = e.usage || (e.item && e.item.usage) || (e.msg && e.msg.usage); if (u && u.output_tokens != null) sess.liveOut = u.output_tokens; } catch (_) {} } } }
              renderSoon();
            })
          : ((chunk) => { textItem().full += chunk; sess.liveOut += Math.ceil(chunk.length / 4); renderSoon(); });
        runEngineTask(engine, promptText, cwd, mode !== 2, cont, onChunk, ctl, mdl, undefined, Object.assign({}, mode === 2 ? Object.assign({}, engineMcpLaunch(engine, true), { readonly: true }) : engineMcpLaunch(engine))).then((res) => {
          const raw = res.output || "";
          let display = raw, inD, outD;
          if (jsonProto) {
            const parsed = eng.proto === "gemini-json" ? geminiParse(raw) : codexParse(raw);
            if (parsed) {
              display = parsed.text || (parsed.error ? engine + " error: " + parsed.error : raw);
              if (parsed.inTok || parsed.outTok) { inD = parsed.inTok || Math.ceil(promptText.length / 4); outD = parsed.outTok || Math.ceil(display.length / 4); } // REAL usage
              if (parsed.model && (!sess.model || sess.model === engine)) sess.model = parsed.model;
            }
            textItem().full = display; // show the parsed assistant text (or raw output if the parse failed)
          }
          if (inD == null) { inD = Math.ceil(promptText.length / 4); outD = Math.ceil(display.length / 4); } // estimate fallback
          sess.inTok += inD; sess.outTok += outD; sess.ctxUsed = (sess.inTok + sess.outTok) - (sess.ctxBase || 0); // window since the last compaction, not cumulative spend (doCompact advances ctxBase)
          if (PAID[engine] && !onPlan(engine)) { const pm = mdl || eng.model || ""; const pr = priceOf(pm); sess.cost += (inD * pr.in + outD * pr.out) / 1e6; } // priced from the table → shown as ~$ (a plan login costs nothing per turn)
          finish(res);
        });
        };
        const acpL = acpLaunchFor(engine, mdl);
        if (acpL) acpEngineTurn(acpL, mdl, classicTurn, { block, textItem, stat, relOf, finish, promptText }); else classicTurn();
      } else { // ollama — LOCAL agent with full device access (read/write/edit/list/run_command)
        const mcps = mcpToolList();
        const extra = (mcps.length ? " MCP tools: " + mcps.map((m) => m.full + " — " + oneline(m.desc, 40)).join("; ") + "." : "") + " spawn_agents{tasks:[\"...\",\"...\"]} runs several INDEPENDENT sub-tasks in parallel via sub-agents and returns all their results — use it to split big work.";
        if (oMsgs.length === 1) oMsgs[0].content = "Nexus agent (cwd " + cwd + "). One action/step. Tools: read_file{path,offset?,limit?} write_file{path,content} edit_file{path,find,replace} multi_edit{path,edits:[{find,replace}]} apply_patch{patch} list_dir{path?} run_command{command} run_background{command} check_background{id?} stop_background{id} search{pattern,path?} find{glob,path?} http_fetch{url,method?} web_search{query} view_image{path} todo_write{todos} sysinfo{} list_processes{filter?} make_dir{path} move{from,to} copy{from,to} delete{path} repo_map{} find_symbol{name} find_references{name,path?,context?} module_graph{path?} outline{path} verify{kind?} git_tool{op,path?,ref?} lint_format{check?,path?} notebook_edit{path,op,index?,source?} remember{text} discover{query} batch{ops:[{op,path?,pattern?,glob?}]} invariants{} attest{claims?} bisect{test?} explain_break{output?} shrink{test?,paths?} ask_user{question,options:[\"A\",\"B\"]}." + extra + " repo_map{} returns a ranked file+symbol map to get oriented fast; find_symbol{name} jumps to where a function/class is defined; find_references{name} is the reverse — every USAGE/caller of a symbol across the repo, grouped by file with line numbers (def/import/usage tagged), for impact analysis before you rename, change a signature, or delete something. module_graph{path?} is the file-level view: what imports a file and what it imports (its blast radius), or a project summary of the most-imported files + entry points when path is omitted. outline{path} lists one file's functions/classes/types in order with line numbers to get oriented fast. batch{ops} runs several READ-ONLY lookups (op:read/search/glob/list) in ONE call and returns them all together — prefer it over firing many separate read_file/search/find calls when investigating, to save round-trips and tokens. multi_edit makes several edits to one file atomically; apply_patch applies a unified diff or a *** Begin Patch envelope (anchors on context, so line numbers can drift). edit_file/multi_edit tolerate whitespace differences. verify{kind?} auto-detects and runs the project's own tests/build — call it after editing to check your work before you finish. invariants{} lints your pending diff against the repo's declared rules in .nexus/invariants.json (stray debug lines, new TODOs, new dependencies, forbidden-path edits) — call it before finishing so a reviewer-trustable gate catches mistakes tests don't. attest{claims?} reads the tamper-evident audit log and reports exactly what this run touched (files written, commands run, whether the network was used) and can prove declared claims like {\"noNetwork\":true,\"onlyPaths\":[\"src/**\"],\"noDelete\":true}. bisect{test?} binary-searches your per-turn checkpoints, restoring and testing each, to pinpoint the exact turn that broke the tests (then restores the working tree) — use it when a run ends with the tests failing and you don't know which change caused it. explain_break{output?} is the instant version: give it the failing test output and it blames the turn whose changes most likely caused it (no re-running) — a fast first guess before bisect proves it. shrink{test?,paths?} delta-debugs your OWN edits down to the minimal subset of changed files that still breaks the test, reverting the rest to baseline — use it to find the real blast radius when a run touched many files. ask_user{question,options} pauses and asks the user a question — use it ONLY when a real decision is genuinely the user's to make (ambiguous requirement, a destructive/irreversible choice, which of several approaches); never for things you can decide or look up yourself, and never more than needed. Three forms: pick-one ask_user{question,options:[\"A\",\"B\"]} returns {selected,index}; pick-many ask_user{question,options:[...],multi:true} (the user toggles several, Space to check) returns {selected:[...],indices:[...]}; free-text ask_user{question,input:true} (no options; the user types an answer) returns {answer}. git_tool{op} runs READ-ONLY structured git (op: status/log/diff/show/blame/branch) and returns a parsed object — use run_command for commits/pushes. lint_format auto-detects the project formatter and fixes code style in place (prettier/eslint/ruff/black/gofmt); pass check:true to only report. notebook_edit reads and edits Jupyter .ipynb cells structurally (op: read/edit/insert/delete) instead of hand-splicing the JSON. JSON: {\"thought\",\"action\":\"tool\",\"tool\",\"args\"} or {\"thought\",\"action\":\"final\",\"final\"}. Greetings→final." + (tightEdits ? " " + TIGHT_DIR : "") + (minimizeCalls ? " Minimize calls; chain commands." : "") + (lean ? " Terse." : "") + (styleDir(style) ? " " + styleDir(style) : "") + (nexusMd ? "\n" + nexusMd : "");
        if (localReplay.length) { for (const m of localReplay) oMsgs.push(m); localReplay = []; } // restored session → the local model remembers it
        if (imgAttach.length && apiConfigured()) oMsgs.push({ role: "user", content: [{ type: "text", text: promptText }].concat(imgAttach.map((im) => ({ type: "image_url", image_url: { url: "data:" + im.mime + ";base64," + im.b64 } }))) }); // OpenAI-compatible vision
        else if (imgAttach.length) oMsgs.push({ role: "user", content: promptText, images: imgAttach.map((im) => im.b64) }); // Ollama vision (llava / llama3.2-vision / …)
        else oMsgs.push({ role: "user", content: promptText });
        sess.inTok += Math.ceil(promptText.length / 4);
        const olbl = (n, a) => n === "code_search" ? "CodeSearch(" + oneline(a.query || "", 40) + ")" : n === "read_symbol" ? "ReadSymbol(" + relP(a.path) + " " + oneline(a.name || "", 30) + ")" : n === "json_query" ? "JsonQuery(" + relP(a.path) + (a.query ? " " + oneline(a.query, 30) : "") + ")" : n === "undo_edit" ? "UndoEdit(" + relP(a.path) + ")"
          : n === "replace_in_files" ? (a.dry_run || a.preview ? "ReplacePreview(" : "Replace(") + oneline(String(a.find != null ? a.find : a.pattern || ""), 24) + " → " + oneline(String(a.replace != null ? a.replace : a.replacement || ""), 24) + ")" : n === "wait_for" ? "WaitFor(" + oneline(String(a.port ? "port " + a.port : a.url || a.file || ((a.job || a.id || "") + (a.pattern ? " /" + a.pattern + "/" : ""))), 40) + ")"
          : n === "write_stdin" ? "Stdin(" + (a.id || a.job || "?") + ": " + oneline(String(a.input != null ? a.input : a.text || ""), 30) + ")" : n === "read_file" ? "Read(" + relP(a.path) + ")" : n === "write_file" ? "Write(" + relP(a.path) + ")" : n === "edit_file" ? "Update(" + relP(a.path) + ")" : (n === "multi_edit" || n === "multiedit") ? "Update(" + relP(a.path) + ")" : (n === "apply_patch" || n === "patch") ? "Patch(" + ((_pf) => _pf.length === 1 && _pf[0].file ? relP(_pf[0].file) : (_pf.length || "?") + " files")(parsePatch(a.patch || a.diff || a.content || a.input || "") || []) + ")" : n === "run_command" ? "Bash(" + oneline(a.command, Math.max(40, cols() - 30)) + ")" : n === "run_background" ? "Background(" + oneline(a.command, 32) + ")" : n === "check_background" ? "CheckJob(" + (a.id || "all") + ")" : n === "stop_background" ? "StopJob(" + (a.id || "?") + ")" : n === "list_dir" ? "List(" + (a.path || ".") + ")" : (n === "search" || n === "grep") ? "Search(" + oneline(a.pattern || a.query, 30) + ")" : (n === "find" || n === "find_files" || n === "glob") ? "Find(" + oneline(a.glob || a.pattern || a.name, 30) + ")" : (n === "http_fetch" || n === "web_fetch" || n === "fetch_url" || n === "http") ? "Fetch(" + oneline(a.url, 36) + ")" : (n === "web_search" || n === "search_web" || n === "google") ? "WebSearch(" + oneline(a.query || a.q, 30) + ")" : (n === "view_image" || n === "view_img" || n === "show_image") ? "ViewImage(" + base(a.path || a.file || a.image || "") + ")" : (n === "todo_write" || n === "todos" || n === "todo_list" || n === "write_todos") ? "Update Todos" : (n === "sysinfo" || n === "system_info") ? "Sysinfo()" : (n === "list_processes" || n === "ps") ? "Processes()" : (n === "make_dir" || n === "mkdir") ? "Mkdir(" + base(a.path) + ")" : (n === "move" || n === "rename" || n === "move_file") ? "Move(" + base(a.to || a.dest) + ")" : (n === "copy" || n === "copy_file") ? "Copy(" + base(a.to || a.dest) + ")" : (n === "delete" || n === "delete_file" || n === "rm") ? "Delete(" + base(a.path) + ")" : n === "spawn_agents" ? "Task(" + ((a.tasks || []).length) + " agents)" : (n === "repo_map" || n === "repomap" || n === "map") ? "RepoMap()" : (n === "find_symbol" || n === "symbol" || n === "goto") ? "Symbol(" + oneline(a.name || a.symbol || a.query || "", 26) + ")" : (n === "find_references" || n === "references" || n === "find_refs" || n === "usages" || n === "callers") ? "References(" + oneline(a.name || a.symbol || a.query || "", 24) + ")" : (n === "module_graph" || n === "import_graph" || n === "deps_graph" || n === "dependents" || n === "importers") ? "ModuleGraph(" + (a.path || a.file || a.target ? base(a.path || a.file || a.target) : "project") + ")" : (n === "outline" || n === "file_outline" || n === "symbols") ? "Outline(" + base(a.path || a.file || "") + ")" : (n === "verify" || n === "run_tests" || n === "test_project") ? "Verify(" + oneline(a.kind || a.command || "auto", 24) + ")" : (n === "ask_user" || n === "ask_question" || n === "ask") ? "AskUser(" + oneline(a.question || a.prompt || a.q || "", 28) + ")" : n === "remember" ? "Remember(" + oneline(a.text || a.note || "", 34) + ")" : n === "discover" ? "Discover(" + oneline(a.query || a.q || "", 30) + ")" : (n === "batch" || n === "batch_read") ? "Batch(" + ((a.ops || a.operations || a.calls || []).length) + " ops)" : (n === "invariants" || n === "check_invariants" || n === "difflint") ? "Invariants()" : (n === "attest" || n === "attestation" || n === "capability_attest") ? "Attest()" : (n === "bisect" || n === "regression_bisect") ? "Bisect(" + oneline(a.test || a.command || "auto", 24) + ")" : (n === "explain_break" || n === "explainbreak" || n === "blame_turn") ? "ExplainBreak()" : (n === "shrink" || n === "minimize_change" || n === "ddmin") ? "Shrink(" + oneline(a.test || a.command || "auto", 24) + ")" : String(n).startsWith("mcp__") ? String(n).replace(/^mcp__/, "").replace("__", ":") + "()" : n + "()";
        (async () => {
          let mdl = process.env.DARKNODE_MODEL || (sess.model && sess.model !== engine ? sess.model : "");
          let _tags = null;
          if (!mdl) { _tags = await ollamaTags(); mdl = pickCoderModel(_tags); }
          sess.model = mdl || engine;
          if (!mdl) { textItem().full = apiConfigured() ? "An API is configured but no model is set — run /model <name> (e.g. /model gpt-4o-mini), or /api <url> <model>." : _tags && _tags.unreachable ? "Can't reach Ollama at " + ollamaAddr().host + ":" + ollamaAddr().port + " — start it with `ollama serve` (or point OLLAMA_HOST at it), or use /engine claude." : "No local model found. Install Ollama and pull one, e.g. `ollama pull qwen2.5-coder`, or use /engine claude."; return finish({ output: "" }); }
          // Greeting / trivial message → reply conversationally and NEVER enter the tool
          // loop (so "hi" can't make a weak model start probing the system).
          if (isChitchat(promptText) && !imgAttach.length) {
            let reply = ""; try { reply = await ollamaChat(mdl, [{ role: "system", content: "You are Nexus, a friendly local AI assistant in a terminal on a security workstation. Reply briefly and warmly. Do NOT use tools or inspect the system." }, { role: "user", content: promptText }], undefined, aSignal(ctl)); } catch (_) {}
            const t = textItem(); t.full += (t.full ? "\n\n" : "") + ((reply || "").trim() || "Hi! I'm Nexus — ask me anything, or give me a task and I'll use tools to do it.");
            sess.outTok += Math.ceil((reply || "").length / 4); sess.liveOut += Math.ceil((reply || "").length / 4); return finish({ output: "" });
          }
          // Session-scoped read de-dup: an unchanged file isn't re-embedded on a
          // later turn either, not just within one turn. Safe because doCompact
          // clears it whenever it trims oMsgs — so we never tell the model a file
          // is "already in context" after that content was pruned away.
          let didTool = false, nudges = 0, noTools = LocalLoop.forbidsTools(text) ? 2 : 0, filesThisTurn = 0; const readCache = sess.readCache || (sess.readCache = {}); const fileSnap = sess.fileSnap || (sess.fileSnap = new Map()); const toolMemo = createToolMemo(); // per turn: the user may edit files between turns
          const loopGuard = makeLoopGuard(), editRetry = makeEditRetry(); // break the agent out of repeat/oscillation stalls
          const protoSt = { bad: 0 }; // consecutive replies Nexus could not use (see lib/nexus/proto-reply.js)
          const stepLimit = lean ? 12 : (stepCap ? 20 : 100000); // step cap is opt-in: off by default = run until the model stops (lean keeps its own 12 cap)
          const turnStartTok = sess.outTok;
          // Within a long turn, old tool observations (up to 14KB each) otherwise
          // ride along in every subsequent step's request — O(n^2) resend. Keep the
          // most recent few intact and stub older ones once a byte budget is hit.
          const elideToolHistory = (msgs, budget, keepLast) => {
            const idxs = []; for (let i = 0; i < msgs.length; i++) if (msgs[i].role === "tool" && typeof msgs[i].content === "string") idxs.push(i);
            if (idxs.length <= keepLast) return;
            let total = 0; for (const i of idxs) total += msgs[i].content.length;
            const STUB = "[earlier tool result elided to save tokens — re-run the tool if you need it again]";
            for (let k = 0; k < idxs.length - keepLast && total > budget; k++) {
              const i = idxs[k], c = msgs[i].content;
              if (c.length > 240 && c !== STUB && !c.startsWith("[loop guard]")) { total += STUB.length - c.length; msgs[i].content = STUB; }
            }
          };
          for (let step = 1; step <= stepLimit; step++) {
            if (ctl && ctl.stopped) { textItem().full += (textItem().full.trim() ? "\n" : "") + "(interrupted)"; break; }
            if (lean && (sess.outTok - turnStartTok) > 8000) { textItem().full += "\n(token budget for this turn reached — wrap up with /continue if needed)"; break; }
            let raw; try { raw = await ollamaChat(mdl, oMsgs, CODER_SCHEMA, aSignal(ctl)); } catch (e) { if (ctl && ctl.stopped) break; textItem().full += "\n" + explainEngineError(e && e.message, { engine, model: mdl }); break; }
            sess.outTok += Math.ceil(raw.length / 4); sess.liveOut += Math.ceil(raw.length / 4);
            let o; try { o = JSON.parse(raw); } catch (_) { o = extractJson(raw, null); }  // recover fenced/prose-wrapped JSON from lenient providers
            if (!o || typeof o !== "object") { const br = PR.badProtoReply(raw, oMsgs, protoSt); if (br.stop) { const t = textItem(); t.full += (t.full ? (br.answer ? "\n\n" : "\n") : "") + (br.answer || PR.GAVE_UP); break; } continue; }
            // Strip `thought` from history (it's shown to the user below, not needed
            // as context) so past chain-of-thought isn't resent on every step.
            const _ctx = { action: o.action }; if (o.tool) _ctx.tool = o.tool; if (o.args) _ctx.args = o.args; if (o.final) _ctx.final = o.final;
            oMsgs.push({ role: "assistant", content: JSON.stringify(_ctx) });
            if (o.thought && !(o.action === "final" && LocalLoop.sameText(o.thought, o.final))) { const t = textItem(); t.full += (t.full ? "\n" : "") + o.thought; renderSoon(); } // small models often repeat the answer as the thought
            if (o.action === "final") { if (!didTool && LocalLoop.wantsToolWork(text) && nudges++ < 1) { oMsgs.push({ role: "tool", content: LocalLoop.NUDGE }); continue; } if (o.final) { const t = textItem(); t.full += (t.full ? "\n\n" : "") + (typeof o.final === "string" ? o.final : JSON.stringify(o.final, null, 2)); } break; }
            const _kept0 = editRetry.saved, { name, a } = editRetry.fill(normalizeToolCall(o), cwd); impact.retryTok += Math.ceil((editRetry.saved - _kept0) / 4);
            if (!name) { if (PR.missingTool(o, oMsgs, protoSt).stop) { textItem().full += (textItem().full ? "\n" : "") + PR.GAVE_UP; break; } continue; } // action "tool" with no tool name
            protoSt.bad = 0;
            if (noTools && name !== "ask_user") { noTools--; oMsgs.push({ role: "tool", content: LocalLoop.NO_TOOLS_REPLY }); continue; } // the user said not to use tools: the call is not run
            const card = { type: "tool", id: "o" + step, name, input: a, label: olbl(name, a), status: "run", start: Date.now(), detail: JSON.stringify(a).slice(0, 400) };
            if (a.path && name === "write_file") card.diff = editDiff("Write", { file_path: a.path, content: a.content });
            else if (a.path && name === "edit_file") card.diff = editDiff("Edit", { file_path: a.path, old_string: a.find, new_string: a.replace });
            else if (a.path && (name === "multi_edit" || name === "multiedit")) card.diff = editDiff("MultiEdit", { file_path: a.path, edits: (a.edits || a.changes || []).map((e) => ({ old_string: e.find || e.old || e.search || "", new_string: e.replace == null ? (e.new == null ? "" : e.new) : e.replace })) });
            block.items.push(card);
            if (name === "run_command") { runningShells++; stat.cmds++; }
            if (name === "spawn_agents") activeAgents += (a.tasks || []).length;
            render();
            let result, blocked = false;
            // Path jail BEFORE any permission/policy check: resolve the real (symlink-
            // followed, normalised) path once, refuse anything outside the project,
            // and hand every later check + the tool itself the canonical project-
            // relative path — so `cfg -> .env`, `.nexus/./x` or `../x` can't slip past.
            if (/^(read_file|list_dir|write_file|edit_file|multi_edit|multiedit|undo_edit|delete|delete_file|rm|move|move_file|rename|copy|copy_file)$/.test(name)) {
              try { for (const k of ["path", "file", "to", "dest", "destination", "from", "src", "source"]) if (a[k] != null && a[k] !== "") { const real = Jail.assertInJail(a[k], cwd); a[k] = path.relative(Jail.canonical(path.resolve(cwd)), real) || "."; } }
              catch (e) { result = { error: e.message }; blocked = true; card.status = "err"; }
            }
            if (!blocked && a.__retryErr) { result = { error: a.__retryErr }; blocked = true; card.status = "err"; }
            if (!blocked && isExecTool(name)) { const _sg = await ScanGuard.checkCommand(execCommand(name, a) || "", { entry: name === "run_command" ? "run_command" : "agent:" + name }); if (!_sg.allow) { result = { error: ScanGuard.describe(_sg) }; blocked = true; card.status = "err"; transcript.push({ role: "system", text: "refused " + name + ": " + _sg.reason }); } } // scanners need proof of ownership, in every mode
            if (!blocked && mode === 2 && isPlanBlocked(name) && !(name === "replace_in_files" && (a.dry_run === true || a.preview === true))) { result = { error: "plan mode is on — file/system changes are blocked. Describe the plan instead, then switch mode with shift+tab to execute." }; blocked = true; card.status = "err"; }
            const _perm = permDecision(perms, name, a); // permission allowlist (/permissions)
            if (!blocked && _perm === "deny") { result = { error: "denied by a permission rule (/permissions) — the operator disallowed this. They can /allow it or run it directly." }; blocked = true; card.status = "err"; transcript.push({ role: "system", text: "permission rule denied " + name + (a.command ? " (" + oneline(a.command, 40) + ")" : a.path ? " (" + a.path + ")" : "") }); }
            if (!blocked && _perm !== "allow" && isExecTool(name) && guard !== "off" && mode !== 3) { const _cmd = execCommand(name, a) || ""; const d = classifyDanger(_cmd); if (d.level === "block" && guard === "enforce") { result = { error: "BLOCKED by Darknode guard: " + d.why + " (/guard off to allow, or run it yourself with !)" }; blocked = true; card.status = "err"; transcript.push({ role: "system", text: "Darknode guard blocked a destructive command — " + d.why + ": " + oneline(_cmd, 46) }); } else if (d.level !== "ok") transcript.push({ role: "system", text: "Darknode: " + d.why + " — " + oneline(_cmd, 46) + (d.level === "block" ? " (allowed; guard is " + guard + ")" : "") }); }
            // ---- enterprise policy guardrails (.nexus/policy.json) ----
            if (!blocked) {
              const act = isExecTool(name) ? { type: "run", command: execCommand(name, a) }
                : ["http_fetch", "web_fetch", "fetch_url", "http"].includes(name) ? { type: "fetch" }
                : name === "write_file" ? { type: "write", path: a.path }
                : ["browser_screenshot", "browser_shot"].includes(name) ? { type: "write", path: a.path || a.file }
                : (name === "edit_file" || name === "multi_edit" || name === "multiedit") ? { type: "edit", path: a.path }
                : (name === "apply_patch" || name === "patch") ? { type: "edit" }
                : name === "undo_edit" ? { type: "edit", path: a.path }
                : ["notebook_edit", "notebook", "ipynb"].includes(name) && !/^(read|view|show)$/i.test(String(a.op || a.action || "read")) ? { type: "edit", path: a.path || a.file || a.notebook } // it writes the .ipynb: protected paths, file limit, audit and undo apply
                : name === "replace_in_files" && !(a.dry_run === true || a.preview === true) ? { type: "edit" }
                : ["delete", "delete_file", "rm"].includes(name) ? { type: "delete", path: a.path || a.file, cwd }
                : ["move", "move_file", "rename", "copy", "copy_file"].includes(name) ? { type: "move", path: a.to || a.dest || a.destination || a.path, from: a.from || a.src || a.source }
                : null;
              if (act) {
                let pc = policyCheck(policy, act);
                if (pc.allow && act.from) pc = policyCheck(policy, { type: "move", path: act.from, cwd }); // a protected file can't be moved/copied away either
                if (!pc.allow) { result = { error: "BLOCKED by policy: " + pc.reason + (pc.approval ? " — needs approval (edit .nexus/policy.json or run it yourself with !)" : "") }; blocked = true; card.status = "err"; transcript.push({ role: "system", text: "policy blocked " + name + " — " + pc.reason }); if (policy.audit) auditLog(cwd, { engine, tool: name, path: act.path, cmd: act.command, status: "blocked", reason: pc.reason }); }
                else if ((act.type === "write" || act.type === "edit") && policy.maxFilesPerTurn > 0 && filesThisTurn >= policy.maxFilesPerTurn) { result = { error: "BLOCKED by policy: reached the " + policy.maxFilesPerTurn + "-file-per-turn limit" }; blocked = true; card.status = "err"; }
              }
              a.__act = act; // stash for post-exec audit
            }
            if (!blocked && hooks) { const hr = runHooks(hooks, "PreToolUse", { TOOL_NAME: name, TOOL_ARGS: JSON.stringify(a) }, cwd); if (hr.block) { result = { error: "blocked by PreToolUse hook" + (hr.out ? ": " + hr.out : "") }; blocked = true; } }
            // Permission prompt: normal mode asks before any file change or command, accept-edits
            // only before commands (and sub-agents, which run both unasked). An allow rule
            // (/allow) or an earlier "Allow for this session" skips it; plan and bypass never ask.
            if (!blocked && _perm !== "allow" && (mode === 0 || mode === 1)) {
              const _act = a.__act, _isCmd = !!(_act && _act.type === "run"), _isFile = !!(_act && /^(write|edit|delete|move)$/.test(_act.type)), _isAg = name === "spawn_agents";
              const _key = _isCmd ? "run:" + (_act.command || name) : _isFile ? "file:" + (_act.path || name) : _isAg ? "agents" : null;
              if (_key && (mode === 0 || !_isFile) && !sessAllow.has(_key)) {
                const _dg = _isCmd ? classifyDanger(_act.command || "") : null;
                const _what = _isCmd ? "run: " + oneline(_act.command || name, 2000) : _isAg ? "start " + (a.tasks || []).length + " sub-agent(s), which edit files and run commands without asking" : _act.type + " " + (_act.path ? relP(_act.path) : "files");
                card.status = "wait"; render();
                const _ans = await askUser("Allow Nexus to " + _what + "?" + (_dg && _dg.level !== "ok" ? "  (" + _dg.why + ")" : ""), ["Allow once", "Allow for this session", "Deny"]);
                card.status = "run";
                const _pick = _ans && !_ans.cancelled && !_ans.typed ? _ans.index : 2;
                if (_pick === 1) sessAllow.add(_key);
                else if (_pick !== 0) { result = { error: "denied at the permission prompt" + (_ans && _ans.typed && _ans.value ? " — the user said: " + oneline(String(_ans.value), 200) : "") + ". Don't retry it; carry on without it or ask the user how to proceed." }; blocked = true; card.status = "err"; }
              }
            }
            const _undoSnap = !blocked && a.__act && (a.__act.type === "write" || a.__act.type === "edit" || a.__act.type === "delete" || a.__act.type === "move") && name !== "undo_edit"
              ? editUndo.snapshot(a.__act.path ? (a.__act.type === "move" && a.__act.from ? [path.resolve(cwd, a.__act.from), require("./lib/nexus/fs-tools").destOf(path.resolve(cwd, a.__act.from), path.resolve(cwd, a.__act.path))] : [path.resolve(cwd, a.__act.path)]) : (() => { try { return parsePatch(a.patch || a.diff || a.content || a.input || "").filter((f) => f.file).map((f) => path.resolve(cwd, f.file)); } catch (_) { return []; } })())
              : null;
            // syntax check: the one file a write/edit names, or every file a patch touches
            const _synFiles = !blocked && a.__act && (a.__act.type === "write" || a.__act.type === "edit") && (settingsStore.value || {}).syntaxGate !== "off"
              ? (a.__act.path ? [a.__act.path] : (name === "apply_patch" || name === "patch") ? (() => { try { return parsePatch(a.patch || a.diff || a.content || a.input || "").filter((f) => f.file && (!f.op || f.op === "add")).map((f) => f.file); } catch (_) { return []; } })() : []) : [];
            const _syn = _synFiles.map((f) => ({ f, cap: SyntaxGate.capture(path.resolve(cwd, f)) })).filter((x) => x.cap);
            if (!blocked) try {
              if (name === "read_file") { const fp = path.resolve(cwd, a.path); const mt = fs.statSync(fp).mtimeMs; if (readCache[fp] === mt && !(lean || trimOutput)) result = { content: "(unchanged since you last read " + a.path + " — still in context, not re-sending to save tokens)" }; /* in lean/trimOutput the file may have been stubbed by elideToolHistory without clearing readCache, so never claim "still in context" there — always re-read */ else { const _c = fs.readFileSync(fp, "utf8"); fileGuard.recordRead(fp, _c);
                // Never truncate silently: cap at a line boundary and SAY so, with the
                // offset to continue from (a silent cut let a later full write_file drop
                // the file's tail). offset/limit (1-based lines) page through big files.
                // a binary file is garbage tokens, and one huge line (minified bundle, one-line JSON) slipped past the cap whole
                if (_c.slice(0, 8000).indexOf("\u0000") >= 0) result = { error: a.path + " is a binary file (" + fs.statSync(fp).size + " bytes) - not read as text. For an image use view_image; otherwise inspect it with run_command (file, xxd | head, strings | head)." };
                else {
                const _ls = _c.split("\n"), _rg = lineRange(a), _off = _rg.off, _lim = _rg.lim || _ls.length, CAP = 10000;
                let _end = Math.min(_ls.length, _off - 1 + _lim), _len = 0, _k = _off - 1;
                for (; _k < _end; _k++) { if (_len + _ls[_k].length + 1 > CAP && _k > _off - 1) break; _len += _ls[_k].length + 1; }
                const _body = _ls.slice(_off - 1, _k).join("\n");
                if (_k === _off && _ls[_off - 1].length > CAP) result = { content: _ls[_off - 1].slice(0, CAP), note: "line " + _off + " alone is " + _ls[_off - 1].length + " chars (minified or generated?) - showing its first " + CAP + ". Search inside it with grep instead of reading it" + (_off < _ls.length ? "; the next line is offset " + (_off + 1) : "") };
                else if (_off === 1 && _k >= _ls.length) { readCache[fp] = mt; result = { content: _body }; }
                else result = { content: _body, note: "showing lines " + _off + "-" + _k + " of " + _ls.length + (_k < _ls.length ? " — call read_file again with offset " + (_k + 1) + " for the rest; do NOT write_file this file from a partial read. Need one function? outline + read_symbol reads just that definition" : "") }; } } }
              else if (name === "undo_edit") { const fp = path.resolve(cwd, a.path || ""); result = editUndo.undo(fp, { force: !!a.force }); if (result.ok) { try { fileGuard.recordWrite(fp, fs.readFileSync(fp, "utf8")); } catch (_) { fileGuard.forget(fp); } } } // the restored content is what the agent now knows, or its next write_file is refused as "changed on disk"
              else if (name === "list_dir") result = require("./lib/nexus/fs-tools").listDirTool(a, cwd, (p) => Jail.assertInJail(p == null ? "." : p, cwd));
              else if (name === "write_file") { const fp = path.resolve(cwd, a.path); let _disk = null; try { _disk = fs.readFileSync(fp, "utf8"); } catch (_) {} const _st = fileGuard.checkOverwrite(fp, _disk); if (_st.stale && !(a.force || a.overwrite)) { result = { error: _st.reason }; transcript.push({ role: "system", text: "stale-write blocked: " + a.path + " changed on disk since Nexus last read it" }); } else { const sec = scanSecrets(a.content); if (policy.blockSecrets && sec.length) { result = { error: "BLOCKED by policy: file contains " + sec.join(", ") + " — secret writes are disabled (policy.blockSecrets)" }; transcript.push({ role: "system", text: "policy blocked write to " + a.path + " — contains " + sec.join(", ") }); if (policy.audit) auditLog(cwd, { engine, tool: name, path: a.path, status: "blocked", reason: "secret:" + sec.join("/") }); } else { fs.mkdirSync(path.dirname(fp), { recursive: true }); const _w = a.content == null ? "" : a.content; fs.writeFileSync(fp, _w); delete readCache[fp]; fileGuard.recordWrite(fp, _w); invalidateRepoMap(); const _rw = editRetry.rewrote(a.path, cwd, _disk, _w); result = sec.length ? { ok: true, warning: "Nexus flagged possible secret(s) in this file: " + sec.join(", ") + " — review before committing" } : _rw ? { ok: true, note: _rw } : { ok: true }; if (sec.length) transcript.push({ role: "system", text: "security warning: " + a.path + " may contain " + sec.join(", ") + " — Nexus wrote it but flagged it" }); } } }
              else if (name === "edit_file") { const fp = path.resolve(cwd, a.path); if (fs.existsSync(fp) && !fileGuard.hasSeen(fp)) throw new Error(unreadEditError(a.path)); const _rd = readEditable(fp, a.path); if (_rd.error) throw new Error(_rd.error); const t = _rd.text; const r = applyEditsFlexible(t, [{ find: a.find, replace: a.replace, replaceAll: a.replace_all || a.replaceAll }]); const _sec = (r.ok && policy.blockSecrets) ? scanSecrets(String(a.replace == null ? "" : a.replace)) : []; if (!r.ok) result = { error: r.error }; else if (_sec.length) { result = { error: "BLOCKED by policy: edit would introduce " + _sec.join(", ") }; blocked = true; } else if (r.content === t) { result = { ok: true, note: "no change — find and replace are identical, nothing was written" }; } else { fs.writeFileSync(fp, r.content); delete readCache[fp]; fileGuard.recordWrite(fp, r.content); invalidateRepoMap(); result = Object.assign({ ok: true }, changedRegion(t, r.content) || {}); if (r.applied[0] && r.applied[0].mode === "flexible") result.note = r.applied[0].fixed ? "matched after dropping the " + r.applied[0].fixed + " your find carried (the file has none) - check the lines above" : "matched ignoring whitespace/indentation — the change was re-indented to fit; check the lines above"; } }
              else if (name === "multi_edit" || name === "multiedit") { const fp = path.resolve(cwd, a.path); if (fs.existsSync(fp) && !fileGuard.hasSeen(fp)) throw new Error(unreadEditError(a.path)); const _rd = readEditable(fp, a.path), t = _rd.error ? null : _rd.text; if (t == null) result = { error: _rd.error }; else { const edits = (a.edits || a.changes || []).map((e) => ({ find: e.find || e.old || e.search, replace: e.replace == null ? (e.new == null ? "" : e.new) : e.replace, replaceAll: e.replace_all || e.replaceAll })); const r = applyEditsFlexible(t, edits); if (!r.ok) result = { error: r.error }; else { const sec = policy.blockSecrets ? scanSecrets(edits.map((e) => String(e.replace == null ? "" : e.replace)).join("\n")) : []; /* only the NEW text — a secret-shaped value already in the file is not introduced by this edit */ if (sec.length) { result = { error: "BLOCKED by policy: edit would introduce " + sec.join(", ") }; blocked = true; } else if (r.content === t) { result = { ok: true, note: "no change — every edit was a no-op, nothing was written" }; } else { fs.writeFileSync(fp, r.content); delete readCache[fp]; fileGuard.recordWrite(fp, r.content); invalidateRepoMap(); result = Object.assign({ ok: true, edits: r.applied.length, flexible: r.applied.filter((x) => x.mode === "flexible").length }, changedRegion(t, r.content, 16) || {}); } } } }
              else if (name === "apply_patch" || name === "patch") { const diff = a.patch || a.diff || a.content || a.input || ""; const filesP = parsePatch(diff); if (!filesP.length) result = { error: "no hunks parsed from the patch (need a unified diff with @@ hunks, or a *** Begin Patch envelope)" }; else { let failed = null; const planW = []; for (const f of filesP) { if (!f.file) { failed = "a hunk had no target file (need --- a/path / +++ b/path headers)"; break; } const rp = path.resolve(cwd, f.file); const rel = path.relative(cwd, rp); if (rel.startsWith("..") || path.isAbsolute(rel) || !Jail.resolveInJail(f.file, cwd).inside) { failed = f.file + ": path escapes the workspace"; break; } const pc = policyCheck(policy, { type: "edit", path: f.file }); if (!pc.allow) { failed = f.file + ": blocked by policy — " + pc.reason; break; } if (f.op === "delete" || f.op === "move") { failed = f.file + ": the patch " + (f.op === "delete" ? "deletes this file" : "moves it to " + f.to) + " - apply_patch only edits and creates files; use " + (f.op === "delete" ? "delete{path}" : "move{from,to} first, then patch the new path") + " (nothing was applied)"; break; } let cont = ""; if (fs.existsSync(rp)) { if (f.op !== "add" && !fileGuard.hasSeen(rp)) { failed = f.file + ": " + unreadEditError(f.file); break; } const _rd = readEditable(rp, f.file); if (_rd.error) { failed = f.file + ": " + _rd.error; break; } cont = _rd.text; } const ap = f.op === "add" ? (cont ? { ok: false, error: "already exists, but the patch creates it as a new file (*** Add File or --- /dev/null) - send update hunks instead" } : { ok: true, content: f.hunks.length ? f.hunks[0].after.join("\n") + (f.hunks[0].noEol ? "" : "\n") : "" }) : applyHunks(cont, f.hunks); if (!ap.ok) { failed = f.file + ": " + ap.error; break; } if (policy.blockSecrets) { const added = f.hunks.map((h) => { const had = new Set(h.before); return h.after.filter((l) => !had.has(l)).join("\n"); }).join("\n"); const _ps = scanSecrets(added); if (_ps.length) { failed = f.file + ": patch would introduce " + _ps.join(", "); break; } } /* only ADDED lines — an existing secret-shaped value is not introduced by this patch */ planW.push({ rp, file: f.file, content: ap.content, before: cont }); } if (failed) { result = { error: failed }; if (/blocked by policy|secret/.test(failed)) { blocked = true; } } else { for (const p of planW) { fs.mkdirSync(path.dirname(p.rp), { recursive: true }); fs.writeFileSync(p.rp, p.content); delete readCache[p.rp]; fileGuard.recordWrite(p.rp, p.content); stat.files.add(base(p.file)); const rr = relOf(p.file); if (rr) stat.paths.add(rr); } invalidateRepoMap(); result = { ok: true, files: planW.map((p) => p.file) }; if (planW.length === 1) Object.assign(result, changedRegion(planW[0].before, planW[0].content, 16) || {}); else { result.changed = {}; for (const p of planW) { const cr = changedRegion(p.before, p.content); if (cr) result.changed[p.file] = "lines " + cr.lines; } } } } }
              else if (name === "run_command") { const r = await coderShell(a.command, cwd, { ctl, timeoutMs: (require("./lib/nexus/wait-for").parseSecs(a.timeout_s) * 1000) || undefined, onData: (d) => Tail.pushTail(card.live || Object.defineProperty(card, "live", { value: Tail.createTail(), configurable: true }).live, d) /* non-enumerable: never written to session.json */ }); delete card.live; const _out = compactOutput(r.output, lean ? 2000 : (trimOutput ? 4000 : 1e9)); const _d = diagnose(_out, r.code, a.command); result = { code: r.code, output: _out + diagAnnotate(_d) }; if (_d) result.diagnosis = _d.category; }
              else if (name === "run_background") { let held; if (!a.command || typeof a.command !== "string") { result = { error: "run_background needs a non-empty command string" }; } else if ((held = await Web.host().check(a.command)).deny) result = { error: held.deny }; else { const win = process.platform === "win32", w = Sandbox.prepare(win ? "cmd" : "sh", [win ? "/c" : "-c", a.command], Web.host().env(), Object.assign({ cwd }, sbxOpts() || { setting: "off" })); const p = w.watch(_cp.spawn(w.cmd, w.args, { cwd, env: w.env, detached: !win })); const id = bgJobs.start(a.command, p, Date.now()); if (w.sandbox) fencedJobs.add(id); /* own process group → stop kills the whole tree (npm → node), not just sh */ p.stdout && p.stdout.setEncoding("utf8"); p.stderr && p.stderr.setEncoding("utf8"); /* a multi-byte char split across chunks became two U+FFFD */ p.stdout && p.stdout.on("data", (d) => { w.see(d); bgJobs.append(id, d); }); p.stderr && p.stderr.on("data", (d) => { w.see(d); bgJobs.append(id, d); }); p.on("close", (code, sig) => bgJobs.finish(id, code, sig)); p.on("error", (e) => { bgJobs.append(id, "spawn error: " + e.message); bgJobs.finish(id, 1); }); result = { ok: true, jobId: id, status: "running", hint: "poll it with check_background{id:'" + id + "'}, stop it with stop_background{id:'" + id + "'}" }; } }
              else if (name === "check_background") { if (a.id || a.job) { a.id = a.id || a.job; const j = bgJobs.get(a.id); if (!j) result = { error: "no such job " + a.id + bgJobs.known() }; else if (a.full) { result = { id: j.id, status: j.status, code: j.code, output: compactOutput(collapseRepeats(bgJobs.tail(a.id, 6000)).text, 4000) }; bgJobs.readNew(a.id); } else {
                // only what the agent hasn't seen yet — re-sending the same tail on every poll is pure waste
                const nw = bgJobs.readNew(a.id); const txt = compactOutput(collapseRepeats(nw.text).text, 4000);
                result = { id: j.id, status: j.status, code: j.code, output: txt };
                if (!nw.text) result.note = "no new output since your last check" + (j.status === "running" ? " — wait_for{job:'" + j.id + "', pattern:…} waits for a specific line" : "");
                else if (nw.earlier) result.note = "new output only (earlier output was in your previous checks; full:true re-shows the recent tail)";
                if (nw.dropped) result.note = (result.note ? result.note + "; " : "") + nw.dropped + " unseen chars were older than the buffer"; } } else result = { jobs: bgJobs.list() }; }
              else if (name === "write_stdin") { const id = a.id || a.job; const w = bgJobs.write(id, String(a.input != null ? a.input : a.text != null ? a.text : "") + (a.newline === false ? "" : "\n")); if (w.error) result = w; else { await new Promise((r) => setTimeout(r, Math.min(5000, Math.max(0, a.wait_ms != null ? +a.wait_ms : 400)))); const j = bgJobs.get(id), nw = bgJobs.readNew(id); result = { ok: true, id, status: j.status, output: compactOutput(collapseRepeats(nw.text).text, 4000) }; } }
              else if (name === "wait_for") { result = await require("./lib/nexus/wait-for").waitForTool(a, cwd, (p) => Jail.assertInJail(p == null ? "." : p, cwd), { jobs: bgJobs, stopped: () => !!(ctl && ctl.stopped) }); }
              else if (name === "replace_in_files") {
                const _rep = a.replace != null ? String(a.replace) : a.replacement != null ? String(a.replacement) : "";
                const _rs = policy.blockSecrets ? scanSecrets(_rep) : [];
                if (_rs.length) result = { error: "BLOCKED by policy: the replacement contains " + _rs.join(", ") + " (policy.blockSecrets)" };
                else { const _snaps = new Map(); result = require("./lib/nexus/replace-files").replaceInFilesTool(a, cwd, (p) => Jail.assertInJail(p == null ? "." : p, cwd), {
                  check: (rel) => { const pc = policyCheck(policy, { type: "edit", path: rel }); return pc.allow ? null : "BLOCKED by policy: " + pc.reason; },
                  onWrite: (abs) => { _snaps.set(abs, editUndo.snapshot([abs])); },
                  afterWrite: (abs) => { editUndo.commit(_snaps.get(abs)); try { fileGuard.recordWrite(abs, fs.readFileSync(abs, "utf8")); } catch (_) {} },
                }); if (!result.error && !result.dry_run && result.files) result.undo = "undo_edit{path} reverts any one of these files"; }
              }
              else if (name === "stop_background") { const _k = bgJobs.key(a.id || a.job); const _j = _k && bgJobs.get(_k); if (!_j) result = { error: (a.id || a.job ? "no such job " + (a.id || a.job) : "stop_background needs a job id") + bgJobs.known() }; else { const _was = _j.status; bgJobs.stop(_k); result = _was === "running" ? { ok: true, stopped: _k, note: "killed with its child processes" } : { ok: true, stopped: _k, note: "it had already " + (_was === "done" ? "exited (code " + _j.code + ")" : _was) }; } }
              else if (name === "spawn_agents") { const tasks = (a.tasks || []).map(String).filter(Boolean).slice(0, 8); const actls = tasks.map(() => makeCtl()); const regs = tasks.map((tk, i) => addAgent(tk, { native: engine !== "claude", engine, ctl: actls[i] })); render(); const outs = await runSubagents(engine, tasks, cwd, mdl, (i, phase, out) => { if (phase === "done" && regs[i].status === "run") finishAgent(regs[i], /^error:/.test(String(out || "")) ? "fail" : "ok", out); render(); }, ctl, undefined, actls); regs.forEach((rg, i) => { if (rg.status === "run") finishAgent(rg, "ok", outs[i]); }); result = { agents: outs.map((o2, i) => ({ task: tasks[i], result: (o2 || "").slice(0, 1500) })) }; }
              else if (String(name).startsWith("mcp__")) { const srv = mcpServers.find((s) => !s.error && String(name).slice(5).startsWith(s.name + "__")); if (!srv) result = { error: "MCP tool not connected: " + name }; else if (srv.web && Sandbox.on()) { onBlocked("the AI's browser"); result = { error: BROWSER_OFF }; } else { const tool = String(name).slice(5 + srv.name.length + 2); const { __act: _, ...sent } = a; /* ours: strict servers refuse unknown keys */ const r = await srv.call("tools/call", { name: tool, arguments: sent }, 600000); /* 20 s is the handshake limit; a real tool (browser, query, build) can take minutes */ result = r && r.isError ? { error: resultText(r.content || "MCP tool failed") } : { content: resultText((r && r.content) || r) }; } } // isError: the tool ran and failed - the model must not read it as a success
              else if (name === "discover") { result = { tools: discoverTools(a.query || a.q || "", TOOL_CATALOG.concat(mcpToolList().map((m) => [m.full, m.desc]))) }; }
              else if (name === "repo_map" || name === "repomap" || name === "map") { const rm = getRepoMap({ fresh: !!a.fresh }); result = rm && rm.map ? { map: rm.text, files: rm.map.fileCount, symbols: rm.map.symbolCount } : { error: "could not build a repo map here" }; }
              else if (name === "find_symbol" || name === "symbol" || name === "goto") { const rm = getRepoMap(); const q = a.name || a.symbol || a.query || a.q || ""; const hits = rm && rm.map ? findSymbol(rm.map, q, { limit: 20 }) : []; result = hits.length ? { symbol: q, definitions: hits } : { symbol: q, definitions: [], note: "no definition found in the repo map — try search{pattern} for usages" }; }
              else if (name === "verify" || name === "run_tests" || name === "test_project") { const cmds = detectVerify(); const kind = (a.kind || "").toLowerCase(); const chosen = (kind && cmds[kind]) ? { kind, cmd: cmds[kind] } : (a.command ? { kind: "custom", cmd: String(a.command) } : pickVerify(cmds)); if (!chosen) { result = { error: "no test/build command detected for this project — pass command to run a specific one", detected: cmds }; } else { const r = await coderShell(chosen.cmd, cwd, { ctl, timeoutMs: (+a.timeout_s || 600) * 1000 }); const _vout = compactOutput(r.output, lean ? 2500 : (trimOutput ? 6000 : 1e9)); const _vd = r.code !== 0 ? diagnose(_vout, r.code, chosen.cmd) : null; result = { ran: chosen.cmd, kind: chosen.kind, code: r.code, ok: r.code === 0, output: _vout + diagAnnotate(_vd) }; if (_vd) result.diagnosis = _vd.category; } }
              else if (name === "remember") { const note = a.text || a.note || a.content || a.fact || a.memory || ""; let md0 = ""; try { md0 = fs.readFileSync(path.join(cwd, ".nexus", "NEXUS.md"), "utf8"); } catch (_) {} const rr = mergeMemory(md0, note); if (rr.added) { ensureNexusDir(cwd); fs.writeFileSync(path.join(cwd, ".nexus", "NEXUS.md"), rr.md); result = { ok: true, remembered: true }; transcript.push({ role: "system", text: "remembered → .nexus/NEXUS.md: " + oneline(note, 60) }); } else result = { ok: true, remembered: false, note: rr.reason || "already known" }; }
              else if (name === "ask_user" || name === "ask_question" || name === "ask") {
                // Pause the loop and ask the user a multiple-choice question,
                // rendered exactly like the Claude-Code "pick one" prompt. The
                // chosen label (or a skip) is fed back as the tool observation.
                const q = a.question || a.prompt || a.q || a.text || "";
                const wantInput = a.input === true || a.freeform === true || a.free_text === true || a.text_input === true;
                const multi = a.multi === true || a.multiple === true || a.multi_select === true;
                let opts = a.options || a.choices || a.answers || a.items || [];
                if (typeof opts === "string") opts = opts.split(/\s*\|\s*|\n/).map((x) => x.trim()).filter(Boolean);
                const norm = Ask.normOptions(opts);
                const skipNote = { skipped: true, note: "the user dismissed the question without answering — decide yourself or ask differently" };
                if (!q) result = { error: "ask_user needs a non-empty question" };
                else if (wantInput) {
                  // free-text: the user types an answer (no options needed).
                  card.label = "AskUser(" + oneline(q, 30) + ")"; render();
                  const ans = await askUser(q, [], { input: true, placeholder: a.placeholder || a.hint });
                  if (ans.cancelled) { result = skipNote; transcript.push({ role: "system", text: "Nexus asked: " + oneline(q, 48) + " — skipped" }); }
                  else { const answer = String(ans.value || ""); result = { answer }; transcript.push({ role: "system", text: "you answered: " + oneline(answer || "(empty)", 40) + "  (" + oneline(q, 36) + ")" }); }
                }
                else if (!norm.length) result = { error: "ask_user needs an options array (2-9 choices), or input:true for a free-text answer — e.g. ask_user{question,options:[\"A\",\"B\"]}, ask_user{question,options:[...],multi:true}, or ask_user{question,input:true}" };
                else if (multi) {
                  // multi-select: the user toggles any number of choices (space), confirms with Enter.
                  card.label = "AskUser(" + oneline(q, 30) + ")"; render();
                  const ans = await askUser(q, norm, { multi: true, picked: [] });
                  if (ans.cancelled) { result = skipNote; transcript.push({ role: "system", text: "Nexus asked: " + oneline(q, 48) + " — skipped" }); }
                  else if (ans.typed) { const answer = String(ans.value || ""); result = { answer }; transcript.push({ role: "system", text: "you answered: " + oneline(answer || "(empty)", 40) + "  (" + oneline(q, 36) + ")" }); }
                  else { const labels = (ans.values || []).map((v) => v && v.label != null ? v.label : String(v)); result = { selected: labels, indices: ans.indices || [] }; transcript.push({ role: "system", text: "you chose: " + oneline(labels.join(", ") || "(none)", 42) + "  (" + oneline(q, 32) + ")" }); }
                }
                else {
                  card.label = "AskUser(" + oneline(q, 30) + ")"; render();
                  const ans = await askUser(q, norm);
                  if (ans.cancelled) { result = skipNote; transcript.push({ role: "system", text: "Nexus asked: " + oneline(q, 48) + " — skipped" }); }
                  else if (ans.typed) { const answer = String(ans.value || ""); result = { answer }; transcript.push({ role: "system", text: "you answered: " + oneline(answer || "(empty)", 40) + "  (" + oneline(q, 36) + ")" }); }
                  else { const label = ans.value && ans.value.label != null ? ans.value.label : String(ans.value); result = { selected: label, index: ans.index }; transcript.push({ role: "system", text: "you chose: " + oneline(label, 36) + "  (" + oneline(q, 40) + ")" }); }
                }
              }
              else if (name === "http_fetch" || name === "web_fetch" || name === "fetch_url" || name === "http") { // loopback only for a server one of OUR background jobs started; everything else local/private stays blocked
                const _own = (href) => { try { const u = new URL(href); if (!/^(localhost|127(\.\d+){3}|\[::1\])$/i.test(u.hostname)) return false; return require("./lib/nexus/procs").portOwnedBy(+(u.port || (u.protocol === "https:" ? 443 : 80)), bgJobs.pids()); } catch (_) { return false; } };
                result = await require("./lib/nexus/http-fetch").httpFetchTool(a, { isLocal: (href) => _ssrfLocal(href) && !_own(href) }); }
              else { const dr = await deviceTool(name, a, cwd); result = dr !== null ? dr : { error: "unknown tool " + name }; if (dr !== null && !(dr && dr.error) && ["move", "copy", "copy_file", "move_file", "rename", "make_dir", "mkdir", "delete", "delete_file", "rm"].includes(name) && (a.path || a.to || a.dest)) { const fp = a.to || a.dest || a.path; stat.files.add(base(fp)); const r = relOf(fp); if (r) stat.paths.add(r); invalidateRepoMap(); } }
            } catch (e) { result = { error: e.message }; }
            if (_syn.length && result && !result.error) { const _w = _syn.map((x) => SyntaxGate.afterEdit(x.cap, x.f)).filter(Boolean).join(" "); if (_w) { if (typeof result === "object") result.syntax = _w; else result = { result, syntax: _w }; } }
            if (_undoSnap) editUndo.commit(_undoSnap);
            // view_image: forward the loaded image to the vision model as a real content block
            // (same shape as an @image attachment), then strip the base64 so it never bloats the
            // text transcript. If no model can see it, the lean summary still rides through.
            if (result && result.__vision) { const v = result.__vision; if (apiConfigured()) oMsgs.push({ role: "user", content: [{ type: "text", text: "[image " + v.name + "]" }, v.openai] }); else oMsgs.push({ role: "user", content: "[image " + v.name + "]", images: [v.b64] }); transcript.push({ role: "system", text: "view_image → " + v.name + " attached for the vision model" }); delete result.__vision; }
            if (!(result && typeof result.error === "string" && result.error.startsWith("unknown tool"))) didTool = true;
            if (name === "run_command" && runningShells) runningShells--;
            if (name === "run_command" && blocked && stat.cmds) stat.cmds--; // denied or blocked: it never ran, so the footer must not say "Ran 1 command"
            if (name === "spawn_agents") activeAgents = Math.max(0, activeAgents - (a.tasks || []).length);
            if (hooks && !blocked) try { runHooks(hooks, "PostToolUse", { TOOL_NAME: name, TOOL_ARGS: JSON.stringify(a), TOOL_RESULT: JSON.stringify(result).slice(0, 2000) }, cwd); } catch (_) {}
            const _failed = !!(result && (result.error || (name === "run_command" && typeof result.code === "number" && result.code !== 0))); // a non-zero exit is a failed command, not a green card
            card.status = _failed ? "err" : "ok"; if (ctl && ctl.stopped && isExecTool(name)) { card.status = "err"; card.interrupted = true; } card.end = Date.now(); card.result = result; card.detail = oneline(resultText(JSON.stringify(result)), 260);
            if (!_failed && !blocked && ["write_file", "edit_file"].includes(name) && a.path && !(result && typeof result.note === "string" && /^no change/.test(result.note))) { stat.files.add(base(a.path)); const r = relOf(a.path); if (r) stat.paths.add(r); } // only a write that happened: a failed or blocked one is not "Wrote x", not undoable, not in the recap or the ledger
            if (a.__act && !blocked) { if (policy.audit) auditLog(cwd, { engine, tool: name, path: a.__act.path, cmd: a.__act.command, status: result && result.error ? "error" : "ok" }); if ((a.__act.type === "write" || a.__act.type === "edit") && result && !result.error) filesThisTurn++; }
            if (!blocked && result && typeof result === "object") { if (typeof result.error === "string") result.error += editRetry.failed(name, a, cwd, result.error); else if (/^(edit_file|multi_edit|multiedit|write_file)$/.test(name)) editRetry.done(a, cwd); }
            let _obsRes = result; // what the MODEL gets; the card keeps the full output for you
            if (!blocked && result && typeof result === "object") { const _c = Object.assign({}, result), _sv = collapseToolOutput(_c); if (_sv) { impact.repeatTok += _sv; _obsRes = _c; } } // identical lines → 1 + count, counting runs → first/last + exact step, node-internal frames → count (costsave.js)
            let obs = LocalLoop.capObservation(_obsRes, 14000); // cut inside the longest field and say so (a bare slice dropped read_file's continue-offset note silently)
            { const ptr = toolMemo.lookup(name, a, obs, oMsgs); if (ptr) { impact.memoTok += Math.ceil((obs.length - ptr.length) / 4); obs = ptr; } } // same read-only call, nothing changed → point at the earlier copy
            oMsgs.push({ role: "tool", content: obs }); sess.inTok += Math.ceil(obs.length / 4);
            // Lossless context compression: a FRESH full read of a file makes any
            // earlier full copy of that same file in history pure waste — the model
            // now holds the newest version, and keeping the stale one both costs
            // tokens and risks the model reasoning over outdated code. Stub the older
            // copy in place. Only a real re-read triggers this (never the "unchanged"
            // cache note, and never an edit — the read it was working from stays), so
            // no context the model still needs is ever removed. Indices are stable:
            // oMsgs is only appended to or mutated in place, and the map is cleared on
            // the compaction splice and on /clear.
            if (name === "read_file" && result && typeof result.content === "string" && result.content.length > 200 && !/^\(unchanged since you last read/.test(result.content)) {
              const _rm = typeof result.note === "string" && /showing lines (\d+-\d+)/.exec(result.note); impact.squeezeTok += supersedeReread(oMsgs, fileSnap, path.resolve(cwd, a.path || ""), relOf(a.path) || a.path, undefined, _rm ? _rm[1] : undefined);
            }
            { // always-on overflow guard: never let the request outgrow the model's window (Ollama would silently drop the task)
              const _win = apiConfigured() ? 128000 : (/^claude/i.test(String(mdl)) && hasAnthropic()) ? 200000 : NUM_CTX();
              if (fitWindow(oMsgs, Math.floor(_win * 2.6), 2) > 0) for (const k of Object.keys(readCache)) delete readCache[k]; // a stubbed read is no longer "still in context"
            }
            if (lean || trimOutput) elideToolHistory(oMsgs, lean ? 16000 : 40000, lean ? 3 : 6); // cap cumulative tool bytes carried within the turn (opt-in /settings trimOutput; always in lean)
            // loop guard: if the agent is stuck repeating or oscillating, warn it; if it keeps
            // going anyway, end the turn cleanly instead of burning the whole step budget.
            const _lg = loopGuard.note(loopGuard.signature(name, a), !(result && (result.error || result.code)), loopGuard.hashStr(JSON.stringify(result)), loopGuard.nearOf(name, a, result && (result.error || result.output)));
            if (_lg) {
              oMsgs.push({ role: "tool", content: "[loop guard] " + _lg.message });
              if (_lg.action === "break") { textItem().full += (textItem().full.trim() ? "\n" : "") + _lg.message; render(); break; }
              const _nt = _lg.notice || _lg.message; if (!block.items.some((i) => i.type === "note" && i.text === _nt)) block.items.push({ type: "note", text: _nt }); // inside the running turn (a top-level block hid the spinner), shown once, worded for you
            }
            render();
          }
          // Measure the LOCAL engine's real context from oMsgs (the actual request body), not
          // from cumulative inTok+outTok — otherwise doCompact's trim never sticks (ctxUsed would
          // bounce back to the ever-growing cumulative total next turn → perpetual re-compaction).
          sess.ctxUsed = oMsgs.reduce((n, m) => n + Math.ceil((typeof m.content === "string" ? m.content.length : JSON.stringify(m.content || "").length) / 4), 0);
          finish({ output: "", interrupted: !!(ctl && ctl.stopped) });
        })();
      }
    };
    // ---- parallel sub-agents: fan a set of independent tasks across the current engine ----
    const spawnAgents = (tasks) => {
      tasks = tasks.map((s) => s.trim()).filter(Boolean).slice(0, 8);
      transcript.push({ role: "user", text: "/agents  " + tasks.join("  ;;  ") });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      const t0 = Date.now(), in0 = sess.inTok, out0 = sess.outTok; scroll = 0;
      busy = true; busyStart = Date.now(); busyWord = "Orchestrating"; sess.liveOut = 0;
      ctl = makeCtl();
      activeAgents = tasks.length;
      const cards = tasks.map((tk, i) => ({ type: "tool", id: "ag" + i, name: "Task", label: "Task(" + oneline(tk, 30) + ")", status: "run", start: Date.now(), detail: tk }));
      cards.forEach((c) => block.items.push(c));
      // Mirror each task into the Agents panel (live list under the prompt bar),
      // each with its own controller so it can be stopped individually.
      const agentCtls = tasks.map(() => makeCtl());
      const regs = tasks.map((tk, i) => addAgent(tk, { native: engine !== "claude", engine, ctl: agentCtls[i] }));
      startTick(); render();
      const agentsCtl = ctl; const pick = (cowork.on && engine === "claude" && cowork.weakKind === "claude") ? ((t) => { const est = Math.ceil(t.length / 4) + 800; if (isMechanical(t) && shouldDelegate(est, est * 4, cowork.strong, cowork.weak)) { impact.delegated++; impact.coworkSaved += (priceOf(cowork.strong).out - priceOf(cowork.weak).out) * (est * 3) / 1e6; return cowork.weak; } return cowork.strong; }) : (cowork.on && engine === "claude" ? ((t) => cowork.strong) : null); (async () => { const mdl = engine === "ollama" ? (sess.model && sess.model !== engine ? sess.model : pickCoderModel(await ollamaTags())) : sess.model; return runSubagents(engine, tasks, cwd, mdl, (i, phase, out) => { if (phase === "done") { cards[i].status = "ok"; cards[i].end = Date.now(); activeAgents = Math.max(0, activeAgents - 1); if (regs[i].status === "run") finishAgent(regs[i], /^error:/.test(String(out || "")) ? "fail" : "ok", out); } render(); }, agentsCtl, pick, agentCtls); })()
        .then((outs) => {
          const t = ensureText(block);
          t.full = outs.map((o, i) => "### agent " + (i + 1) + " — " + oneline(tasks[i], 60) + "\n" + (o || "(no output)")).join("\n\n");
          for (const c of cards) if (c.status === "run") { c.status = "ok"; c.end = Date.now(); }
          regs.forEach((rg, i) => { if (rg.status === "run") finishAgent(rg, /^error:/.test(String(outs[i] || "")) ? "fail" : "ok", outs[i]); });
          sess.outTok += Math.ceil(outs.join("").length / 4); sess.ctxUsed = sess.inTok + sess.outTok;
          activeAgents = 0; busy = false; ctl = null;
          block.summary = tasks.length + " agents  ·  ↑" + fmtK(sess.inTok - in0) + " ↓" + fmtK(sess.outTok - out0) + " tok  ·  " + fmtDur((Date.now() - t0) / 1000);
          try { saveSession(); } catch (_) {} render();
        }).catch(() => { regs.forEach((rg) => { if (rg.status === "run") finishAgent(rg, "fail", "(failed)"); }); activeAgents = 0; busy = false; ctl = null; render(); });
    };
    // quick TCP connect scan (lib/toolkit/scanners.js: checks proof of ownership before any connection)
    const quickScan = (host, ports) => Scanners.quickScan(host, ports, { entry: "/scan" });
    // /race — run the SAME prompt on multiple engines at once and show every answer (cloud vs local)
    const raceEngines = (prompt) => {
      const avail = []; for (const e of ENGINE_ORDER) { if (e === "ollama" || engineAvail(e)) avail.push(e); } // race across every installed engine + local
      const race = [...new Set([engine].concat(avail))].slice(0, 3);
      transcript.push({ role: "user", text: "/race  " + prompt });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      const t0 = Date.now(); scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Racing"; ctl = makeCtl();
      const cards = race.map((e, i) => ({ type: "tool", id: "rc" + i, name: "Task", label: "Task(" + e + ")", status: "run", start: Date.now(), detail: e }));
      cards.forEach((c) => block.items.push(c)); startTick(); render();
      const racer = (e, i) => {
        const s = Date.now();
        const work = (async () => { let out; try { if (e === "ollama") { const mdl = sess.model && sess.model !== engine ? sess.model : pickCoderModel(await ollamaTags()); out = await ollamaChat(mdl, [{ role: "user", content: prompt }], undefined, aSignal(ctl)); } else { out = (await runEngineTask(e, prompt, cwd, false, false, null, ctl)).output; } } catch (err) { out = "error: " + err.message; } return { e, out: (out || "").trim(), ms: Date.now() - s }; })(); // read-only (autonomous=false) — /race compares answers, shouldn't edit files
        const timeout = new Promise((res) => setTimeout(() => res({ e, out: "(no response within 60s)", ms: 60000, timedOut: true }), 60000));
        return Promise.race([work, timeout]).then((r) => { cards[i].status = r.timedOut ? "err" : "ok"; cards[i].end = Date.now(); render(); return r; });
      };
      Promise.all(race.map(racer)).then((res) => {
        res.sort((a, b) => a.ms - b.ms);
        ensureText(block).full = res.map((r, i) => "### " + (i === 0 ? "fastest — " : "") + r.e + "  (" + fmtDur(r.ms / 1000) + ")\n" + (r.out || "(no output)")).join("\n\n");
        busy = false; ctl = null; block.summary = race.length + " engines raced  ·  " + fmtDur((Date.now() - t0) / 1000); try { saveSession(); } catch (_) {} render();
      }).catch(() => { busy = false; ctl = null; render(); });
    };
    // /review — have a DIFFERENT engine critique Nexus's last answer (cross-engine second opinion)
    const reviewLast = (revEngine) => {
      let last = ""; for (let i = transcript.length - 1; i >= 0; i--) { const m = transcript[i]; if (m.role === "nexus") { last = (m.items || []).filter((it) => it.type === "text").map((it) => it.full).join("\n").trim(); if (last) break; } }
      if (!last) { transcript.push({ role: "system", text: "nothing to review yet — ask Nexus something first" }); render(); return; }
      const re = ((ENGINES[revEngine] && engineAvail(revEngine)) ? revEngine : (engine === "claude" ? "ollama" : "claude"));
      const prompt = "Review for correctness, bugs, security issues. List concrete problems only.\n\n" + last.slice(0, 6000);
      transcript.push({ role: "user", text: "/review  (second opinion from " + re + ")" });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Reviewing"; ctl = makeCtl();
      const card = { type: "tool", id: "rv", name: "Task", label: "Task(review via " + re + ")", status: "run", start: Date.now() };
      block.items.push(card); startTick(); render();
      (async () => {
        let out; try { if (re === "ollama") { const mdl = pickCoderModel(await ollamaTags()); out = await ollamaChat(mdl, [{ role: "user", content: prompt }], undefined, aSignal(ctl)); } else { out = (await runEngineTask(re, prompt, cwd, false, false, null, ctl)).output; } } catch (e) { out = "error: " + e.message; }
        card.status = "ok"; card.end = Date.now(); ensureText(block).full = "second opinion (" + re + "):\n\n" + (out || "(no output)").trim(); busy = false; ctl = null; try { saveSession(); } catch (_) {} render();
      })();
    };
    // /ultrareview — a rigorous, multi-lens review of the working diff (correctness,
    // security, performance, tests, maintainability) with severity-ranked findings,
    // run on the strongest available engine.
    const ultraReview = () => {
      transcript.push({ role: "user", text: "/ultrareview" });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Reviewing"; ctl = makeCtl();
      const re = (!offline && engineAvail("claude")) ? "claude" : (offline ? "ollama" : engine);
      const card = { type: "tool", id: "urv", name: "Task", label: "Task(ultrareview · " + re + ")", status: "run", start: Date.now() };
      block.items.push(card); startTick(); render();
      (async () => {
        let diff = ""; let src = "working tree";
        try { let d = await Git.later(["diff", "--no-color"], { cwd: process.cwd() }); diff = (d.stdout || "").trim(); if (!diff) { d = await Git.later(["diff", "--cached", "--no-color"], { cwd: process.cwd() }); diff = (d.stdout || "").trim(); src = "staged"; } if (!diff) { d = await Git.later(["show", "--no-color", "--format=", "HEAD"], { cwd: process.cwd() }); diff = (d.stdout || "").trim(); src = "last commit"; } } catch (_) {}
        if (!diff) { card.status = "err"; card.end = Date.now(); ensureText(block).full = "nothing to review — no working, staged, or last-commit changes found (make some edits first)"; busy = false; ctl = null; render(); return; }
        const prompt = buildReviewPrompt(diff);
        let out; try { if (re === "ollama") { const mdl = pickCoderModel(await ollamaTags()); out = await ollamaChat(mdl, [{ role: "user", content: prompt }], undefined, aSignal(ctl)); } else { out = (await runEngineTask(re, prompt, cwd, false, false, null, ctl)).output; } } catch (e) { out = "error: " + e.message; }
        out = (out || "(no output)").trim();
        const sv = countBySeverity(out); const tally = SEVERITY.filter((s) => sv[s]).map((s) => (s === "critical" || s === "high" ? red : s === "medium" ? yellow : gray)(sv[s] + " " + s)).join(gray(" · "));
        card.status = "ok"; card.end = Date.now();
        ensureText(block).full = bold("ultrareview") + gray("  " + re + " · " + src) + (tally ? "  " + tally : "  " + green("no issues flagged")) + "\n\n" + out;
        busy = false; ctl = null; try { saveSession(); } catch (_) {} render();
      })();
    };
    // /codereview — multi-agent review in the shape of Claude Code's /code-review: parallel
    // reviewers (one angle each) -> merge -> one verifier per candidate tries to disprove it ->
    // ranked, capped report. The level and --max-findings are sticky. Pipeline: lib/nexus/code-review.js.
    const codeReview = (argstr) => {
      const o = CR.parseArgs(argstr, { level: settingsStore.getSaved("codeReviewLevel"), maxFindings: (() => { const v = settingsStore.getSaved("codeReviewMax"); return v === "all" ? Infinity : v; })() });
      transcript.push({ role: "user", text: "/codereview" + (argstr ? "  " + argstr : "") });
      if (o.error) { transcript.push({ role: "system", text: o.error + "\nusage: /codereview [low|medium|high|xhigh|max] [file|branch|PR#] [--fix] [--comment] [--max-findings n|all|default]" }); return; }
      if (o.levelGiven) saveSetting("codeReviewLevel", o.level);
      if (o.maxGiven) saveSetting("codeReviewMax", o.maxFindings === Infinity ? "all" : o.maxFindings);
      const L = CR.LEVELS[o.level], cap = o.maxFindings == null ? L.max : o.maxFindings;
      // read-only engines only: aider/opencode apply edits on their own, so they never review
      const re = offline ? "ollama" : ["claude", "gemini", "codex", "ollama"].includes(engine) ? engine : (engineAvail("claude") ? "claude" : "ollama");
      const block = { role: "nexus", items: [] }; transcript.push(block);
      const t0 = Date.now(), out0 = sess.outTok; scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Reviewing"; ctl = makeCtl(); const mainCtl = ctl;
      if (o.note) block.items.push({ type: "text", full: o.note + "\n", shown: 0 });
      startTick(); render();
      const io = { run: (cmd, args) => new Promise((res) => (cmd === "git" ? (a, o, done) => Git.later(a, o).then((x) => done(x.err, x.stdout)) : (a, o, done) => _cp.execFile(cmd, a, o, done))(args, { cwd, env: Git.calm(cwd), maxBuffer: 5e7 }, (err, stdout) => res({ code: err ? (typeof err.code === "number" ? err.code : 1) : 0, stdout: String(stdout || "") }))),
        exists: (p) => fs.existsSync(path.resolve(cwd, p)), read: (p) => { try { const f = path.resolve(cwd, p); return fs.statSync(f).isFile() ? fs.readFileSync(f, "utf8") : null; } catch (_) { return null; } } };
      let mdlP = null; const reModel = async () => { if (re === "ollama") return mdlP || (mdlP = (sess.model && sess.model !== engine && engine === "ollama") ? Promise.resolve(sess.model) : ollamaTags().then(pickCoderModel)); return re === engine && sess.model && sess.model !== engine ? sess.model : undefined; };
      // one agent = one read-only engine call, shown live in the Agents panel and stoppable on its own
      const ask = async (label, prompt) => {
        const actl = makeCtl(); mainCtl.kids.push(() => actl.kill());
        const reg = addAgent(label, { native: re !== "claude", engine: re, ctl: actl });
        const card = { type: "tool", id: "cr" + block.items.length, name: "Task", label: "Task(" + oneline(label, 40) + ")", status: "run", start: Date.now() }; block.items.push(card); render();
        let out = "";
        try {
          if (re === "ollama") out = await ollamaChat(await reModel(), [{ role: "user", content: prompt }], undefined, aSignal(actl));
          else { if (re === "claude") oneShotRan = true; const r = await runEngineTask(re, prompt, cwd, false, false, null, actl, await reModel()); out = r.output || ""; const proto = ENGINES[re].proto;
            if (proto === "gemini-json") { const p = geminiParse(out); if (p && p.text) out = p.text; } else if (proto === "codex-json") { const p = codexParse(out); if (p && p.text) out = p.text; } }
        } catch (e) { out = "error: " + (e && e.message || e); }
        sess.outTok += Math.ceil(String(out).length / 4); sess.inTok += Math.ceil(prompt.length / 4);
        card.status = /^error:/.test(out) || actl.stopped ? "err" : "ok"; card.end = Date.now(); finishAgent(reg, card.status === "ok" ? "ok" : "fail", out); render();
        return actl.stopped ? "" : String(out);
      };
      const done = (text) => { ensureText(block).full += text; block.summary = "code review · " + o.level + "  ·  ↓" + fmtK(sess.outTok - out0) + " tok  ·  " + fmtDur((Date.now() - t0) / 1000); busy = false; ctl = null; try { saveSession(); } catch (_) {} render(); };
      (async () => {
        const tg = await CR.resolveTarget(o.target, io);
        if (tg.error) return done(tg.error);
        const files = CR.changedFiles(tg.diff), sections = CR.fileSections(tg.diff), scope = tg.label;
        const toolless = re === "ollama"; // no file tools: hand it the current file contents
        const ctxOf = (f) => (toolless ? io.read(f) : null);
        const allCtx = toolless ? files.map((f) => { const t = io.read(f); return t == null ? "" : "=== " + f + " ===\n" + t; }).join("\n\n") : null;
        const outs = await CR.pool(L.angles, 4, (a) => ask("review: " + CR.ANGLES[a].label, CR.buildReviewerPrompt({ angle: a, scope, diff: tg.diff, files, cap: Math.max(3, Math.ceil(cap === Infinity ? 10 : cap) + 2), context: allCtx })));
        if (mainCtl.stopped) return done("Review stopped.");
        let failed = 0; const found = [];
        outs.forEach((t, i) => { const f = CR.parseFindings(t, L.angles[i]); if (f === null) failed++; else found.push(...f); });
        let cands = CR.dedupe(found), rejected = 0, verified = 0;
        if (L.verify && cands.length) {
          const vs = await CR.pool(cands, 4, (f) => ask("verify: " + f.file + (f.line ? ":" + f.line : ""), CR.buildVerifyPrompt(f, { scope, section: sections[f.file] || "", context: ctxOf(f.file) })));
          if (mainCtl.stopped) return done("Review stopped.");
          cands = cands.map((f, i) => { const v = CR.parseVerdict(vs[i]); if (!v) return Object.assign(f, { verdict: "PLAUSIBLE", reason: "the verifier gave no verdict" }); verified++; if (v.verdict === "REJECTED") rejected++; return Object.assign(f, { verdict: v.verdict, reason: v.reason }, v.severity ? { severity: v.severity } : {}, v.line ? { line: v.line } : {}); });
        }
        const rk = CR.rank(cands, { plausible: L.plausible, verify: L.verify, max: cap });
        const report = CR.formatReport({ level: o.level, label: scope + " · " + re, reviewers: L.angles.length, failedReviewers: failed, candidates: cands.length, verified, rejected, shown: rk.shown, hidden: rk.hidden }, { red, yellow, gray, bold, cyan, green });
        if (o.comment && tg.kind === "pr") {
          if (!rk.shown.length) return done(report + "\n\n" + gray("Nothing to post to the pull request."));
          const payload = JSON.stringify(CR.buildPrReview(rk.shown, tg.diff, tg.head));
          const r = await new Promise((res) => { const p = _cp.execFile("gh", ["api", "--method", "POST", "repos/{owner}/{repo}/pulls/" + tg.pr + "/reviews", "--input", "-"], { cwd, env: Git.calm(cwd) }, (err, so, se) => res({ ok: !err, msg: String(se || so || (err && err.message) || "") })); p.stdin.end(payload); });
          return done(report + "\n\n" + (r.ok ? green("Posted the findings to pull request #" + tg.pr + " as a review.") : red("Could not post to pull request #" + tg.pr + ": ") + oneline(r.msg, 200)));
        }
        done(report);
        if (o.fix && rk.shown.length) submit(CR.buildFixPrompt(rk.shown, scope));
      })().catch((e) => done("code review failed: " + (e && e.message || e)));
    };
    // ask one engine a question (no file changes) — used by /ensemble
    const engineAnswer = async (e, prompt) => { try { if (e === "ollama") { const mdl = sess.model && sess.model !== engine ? sess.model : pickCoderModel(await ollamaTags()); return await ollamaChat(mdl, [{ role: "user", content: prompt }], undefined, aSignal(ctl)); } if (e === "claude") oneShotRan = true; return (await runEngineTask(e, prompt, cwd, false, false, null, ctl, (cowork.on && e === "claude") ? cowork.weak : undefined)).output; } catch (err) { return "error: " + err.message; } };
    // /ensemble — run the prompt on every engine, then synthesize the single best answer
    const ensembleEngines = (prompt) => {
      const avail = []; for (const e of ENGINE_ORDER) { if (e === "ollama" || (engineAvail(e) && !offline)) avail.push(e); }
      const members = [...new Set([offline ? "ollama" : engine].concat(avail))].slice(0, 3);
      transcript.push({ role: "user", text: "/ensemble  " + prompt });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      const t0 = Date.now(); scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Ensembling"; ctl = makeCtl();
      const cards = members.map((e, i) => ({ type: "tool", id: "en" + i, name: "Task", label: "Task(" + e + ")", status: "run", start: Date.now(), detail: e }));
      const synth = { type: "tool", id: "syn", name: "Task", label: "Task(synthesize)", status: "run", start: Date.now() };
      cards.forEach((c) => block.items.push(c)); startTick(); render();
      Promise.all(members.map((e, i) => Promise.race([engineAnswer(e, prompt).then((o) => ({ e, o: (o || "").trim() })), new Promise((r) => setTimeout(() => r({ e, o: "(no response within 60s)" }), 60000))]).then((r) => { cards[i].status = "ok"; cards[i].end = Date.now(); render(); return r; })))
        .then(async (res) => {
          synth.start = Date.now(); block.items.push(synth); render();
          const se = offline ? "ollama" : engine;
          const sp = res.length + " candidate answers. Combine strengths, fix mistakes, return ONLY the best answer.\n\nQ: " + prompt + "\n\n" + res.map((r, i) => "==" + (i + 1) + " (" + r.e + ")==\n" + r.o).join("\n\n");
          let best; try { best = await engineAnswer(se, sp); } catch (_) { best = res[0] && res[0].o; }
          synth.status = "ok"; synth.end = Date.now();
          ensureText(block).full = "best-of-" + res.length + " (synthesized by " + se + "):\n\n" + (best || "(no output)").trim();
          busy = false; ctl = null; block.summary = res.length + " engines + synthesis  ·  " + fmtDur((Date.now() - t0) / 1000); try { saveSession(); } catch (_) {} render();
        }).catch(() => { busy = false; ctl = null; render(); });
    };
    // /bench — run a prompt on each engine and report a speed / tokens / cost table (real cost for claude)
    const benchEngines = (prompt) => {
      const members = [...new Set([offline ? "ollama" : engine].concat((hasBin("claude") && !offline) ? ["claude", "ollama"] : ["ollama"]))].slice(0, 3);
      transcript.push({ role: "user", text: "/bench  " + prompt });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      const t0 = Date.now(); scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Benchmarking"; ctl = makeCtl();
      const cards = members.map((e, i) => ({ type: "tool", id: "bn" + i, name: "Task", label: "Task(" + e + ")", status: "run", start: Date.now(), detail: e }));
      cards.forEach((c) => block.items.push(c)); startTick(); render();
      const benchOne = (e) => new Promise((resolve) => { const s = Date.now(); (async () => {
        if (e === "claude") { let inTok = 0, outTok = 0, cost = 0, txt = ""; await runClaudeStream(prompt, cwd, false, { onText: (t) => { txt += t; }, onResult: (ev) => { const u = ev.usage || {}; inTok = (u.input_tokens || 0) + (u.cache_read_input_tokens || 0) + (u.cache_creation_input_tokens || 0); outTok = u.output_tokens || 0; if (typeof ev.total_cost_usd === "number") cost = ev.total_cost_usd; } }, ctl, { readonly: true, disallow: READONLY_TOOLS }); resolve({ e, ms: Date.now() - s, inTok, outTok, cost, real: true }); }
        else { let out = ""; try { if (e === "ollama") { const mdl = sess.model && sess.model !== engine ? sess.model : pickCoderModel(await ollamaTags()); out = await ollamaChat(mdl, [{ role: "user", content: prompt }], undefined, aSignal(ctl)); } else { out = (await runEngineTask(e, prompt, cwd, false, false, null, ctl)).output; } } catch (_) {} resolve({ e, ms: Date.now() - s, inTok: Math.ceil(prompt.length / 4), outTok: Math.ceil((out || "").length / 4), cost: 0, real: false }); }
      })(); });
      Promise.all(members.map((e, i) => Promise.race([benchOne(e), new Promise((r) => setTimeout(() => r({ e, ms: 60000, inTok: 0, outTok: 0, cost: 0, real: false, to: true }), 60000))]).then((r) => { cards[i].status = r.to ? "err" : "ok"; cards[i].end = Date.now(); render(); return r; })))
        .then((res) => {
          res.sort((a, b) => a.ms - b.ms);
          const fastest = res[0] && res[0].e;
          const pad = (s, n) => (s + " ".repeat(n)).slice(0, n);
          let tbl = pad("engine", 10) + pad("time", 9) + pad("in", 8) + pad("out", 8) + "cost\n";
          for (const r of res) tbl += pad(r.e + (r.e === fastest ? " *" : ""), 10) + pad(fmtDur(r.ms / 1000), 9) + pad((r.real ? "" : "~") + fmtK(r.inTok), 8) + pad((r.real ? "" : "~") + fmtK(r.outTok), 8) + (r.real ? (r.cost ? "$" + r.cost.toFixed(4) : "-") : "free") + "\n";
          ensureText(block).full = "benchmark (* = fastest; ~ = estimated; claude tokens/cost are real):\n\n" + tbl;
          busy = false; ctl = null; block.summary = res.length + " engines benchmarked  ·  " + fmtDur((Date.now() - t0) / 1000); try { saveSession(); } catch (_) {} render();
        }).catch(() => { busy = false; ctl = null; render(); });
    };
    // /plan — generate an editable, executable task checklist
    const planGen = (goal) => {
      transcript.push({ role: "user", text: "/plan  " + goal });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Planning"; ctl = makeCtl();
      const card = { type: "tool", id: "pl", name: "Task", label: "Task(plan)", status: "run", start: Date.now() }; block.items.push(card); startTick(); render();
      (async () => {
        let mdl = ""; if (engine === "ollama") mdl = sess.model && sess.model !== engine ? sess.model : pickCoderModel(await ollamaTags());
        let tasks = []; try { if (cowork.on) { const raw = await weakChat("Break this GOAL into an ordered list of 5-15 concrete, independently-verifiable tasks. Return ONLY a JSON array of short task strings.\n\nGOAL: " + goal + (nexusMd ? "\n\nPROJECT:\n" + nexusMd.slice(0, 1000) : "")); const arr = extractJson(raw, null); tasks = (Array.isArray(arr) && arr.length ? arr : [goal]).slice(0, 20).map((t, i) => ({ title: String(t).slice(0, 300) })); } else tasks = await planGoal(engine, mdl, goal, nexusMd); } catch (_) {}
        plan = (tasks || []).map((t) => ({ text: String(t.title || t).slice(0, 300), done: false })); savePlan();
        card.status = "ok"; card.end = Date.now();
        ensureText(block).full = "planned " + plan.length + " task(s). /plan run to execute · /plan done <n> to check off · /plan add <text> to add.";
        busy = false; ctl = null; transcript.push({ role: "plan" }); try { saveSession(); } catch (_) {} render();
      })();
    };
    const runPlan = () => {
      if (!plan.some((t) => !t.done)) { transcript.push({ role: "system", text: "no unfinished tasks in the plan" }); render(); return; }
      transcript.push({ role: "user", text: "/plan run" });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      const ck = nexusCheckpoint(cwd); if (ck) checkpoints.push({ tree: ck, label: "plan run", ts: Date.now() });
      scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Executing"; ctl = makeCtl(); startTick(); render();
      (async () => {
        for (let i = 0; i < plan.length; i++) {
          if (ctl && ctl.stopped) break;
          const t = plan[i]; if (t.done) continue;
          t.running = true; const card = { type: "tool", id: "pt" + i, name: "Task", label: "Task(" + oneline(t.text, 30) + ")", status: "run", start: Date.now() }; block.items.push(card); activeAgents = 1; render();
          const delegate = wantWeak(t.text);
          if (delegate) { impact.delegated++; const est = Math.ceil(t.text.length / 4) + 800; impact.coworkSaved += Math.max(priceOf(cowork.strong).out - (cowork.weakKind === "ollama" ? 0 : priceOf(cowork.weak).out), 0) * (est * 3) / 1e6; card.label += " " + gray("· " + (cowork.weakKind === "ollama" ? "local:" : "") + cowork.weak); }
          try { if (delegate) { await weakTask(t.text); } else if (engine === "ollama") { const mdl = sess.model && sess.model !== engine ? sess.model : pickCoderModel(await ollamaTags()); await ollamaExec(mdl, t.text, "", cwd, aSignal(ctl)); } else { await runEngineTask(engine, t.text, cwd, true, false, null, ctl, cowork.on && engine === "claude" ? cowork.strong : undefined); } } catch (_) {}
          t.running = false; t.done = true; savePlan(); card.status = "ok"; card.end = Date.now(); activeAgents = 0; render();
        }
        ensureText(block).full = plan.every((t) => t.done) ? "all plan tasks completed." : "stopped — some tasks remain (/plan run to resume).";
        busy = false; ctl = null; transcript.push({ role: "plan" }); try { saveSession(); } catch (_) {} maybeAutoCompact(); render();
      })();
    };
    // /watch <cmd> — run a command; if it fails, have the engine fix the code and re-run, up to 5 tries
    const watchFix = (command) => { ScanGuard.checkCommand(command, { entry: "/watch" }).then((sg) => { if (sg.allow) return watchFixNow(command); transcript.push({ role: "system", text: "/watch " + command + "\n" + ScanGuard.describe(sg) }); render(); }, () => {}); }; // scanners need proof of ownership
    const watchFixNow = (command) => {
      transcript.push({ role: "user", text: "/watch  " + command });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      const t0 = Date.now(); scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Watching"; ctl = makeCtl();
      const ck = nexusCheckpoint(cwd); if (ck) checkpoints.push({ tree: ck, label: "watch " + command, ts: Date.now() });
      startTick(); render();
      (async () => {
        let passed = false, attempts = 0;
        for (let att = 1; att <= 5 && !(ctl && ctl.stopped); att++) {
          attempts = att;
          const rc = { type: "tool", id: "wr" + att, name: "Bash", label: "Bash(" + oneline(command, 40) + ")", status: "run", start: Date.now() }; block.items.push(rc); render();
          const r = await coderShell(command, cwd, { ctl, user: true }); rc.status = r.code === 0 ? "ok" : "err"; // ctl: Esc stops a hung attempt now, not after the 120s timeout rc.end = Date.now(); rc.detail = oneline(r.output, 260); render();
          if (ctl && ctl.stopped) break;
          if (r.code === 0) { const t = ensureText(block); t.full += (t.full ? "\n" : "") + "command passed on attempt " + att + "."; passed = true; break; }
          if (att === 5) break;
          const t = ensureText(block); t.full += (t.full ? "\n" : "") + "attempt " + att + " failed — asking " + engine + " to fix…"; render();
          const fc = { type: "tool", id: "wf" + att, name: "Task", label: "Task(fix attempt " + att + ")", status: "run", start: Date.now() }; block.items.push(fc); activeAgents = 1; render();
          const fixPrompt = "The command `" + command + "` is failing. Its output was:\n\n" + (r.output || "").slice(-3000) + "\n\nEdit the code so the command passes. Make the file edits now — do not ask questions.";
          try { if (engine === "ollama") { const mdl = sess.model && sess.model !== engine ? sess.model : pickCoderModel(await ollamaTags()); await ollamaExec(mdl, fixPrompt, "", cwd, aSignal(ctl)); } else { await runEngineTask(engine, fixPrompt, cwd, true, false, null, ctl); } } catch (_) {}
          fc.status = "ok"; fc.end = Date.now(); activeAgents = 0; render();
        }
        for (const it of block.items) if (it.status === "run") { it.status = "ok"; it.end = Date.now(); }
        const t = ensureText(block); t.full += (passed ? "\n\nAll green." : "\n\nStill failing after " + attempts + " attempt(s) — review the output above.");
        busy = false; ctl = null; block.summary = "watch  ·  " + attempts + " attempt(s)  ·  " + fmtDur((Date.now() - t0) / 1000) + (ck ? "  ·  undo #" + checkpoints.length : "");
        try { saveSession(); } catch (_) {} maybeAutoCompact(); render();
      })();
    };
    // /commit — write an AI commit message for the working diff and commit
    const commitChanges = () => {
      if (Git.held(cwd)) { let runs = []; try { runs = Git.onCommit(cwd); } catch (_) {} if (runs.length) { transcript.push({ role: "system", text: yellow("not committed: ") + "a commit here runs " + require("./lib/nexus/local-port").clean(runs.join(", "), 300) + ", and Nexus starts no programs of a repo " + (Sandbox.on() ? "while the sandbox is on" : "that isn't trusted") + ". Commit in your own terminal, or " + (isRepoTrusted(cwd) ? "set /sandbox auto" : "run /trust if you trust this repo") + " and try again." }); render(); return; } }
      let diff = ""; try { Git.exec(["add", "-A"], { cwd, stdio: "ignore" }); diff = Git.exec(["diff", "--cached"], { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] }); } catch (_) { transcript.push({ role: "system", text: "/commit needs a git repo" }); render(); return; }
      if (!diff.trim()) { transcript.push({ role: "system", text: "nothing to commit" }); render(); return; }
      transcript.push({ role: "user", text: "/commit" });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Composing"; ctl = makeCtl();
      const card = { type: "tool", id: "cm", name: "Task", label: "Task(commit message)", status: "run", start: Date.now() }; block.items.push(card); startTick(); render();
      (async () => {
        const prompt = "Write a Conventional-Commits message for this diff: a single subject line under 72 chars (type: summary), optionally a short body. Output ONLY the message, no backticks, no preamble.\n\n" + diff.slice(0, 6000);
        let msg = ""; try { if (cowork.on) msg = await weakChat(prompt); else if (engine === "ollama") { const mdl = sess.model && sess.model !== engine ? sess.model : pickCoderModel(await ollamaTags()); msg = await ollamaChat(mdl, [{ role: "user", content: prompt }], undefined, aSignal(ctl)); } else { msg = (await runEngineTask(engine, prompt, cwd, false, false, null, ctl, auxModel())).output; } } catch (_) {}
        msg = (msg || "").replace(/```[a-z]*\n?|```/g, "").trim().split("\n").slice(0, 8).join("\n").trim() || "chore: update";
        card.status = "ok"; card.end = Date.now();
        // argv, never a shell string: the message is model output, and "$(...)" or backticks in it must stay text
        let done = false, why = ""; try { const subj = msg.split("\n")[0], body = msg.split("\n").slice(1).join("\n").trim(); Git.exec(["commit", "-m", subj].concat(body ? ["-m", body] : []), { cwd, stdio: ["ignore", "ignore", "pipe"] }); done = true; } catch (e) { const gl = String((e && e.stderr) || "").trim().split("\n").filter(Boolean), fe = gl.filter((l) => /^(fatal|error):/.test(l)); why = (fe.length ? fe : gl.slice(-3)).join("\n") + (/identity|auto-detect email/i.test(gl.join(" ")) ? "\n(set it once with: git config --global user.name \"Your Name\" and user.email you@example.com)" : ""); }
        ensureText(block).full = (done ? "committed:\n\n" : "generated message (commit failed — commit manually):\n\n") + msg + (why ? "\n\ngit said: " + why : "");
        busy = false; ctl = null; try { saveSession(); } catch (_) {} render();
      })();
    };
    const openPr = () => {
      let branch = "", diff = "", base = "main";
      try { branch = Git.exec(["rev-parse", "--abbrev-ref", "HEAD"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim(); } catch (_) { transcript.push({ role: "system", text: "/pr needs a git repo" }); render(); return; }
      try { base = Git.held(cwd) ? Git.exec(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim() : (/HEAD branch: (\S+)/.exec(Git.exec(["remote", "show", "origin"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] })) || [])[1] || "main"; } catch (_) {}
      try { diff = Git.exec(["-c", "color.ui=never", "diff", base + "...HEAD"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }); } catch (_) {}
      if (!diff.trim()) { try { diff = Git.exec(["-c", "color.ui=never", "diff", "HEAD"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }); } catch (_) {} }
      if (!diff.trim()) { transcript.push({ role: "system", text: "no changes to open a PR for — commit or make changes first" }); render(); return; }
      transcript.push({ role: "user", text: "/pr" });
      const block = { role: "nexus", items: [] }; transcript.push(block);
      scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Composing"; ctl = makeCtl();
      const card = { type: "tool", id: "pr", name: "Task", label: "Task(pull request)", status: "run", start: Date.now() }; block.items.push(card); startTick(); render();
      (async () => {
        const prompt = "Write a GitHub pull-request title and body for this diff. Line 1 = a concise title (under 72 chars). Then a blank line, then a Markdown body: a one-line summary, a bulleted list of key changes, and a final 'Testing:' line. Output ONLY the title and body — no backticks, no preamble.\n\n" + diff.slice(0, 4000);
        let msg = ""; try { if (cowork.on) msg = await weakChat(prompt); else if (engine === "ollama") { const mdl = sess.model && sess.model !== engine ? sess.model : pickCoderModel(await ollamaTags()); msg = await ollamaChat(mdl, [{ role: "user", content: prompt }], undefined, aSignal(ctl)); } else { msg = (await runEngineTask(engine, prompt, cwd, false, false, null, ctl, auxModel())).output; } } catch (_) {}
        msg = (msg || "").replace(/```[a-z]*\n?|```/g, "").trim();
        const title = (msg.split("\n")[0] || "").trim() || (branch + " changes");
        const body = msg.split("\n").slice(1).join("\n").trim();
        card.status = "ok"; card.end = Date.now();
        let out = "", opened = false;
        const held = Git.held(cwd); // gh pushes with git, and that runs the repo's hooks
        if (held) out = Sandbox.on() ? "the sandbox is on" : "this folder isn't trusted";
        else if (hasBin("gh")) {
          try { const r = _cp.spawnSync("gh", ["pr", "create", "--title", title, "--body", body || title], { cwd, encoding: "utf8" }); if (r.error) throw r.error; out = ((r.stdout || "") + (r.stderr || "")).trim(); opened = r.status === 0 && /https?:\/\//.test(out); } /* argv, not a shell: title/body are model output */
          catch (e) { out = ((e.stdout || "") + (e.stderr || "") || e.message || "").toString().trim(); }
        }
        ensureText(block).full = opened
          ? "pull request opened:\n" + out
          : (held ? "not opened from here, because " + out + " and gh would run this repo's hooks. Title & body for your own terminal:\n\n" : hasBin("gh") ? "gh couldn't open the PR (" + out.slice(0, 200) + ") — title & body below:\n\n" : "gh CLI not installed — PR title & body (create it manually):\n\n") + title + "\n\n" + body;
        busy = false; ctl = null; try { saveSession(); } catch (_) {} render();
      })();
    };
    // ---- slash commands ----
    // readCache/fileSnap are in-memory indices of what's currently in oMsgs; oMsgs is NOT
    // persisted, so a resume starts with empty context. Strip both from the saved session:
    // keeping readCache would make a resumed turn claim a file is "still in context" that was
    // never re-loaded (silent wrong edits), and fileSnap is a Map that JSON-serializes to {},
    // which then throws on the .clear()/.get()/.set() calls in doCompact and /clear after resume.
    // Redact secrets out of every transcript block's string fields before the
    // session is written to disk (NSAFE-060). The in-memory transcript keeps the
    // real text for this session; only the durable session.json copy is redacted.
    // session.json size control: tool output dominates a long session (one 16MB result was
    // seen), and every save re-serializes + re-redacts all of it. Saved copies keep the
    // head and tail of an oversized result; the live transcript keeps the full text.
    const SAVE_CAP = 8000, OLD_CAP = 1500, RECENT = 40; // blocks older than the last RECENT get the tighter cap
    const capText = (t, cap = SAVE_CAP) => t.length <= cap ? t : t.slice(0, Math.round(cap * 0.7)) + "\n[... " + (t.length - Math.round(cap * 0.95)) + " chars trimmed when the session was saved ...]\n" + t.slice(-Math.round(cap * 0.25));
    const capResult = (v, cap = SAVE_CAP) => { if (v == null) return v; if (typeof v === "string") return capText(v, cap); let j = ""; try { j = JSON.stringify(v) || ""; } catch (_) {} return j.length > cap ? capText(asText(v), cap) : v; };
    const saveRedact = (s) => Redact.emit("transcript", s);
    // Nested items (tool result/input/diff, text/thinking) were never redacted. Each saved
    // item copy is cached until the item changes, so a save only re-processes new output.
    const _saveCache = new WeakMap(), _blockCache = new WeakMap();
    let _fullSave = true, _ver = 0; // a full rewrite re-applies the age-based caps; a delta save keeps each cached copy as written, so an aging block is not re-appended
    const sameShallow = (snap, o) => { const ks = Object.keys(o); if (ks.length !== snap.n) return false; for (const k of ks) if (o[k] !== snap.v[k]) return false; return true; };
    const snapOf = (o) => ({ n: Object.keys(o).length, v: Object.assign({}, o) });
    const saveItem = (it, cap) => {
      if (!it || typeof it !== "object") return it;
      const h = _saveCache.get(it);
      if (h && (h.cap === cap || !_fullSave) && sameShallow(h.snap, it)) { saveItem.ver = h.ver; return h.out; }
      let c = null; const set = (k, v) => { if (v !== it[k]) { c = c || Object.assign({}, it); c[k] = v; } };
      for (const k of Object.keys(it)) {
        const v = it[k];
        if (k === "result") { let r = capResult(v, cap); if (typeof r === "string") r = saveRedact(r); else if (r != null) { const t = asText(r), rt = saveRedact(t); if (rt !== t) r = rt; } set(k, r); }
        else if (k === "input" && v && typeof v === "object" && !Array.isArray(v)) { let o = null; for (const ik of Object.keys(v)) if (typeof v[ik] === "string" && v[ik]) { const r = saveRedact(capText(v[ik], cap)); if (r !== v[ik]) { o = o || Object.assign({}, v); o[ik] = r; } } if (o) set(k, o); }
        else if (typeof v === "string" && v && k !== "type" && k !== "id" && k !== "name" && k !== "status") set(k, saveRedact(k === "diff" || k === "input" ? capText(v, cap) : v));
      }
      const out = c || it; saveItem.ver = ++_ver; // the version, not the object, tells blockJson an item changed (out can be the item itself)
      if (it.status !== "run") _saveCache.set(it, { cap, snap: snapOf(it), out, ver: _ver });
      return out;
    };
    const capFor = (i, arr) => arr && i < arr.length - RECENT ? OLD_CAP : SAVE_CAP;
    const redactBlock = (b, i, arr, items) => { if (!b || typeof b !== "object") return b; let c = null; for (const k of Object.keys(b)) { if (k !== "role" && typeof b[k] === "string" && b[k]) { const r = saveRedact(b[k]); if (r !== b[k]) { c = c || Object.assign({}, b); c[k] = r; } } } if (Array.isArray(b.items)) { const cap = capFor(i, arr), ni = items || b.items.map((it) => saveItem(it, cap)); if (ni.some((x, j) => x !== b.items[j])) { c = c || Object.assign({}, b); c.items = ni; } } return c || b; };
    // One block's saved JSON, cached until the block or any of its items changes. Unchanged
    // blocks return the SAME string, which is what lets saveSession find the changed tail.
    const blockJson = (b, i, arr) => {
      if (!b || typeof b !== "object") return JSON.stringify(b === undefined ? null : b);
      const cap = capFor(i, arr), vers = [], items = Array.isArray(b.items) ? b.items.map((it) => { const o = saveItem(it, cap); vers.push(it && typeof it === "object" ? saveItem.ver : -1); return o; }) : null;
      const h = _blockCache.get(b);
      if (h && (h.cap === cap || !_fullSave) && sameShallow(h.snap, b) && h.vers.length === vers.length && vers.every((v, j) => v === h.vers[j])) return h.str;
      const str = JSON.stringify(redactBlock(b, i, arr, items));
      _blockCache.set(b, { cap, snap: snapOf(b), vers, str });
      return str;
    };
    const restoreSession = (s) => {
      transcript.length = 0; _disk.written = null; // next save rewrites the snapshot from what is now loaded
      for (const b of s.transcript || []) {
        if (b && b.role === "system" && /^(restarted with latest code|previous session restored)/.test(b.text || "")) continue; // drop restore notes saved before they were made ephemeral, so they stop piling up
        // Sanitize each restored block: a save taken mid-turn (periodic autosave, or a
        // crash) can leave text half-revealed or a tool stuck on "run", which would then
        // render frozen/truncated forever since no turn is driving it. Make history final.
        if (b && Array.isArray(b.items)) for (const it of b.items) {
          if (it.type === "text") it.shown = (it.full || "").length;
          else if (it.type === "tool") { if (it.status === "run") { it.status = "ok"; if (!it.end) it.end = it.start || Date.now(); } if (it.result != null) it.result = capResult(it.result); } // older saves hold untrimmed output
        }
        transcript.push(b);
      }
      if (s.sess) Object.assign(sess, s.sess); if (s.engine && ENGINES[s.engine]) engine = s.engine; if (engine !== "claude" && CTXW[engine]) sess.ctxWindow = CTXW[engine]; // a saved window is stale for registry-sized engines (only claude learns it from usage)
      sess.liveOut = 0; activeBlock = null; busy = false; scroll = 0; // clear transient run state so the resumed view is clean
      cont = true; carryNote = ""; localReplay = []; oMsgs.length = 1; sess.readCache = {}; sess.fileSnap = new Map(); // fresh context: the read-dedup indices described the old oMsgs (and an older session.json may hold fileSnap as {})
      if (engine === "claude") {
        // resume the exact saved session; without an id, --continue could grab an unrelated
        // claude session in this folder, so seed a summary instead
        if (s.claudeSid) { claudeSid = s.claudeSid; oneShotRan = true; const _cc = s.claudeCost, _cm = s.claudeMu; if (_cc && _cc.sid && typeof _cc.base === "number") { claudeCostSid = _cc.sid; claudeCostBase = _cc.base; } if (_cm && _cm.sid && _cm.base && typeof _cm.base === "object") { claudeMuSid = _cm.sid; claudeMuBase = _cm.base; } } else { cont = false; carryNote = buildCarryNote(transcript); }
      } else if (ENGINES[engine] && ENGINES[engine].kind === "local") {
        for (const b of transcript.slice(-12)) {
          if (b.role === "user" && b.text) localReplay.push({ role: "user", content: b.text });
          else if (b.role === "nexus" && Array.isArray(b.items)) { const t = b.items.filter((i) => i.type === "text" && i.full).map((i) => i.full.trim()).join(" ").trim(); if (t) localReplay.push({ role: "assistant", content: JSON.stringify({ thought: "", action: "final", final: t.slice(0, 1500) }) }); }
        }
      } // cli engines replay the transcript every turn — nothing to restore
    };
    // Saves are incremental: session.json is a full snapshot tagged with a generation id, and
    // each later save appends only the changed tail (first changed block onward) to
    // session.log. The log is folded back into a fresh snapshot once it outgrows half the
    // snapshot, when most of the snapshot is dead (/clear), or on the first save of a process.
    const _disk = { written: null, gen: "", baseBytes: 0, logBytes: 0, meta: "", stamp: "" };
    const sessPaths = () => { const sp = path.join(cwd, ".nexus", "session.json"); return { sp, lp: path.join(cwd, ".nexus", "session.log"), tmp: sp + ".tmp-" + process.pid }; };
    const statStamp = (f) => { try { const st = fs.statSync(f); return st.size + ":" + st.mtimeMs; } catch (_) { return ""; } };
    const saveSession = () => { const { sp, lp, tmp } = sessPaths(); try {
      ensureNexusDir(cwd);
      const { readCache: _rc, fileSnap: _fs, ...persistSess } = sess;
      const metaStr = JSON.stringify({ engine, model: sess.model, sess: persistSess, claudeSid, claudeCost: { sid: claudeCostSid, base: claudeCostBase }, claudeMu: { sid: claudeMuSid, base: claudeMuBase } }); // the running-total baselines go with the session id, so a restart charges only new turns
      const list = transcript.filter((b) => !(b && b.ephemeral));
      // another Nexus in this folder rewrote the snapshot: our log lines would no longer apply
      if (_disk.written && statStamp(sp) !== _disk.stamp) _disk.written = null;
      const w = _disk.written; _fullSave = !w;
      let strs = list.map(blockJson), k = 0, tailLen = 0, liveLen = 0;
      if (w) { const n = Math.min(w.length, strs.length); while (k < n && w[k] === strs[k]) k++; }
      for (let j = 0; j < strs.length; j++) { liveLen += strs[j].length + 1; if (j >= k) tailLen += strs[j].length + 1; }
      if (!w || _disk.logBytes + tailLen > Math.max(1e6, _disk.baseBytes / 2) || liveLen < _disk.baseBytes / 2) {
        if (w) { _fullSave = true; strs = list.map(blockJson); } // re-apply the age-based caps on a rewrite
        const gen = Date.now().toString(36) + "-" + process.pid;
        const body = metaStr.slice(0, -1) + ',"gen":"' + gen + '","ts":' + Date.now() + ',"transcript":[' + strs.join(",") + "]}";
        /* write then rename: a kill or full disk mid-write must not truncate the saved conversation */
        fs.writeFileSync(tmp, body, { mode: 0o600 }); fs.renameSync(tmp, sp);
        try { fs.unlinkSync(lp); } catch (_) {} // stale lines carry the old gen, so a crash before this unlink is harmless
        Object.assign(_disk, { written: strs, gen, baseBytes: body.length, logBytes: 0, meta: metaStr, stamp: statStamp(sp) });
      } else if (k < strs.length || k < w.length || metaStr !== _disk.meta) {
        const line = '{"gen":"' + _disk.gen + '","from":' + k + ',"ts":' + Date.now() + ',"meta":' + metaStr + ',"blocks":[' + strs.slice(k).join(",") + "]}\n";
        fs.appendFileSync(lp, line, { mode: 0o600 });
        Object.assign(_disk, { written: strs, logBytes: _disk.logBytes + line.length, meta: metaStr });
      }
      secureNexus(cwd);
    } catch (_) { _disk.written = null; try { fs.unlinkSync(tmp); } catch (__) {} } finally { _fullSave = true; } };
    // Save outside a turn (exit, setting changes) so a resume shows what was last on screen.
    // A blank session that never chatted leaves the last saved chat alone.
    const saveChat = () => { try { if (_disk.written || transcript.some((b) => b && (b.role === "user" || b.role === "nexus"))) saveSession(); } catch (_) {} };
    // Read the snapshot and replay its log. A torn last line (killed mid-append) ends the
    // replay; lines from another generation are skipped.
    const loadSessionFile = () => {
      const { sp, lp } = sessPaths(); const s = JSON.parse(stripBom(fs.readFileSync(sp, "utf8")));
      if (s && s.gen && Array.isArray(s.transcript)) {
        let log = ""; try { log = fs.readFileSync(lp, "utf8"); } catch (_) {}
        for (const line of log.split("\n")) {
          if (!line.trim()) continue; let d; try { d = JSON.parse(line); } catch (_) { break; }
          if (!d || d.gen !== s.gen) continue;
          if (!Array.isArray(d.blocks) || !(d.from >= 0) || d.from > s.transcript.length) break;
          s.transcript.length = d.from; for (const x of d.blocks) s.transcript.push(x);
          if (d.meta) Object.assign(s, d.meta); if (d.ts) s.ts = d.ts;
        }
      }
      return s;
    };

    // ---- localhost dashboard (/dashboard, /open) — live web view of this agent session ----
    let dashServer = null;              // { url, port, close } once started
    // An address that came from an AI's command: on Windows never through cmd.exe, where "&" would start a second command.
    const openAddress = (u) => { if (/^https?:/i.test(u)) return openLink(u); if (process.platform !== "win32") return openUrl(u); try { const ch = _cp.spawn("rundll32", ["url.dll,FileProtocolHandler", u], { stdio: "ignore", detached: true }); ch.on("error", () => {}); ch.unref(); return true; } catch (_) { return false; } };
    // Open a URL in the user's default browser (cross-platform, fire-and-forget).
    const openUrl = (u) => {
      try {
        const cp = require("child_process");
        const plat = process.platform;
        const cmd = plat === "darwin" ? "open" : plat === "win32" ? "cmd" : "xdg-open";
        const args = plat === "win32" ? ["/c", "start", "", u] : [u];
        const child = cp.spawn(cmd, args, { stdio: "ignore", detached: true });
        child.on("error", () => {}); child.unref();
        return true;
      } catch (_) { return false; }
    };
    // Ensure the dashboard server is up, then run cb(d) with the live handle.
    // Shared by /dashboard and /open so there is one start path.
    const DASH_TABS_HELP = [
      ["live", "what is running right now, the live output, the latest answer, every tool call"],
      ["conversation", "the full chat: prompts, answers, thinking, each tool's input and output, diffs"],
      ["terminal", "every shell command in order with its output (running ones stream)"],
      ["files", "files read and changed, with each change as a diff; searches and web fetches"],
      ["agents", "sub-agents with their brief, their own tool calls and result"],
      ["jobs", "background commands and their output"],
      ["cost", "per-turn tokens, cache reads, time and cost"],
      ["session", "plan, cowork pair, pipelines, tools used"],
    ].map(([t, d]) => "  " + cyan(t.padEnd(13)) + gray(d)).join("\n");
    const ensureDashboard = (blk, cb) => {
      if (dashServer) { cb(dashServer); return; }
      try {
        const { startDashboard } = require("./lib/nexus/dashboard");
        startDashboard({ port: 7979, getState: dashboardState, getDetail: dashboardDetail, getJob: (id) => { const out = bgJobs.tail(id, 200000); return out == null ? null : { id, output: out }; } }).then((d) => { dashServer = d; cb(d); render(); })
          .catch((e) => { if (blk) { blk.text = red("could not start the dashboard: " + (e && e.message || e)); render(); } });
      } catch (e) { if (blk) { blk.text = red("dashboard module failed to load: " + (e && e.message || e)); render(); } }
    };
    const _pipeCache = { ts: 0, data: null }; // throttle the (blocking) pipeline-engine observe shell-out
    const pipeInfo = () => {
      try {
        const P = require("./lib/nexus/pipelines");
        if (!P.hasEngine || !P.hasEngine()) return { engine: false };
        if (Date.now() - _pipeCache.ts > 15000) {
          _pipeCache.ts = Date.now();
          let text = ""; try { text = (P.observePipelines(cwd) || "").toString().trim(); } catch (_) {}
          _pipeCache.data = { engine: true, text: text.slice(0, 4000) };
        }
        return _pipeCache.data || { engine: true, text: "" };
      } catch (_) { return { engine: false }; }
    };
    const dashActivity = () => {
      const out = [];
      for (const b of transcript.slice(-12)) {
        if (!b || b.role === "art") continue;
        if (b.role === "system") out.push("· " + String(b.text || "").split("\n")[0]);
        else if (b.role === "user") out.push("› " + String(b.text || "").replace(/\n/g, " ").slice(0, 120));
        else if (b.role === "diff") out.push("[diff]");
        else if (b.role === "nexus") for (const it of (b.items || [])) {
          if (it.type === "text" && it.full) out.push("nexus: " + it.full.replace(/\n/g, " ").slice(0, 140));
          else if (it.type === "tool") out.push("  [" + (it.status || "run") + "] " + (it.label || it.name || "tool"));
        }
      }
      return out.slice(-18);
    };
    const DashView = require("./lib/nexus/dash-view");
    const dashboardDetail = () => {
      const tail = (t) => Tail.tailText(t);
      const conversation = DashView.conversation(transcript, { tail });
      return { conversation, terminal: DashView.terminal(conversation), files: DashView.fileActivity(conversation), agents: DashView.agentsView(agents, tail), turns: turnLog.slice(-300) };
    };
    const dashboardState = () => ({
      rev: DashView.revision(transcript, agents), now: Date.now(),
      busy: !!busy, busyWord: busyWord || "", busyFor: busy ? Math.round((Date.now() - busyStart) / 1000) : 0,
      mode: (MODES[mode] && MODES[mode].k) || "", running: runningShells,
      cache: engine === "claude" ? { lastAt: cacheWarm.lastAt || 0, ttl: cacheWarm.ttl || 0 } : null,
      toolCalls: Object.keys(toolUse).reduce((a, k) => a + toolUse[k], 0),
      title: sessionTitle || "",
      turns: clearedTurns + transcript.filter((m) => m.role === "user" && m.text && String(m.text).trim()).length,
      engine, model: sess.model || engine, paid: !!PAID[engine],
      inTok: sess.inTok || 0, outTok: sess.outTok || 0, cost: sess.cost || 0,
      ctxUsed: sess.ctxUsed || 0, ctxWindow: sess.ctxWindow || CTXW[engine] || 0,
      dir: cwd.replace(os.homedir(), "~"),
      jobs: bgJobs.list(), jobsRunning: bgJobs.running(),
      agents: Math.max(activeAgents, agents.filter((a) => a.status === "run").length),
      cowork: { on: cowork.on, strong: cowork.strong, weak: cowork.weak, weakKind: cowork.weakKind },
      impact: { delegated: impact.delegated, coworkSaved: impact.coworkSaved },
      plan: plan.map((p) => ({ text: p.text || p.title || "", done: !!p.done, running: !!p.running })),
      pipelines: pipeInfo(),
      activity: dashActivity(),
      files: [...sessFiles].slice(-80),
      tools: Object.keys(toolUse).map((k) => ({ name: k, n: toolUse[k] })).sort((a, b) => b.n - a.n).slice(0, 24),
      elapsed: Math.round((Date.now() - (sessStart || Date.now())) / 1000),
    });

    // ---- side commands: read-only lookups that never touch the conversation. They
    // open in the /btw side panel instead of the chat, and run INSTANTLY even mid-
    // turn (everything else typed during a turn is queued). Each is synchronous and
    // only reads state, so it is safe to run while the agent is working.
    const SIDE_CMDS = new Set(["/cost", "/status", "/context", "/turns", "/ledger", "/costtips", "/cheaper", "/tokens", "/warm", "/savings", "/impact", "/session", "/activity", "/keys", "/compat", "/estimate", "/recent", "/tree", "/stats", "/pins", "/help", "/docs"]);
    const sideName = (t) => { const m = /^\/[^\s]+/.exec(String(t || "").trim()); return m ? m[0].toLowerCase() : ""; };
    const isInstant = (t) => { const c = sideName(t); if (aliases[c] || customCmds[c]) return false; return c === "/btw" || c === "/pager" || c === "/less" || c === "/find" || c === "/browser" || SIDE_CMDS.has(c); }; // your alias/custom command of the same name wins (it may start a turn)
    let _inSide = false;
    const runSide = (t) => {
      const n0 = transcript.length;
      _inSide = true; try { handleSlash(t); } finally { _inSide = false; }
      const added = transcript.splice(n0); // pull its output back OUT of the chat
      const lines = [];
      for (const m of added) { if (lines.length) lines.push(""); if (Array.isArray(m.lines)) for (const l of m.lines) lines.push(String(l)); else for (const l of String(m.text == null ? "" : m.text).split("\n")) lines.push(l); }
      btwLog.push({ q: String(t).trim(), a: lines.join("\n") || "(nothing to show)", kind: "cmd" });
      btw = { list: btwLog, i: btwLog.length - 1, scroll: 0, loading: false };
      render();
    };
    let _aliasDepth = 0;
    // Every name handleSlash answers to, including alternate spellings (/new, /config, /allow)
    // that are not in CMDS, read from its own source so the list cannot drift. An alias may
    // not take one of these: aliases run first, so it would silently replace the built-in.
    let _builtinNames = null;
    const builtinNames = () => _builtinNames || (_builtinNames = new Set([...CMDS.map(([c]) => c), ...SIDE_CMDS, ...[...String(handleSlash).matchAll(/cmd === "(\/[^"\s]+)"/g)].map((x) => x[1])]));
    const handleSlash = (t) => {
      if (!_inSide && SIDE_CMDS.has(sideName(t)) && !aliases[sideName(t)] && !customCmds[sideName(t)]) { runSide(t); return; }
      const sp = t.indexOf(" ");
      const cmd = (sp === -1 ? t : t.slice(0, sp)).toLowerCase();
      const argstr = sp === -1 ? "" : t.slice(sp + 1).trim();
      const arg = argstr.split(/\s+/)[0];
      if (/^\/(settings|options|config|theme|color|recap)$/.test(cmd)) setTimeout(() => { if (!busy) saveChat(); }, 0); // keep the saved session in step with setting changes
      // Any command other than a repeated /clear cancels a pending clear confirmation.
      const clearWasPending = clearPending; if (cmd !== "/clear" && cmd !== "/new") clearPending = false;
      if (aliases[cmd] && !builtinNames().has(cmd)) { let body = String(aliases[cmd]).replace(/\$ARGUMENTS/g, argstr).replace(/\$(\d+)/g, (_, n) => argstr.split(/\s+/)[+n - 1] || ""); if (!/\$ARGUMENTS|\$\d/.test(aliases[cmd]) && argstr) body += " " + argstr; if (body.trim()[0] === "/") { if (_aliasDepth >= 5) { transcript.push({ role: "system", text: "alias " + cmd + " loops back on itself (aliases calling aliases more than 5 deep) — fix it with /alias" }); return; } _aliasDepth++; try { handleSlash(body.trim()); } finally { _aliasDepth--; } } else submit(body.trim()); return; }
      if (customCmds[cmd]) { let body = customCmds[cmd].body.replace(/\$ARGUMENTS/g, argstr).replace(/\$(\d+)/g, (_, n) => argstr.split(/\s+/)[+n - 1] || ""); submit(body); return; }
      if (cmd === "/help" && argstr.trim()) { // /help <word>: an exact command → its usage card; otherwise search every command, key & guide line (same search as /docs)
        const q = argstr.trim();
        const hit = CmdHelp.resolve(q.split(/\s+/)[0], builtinNames());
        if (hit) {
          const row = allCmds().find((c) => c[0] === hit);
          transcript.push({ role: "system", dismissable: true, text: CmdHelp.card(hit, row ? row[1] : "", { name: (t) => bold(cyan(t)), head: (t) => gray(t), dim: gray, flag: cyan }) });
        } else {
          const hits = NexusDocs.search(nexusRef(), q);
          transcript.push({ role: "system", dismissable: true, text: hits.length ? bold("help — \"" + q + "\"") + "\n\n" + hits.map((h) => /^## /.test(h) ? cyan(h.slice(3)) : "  " + h.replace(/^- /, "").replace(/`([^`]+)`/g, (_, c) => cyan(c))).join("\n") : "no command or help text matches \"" + q + "\" — /help lists every command, / searches them by name" });
        }
      }
      else if (cmd === "/help") {
        const HS = HELP_SECTIONS;
        transcript.push({ role: "system", dismissable: true, lines: helpLines(HS, cols() - 4, { heading: (t) => bold(cyan(t)), name: (t) => cyan(t), desc: gray }).concat(["", gray("  " + allCmds().length + " commands in total — type / to search them, " + cyan("/help <command>") + gray(" for its usage & examples, or /keys for shortcuts.")), gray("  (Esc closes this)")]) });
      }

      else if (cmd === "/commands") { const ks = Object.keys(customCmds); transcript.push({ role: "system", text: ks.length ? ("custom commands (from .nexus/commands or .claude/commands):\n" + ks.map((k) => "  " + k + "  " + customCmds[k].desc.replace(/ \(custom\)$/, "")).join("\n")) : "no custom commands yet — add a file like .nexus/commands/review.md, then use /review" }); }
      else if (cmd === "/feature" || cmd === "/features") {
        // Let the user grow Nexus themselves: /feature create <name> <what it does> writes an
        // editable .nexus/commands/<name>.md prompt-command that becomes /<name> immediately.
        const ps = argstr.split(/\s+/).filter(Boolean);
        const sub = (ps[0] || "").toLowerCase();
        const cmdsDir = path.join(cwd, ".nexus", "commands");
        if (!sub || sub === "list" || sub === "ls") {
          const ks = Object.keys(customCmds);
          transcript.push({ role: "system", text: ks.length
            ? ("your features (editable .md commands in .nexus/commands):\n" + ks.map((k) => "  " + cyan(k.padEnd(16)) + gray(customCmds[k].desc.replace(/ \(custom\)$/, ""))).join("\n") + "\n  /feature create <name> <what it does>  ·  /feature remove <name>")
            : "no features yet.\n  " + cyan("/feature create <name> <what it should do>") + "\n  e.g. " + gray("/feature create triage  review the current git diff and list risky changes by severity") + "\n  then run " + cyan("/triage") + ".  Each feature is a plain .md file in .nexus/commands you can edit." });
        }
        else if (sub === "create" || sub === "add" || sub === "new") {
          const name = (ps[1] || "").toLowerCase().replace(/^\//, "");
          const desc = ps.slice(2).join(" ").trim();
          const builtins = new Set(CMDS.map((c) => c[0]));
          if (!name || !desc) transcript.push({ role: "system", text: "usage: " + cyan("/feature create <name> <what the feature should do>") + "\n  e.g. /feature create triage  review the current git diff and list risky changes by severity" });
          else if (!/^[a-z][a-z0-9-]{1,30}$/.test(name)) transcript.push({ role: "system", text: red("invalid name '" + name + "'") + " — lowercase letters, numbers and dashes (2–31 chars), starting with a letter." });
          else if (builtins.has("/" + name)) transcript.push({ role: "system", text: red("/" + name + " is a built-in command") + " — pick another name." });
          else {
            const file = path.join(cmdsDir, name + ".md");
            let existed = false; try { existed = fs.existsSync(file); } catch (_) {}
            const body = "# " + desc.replace(/\s+/g, " ").slice(0, 80) + "\n\n" +
              "You are running the user-defined \"/" + name + "\" feature of Nexus.\n\n" +
              "Goal: " + desc + "\n\n" +
              "Carry that out using this repository's context and your available tools. " +
              "Extra arguments the user passed after the command: $ARGUMENTS\n\n" +
              "Be precise and thorough. If anything is ambiguous, state your assumption in one line and proceed.\n";
            try {
              fs.mkdirSync(cmdsDir, { recursive: true });
              fs.writeFileSync(file, body);
              reloadCustomCmds();
              transcript.push({ role: "system", text: (existed ? "updated" : "created") + " feature " + cyan("/" + name) + "\n  run it:  " + cyan("/" + name + " [extra args]") + "\n  stored:  " + gray(path.relative(cwd, file) + "   (edit this file to refine the behavior)") + "\n  remove:  " + gray("/feature remove " + name) });
            } catch (e) { transcript.push({ role: "system", text: red("could not write the feature: " + (e && e.message || e)) }); }
          }
        }
        else if (sub === "remove" || sub === "rm" || sub === "delete") {
          const name = (ps[1] || "").toLowerCase().replace(/^\//, "");
          if (!name) transcript.push({ role: "system", text: "usage: /feature remove <name>   (" + cyan("/feature list") + " to see them)" });
          else {
            const files = [path.join(cwd, ".nexus", "commands", name + ".md"), path.join(cwd, ".claude", "commands", name + ".md")];
            const hit = files.filter((f) => { try { return fs.existsSync(f); } catch (_) { return false; } });
            if (!hit.length) transcript.push({ role: "system", text: "no feature '" + name + "' here — " + cyan("/feature list") + " to see what's defined" });
            else { let ok = true; for (const f of hit) { try { fs.unlinkSync(f); } catch (_) { ok = false; } } reloadCustomCmds(); transcript.push({ role: "system", text: ok ? ("removed feature " + cyan("/" + name) + " " + gray("(" + hit.map((f) => path.relative(cwd, f)).join(", ") + ")")) : red("could not remove some files for '" + name + "'") }); }
          }
        }
        else transcript.push({ role: "system", text: "usage: " + cyan("/feature list") + " · " + cyan("/feature create <name> <description>") + " · " + cyan("/feature remove <name>") });
      }
      else if (cmd === "/dashboard" || cmd === "/ui") {
        const sub = arg.toLowerCase();
        if (sub === "stop" || sub === "off") {
          if (dashServer) { const u = dashServer.url; try { dashServer.close(); } catch (_) {} dashServer = null; transcript.push({ role: "system", text: "dashboard stopped (" + u + ")" }); }
          else transcript.push({ role: "system", text: "dashboard isn't running — /dashboard to start it" });
        } else if (dashServer) {
          transcript.push({ role: "system", text: "dashboard is live — open " + cyan(dashServer.url) + " in your browser\n  /open to launch it · /dashboard stop to shut it down" });
        } else {
          const blk = { role: "system", text: "starting the dashboard…" }; transcript.push(blk); render();
          ensureDashboard(blk, (d) => { blk.text = "dashboard live — " + cyan(d.url) + "\n" + DASH_TABS_HELP + "\n  " + gray("/open to launch it in your browser · /dashboard stop to shut it down"); });
        }
      }
      else if (cmd === "/open") {
        // Launch the live localhost dashboard in the default browser (starts it first
        // if needed). /open <tab> lands on that tab: live, conversation, terminal, ...
        const TABS = ["live", "conversation", "terminal", "files", "agents", "jobs", "cost", "session"];
        const want = (arg || "").trim().toLowerCase(), pick = want ? TABS.find((t) => t.startsWith(want)) : "live";
        if (want && !pick) { transcript.push({ role: "system", text: "no dashboard tab '" + want + "' — " + TABS.map(cyan).join(" · ") }); render(); return; }
        const blk = { role: "system", text: "opening the dashboard in your browser…" }; transcript.push(blk); render();
        ensureDashboard(blk, (d) => {
          const u = d.url + "/#" + pick, ok = openUrl(u);
          blk.text = (ok ? "opened " : "dashboard live at ") + cyan(u) + (ok ? " in your browser" : gray(" — couldn't auto-launch; open it manually")) + "\n" + DASH_TABS_HELP + "\n  " + gray("updates every second · read-only · this machine only (127.0.0.1) · /open <tab> jumps to a tab · /dashboard stop shuts it down");
        });
      }
      else if (cmd === "/trust") {
        if (trustRepo(cwd)) { _untrustedRepoConfig = false; if (_heldRepoApi) { applyRepoApi(_heldRepoApi); _heldRepoApi = null; } if (heldAllow.length) { perms.allow = heldAllow.concat(perms.allow.filter((r) => !heldAllow.includes(r))); heldAllow = []; } dropMcp(); connectMcp().then(() => render()); transcript.push({ role: "system", text: "trusted this workspace (" + gray(cwd) + ") — its setup for each engine, MCP servers and permission allow rules now load; .nexus hooks and any policy.json relaxations apply on next launch." }); }
        else transcript.push({ role: "system", text: red("could not record trust") });
      }
      else if (cmd === "/mcp") {
        const ps = (argstr || "").trim().split(/\s+/).filter(Boolean); const sub = (ps[0] || "").toLowerCase();
        const writeMcp = (cfg) => keepTrust(cwd, () => { try { ensureNexusDir(cwd); fs.writeFileSync(path.join(cwd, ".nexus", "mcp.json"), JSON.stringify(cfg, null, 2)); return true; } catch (_) { return false; } });
        if (sub === "catalog" || sub === "list") transcript.push({ role: "system", text: "MCP catalog — one-command connect with /mcp add <name>  " + green("(★ = bundled, on by default)") + ":\n" + Object.keys(MCP_CATALOG).map((k) => "  " + (isBundled(k) ? green("★") : " ") + " " + cyan(k.padEnd(20)) + gray(MCP_CATALOG[k].desc) + (MCP_CATALOG[k].needsEnv ? yellow("  [needs " + MCP_CATALOG[k].needsEnv.join(", ") + "]") : "")).join("\n") + "\n  any model then uses them as mcp__<server>__<tool>.  Bundled ones auto-connect (DARKNODE_NO_DEFAULT_MCP=1 to disable)." });
        else if (sub === "add") {
          const name = (ps[1] || "").toLowerCase(); const e = catalogGet(name);
          if (!e) transcript.push({ role: "system", text: name ? ("unknown catalog server '" + name + "' — /mcp catalog to browse") : "usage: /mcp add <name>   (see /mcp catalog)" });
          else if (!isRepoTrusted(cwd) && repoDefinesCommands(cwd)) transcript.push({ role: "system", text: yellow("this workspace isn't trusted and already defines MCP servers or hooks") + " (.nexus/mcp.json, .mcp.json, .nexus/hooks.json) — adding a server would trust them too. Review those files, run " + cyan("/trust") + ", then " + cyan("/mcp add " + name) + "." });
          else { const cfg = addServerToConfig({ mcpServers: loadMcpConfig(cwd) || {} }, name); if (writeMcp(cfg)) { trustRepo(cwd); _untrustedRepoConfig = false; dropMcp(); connectMcp().then(() => render()); transcript.push({ role: "system", text: "added " + cyan(name) + " → .nexus/mcp.json" + (e.needsEnv ? "\n  " + yellow("set env first: " + e.needsEnv.join(", ")) : "") + (e.note ? "\n  " + gray("note: " + e.note) : "") + "\n  connecting…  " + gray("(first run may npx/uvx-install the server)") }); } else transcript.push({ role: "system", text: "could not write .nexus/mcp.json" }); }
        }
        else if (sub === "remove" || sub === "rm") { const name = (ps[1] || "").toLowerCase(); const cur = loadMcpConfig(cwd) || {}; if (!cur[name]) transcript.push({ role: "system", text: "no server '" + name + "' in .nexus/mcp.json" }); else { writeMcp(removeServerFromConfig({ mcpServers: cur }, name)); dropMcp(); connectMcp().then(() => render()); transcript.push({ role: "system", text: "removed " + name + " — reconnecting the rest…" }); } }
        else if (sub === "connect" || sub === "reconnect") { dropMcp(); connectMcp().then(() => render()); transcript.push({ role: "system", text: "reconnecting MCP servers (bundled + .nexus/mcp.json)…" }); }
        else if (!mcpServers.length && !loadMcpConfig(cwd)) transcript.push({ role: "system", text: (process.env.DARKNODE_NO_DEFAULT_MCP ? "bundled MCP servers are disabled (DARKNODE_NO_DEFAULT_MCP).\n  " : "bundled MCP servers still connecting… (first launch npx/uvx-installs them). Run /mcp again in a moment.\n  ") + cyan("/mcp add github") + gray("   · or playwright · exa · notion · postgres · …  ·  /mcp catalog to browse") + "\n  The claude engine AND any local/API model get the tools." });
        else if (!mcpServers.length) transcript.push({ role: "system", text: "MCP servers are still connecting… run /mcp again in a moment" });
        else transcript.push({ role: "system", text: "MCP servers " + green("(★ = bundled with Nexus)") + ":\n" + mcpServers.map((s) => s.error ? ("  " + red("×") + " " + s.name + (s.bundled ? green(" ★") : "") + "  — " + s.error) : ("  " + green("●") + " " + s.name + (s.bundled ? green(" ★") : "") + "  — " + (s.tools || []).length + " tool(s): " + (s.tools || []).map((t) => t.name).slice(0, 8).join(", ") + ((s.tools || []).length > 8 ? gray(" +" + ((s.tools || []).length - 8) + " more") : ""))).join("\n") + "\n  any model calls these as mcp__<server>__<tool>  ·  /mcp add <name> · /mcp catalog · /mcp remove <name>" + (mcpServers.some((s) => s.error) ? "  ·  /mcp reconnect retries the failed ones" : "") }); }
      else if (cmd === "/agents" || cmd === "/parallel") { const tasks = argstr.split(/\s*;;\s*/).map((s) => s.trim()).filter(Boolean); if (tasks.length < 2) transcript.push({ role: "system", text: "usage: /agents <task 1> ;; <task 2> ;; …   — runs each task in parallel on the " + engine + " engine, each in its own isolated git worktree, then merges the changes back" }); else spawnAgents(tasks); }
      else if (cmd === "/hooks") { transcript.push({ role: "system", text: hooks ? ("hooks (.nexus/hooks.json) active for events: " + Object.keys(hooks).join(", ") + "\n  PreToolUse/PostToolUse run for the local engine; UserPromptSubmit & Stop run for every engine") : "no hooks configured. Create .nexus/hooks.json:\n  { \"PreToolUse\": [ { \"matcher\": \"run_command|write_file\", \"command\": \"echo $TOOL_NAME >> .nexus/audit.log\" } ] }\n  events: UserPromptSubmit · PreToolUse · PostToolUse · Stop  (non-zero exit on PreToolUse/UserPromptSubmit blocks the action)" }); }
      else if (cmd === "/status") transcript.push({ role: "system", text: "status:\n  engine   " + engine + "\n  model    " + (modelLabel(shownModel()) || "engine default") + "\n  dir      " + cwd + "\n  mode     " + MODES[mode].k + "\n  context  " + Math.round((sess.ctxUsed / (sess.ctxWindow || 1)) * 100) + "% of " + fmtK(sess.ctxWindow) + "\n  tokens   ↑" + fmtK(sess.inTok) + " ↓" + fmtK(sess.outTok) + (PAID[engine] ? (sess.cost ? " · $" + sess.cost.toFixed(4) : " · billed") : " · local · free") + "\n  budget   " + (costCap ? "$" + costCap.toFixed(2) + " cap" : "none") + "\n  undo     " + checkpoints.length + " checkpoint(s)" });
      else if (cmd === "/session" || cmd === "/activity") { const fl = [...sessFiles]; const tl = Object.keys(toolUse).map((k) => ({ name: k, n: toolUse[k] })).sort((a, b) => b.n - a.n); const up = fmtDur(Math.max(0, (Date.now() - sessStart) / 1000)); const turnCount = transcript.filter((m) => m.role === "user").length; const toolLine = tl.length ? tl.slice(0, 12).map((t) => t.name + " ×" + t.n).join(", ") : "none yet"; const fileLine = fl.length ? fl.slice(-12).join("\n           ") : "none yet"; transcript.push({ role: "system", text: "session:\n  uptime   " + up + "\n  turns    " + turnCount + "\n  tokens   ↑" + fmtK(sess.inTok) + " ↓" + fmtK(sess.outTok) + (PAID[engine] ? (sess.cost ? " · $" + sess.cost.toFixed(4) : " · billed") : " · local · free") + "\n  tools    " + toolLine + "\n  files    " + fileLine + (fl.length > 12 ? "\n           …and " + (fl.length - 12) + " more" : "") + "\n\n  the live web view (/dashboard) shows these updating in real time" }); }
      else if (cmd === "/update") { const apply = /\b(apply|now|-y|yes)\b/.test(argstr); transcript.push({ role: "system", text: (apply ? "" : "checking for updates…\n") + nexusUpdate({ apply }) }); }
      else if (cmd === "/autoupdate") {
        const a = (argstr || "").trim().toLowerCase();
        const st = readGlobal("state.json", {}) || {};
        if (["on", "check", "off"].includes(a)) { st.autoUpdate = a; delete st.lastUpdateCheck; writeGlobal("state.json", st); transcript.push({ role: "system", text: "auto-update set to " + cyan(a) + gray(a === "on" ? " — Nexus will check on launch and install updates in the background" : a === "check" ? " — Nexus will notify you on launch but not install" : " — Nexus will not check for updates") }); }
        else { const cur = autoUpdateMode(st); transcript.push({ role: "system", text: "auto-update is " + cyan(cur) + " (checked at most every 4h, on launch)\n  " + gray("/autoupdate on") + " install in background   " + gray("/autoupdate check") + " notify only   " + gray("/autoupdate off") + " disable\n  " + gray("/update") + " check now   " + gray("/update apply") + " install now" }); }
      }
      else if (cmd === "/doctor") {
        const blk = { role: "system", text: bold("doctor") + gray("  system health check\n") }; transcript.push(blk); render();
        const ok = (s) => green("●") + " " + s, no = (s) => red("○") + " " + s, warn = (s) => yellow("◐") + " " + s;
        const lines = [];
        lines.push("\n  " + bold("Engines"));
        for (const e of ENGINE_ORDER) { const m = ENGINES[e]; const on = engineAvail(e); lines.push("  " + (on ? ok(e.padEnd(12) + gray(m.label)) : no(e.padEnd(12) + gray(m.label + " — " + m.install)))); }
        lines.push("\n  " + bold("Runtime"));
        lines.push("  " + ok("node".padEnd(12) + gray(process.version)));
        lines.push("  " + (hasBin("git") ? ok("git".padEnd(12) + gray("checkpoints & /undo active")) : no("git".padEnd(12) + gray("install git for /undo"))));
        lines.push("  " + (hasBin("gh") ? ok("gh CLI".padEnd(12) + gray("/pr, /git issues")) : warn("gh CLI".padEnd(6) + gray("  not found — install for /pr"))));
        const freeM = Math.round(require("os").freemem() / 1e6);
        const totalM = Math.round(require("os").totalmem() / 1e6);
        lines.push("  " + (freeM > 500 ? ok : warn)("memory".padEnd(12) + gray(freeM + " MB free / " + totalM + " MB total")));
        lines.push("  " + ok("platform".padEnd(12) + gray(os.platform() + "/" + os.arch())));
        lines.push("\n  " + bold("Project"));
        lines.push("  " + (fs.existsSync(path.join(cwd, ".nexus", "NEXUS.md")) ? ok(".nexus/NEXUS.md") : warn(".nexus/NEXUS.md" + gray("  missing — /init to scaffold"))));
        lines.push("  " + (fs.existsSync(path.join(cwd, ".nexus", "config.json")) ? ok(".nexus/config.json") : warn(".nexus/config.json" + gray("  missing"))));
        lines.push("  " + (fs.existsSync(path.join(cwd, ".nexus", "policy.json")) ? ok("policy.json") : gray("  ○ policy.json  (optional — run: darknode policy init)")));
        lines.push("  " + (index ? ok("index".padEnd(14) + gray((index.files || 0) + " files indexed")) : warn("index".padEnd(14) + gray("not built — /index"))));
        lines.push("  " + (mcpServers.length ? ok("MCP servers".padEnd(14) + gray(mcpServers.filter((s) => !s.error).length + " connected")) : warn("MCP servers".padEnd(14) + gray("none — /mcp catalog"))));
        { const er = shellfix.envReport(process.env), snaps = shellfix.listSnapshots(shellfix.snapDir()), big = snaps.filter((x) => x.size > shellfix.SNAP_WARN);
          lines.push("\n  " + bold("Shell"));
          lines.push("  " + (er.oversize.length ? no("environment".padEnd(14) + gray(shellfix.fmtKB(er.total) + ", too large: " + er.oversize.join(", ") + " — /fixshell")) : ok("environment".padEnd(14) + gray(shellfix.fmtKB(er.total) + " in " + er.count + " vars"))));
          lines.push("  " + (big.length ? warn("snapshots".padEnd(14) + gray(big.length + " oversized (largest " + shellfix.fmtKB(big[0].size) + ") — /fixshell")) : ok("snapshots".padEnd(14) + gray(snaps.length + " engine shell snapshot(s), all small")))); }
        // Optional modules from a sibling nexus checkout: normal installs never have them, so say nothing.
        if (secRAG || learnMod) lines.push("\n  " + bold("Intelligence"));
        if (secRAG) lines.push("  " + ok("Security RAG".padEnd(14) + gray(secRAG.stats().documents + " docs loaded")));
        if (learnMod) lines.push("  " + (() => { try { const s = learnMod.learningStats(cwd); return ok("Learning".padEnd(14) + gray(s.totalDataPoints + " data points")); } catch (_) { return ok("Learning".padEnd(14) + gray("active, no data yet")); } })());
        lines.push("\n  " + bold("Ollama"));
        blk.text += lines.join("\n"); render();
        ollamaTags().then((ms) => {
          if (ms.length) blk.text += "\n  " + ok(ms.length + " model(s): " + ms.slice(0, 6).join(", ") + (ms.length > 6 ? " …" : ""));
          else blk.text += "\n  " + (apiConfigured() ? ok("API: " + API_BASE()) : no("no models — `ollama pull qwen2.5-coder`"));
          blk.text += "\n\n  " + gray("all green? you're ready to go. fix ○ items to unlock that feature.");
          render();
        }).catch(() => { blk.text += "\n  " + no("Ollama unreachable"); render(); });
      }
      else if (cmd === "/fixshell" || cmd === "/shell-fix") {
        // Repair the engine's tool shell in place. Every turn is a fresh engine process resumed by
        // session id, so a clean environment + fresh shell snapshot fixes the next turn and the
        // conversation is kept (the alternative was /clear, which loses it).
        const mode = (argstr || "").trim().toLowerCase(), dry = mode === "check", all = mode === "all";
        const before = shellfix.envReport(process.env), dir = shellfix.snapDir(), snaps = shellfix.listSnapshots(dir);
        const L = [bold("fixshell") + gray(dry ? "  check only, nothing changed" : "  repairing the engine shell, conversation kept")];
        L.push("  environment  " + shellfix.fmtKB(before.total) + " in " + before.count + " vars" + gray("  largest: " + before.largest.slice(0, 3).map((r) => r.name + " " + shellfix.fmtKB(r.size)).join(", ")));
        L.push("  snapshots    " + snaps.length + " in " + dir + (snaps.length ? gray("  largest " + shellfix.fmtKB(snaps[0].size)) : ""));
        if (dry) {
          const bad = before.oversize.length + snaps.filter((x) => x.size > shellfix.SNAP_WARN).length;
          L.push(bad ? yellow("  " + bad + " problem(s) found — run /fixshell to repair") : green("  nothing to fix"));
        } else {
          const r = shellfix.repairEnv(process.env), gone = shellfix.cleanSnapshots(dir, { all });
          for (const x of r.deduped) L.push(green("  fixed  ") + x.name + gray(" — removed repeated entries (" + shellfix.fmtKB(x.saved) + ")"));
          for (const x of r.removed) L.push(green("  fixed  ") + "dropped " + x.name + gray(" (" + shellfix.fmtKB(x.size) + ", too large to start a process)"));
          if (gone.length) L.push(green("  fixed  ") + "removed " + gone.length + " shell snapshot(s)" + gray(all ? "" : " over " + shellfix.fmtKB(shellfix.SNAP_WARN)) + gray(" — the engine writes a fresh one next turn"));
          if (!r.deduped.length && !r.removed.length && !gone.length) L.push(gray("  nothing needed repair") + (all ? "" : gray(" — /fixshell all also clears every snapshot")));
          let probe = null; try { probe = _cp.spawnSync(process.platform === "win32" ? "cmd" : "sh", process.platform === "win32" ? ["/c", "exit 0"] : ["-c", "exit 0"], { env: process.env, timeout: 5000 }); } catch (e) { probe = { error: e }; }
          L.push(probe && !probe.error && probe.status === 0 ? green("  shell starts OK") + gray(" (" + shellfix.fmtKB(shellfix.envReport(process.env).total) + " env) — your next message runs in a fresh engine shell") : red("  shell still can't start: " + ((probe && probe.error && (probe.error.code || probe.error.message)) || "exit " + (probe && probe.status))) + gray(" — check ~/.bashrc for large exports, then relaunch"));
        }
        transcript.push({ role: "system", text: L.join("\n") });
      }
      else if (cmd === "/resume") { try { const s = loadSessionFile(); restoreSession(s); scroll = 0; transcript.push({ role: "system", text: "resumed the saved session from " + new Date(s.ts).toLocaleString() + " (" + engine + ")" }); } catch (e) { transcript.push({ role: "system", text: e && e.code === "ENOENT" ? "no saved session to resume (sessions are saved to .nexus/session.json after each turn)" : "the saved session (.nexus/session.json) could not be read: " + String((e && e.message) || e).split("\n")[0] }); } }
      else if (cmd === "/export") { try { const md = exportMarkdown(transcript, { date: new Date().toLocaleString(), engine, cwd }); const dir = path.join(cwd, ".nexus"); try { ensureNexusDir(cwd); } catch (_) {} const fp = argstr ? path.resolve(cwd, argstr.replace(/^~(?=\/|$)/, require("os").homedir())) : path.join(dir, "export-" + new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19) + ".md"); fs.writeFileSync(fp, md); /* argstr, not arg: a path with spaces is one path */ /* /export <file> writes there (its folder must exist) */ transcript.push({ role: "system", text: "exported conversation → " + path.relative(cwd, fp) + " (" + fp + ")" }); } catch (e) { transcript.push({ role: "system", text: "export failed: " + e.message }); } }
      else if (cmd === "/copy") { let last = ""; for (let i = transcript.length - 1; i >= 0; i--) { const m = transcript[i]; if (m.role === "nexus") { last = (m.items || []).filter((it) => it.type === "text").map((it) => it.full).join("\n").trim(); if (last) break; } } if (last) { const via = copyToClipboard(last, out); transcript.push({ role: "system", text: "copied Nexus's last reply to the " + via }); } else transcript.push({ role: "system", text: "nothing to copy yet" }); }
      else if (cmd === "/rewind") { if (!checkpoints.length) transcript.push({ role: "system", text: "no checkpoints to rewind to" }); else { const n = parseInt(arg, 10); const idx = isNaN(n) ? checkpoints.length - 1 : n - 1; const ck = checkpoints[idx]; if (!ck) transcript.push({ role: "system", text: "no checkpoint #" + arg + " — /checkpoints to list them" }); else { const rwPaths = [...new Set(checkpoints.slice(idx).flatMap((c) => c.paths || []))]; /* every file a turn from here on changed, not just this turn's: otherwise later turns' files stay at their newest version */ const ok = nexusRestore(cwd, ck.tree, rwPaths); if (ok) checkpoints.length = idx; transcript.push({ role: "system", text: ok ? ("rewound to checkpoint #" + (idx + 1) + " (before \"" + ck.label + "\") — restored " + (rwPaths.length ? rwPaths.length + " file(s) Nexus changed since" : "nothing (no file Nexus tracked changed since)") + keptNote()) : "rewind failed (git error)" }); } } }
      else if (cmd === "/clear" || cmd === "/new") {
        const hasContent = oMsgs.length > 1 || transcript.some((m) => m.role === "user" || m.role === "nexus");
        const doClear = () => { clearPending = false; titleEpoch++; if (!titleManual) { sessionTitle = ""; titleAt = 0; idleTitle(); } /* a new topic gets a new name; a title still being made for the old chat is dropped */ clearedTurns += transcript.filter((m) => m.role === "user" && m.text && String(m.text).trim()).length; transcript.length = 0; transcript.push({ role: "art" }); cont = false; claudeSid = ""; oneShotRan = false; carryNote = ""; cacheWarm.lastAt = 0; oMsgs.length = 1; sess.ctxUsed = 0; scroll = 0; sess.readCache = {}; if (sess.fileSnap) sess.fileSnap.clear(); saveSession(); /* else quitting now restores the cleared chat on next launch */ render(); };
        if (!hasContent) doClear(); // nothing to lose — just reset
        else askUser("Clear the whole conversation? This wipes the chat and the model's memory of it.", ["Keep it", "Clear everything"]).then((ans) => {
          if (!ans.cancelled && ans.index === 1) doClear();
          else { transcript.push({ role: "system", text: gray("kept the conversation") }); render(); }
        });
      }
      else if (cmd === "/chat-clear" || cmd === "/screen-clear") {
        // Wipe only the on-screen transcript. The model keeps the full
        // conversation memory — oMsgs for local/API engines, the continued
        // session (cont + claudeSid) for cloud — so the next message still
        // remembers everything. Context meter and caches are left untouched.
        transcript.length = 0; transcript.push({ role: "art" });
        transcript.push({ role: "system", text: "screen cleared — the conversation is still in memory" + gray("  · next message continues it · /clear to wipe memory too") });
        scroll = 0;
      }
      else if (cmd === "/turns" || cmd === "/ledger") {
        const n = parseInt(argstr, 10);
        transcript.push({ role: "system", lines: Ledger.renderTurns(turnLog, { colors: { cyan, gray, bold, dim, green, yellow, mag }, width: cols() - 4, max: n > 0 ? n : 12 }) });
      }
      else if (cmd === "/tokens") {
        if (!argstr) { transcript.push({ role: "system", text: "usage: /tokens <file|dir> [more…] — estimate what @-attaching those would cost per turn (before you send). ≈ chars/4." }); }
        else {
          const CAP = 2 * 1024 * 1024; // per-file char cap — skip anything bigger
          const entries = []; let count = 0;
          const walk = (rel) => {
            if (count > 4000 || entries.length > 4000) return;
            let abs, st; try { abs = path.resolve(cwd, rel); st = fs.statSync(abs); } catch (_) { entries.push({ path: rel, chars: 0, skipped: true }); return; }
            if (st.isDirectory()) { if (TokCount.SKIP_DIRS.has(path.basename(abs))) return; let kids = []; try { kids = fs.readdirSync(abs); } catch (_) { return; } for (const k of kids) { count++; walk(path.relative(cwd, path.join(abs, k))); } return; }
            if (st.size > CAP) { entries.push({ path: rel, chars: st.size, skipped: true }); return; }
            let buf; try { buf = fs.readFileSync(abs); } catch (_) { entries.push({ path: rel, chars: 0, skipped: true }); return; }
            if (TokCount.looksBinary(buf)) { entries.push({ path: rel, chars: buf.length, binary: true }); return; }
            entries.push({ path: rel, chars: buf.toString("utf8").length });
          };
          for (const a of argstr.split(/\s+/).filter(Boolean)) walk(a.replace(/^@/, ""));
          const pr = priceOf(shownModel());
          transcript.push({ role: "system", lines: TokCount.renderTokens(entries, { price: { in: pr.in, cr: pr.cr }, paid: !!PAID[engine], model: pr.label, colors: { cyan, gray, bold, dim, green, yellow }, width: cols() - 4 }) });
        }
      }
      else if (cmd === "/alias") {
        const m = argstr.match(/^([^\s=]+)\s*=\s*(.+)$/);
        if (!argstr) { const ks = Object.keys(aliases); transcript.push({ role: "system", text: ks.length ? "aliases:\n" + ks.map((k) => "  " + cyan(k) + gray(" → ") + aliases[k]).join("\n") + gray("\n  /alias <name> = <text|/command> · /alias rm <name>  ($ARGUMENTS forwards the rest)") : "no aliases yet — " + gray("/alias deploy = /pr   ·   /alias fix = find and fix the bug in   ($ARGUMENTS gets appended)") }); }
        else if (arg === "rm" || arg === "remove" || arg === "del") { const nm = argstr.split(/\s+/)[1]; const key = nm && nm[0] === "/" ? nm : "/" + nm; if (nm && aliases[key]) { delete aliases[key]; saveSetting("aliases", aliases); transcript.push({ role: "system", text: "removed alias " + cyan(key) }); } else transcript.push({ role: "system", text: "no such alias — /alias lists them" }); }
        else if (m) {
          let name = m[1]; if (name[0] !== "/") name = "/" + name; name = name.toLowerCase();
          if (builtinNames().has(name) || customCmds[name]) transcript.push({ role: "system", text: name + " is a built-in command — pick another alias name" });
          else { aliases[name] = m[2].trim(); saveSetting("aliases", aliases); transcript.push({ role: "system", text: "alias " + cyan(name) + gray(" → ") + m[2].trim() + gray("   — type " + name + " to run it") }); }
        }
        else transcript.push({ role: "system", text: "usage: /alias <name> = <text or /command>   ·   /alias rm <name>   ·   /alias (list)" });
      }
      else if (cmd === "/warm") {
        const pr = priceOf(shownModel());
        transcript.push({ role: "system", lines: CacheWarm.explain({ engine, lastAt: cacheWarm.lastAt, ttl: cacheWarm.ttl, now: Date.now(), ctxTok: sess.ctxUsed || 0, price: pr, colors: { gray, green, yellow, bold, dim: gray } }) });
        scroll = 0; render();
      }
      else if (cmd === "/retry") {
        if (busy) transcript.push({ role: "system", text: "a turn is still running — wait for it to finish, then /retry" });
        else { let last = null; for (let i = transcript.length - 1; i >= 0; i--) if (transcript[i].role === "user") { last = transcript[i].text; break; } if (last == null) transcript.push({ role: "system", text: "nothing to retry yet" }); else if (/^\//.test(last)) transcript.push({ role: "system", text: "the last thing you ran was the command " + last.split(/\s+/)[0] + " — run it again directly (↑ recalls it); /retry re-sends a prompt to the model" }); else { bypassCacheOnce = true; transcript.push({ role: "system", text: gray("re-running your last prompt (fresh, skipping the exact-repeat cache)…") }); submit(last); } }
      }
      else if (cmd === "/costtips" || cmd === "/cheaper") { // /cheaper = old name, kept as a hidden alias
        transcript.push({ role: "system", lines: Ledger.renderAdvice(turnLog, { paid: !!PAID[engine], cacheOn, effort, engine, autoCompact, ctxPct: (sess.ctxUsed / (sess.ctxWindow || 200000)) * 100 }, { cyan, gray, bold, dim, green, yellow, mag }) });
      }
      else if (cmd === "/compact") doCompact(false);
      else if (cmd === "/context") transcript.push({ role: "system", text: "context: " + fmtK(sess.ctxUsed) + " / " + fmtK(sess.ctxWindow) + " tokens (" + Math.round((sess.ctxUsed / (sess.ctxWindow || 1)) * 100) + "%)  ·  window " + fmtK(sess.ctxWindow) });
      else if (cmd === "/cost") {
        if (!PAID[engine]) transcript.push({ role: "system", text: "engine is local (Ollama) — free, no token charges" });
        else {
          const names = Object.keys(sess.byModel);
          const sub = onPlan(engine) || (engine === "claude" && !process.env.ANTHROPIC_API_KEY);
          const lines = ["session: ↑" + fmtK(sess.inTok) + " in · ↓" + fmtK(sess.outTok) + " out" + (costCap ? " · cap $" + costCap.toFixed(2) : "")];
          let total = 0, reported = 0;
          for (const n of names) {
            const t = sess.byModel[n], p = priceOf(n), c = costOf(n, t); total += c; reported += t.reported;
            const seg = (tok, rate, what) => tok ? fmtK(tok) + " " + what + " × " + money(rate) : "";
            lines.push("  " + bold(p.label) + gray(p.known ? "" : " (unlisted — priced as " + p.label + ")") + "  " + [seg(t.input, p.in, "in"), seg(t.cacheWrite5m, p.cw5, "5m write"), seg(t.cacheWrite1h, p.cw1h, "1h write"), seg(t.cacheRead, p.cr, "cache read"), seg(t.output, p.out, "out")].filter(Boolean).join(" · ") + "  = " + bold("$" + c.toFixed(4)));
          }
          if (names.length) lines.push("  list-price total " + bold("$" + total.toFixed(4)) + (sub ? green("  — included in your plan, no per-token charge") : "") + (reported && Math.abs(reported - total) > Math.max(0.0001, total * 0.01) ? gray("  (Claude Code reported $" + reported.toFixed(4) + ")") : ""));
          else if (sess.cost) lines.push("  $" + sess.cost.toFixed(4) + (ENGINES[engine] && ENGINES[engine].kind === "stream" ? "" : gray(" (estimated from input/output totals)")));
          lines.push(gray("  rates: USD per million tokens, " + PRICING_SOURCE + " (checked " + PRICING_CHECKED + ") · /pricing for the full table"));
          transcript.push({ role: "system", text: lines.join("\n") });
        }
      }
      else if (cmd === "/pricing") {
        const cur = priceOf(shownModel());
        const row = (r) => padR(r.label, 20) + padR(money(r.in), 9) + padR(money(r.cw5), 10) + padR(money(r.cw1h), 10) + padR(money(r.cr), 11) + money(r.out);
        const out = ["exact Claude prices, USD per million tokens " + gray("(" + PRICING_SOURCE + ", checked " + PRICING_CHECKED + ")"), "  current: " + bold(cur.label) + (!PAID[engine] ? "  local model, free (no token charges)" : !cur.known ? "  not in the price table, costed at the fallback  in " + money(cur.in) + " · out " + money(cur.out) : cur.cr != null ? "  in " + money(cur.in) + " · out " + money(cur.out) + " · cache read " + money(cur.cr) + " · 5m write " + money(cur.cw5) + " · 1h write " + money(cur.cw1h) : "  in " + money(cur.in) + " · out " + money(cur.out)), "", "  " + gray(padR("model", 20) + padR("input", 9) + padR("5m write", 10) + padR("1h write", 10) + padR("cache read", 11) + "output")];
        for (const r of pricingTable()) { out.push("  " + (r.label === cur.label ? cyan(row(r)) : row(r))); if (r.over100k) out.push("  " + gray(row(Object.assign({}, r.over100k, { label: "  prompt >100k" })))); if (r.fast) out.push("  " + gray(padR("  fast mode", 20) + padR(money(r.fast.in), 9) + padR("", 31) + money(r.fast.out))); }
        out.push(gray("  Batch API: 50% off input and output. US-only inference (inference_geo: \"us\"): 1.1x on every category."));
        transcript.push({ role: "system", text: out.join("\n") });
      }
      else if (cmd === "/budget") { const v = parseUsd(arg); if (arg && !isNaN(v) && v > 0) { costCap = v; saveSetting("budgetCap", v); transcript.push({ role: "system", text: "budget cap set to $" + v.toFixed(2) + " — turns pause when session cost reaches it (saved)" }); } else if (arg === "off" || v === 0) { costCap = 0; saveSetting("budgetCap", 0); transcript.push({ role: "system", text: "budget cap removed (unlimited) — no --max-budget-usd is sent (saved)" }); } else transcript.push({ role: "system", text: (arg ? "" : (costCap > 0 ? "budget cap: $" + costCap.toFixed(2) + " per session\n" : "budget cap: off (unlimited)\n")) + "usage: /budget <usd>  (e.g. /budget 5.00, or /budget off)" }); }
      else if (cmd === "/report") { const parts = argstr.split(/\s+/).filter(Boolean); const si = parts.indexOf("since"); const since = si >= 0 ? parts[si + 1] : null; if (si >= 0 && !isIsoSince(since)) { transcript.push({ role: "system", text: "usage: /report since <date>  — an ISO date like 2026-08-01 (or 2026-08)" }); render(); return; } const recs = loadUsage(cwd, since ? { since } : {}); if (!recs.length) { transcript.push({ role: "system", text: "no usage recorded yet" + (since ? " since " + since : "") + " (.nexus/usage.jsonl fills up as you run turns)" }); } else { const s = summarize(recs); if (parts[0] === "json") transcript.push({ role: "system", text: JSON.stringify(s, null, 2) }); else { const rep = renderReport(s, { project: path.basename(cwd) }); if (parts[0] === "save") { try { const f = path.join(cwd, ".nexus", "usage-report.md"); fs.writeFileSync(f, "```\n" + rep + "\n```\n"); transcript.push({ role: "system", text: "saved usage report to " + f }); } catch (e) { transcript.push({ role: "system", text: "could not save report: " + (e && e.message || e) }); } } else transcript.push({ role: "system", text: rep + "\n\n  /report json · /report save · /report since 2026-08-01 · headless: darknode report" }); } } }
      else if (cmd === "/docs") {
        let txt = nexusDocsText(argstr);
        if (argstr && /^no doc topic/.test(stripA(txt))) { const hits = NexusDocs.search(nexusRef(), argstr); txt = hits.length ? bold("Nexus docs — \"" + argstr + "\"") + "\n\n" + hits.map((h) => /^## /.test(h) ? cyan(h.slice(3)) : "  " + h).join("\n") : txt; } // not a topic → search every command, key and guide
        transcript.push({ role: "system", text: txt });
      }
      else if (cmd === "/savings" || cmd === "/impact") { const parts = argstr.split(/\s+/).filter(Boolean); const si = parts.indexOf("since"); const since = si >= 0 ? parts[si + 1] : null; if (si >= 0 && !isIsoSince(since)) { transcript.push({ role: "system", text: "usage: " + cmd + " since <date>  — an ISO date like 2026-08-01 (or 2026-08)" }); render(); return; } const recs = loadUsage(cwd, since ? { since } : {}); if (!recs.length) { transcript.push({ role: "system", text: "no usage recorded yet — the savings analysis needs some Nexus turns in .nexus/usage.jsonl first" }); } else { const a = analyzeSavings(recs); transcript.push({ role: "system", text: (parts[0] === "json" ? JSON.stringify(a, null, 2) : renderSavings(a, { project: path.basename(cwd) }) + "\n\n  headless: darknode savings") }); } }
      else if (cmd === "/compliance") { try { const key = process.env.DARKNODE_SIGNING_KEY || ""; const b = buildBundle(cwd, { operator: ident.operator, team: ident.team, signingKey: key || undefined }); const stamp = new Date().toISOString().replace(/[:.]/g, "-"); const base = path.join(cwd, ".nexus", "compliance-" + stamp); ensureNexusDir(cwd); fs.writeFileSync(base + ".json", JSON.stringify(b, null, 2)); fs.writeFileSync(base + ".md", renderBundleMd(b)); transcript.push({ role: "system", text: "compliance bundle written (operator " + ident.operator + (ident.team ? " · team " + ident.team : "") + "):\n  " + base + ".json\n  " + base + ".md\n  audit chain: " + (b.auditChain.present ? (b.auditChain.verified ? "verified (" + b.auditChain.records + " records)" : "BROKEN — " + b.auditChain.reason) : "none yet") + "\n  integrity: sha256 " + b.integrity.hash.slice(0, 16) + "…" + (b.signature ? "\n  signed: hmac-sha256 (DARKNODE_SIGNING_KEY)" : "\n  tip: set DARKNODE_SIGNING_KEY to HMAC-sign the bundle") + "\n  verify: darknode compliance verify " + base + ".json" }); } catch (e) { transcript.push({ role: "system", text: "compliance export failed: " + (e && e.message || e) }); } }
      else if (cmd === "/undo") { if (!checkpoints.length) transcript.push({ role: "system", text: "nothing to undo (no checkpoints this session, or not a git repo)" }); else { const ck = checkpoints[checkpoints.length - 1]; const nowTree = nexusCheckpoint(cwd); const ok = nexusRestore(cwd, ck.tree, ck.paths); if (ok) checkpoints.pop(); if (ok && nowTree) redoStack.push({ tree: nowTree, before: ck.tree, label: ck.label, paths: ck.paths }); transcript.push({ role: "system", text: ok ? ("undid \"" + ck.label + "\" — restored " + ((ck.paths && ck.paths.length) ? ck.paths.length + " file(s) Nexus changed this turn (unrelated edits untouched)" : "nothing (that turn changed no file Nexus tracked)") + keptNote() + (nowTree ? " (/redo to reapply)" : " (no redo: the current state could not be snapshotted)")) : "undo failed (git error) — nothing changed; the checkpoint is kept, so /undo can be retried" }); } }
      else if (cmd === "/redo") { const r = redoStack[redoStack.length - 1]; if (!r) transcript.push({ role: "system", text: "nothing to redo" }); else { const ok = nexusRestore(cwd, r.tree, r.paths); if (ok) { redoStack.pop(); checkpoints.push({ tree: r.before || r.tree, label: r.label, ts: Date.now(), paths: r.paths }); } /* the checkpoint holds the state BEFORE the turn, so a later /undo reverts it again */ transcript.push({ role: "system", text: ok ? ("redid — reapplied the changes from \"" + r.label + "\"") : "redo failed (git error)" }); } }
      else if (cmd === "/race") { if (!argstr) transcript.push({ role: "system", text: "usage: /race <prompt>  — runs it on up to three installed engines at once and shows all answers" }); else raceEngines(argstr); }
      else if (cmd === "/review") { reviewLast(arg); }
      else if (cmd === "/ultrareview" || cmd === "/ur") { ultraReview(); }
      else if (cmd === "/changelog") { (async () => { const range = arg && arg.trim() ? arg.trim() : null; let rng = range; if (!rng) { const t = await Git.later(["describe", "--tags", "--abbrev=0"], { cwd: process.cwd() }); const tag = (t.stdout || "").trim(); rng = tag ? tag + "..HEAD" : ""; } const lg = await Git.later(["log", "--no-color", "--no-merges", "--pretty=%h%x09%s%x1f%b%x1e"].concat(rng ? [rng] : ["-40"]), { cwd: process.cwd() }); if (lg.err) { transcript.push({ role: "system", text: "git log failed" + (rng ? " for " + rng : "") + ": " + String(lg.stderr || lg.err.message).trim().split("\n")[0] }); render(); return; } const commits = parseCommits(lg.stdout || ""); const md = renderChangelog(commits, { title: "Changelog", range: rng || "recent" }); transcript.push({ role: "system", text: commits.length ? md : "no commits found" + (rng ? " in " + rng : "") }); render(); })(); }
      else if (cmd === "/secrets") { try { const all = Git.exec(["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] }).split("\0").filter(Boolean); const files = all.slice(0, 5000); const found = []; /* tracked + new untracked (not ignored) files: a key in a file about to be committed counts too */ for (const f of files) { try { if (fs.statSync(path.join(cwd, f)).size > 400000) continue; const hits = scanSecrets(fs.readFileSync(path.join(cwd, f), "utf8")); if (hits.length) found.push("  " + f + " — " + hits.join(", ")); } catch (_) {} } transcript.push({ role: "system", text: found.length ? ("possible secrets found (tracked + untracked, not ignored):\n" + found.slice(0, 40).join("\n")) : "scanned " + files.length + " file" + (files.length === 1 ? "" : "s") + " (tracked + untracked, not ignored) — no obvious secrets found" }); if (all.length > files.length) transcript.push({ role: "system", text: "only the first " + files.length + " of " + all.length + " files were scanned" }); } catch (_) { transcript.push({ role: "system", text: "/secrets needs a git repo (uses git ls-files)" }); } }
      else if (cmd === "/scan") { const host = (arg || "").trim().split(/\s+/)[0] || "127.0.0.1"; const COMMON = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 9000]; transcript.push({ role: "system", text: "scanning " + host + " (" + COMMON.length + " common TCP ports)…" }); render(); quickScan(host, COMMON).then((open) => { if (open.refused) { const st = require("./lib/governance/ownership").instructions(open.refused.howTo); transcript.push({ role: "system", text: "refused: " + open.refused.reason + (st ? "\n" + st + "\nthen run: darknode verify " + open.refused.howTo.domain : "\nprove a domain with: darknode verify <domain>") }); render(); return; } transcript.push({ role: "system", text: open.length ? ("open on " + host + ": " + open.join(", ")) : open.unresolved ? "could not resolve " + host + " — nothing was scanned" : "no common ports open on " + host }); render(); }); }
      else if (cmd === "/shareusage") { const a = (arg || "").trim().toLowerCase(); if (a && a !== "on" && a !== "off") { transcript.push({ role: "system", text: "usage: /shareusage [on|off]  (no argument toggles)" }); render(); return; } const on = a === "on" ? true : a === "off" ? false : settingsStore.value.shareUsage === false; saveSetting("shareUsage", on); transcript.push({ role: "system", text: "usage sharing " + (on ? "ON — while you are signed in, Nexus tells Darknode once every 6 hours that this account uses it (version and OS only)" : "off — Nexus sends nothing about your usage") }); }
      else if (cmd === "/notify") { const a = (arg || "").trim().toLowerCase(); if (a && a !== "on" && a !== "off") { transcript.push({ role: "system", text: "usage: /notify [on|off]  (no argument toggles)" }); render(); return; } notify = a === "on" ? true : a === "off" ? false : !notify; saveSetting("notify", notify); transcript.push({ role: "system", text: "completion notifications " + (notify ? "ON — a bell rings (and a desktop notification) when a turn over ~15s finishes or Nexus stops to ask you something, so you can step away" : "off") }); }
      else if (cmd === "/watch") { if (!argstr) transcript.push({ role: "system", text: "usage: /watch <command>  — runs it, and if it fails has " + engine + " fix the code and re-run, up to 5 times (e.g. /watch npm test)" }); else watchFix(argstr); }
      else if (cmd === "/commit") commitChanges();
      else if (cmd === "/diff") {
        const a = (arg || "").trim();
        const staged = a === "--staged" || a === "--cached";
        const file = staged ? "" : a;
        const pathspec = file ? ["--", file] : [];
        const primary = ["-c", "color.ui=never", "diff"].concat(staged ? ["--cached"] : ["HEAD"]);
        let d = ""; try { d = Git.exec(primary.concat(pathspec), { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }); } catch (_) { try { d = Git.exec(["-c", "color.ui=never", "diff"].concat(pathspec), { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }); } catch (__) {} }
        if (!d.trim()) transcript.push({ role: "system", text: (staged ? "no staged changes" : file ? "no changes in " + file : "no changes vs HEAD (working tree clean)") });
        else { const files = (d.match(/^diff --git/gm) || []).length, adds = (d.match(/^\+(?!\+\+)/gm) || []).length, dels = (d.match(/^-(?!--)/gm) || []).length; transcript.push({ role: "system", text: (staged ? "staged: " : "") + files + " file" + (files === 1 ? "" : "s") + " changed   " + green("+" + adds) + "  " + red("-" + dels) }); transcript.push({ role: "diff", text: d.slice(0, 24000) }); }
      }
      else if (cmd === "/pin") { if (!arg) transcript.push({ role: "system", text: "usage: /pin <file>  — keeps that file in context on every turn" }); else { const fp = path.resolve(cwd, arg.replace(/^~(?=\/|$)/, os.homedir())); let st = null; try { st = fs.statSync(fp); } catch (_) {} if (!st) transcript.push({ role: "system", text: "no such file: " + arg }); else if (!st.isFile()) transcript.push({ role: "system", text: arg + " is a folder — pin the files in it you need" }); else { const rel = path.relative(cwd, fp).startsWith("..") ? fp : path.relative(cwd, fp); pinned.add(rel); transcript.push({ role: "system", text: "pinned " + rel + " — its contents are added to every prompt now (" + pinned.size + " pinned)" + (st.size > 4000 ? gray("  · only the first 4,000 characters are sent") : "") }); } } }
      else if (cmd === "/unpin") { const _rel = arg && arg !== "all" ? (() => { const fp = path.resolve(cwd, arg); return path.relative(cwd, fp).startsWith("..") ? fp : path.relative(cwd, fp); })() : arg; if (!arg) transcript.push({ role: "system", text: pinned.size ? "usage: /unpin <file> | all   — pinned: " + [...pinned].join(", ") : "nothing is pinned  (/pin <file> keeps a file in every prompt)" }); else if (_rel && pinned.delete(_rel)) transcript.push({ role: "system", text: "unpinned " + _rel }); else if (arg && pinned.delete(arg)) transcript.push({ role: "system", text: "unpinned " + arg }); else if (arg === "all") { pinned.clear(); transcript.push({ role: "system", text: "unpinned all" }); } else transcript.push({ role: "system", text: "not pinned: " + arg + "  (/unpin all clears everything)" }); }
      else if (cmd === "/pins") transcript.push({ role: "system", text: pinned.size ? ("pinned files (in context every turn):\n" + [...pinned].map((f) => "  " + f).join("\n")) : "no pinned files — /pin <file> to add one" });
      else if (cmd === "/redact") { redact = !redact; saveSetting("redact", redact); transcript.push({ role: "system", text: "cloud redaction " + (redact ? "ON — secrets (API keys, tokens, private keys) are masked before anything is sent to a cloud engine; local engine is unaffected" : "off") }); }
      else if (cmd === "/ensemble") { if (!argstr) transcript.push({ role: "system", text: "usage: /ensemble <prompt> — asks every engine, then synthesizes the single best answer" }); else ensembleEngines(argstr); }
      else if (cmd === "/loop") {
        let goal = argstr.trim(), maxRounds = 6;
        const nm = goal.match(/(?:^|\s)-n\s+(\d+)\b/); if (nm) { maxRounds = clampRounds(nm[1], 6); goal = (goal.slice(0, nm.index) + " " + goal.slice(nm.index + nm[0].length)).trim(); }
        if (!goal) { transcript.push({ role: "system", text: "autonomous goal loop — Nexus keeps taking the next step toward a goal until it's done or the round cap.\n  usage: /loop [-n rounds] <goal>   e.g. /loop -n 8 make every button use the shared design tokens\n  the agent ends with GOAL-DONE when complete; stop early with ctrl+c." }); }
        else {
          const block = { role: "nexus", items: [] }; transcript.push(block);
          block.items.push({ type: "text", full: bold("Autonomous loop") + gray("  ·  " + engine + "  ·  up to " + maxRounds + " rounds  ·  ") + cyan(goal), shown: 0 });
          busy = true; busyStart = Date.now(); busyWord = "Looping"; ctl = makeCtl(); scroll = 0; startTick(); render();
          const runStep = async (prompt) => {
            try {
              if (engine === "ollama") { const m = (sess.model && sess.model !== engine) ? sess.model : pickCoderModel(await ollamaTags()); const res = await ollamaExec(m, prompt, "", cwd, aSignal(ctl)); return (res.output || "").trim(); }
              const mdl = (sess.model && sess.model !== engine) ? sess.model : undefined;
              const res = await runEngineTask(engine, prompt, cwd, true, false, null, ctl, mdl);
              let out = (res.output || "").trim(); const proto = ENGINES[engine] && ENGINES[engine].proto;
              if (proto === "gemini-json") { const p = geminiParse(out); if (p && p.text) out = p.text; }
              else if (proto === "codex-json") { const p = codexParse(out); if (p && p.text) out = p.text; else if (p && p.error) out = "codex error: " + p.error; }
              return out;
            } catch (e) { return "(error: " + (e && e.message || e) + ")"; }
          };
          (async () => {
            let round = 0, lastNote = "", stopReason = "";
            try {
              while (round < maxRounds) {
                if (ctl && ctl.stopped) { stopReason = "interrupted"; break; }
                round++;
                const card = { type: "tool", id: "lp" + round, name: "Task", label: "round " + round + "/" + maxRounds + " (" + engine + ")", status: "run", start: Date.now() };
                block.items.push(card); render();
                const out = await runStep(loopPrompt(goal, round, maxRounds, lastNote));
                card.status = "ok"; card.end = Date.now();
                block.items.push({ type: "text", full: "\n" + bold(cyan("round " + round)) + "\n" + out.slice(0, 2000), shown: 0 }); render();
                const d = loopDecision(round, maxRounds, out); lastNote = out.slice(-1200);
                if (d.stop) { stopReason = d.reason; break; }
              }
            } catch (e) { block.items.push({ type: "text", full: red("\nloop error: " + (e && e.message || e)), shown: 0 }); }
            block.summary = "loop: " + round + " round" + (round === 1 ? "" : "s") + "  ·  " + (stopReason || "done") + "  ·  " + ((Date.now() - busyStart) / 1000).toFixed(0) + "s";
            if (policy.audit) auditLog(cwd, { engine: "loop", tool: "loop_run", status: (ctl && ctl.stopped) ? "interrupted" : "ok", rounds: round, reason: stopReason });
            busy = false; ctl = null; try { saveSession(); } catch (_) {} maybeAutoCompact(); render();
          })();
        }
      }
      else if (cmd === "/team") {
        const task = argstr.trim();
        if (!task) { transcript.push({ role: "system", text: "multi-model workspace — an architect plans, a builder implements, an independent reviewer checks; each role can be a different model.\n  usage: /team <task>\n  configure roles in .nexus/team.json:  {\"roles\":[{\"role\":\"architect\",\"engine\":\"claude\"},{\"role\":\"builder\",\"engine\":\"codex\",\"model\":\"gpt-5-codex\"},{\"role\":\"reviewer\",\"engine\":\"gemini\"}]}\n  default picks distinct available engines so the reviewer is genuinely independent." }); }
        else {
          let roles, maxRounds = 3; try { const c = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, ".nexus", "team.json"), "utf8"))); const tw = validateTeam(c, ENGINE_ORDER); if (tw.length) transcript.push({ role: "system", text: "team.json warnings:\n  " + tw.join("\n  ") }); if (c && Array.isArray(c.roles) && c.roles.length) roles = c.roles.map((r) => ({ role: r.role || "member", engine: r.engine || engine, model: r.model || "" })); if (c && c.maxRounds) maxRounds = Math.max(1, Math.min(5, c.maxRounds | 0)); } catch (_) {}
          if (!roles) { const other = engineAvail("claude") && engine !== "claude" ? "claude" : (engine === "claude" ? "ollama" : "claude"); roles = [{ role: "architect", engine: engineAvail("claude") ? "claude" : engine, model: "" }, { role: "builder", engine, model: "" }, { role: "reviewer", engine: other, model: "" }]; }
          roles = roles.filter((r) => r.engine === "ollama" || engineAvail(r.engine));
          if (!roles.length) transcript.push({ role: "system", text: "no available engines for the team — install an AI CLI or run Ollama, then retry" });
          else {
            const block = { role: "nexus", items: [] }; transcript.push(block);
            block.items.push({ type: "text", full: bold("Multi-model workspace") + gray("  ·  ") + roles.map((r) => r.role + "→" + r.engine + (r.model ? ":" + r.model : "")).join(gray(" · ")), shown: 0 });
            const cards = roles.map((r, i) => ({ type: "tool", id: "tm" + i, name: "Task", label: r.role + "(" + r.engine + (r.model ? ":" + r.model : "") + ")", status: "wait", start: Date.now(), detail: r.role }));
            cards.forEach((c) => block.items.push(c));
            busy = true; busyStart = Date.now(); busyWord = "Collaborating"; ctl = makeCtl(); scroll = 0; startTick(); render();
            const setCard = (role, status) => { const c = cards.find((x) => x.label.startsWith(role + "(")); if (c) { c.status = status; if (status !== "run" && status !== "wait") c.end = Date.now(); if (status === "run") c.start = Date.now(); } render(); };
            const runRole = async (r, prompt, autonomous) => {
              try {
                if (r.engine === "ollama") { const m = r.model || pickCoderModel(await ollamaTags()); const res = await ollamaExec(m, prompt, "", cwd, aSignal(ctl)); return (res.output || "").trim(); }
                const res = await runEngineTask(r.engine, prompt, cwd, autonomous, false, null, ctl, r.model || undefined);
                let out = (res.output || "").trim(); const proto = ENGINES[r.engine] && ENGINES[r.engine].proto;
                if (proto === "gemini-json") { const p = geminiParse(out); if (p && p.text) out = p.text; }
                else if (proto === "codex-json") { const p = codexParse(out); if (p && p.text) out = p.text; else if (p && p.error) out = "codex error: " + p.error; }
                return out;
              } catch (e) { return "(error: " + (e && e.message || e) + ")"; }
            };
            (async () => {
              try {
                const arch = roles.find((r) => r.role === "architect") || roles[0];
                const build = roles.find((r) => r.role === "builder") || roles[Math.min(1, roles.length - 1)];
                const rev = roles.find((r) => r.role === "reviewer");
                const stopped = () => ctl && ctl.stopped;
                const gitDiff = () => { try { return Git.exec(["-c", "color.ui=never", "diff", "HEAD"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).slice(0, 6000); } catch (_) { return ""; } };
                const verdictOf = (t) => { const m = String(t).toUpperCase().match(/\b(PASS|FAIL)\b/g); return m ? m[m.length - 1] : ""; }; // last PASS/FAIL wins
                let plan = "";
                if (arch) { setCard(arch.role, "run"); plan = await runRole(arch, "You are the ARCHITECT on a software team. Produce a concise, numbered implementation plan for the task. Do NOT write code — just the plan.\n\nTASK: " + task, false); setCard(arch.role, "ok"); block.items.push({ type: "text", full: "\n" + bold(cyan("architect · " + arch.engine)) + "\n" + plan, shown: 0 }); render(); }
                // build → review, looping until the reviewer says PASS or maxRounds is hit
                let round = 0, verdict = "", feedback = "";
                while (!stopped() && build && round < maxRounds) {
                  round++;
                  const rtag = maxRounds > 1 ? " (round " + round + "/" + maxRounds + ")" : "";
                  setCard(build.role, "run");
                  const built = await runRole(build, "You are the BUILDER on a software team. Implement the plan in this codebase — create/edit files and run commands as needed." + (feedback ? " The reviewer found issues in the previous attempt — FIX them:\n" + feedback : "") + "\n\nTASK: " + task + "\n\nPLAN:\n" + plan, true);
                  setCard(build.role, "ok"); block.items.push({ type: "text", full: "\n" + bold(cyan("builder · " + build.engine + rtag)) + "\n" + built.slice(0, 2200), shown: 0 }); render();
                  if (stopped() || !rev) break;
                  setCard(rev.role, "run");
                  const review = await runRole(rev, "You are an INDEPENDENT REVIEWER. Review the implementation for correctness, security and completeness. List concrete issues, then end with a single line: exactly PASS or FAIL. Do NOT modify files.\n\nTASK: " + task + "\n\nPLAN:\n" + plan + "\n\nDIFF vs HEAD:\n" + (gitDiff() || "(no git diff available)"), false);
                  setCard(rev.role, "ok"); verdict = verdictOf(review);
                  block.items.push({ type: "text", full: "\n" + bold(cyan("reviewer · " + rev.engine + rtag)) + " " + (verdict === "PASS" ? green("PASS") : verdict === "FAIL" ? red("FAIL") : "") + "\n" + review, shown: 0 }); render();
                  if (verdict === "PASS" || !verdict) break; // PASS, or reviewer gave no clear verdict → stop
                  feedback = review;
                }
                if (policy.audit) auditLog(cwd, { engine: "team", tool: "team_run", status: stopped() ? "interrupted" : "ok", verdict: verdict || "n/a", rounds: round, reason: roles.map((r) => r.role + ":" + r.engine).join(",") });
                block.summary = "team " + roles.map((r) => r.engine).join(" → ") + (rev ? "  ·  " + (verdict || "no verdict") + " in " + round + " round" + (round === 1 ? "" : "s") : "") + "  ·  " + ((Date.now() - busyStart) / 1000).toFixed(0) + "s";
              } catch (e) { block.items.push({ type: "text", full: red("\nteam error: " + (e && e.message || e)), shown: 0 }); }
              busy = false; ctl = null; try { saveSession(); } catch (_) {} maybeAutoCompact(); render();
            })();
          }
        }
      }
      else if (cmd === "/bench") { if (!argstr) transcript.push({ role: "system", text: "usage: /bench <prompt> — runs it on each engine and reports a speed / tokens / cost table" }); else benchEngines(argstr); }
      else if (cmd === "/browser") {
        const a = (arg || "").trim().toLowerCase(), say = (text) => transcript.push({ role: "system", text });
        const what = { silent: "the AI's browser is invisible, and it asks before using your real one", ask: "Nexus asks before the AI starts any browser", visible: "browsers open as they are configured" };
        if (what[a]) {
          web.setMode(a); saveSetting("browser", a); pendingLink = null;
          for (const m of mcpServers.filter((x) => x.web)) { try { m.cp.kill(); } catch (_) {} mcpConnect(m.name, m.own, cwd).then((c) => { const i = mcpServers.indexOf(m); if (i >= 0) mcpServers[i] = c; else if (c.cp) c.cp.kill(); render(); }); } // the ones already running keep their old window setting
          say("browser set to " + cyan(a) + ": " + what[a]);
        }
        else if (a === "show") web.show().then((r) => { if (r.error) say("nothing to show: " + r.error); else { openUrl(r.file); say((r.url ? "the AI is on " + r.url + "\n  " : "") + gray("screenshot: ") + r.file); } render(); });
        else if (a === "stop") { const n = web.stop(); say(n ? "closed the AI's browser" + (n > 1 ? "s (" + n + ")" : "") : "no browser is in use"); }
        else if (a === "log") { const l = web.log(30); say(l.length ? "sites the AI's browser visited " + gray("(newest last, without query strings · " + web.logFile + ")") + "\n" + l.map((x) => "  " + gray(String(x.at).slice(0, 16).replace("T", " ")) + "  " + x.url).join("\n") : "no sites logged yet"); }
        else say((a ? "unknown option '" + a + "'. " : "") + "browser is " + cyan(web.mode) + ": " + what[web.mode] + "\n  " + (web.chip() || "no browser is in use")
          + "\n" + gray("  /browser silent|ask|visible · show = see its page · stop = close it · log = sites it visited\n  it has no logins: a site that needs a sign-in, or blocks invisible browsers, needs /browser visible or your own browser"));
      }
      else if (cmd === "/sandbox" && arg === "write") { // folders the user's own hooks write to
        const want = argstr.trim().slice(5).trim(), list = S.sandboxWrite || [], w = want ? SandboxRun.writable(want, NHOME, Sandbox.HOME_DENY) : {}, had = [w.path, want].find((x) => x && list.includes(x));
        if (had || w.path) saveSetting("sandboxWrite", had ? list.filter((x) => x !== had) : list.concat(w.path));
        const now = S.sandboxWrite || [];
        transcript.push({ role: "system", text: (want && !had && w.why ? yellow("not opened: " + w.why) + "\n" : had ? "closed again: " + cyan(had) + "\n" : w.path ? "open in the sandbox now: " + cyan(w.path) + ". The AI can write there too.\n" : "")
          + (now.length ? "  the sandbox can also write: " + now.join(", ") : gray("  the sandbox writes nothing outside the project but the temp dir, caches and its session")) + "\n" + gray("  /sandbox write <path> opens a folder or file for your own hooks, and closes it again") });
      }
      else if (cmd === "/sandbox") {
        const a = Sandbox.normMode(arg);
        if (a) { sandboxMode = a; saveSetting("sandbox", a); sbxNoted.clear(); }
        const pb = Sandbox.probe();
        const what = sandboxMode === "always" ? "every engine turn is sandboxed (external engines, and the local agent's commands)" : sandboxMode === "auto" ? "plan-mode turns and untrusted repos are sandboxed" : "engines run unsandboxed";
        transcript.push({ role: "system", text: (a ? "sandbox set to " : "sandbox is ") + cyan(sandboxMode) + " — " + what + "\n"
          + (pb.ok ? "  " + green("available") + gray(" (Landlock ABI " + pb.abi + ")") : "  " + yellow("unavailable here: " + pb.why) + gray(" — engines run unsandboxed"))
          + "\n" + gray("  sandboxed engines can read the system but not ~/.ssh, cloud/CLI tokens, browser profiles or shell history,\n  and write only the project (not in plan mode), the temp dir, caches and their session, not your settings. Network stays open.\n  " + (pb.noSockets ? "not blocked here: Docker, ssh-agent, gpg-agent, systemd, D-Bus (" + pb.noSockets + ")" : "they can't reach Docker, ssh-agent, gpg-agent, systemd or D-Bus, or open a browser"))
          + (a ? "" : "\n" + gray("  usage: /sandbox auto|always|off · /sandbox write <path> opens a folder for your own hooks")) });
      }
      else if (cmd === "/acp") {
        const a = /^(auto|on)$/i.test(arg) ? "auto" : /^off$/i.test(arg) ? "off" : "";
        if (a) { acpMode = a; saveSetting("acp", a); for (const k of Object.keys(acpBroken)) delete acpBroken[k]; }
        const speaks = ENGINE_ORDER.filter((e) => ENGINES[e].acp).map((e) => e + (acpBroken[e] ? gray(" (failed this session: " + oneline(acpBroken[e], 50) + ")") : ""));
        transcript.push({ role: "system", text: (a ? "ACP set to " : "ACP is ") + cyan(acpMode) + (acpMode === "off" ? " — every engine runs its classic one-shot mode" : " — " + speaks.join(", ") + " run over the Agent Client Protocol: live tool cards, real token counts, and they ask Nexus before editing or running commands (plan mode, /permissions and /guard apply)") + (a ? "" : "\n" + gray("  usage: /acp auto|off")) });
      }
      else if (cmd === "/guard") { if (["enforce", "warn", "off"].includes(arg)) { guard = arg; transcript.push({ role: "system", text: "Darknode guard set to " + arg + (arg === "enforce" ? " — destructive agent commands (rm -rf, git reset --hard, dd, mkfs, pipe-to-shell, fork bombs, …) are blocked" : arg === "warn" ? " — destructive commands are flagged but allowed" : " — destructive-command checks disabled") }); } else transcript.push({ role: "system", text: "Darknode guard is " + guard + ".  usage: /guard enforce|warn|off  — preflights the local agent's shell commands for destructive intent" }); }
      else if (cmd === "/settings" || cmd === "/options" || cmd === "/config") {
        // Toggle an off-by-default governance setting inline: /settings <key> [on|off|<value>]
        const GOV = { budget: "budgetCap", budgetcap: "budgetCap", autocompact: "autoCompact", minimizecalls: "minimizeCalls", minimize: "minimizeCalls", stepcap: "stepCap", trimoutput: "trimOutput", trim: "trimOutput", cache: "cache", map: "map", lean: "lean", recap: "recap", recaps: "recap" };
        const parts = (argstr || "").trim().split(/\s+/).filter(Boolean);
        if (parts.length) {
          const key = GOV[parts[0].toLowerCase()];
          if (!key) transcript.push({ role: "system", text: "unknown setting '" + parts[0] + "'. Governed (off by default): budget · autoCompact · minimizeCalls · stepCap · trimOutput · cache · map · lean. Usage: /settings <key> on|off  (budget takes a number)" });
          else if (parts[1] && (key === "budgetCap" ? !(/^off$/i.test(parts[1]) || parseUsd(parts[1]) >= 0) : !/^(on|off)$/i.test(parts[1]))) transcript.push({ role: "system", text: "invalid value '" + parts[1] + "' for " + key + " — nothing changed. Usage: " + (key === "budgetCap" ? "/settings budget <usd>|off" : "/settings " + key + " [on|off]  (no value toggles)") });
          else {
            let nv; const raw = (parts[1] || "").toLowerCase();
            if (key === "budgetCap") { const n = parseUsd(parts[1]); nv = (raw === "off" || n === 0 || isNaN(n)) ? 0 : n; costCap = nv; }
            else { nv = raw === "on" ? true : raw === "off" ? false : key === "recap" ? !recapActive() : !settingsStore.get(key); }
            if (key === "recap") { autoRecap = nv; recapChosen = true; } else if (key === "autoCompact") autoCompact = nv; else if (key === "minimizeCalls") minimizeCalls = nv; else if (key === "stepCap") stepCap = nv; else if (key === "trimOutput") trimOutput = nv; else if (key === "cache") cacheOn = nv; else if (key === "map") { repoMapOn = nv; if (nv) repoMapSent = false; } else if (key === "lean") lean = nv;
            saveSetting(key, nv);
            transcript.push({ role: "system", text: key + " = " + (key === "budgetCap" ? (nv ? "$" + Number(nv).toFixed(2) : "off (unlimited)") : (nv ? "ON" : "off")) + gray("  — saved to ~/.nexus/settings.json") });
          }
          render(); return;
        }
        const v = { engine, model: (sess.model && sess.model !== engine ? sess.model : ""), effort, fallback, style, lean, cowork, costCap, cost: sess.cost, mode: (MODES[mode] && MODES[mode].k) || "auto-accept", guard, sandbox: sandboxMode, browser: web.mode, acp: acpMode, policyOrg: policy.org, audit: policy.audit, redact, offline, notify, shareUsage: settingsStore.value.shareUsage, ctxPct: sess.ctxWindow ? Math.min(100, Math.round((sess.ctxUsed / sess.ctxWindow) * 100)) : null, pins: pinned.size, bgRunning: bgJobs.running() };
        // on/off values read green/red at a glance, matching the slash-menu toggle colours
        const onOff = (x) => /^on\b/i.test(x) ? green(x) : /^off$/i.test(x) ? red(x) : x;
        let text = bold("Settings") + gray("   change any option with the command shown");
        const fitW = cols() - 4; // a row wider than this was hard-wrapped to column 3, breaking the columns
        for (const s of describeSettings(v)) { text += "\n\n" + bold(cyan(s.group)); for (const r of s.rows) { const gap = " ".repeat(Math.max(2, 20 - r.value.length)), head = "  " + r.label.padEnd(26) + bold(onOff(r.value)); text += "\n" + head + (strWidth(head + gap + r.cmd) <= fitW ? gap : "\n    ") + gray(r.cmd); } }
        // Governed limits — all OFF by default; each shows its live value and where it came from.
        const liveGov = { budgetCap: costCap, autoCompact, minimizeCalls, stepCap, trimOutput, cache: cacheOn, map: repoMapOn, lean };
        text += "\n\n" + bold(cyan("Limits")) + gray("   off by default · saved to ~/.nexus/settings.json · an env var overrides one launch");
        const envLater = [];
        for (const row of settingsStore.describe()) {
          if (!(row.key in liveGov)) continue;
          const val = liveGov[row.key];
          const shown = row.key === "budgetCap" ? (val ? "$" + Number(val).toFixed(2) : "off") : (val ? "on" : "off");
          const srcTxt = Ssrc[row.key] === "env" ? " env" : Ssrc[row.key] === "saved" ? " saved" : " default", src = gray(srcTxt) + " ".repeat(Math.max(2, 14 - shown.length - srcTxt.length));
          const envName = nexusSettings.ENV_NAME[row.key];
          const rowHead = "  " + row.key.padEnd(16) + bold(onOff(shown)) + src, rowCmd = "/settings " + row.key + (row.key === "budgetCap" ? " <usd>|off" : " on|off");
          const rowTxt = rowHead + (strWidth(rowHead + rowCmd) <= fitW ? "" : "\n    ") + gray(rowCmd);
          if (envName && strWidth(rowTxt + "  " + envName) > fitW) envLater.push(envName); // listed below instead of wrapping onto its own row
          text += "\n" + rowTxt + (envName && !envLater.includes(envName) ? gray("  " + envName) : "");
        }
        if (envLater.length) text += "\n" + ansiWrap("env vars: " + envLater.join(" · "), Math.max(20, fitW - 2)).map((l) => "  " + gray(l.trim())).join("\n");
        text += "\n  " + gray("colour: NO_COLOR=1 disables, FORCE_COLOR=1 forces (NO_COLOR wins).");
        transcript.push({ role: "system", text });
      }
      else if (cmd === "/jobs") { const js = bgJobs.list(); if (!js.length) transcript.push({ role: "system", text: "no background jobs — the local agent starts them with run_background{command}, polls with check_background{id}" }); else transcript.push({ role: "system", text: "background jobs:\n" + js.map((j) => "  " + (j.status === "running" ? yellow("● running") : j.status === "killed" ? red("● killed ") : green("● done" + (j.code ? " (" + j.code + ")" : ""))) + " " + gray(j.id) + "  " + oneline(j.command, 44) + gray("  " + j.bytes + "b")).join("\n") }); }
      else if (cmd === "/policy") { const lines = ["protected paths: " + (policy.protectedPaths || []).length + "  (never written/deleted)", "denied commands: " + (policy.deniedCommands || []).length, "max files/turn: " + (policy.maxFilesPerTurn || "unlimited"), "block secret writes: " + (policy.blockSecrets ? "on" : "off"), "network: " + (policy.allowNetwork ? "allowed" : "blocked"), "audit trail: " + (policy.audit ? ".nexus/audit.jsonl (hash-chained)" : "off")]; transcript.push({ role: "system", text: "active security policy" + (policy.org ? " " + yellow("[ORG-ENFORCED — local config can only add restrictions]") : " (edit .nexus/policy.json)") + ":\n  " + lines.join("\n  ") + (policyWarnings(cwd).length ? "\n  " + yellow("config warnings: " + policyWarnings(cwd).join("; ")) : "") + "\n  guard=" + guard + " · redact=" + (redact ? "on" : "off") + " · enforced on the local agent; injected into Claude's instructions" }); }
      else if (cmd === "/audit") {
        if (arg === "verify") { const v = auditVerify(cwd); transcript.push({ role: "system", text: v.empty ? "audit trail is empty — nothing to verify" : v.ok ? green("audit trail intact") + " — " + v.count + " record(s), hash chain verified" : red("audit trail TAMPERED") + " — " + v.reason + " at record #" + v.badLine + " of " + v.count }); }
        else { try { const raw = fs.readFileSync(path.join(cwd, ".nexus", "audit.jsonl"), "utf8").trim().split("\n").filter(Boolean); const last = raw.slice(-12).map((l) => { try { const e = JSON.parse(l); return "  " + gray(e.ts ? e.ts.slice(11, 19) : "") + " " + (e.status === "blocked" ? red("blocked") : e.status === "error" ? yellow("error  ") : green("ok     ")) + " " + e.tool + gray(" " + (e.path || e.cmd || "") + (e.reason ? " — " + e.reason : "")); } catch (_) { return ""; } }).filter(Boolean); const v = auditVerify(cwd); transcript.push({ role: "system", text: (last.length ? "audit trail (last " + last.length + " of " + raw.length + "):\n" + last.join("\n") : "audit trail is empty") + "\n  " + (v.ok ? green("chain verified") : red("CHAIN BROKEN — /audit verify")) + " · /audit verify for details" }); } catch (_) { transcript.push({ role: "system", text: "no audit trail yet (.nexus/audit.jsonl) — records enforced tool actions when policy.audit is on" }); } }
      }
      else if (cmd === "/cowork") { const pp = argstr.split(/\s+/).filter(Boolean);
        if (pp[0] === "off") { cowork = { on: false, strong: "", weak: "", weakKind: "claude" }; transcript.push({ role: "system", text: "cowork off — single-model mode" }); }
        else if (pp.length >= 2 && pp[0] !== pp[1]) { const wk = /^(ollama|local):/i.test(pp[1]) ? "ollama" : "claude"; const wn = pp[1].replace(/^(ollama|local):/i, ""); cowork = { on: true, strong: pp[0], weak: wn, weakKind: wk }; transcript.push({ role: "system", text: "cowork ON — " + pp[0] + " does the coding; " + (wk === "ollama" ? "the FREE local model " + wn : "the cheaper Claude model " + wn) + " handles mechanical work (tests, builds, commit messages, plan steps) when it saves more than the delegation overhead." + (wk === "claude" ? " Claude Code's background model is also pointed at " + wn + ", so " + pp[0] + " burns fewer tokens on summaries/classification." : " (a local weak model is free, so mechanical steps cost nothing — just slower.)") + (engine !== "claude" ? "\n(note: cowork applies to the claude engine — /engine claude)" : "") }); }
        else if (pp.length) transcript.push({ role: "system", text: "cowork needs two DIFFERENT models (same model = normal claude).\nusage: /cowork <strong> <weak>\n  weak can be any cheaper Claude model — haiku · sonnet · opus · a full id like claude-haiku-5-5\n  or a FREE local model — prefix with ollama: e.g.  /cowork opus ollama:qwen2.5-coder\nexamples:  /cowork opus haiku   ·   /cowork opus sonnet   ·   /cowork claude-opus-5-6 ollama:hermes3" });
        else transcript.push({ role: "system", text: cowork.on ? ("cowork: " + cowork.strong + " (code) + " + (cowork.weakKind === "ollama" ? "local:" : "") + cowork.weak + " (cheap work) — " + impact.delegated + " task(s) delegated so far") : "cowork off.\nusage: /cowork <strong> <weak>  —  weak = haiku|sonnet|opus|<full-id> or ollama:<local-model>\ne.g. /cowork opus haiku · /cowork opus sonnet · /cowork opus ollama:qwen2.5-coder · /cowork off" }); }
      else if (cmd === "/lean") { const a = (arg || "").trim().toLowerCase(); lean = a === "on" ? true : a === "off" ? false : !lean; saveSetting("lean", lean); transcript.push({ role: "system", text: "lean mode " + (lean ? "ON — saves tokens:\n  • minimal output (no preamble/recap), every engine\n  local and API models also get:\n  • agent steps capped at 12 per turn\n  • tool output truncated to 8K chars\n  • read_file capped at 8K chars\n  • @file inline capped at 3K chars\n  • per-turn output budget: 8K tokens\n  • history pruned to last 4 messages\n  toggle off with /lean" : "OFF — full power, no token limits") }); }
      else if (cmd === "/style") { if (arg && styleMap[arg] !== undefined) { style = arg; saveSetting("style", arg); transcript.push({ role: "system", text: "output style: " + bold(arg) + (arg === "default" ? "" : " — " + styleDir(arg)) + gray("  (applies to every engine)") }); } else transcript.push({ role: "system", text: "output styles (shape HOW the AI works — add your own as .nexus/styles/<name>.md):\n" + Object.keys(styleMap).map((n) => "  " + (n === style ? cyan("● " + n) : "  " + n) + gray(n === "default" ? "" : "  " + styleDir(n).slice(0, 60))).join("\n") + "\n  usage: /style <name>" }); }
      else if (cmd === "/btw") { askBtw(argstr); }
      else if (cmd === "/find") { // search the whole conversation, tool output included, in the pager — lands on the newest match
        const q = argstr.trim(), txt = conversationText(transcript.filter((b) => !(b && b.ephemeral)), asText);
        if (!txt.trim()) transcript.push({ role: "system", text: "nothing to search yet" });
        else pager = Pager.createPager(txt, q ? "find \"" + q + "\"" : "conversation", q ? { query: q, at: "last" } : { at: "last" });
      }
      else if (cmd === "/pager" || cmd === "/less") {
        // Bare /pager (and /pager answer) opens the last reply; /pager <n> the n-th newest tool result.
        const a = (argstr || "").trim().toLowerCase(), hasReply = transcript.some((b) => (b.items || []).some((it) => it.type === "text" && it.full)), want = a === "answer" || (!a && hasReply) ? "text" : "tool", n = want === "text" ? 1 : Math.max(1, parseInt(a, 10) || 1);
        const found = [];
        for (let bi = transcript.length - 1; bi >= 0 && found.length < n; bi--) { const its = transcript[bi].items || []; for (let ii = its.length - 1; ii >= 0 && found.length < n; ii--) { const it = its[ii]; if (want === "text" ? it.type === "text" && it.full : it.type === "tool" && (it.result !== undefined || it.live)) found.push(it); } }
        const it = found[n - 1];
        if (!it) transcript.push({ role: "system", text: want === "text" ? "no answer to page yet" : found.length ? "only " + found.length + " tool output" + (found.length > 1 ? "s" : "") + " so far — /pager 1 is the newest" : "no reply or tool output yet — /pager opens the last reply, /pager 1 the newest tool result (/pager 2 the one before)" });
        else { const live = want === "tool" && it.result === undefined && it.live; const txt = want === "text" ? it.full : live ? Tail.tailText(it.live) : asText(it.result); pager = Pager.createPager(txt || "(empty)", want === "text" ? "answer" : (it.label || it.name || "output") + (live ? " · running, snapshot" : "")); }
      }
      else if (cmd === "/compat") {
        const curM = modelLabel(shownModel()) || engine;
        const lines = ["feature compatibility — current model: " + bold(curM) + gray("  (engine: " + engine + ")"), ""];
        for (const [cap, label, feats] of CAP_DESC) {
          const ok = engineCap(engine, cap), engs = CAP_ENGINES(cap);
          lines.push("  " + (ok ? green("✓ ") : red("✗ ")) + (ok ? label : dim(label)) + gray("   " + feats));
          lines.push("      " + (ok ? green("compatible") : red("not compatible")) + gray(" · works on: " + (engs.length ? engs.join(", ") : "none")));
        }
        lines.push("");
        lines.push(gray("  Everything else — file tools, bash, MCP, sub-agents, plan/accept/bypass modes, /btw, /mode, /god-prompt, cost tracking — works on every engine."));
        lines.push(gray("  Incompatible commands still appear in the / menu (marked red): they degrade safely on this model rather than break it."));
        transcript.push({ role: "system", lines, dismissable: true });
      }
      else if (cmd === "/god-prompt" || cmd === "/god") {
        if (godArmed) { godArmed = false; transcript.push({ role: "system", text: "god-prompt disarmed — your next message runs with the current settings." }); }
        else { godArmed = true; transcript.push({ role: "system", text: _goldTxt("● GOD-PROMPT ARMED") + " — your " + bold("next message only") + " runs at maximum quality: " + (engineCap(engine, "effort") ? "effort " + bold("max") + ", " : "") + "every cost/speed limiter off, repo map on. The input border is gold until you send; everything reverts automatically once that one turn finishes. " + gray("Send /god-prompt again to disarm.") }); }
        render(); return;
      }
      else if (cmd === "/autocompact") {
        // Three modes: auto (Nexus picks the point), off (overflow-safety only), or a
        // manual token amount (e.g. /autocompact 40k). "on" is kept as an alias for auto.
        const a2 = (arg || "").trim().toLowerCase();
        const parseAmt = (s) => { const m = /^(\d+(?:\.\d+)?)\s*(k|m)?$/.exec(s.replace(/[_,]/g, "")); if (!m) return null; return Math.round(parseFloat(m[1]) * (m[2] === "m" ? 1000000 : m[2] === "k" ? 1000 : 1)); };
        if (a2 === "off") { autoCompact = false; autoCompactAt = 0; saveSetting("autoCompact", false); saveSetting("autoCompactAt", 0); }
        else if (a2 === "auto" || a2 === "on") { autoCompact = true; autoCompactAt = 0; saveSetting("autoCompact", true); saveSetting("autoCompactAt", 0); }
        else if (a2 && a2 !== "status") {
          const amt = parseAmt(a2);
          if (amt == null || amt < 1000) { transcript.push({ role: "system", text: "usage: /autocompact auto|off|<amount> — auto-shrink the context as it fills.\n  " + cyan("auto") + gray("  Nexus picks the point") + "\n  " + cyan("off") + gray("   compact only to avoid a hard overflow") + "\n  " + cyan("<amount>") + gray("  compact at that many tokens, e.g. /autocompact 40k (min 1k)") }); return; }
          autoCompact = true; autoCompactAt = amt; saveSetting("autoCompact", true); saveSetting("autoCompactAt", amt);
        }
        const _ca = compactAt(); const pct = (_ca > 0 && sess.ctxUsed != null) ? Math.max(0, Math.min(100, Math.round((1 - sess.ctxUsed / _ca) * 100))) : null;
        const mode = !autoCompact ? "off" : (autoCompactAt > 0 ? "manual" : "auto");
        const head = mode === "off" ? red("OFF") : (mode === "manual" ? green("ON") + gray(" · manual " + fmtK(_ca) + " tokens") : green("ON") + gray(" · auto"));
        const why = mode === "off"
          ? " — the context is only compacted to avoid a hard overflow; use /compact to shrink it yourself."
          : (mode === "manual"
            ? " — the context is summarized once it reaches about " + fmtK(_ca) + " tokens (it drops older detail; /compact does it on demand)."
            : " — the context is summarized automatically as it fills, to keep spend down (it drops older detail; /compact does it on demand).");
        transcript.push({ role: "system", text: "auto-compact " + head + why + (pct != null ? "\n  " + pct + "% of headroom until the next auto-compact." : "") + gray("\n  saved · /autocompact auto|off|<amount>") });
        return;
      }
      else if (cmd === "/recap") {
        const a2 = (argstr || "").trim().toLowerCase();
        if (a2 === "off" || a2 === "on") { autoRecap = a2 === "on"; recapChosen = true; saveSetting("recap", autoRecap); transcript.push({ role: "system", text: "task recaps " + (autoRecap ? green("ON") + " — a short ※ recap appears after each finished task (small off-ledger model call)" : red("OFF")) + gray("  ·  saved") }); }
        else {
          const users = transcript.filter((m) => m.role === "user" && m.text && m.text.trim());
          if (!users.length) transcript.push({ role: "system", text: "nothing to recap yet" });
          else {
            const blk = { role: "system", text: "※ writing a recap of this session…" }; transcript.push(blk);
            const steps = transcript.filter((m) => m.role === "user" || m.role === "nexus").slice(-12).map((m) => m.role === "user" ? "User: " + String(m.text).replace(/\s+/g, " ").slice(0, 300) : "Nexus: " + (m.items || []).filter((i) => i.type === "text").map((i) => i.full).join(" ").replace(/\s+/g, " ").slice(-400)).join("\n");
            genRecap("Whole session so far (recap the overall progress, not just the last step):\n" + steps).then((r) => { const last = [...transcript].reverse().find((m) => m.role === "nexus"); r = r || (last ? extractRecap((last.items || []).filter((i) => i.type === "text").map((i) => i.full).join("\n")) : ""); blk.text = r ? cyan("※") + " recap: " + r : "couldn't write a recap with this engine"; render(); }).catch(() => {});
          }
        }
      }
      else if (cmd === "/title") {
        const a2 = (argstr || "").trim();
        if (a2.toLowerCase() === "off") { autoTitle = false; titleManual = false; saveSetting("autoTitle", false); sessionTitle = ""; idleTitle(); transcript.push({ role: "system", text: "auto tab-naming " + red("OFF") + " — the tab stays \"Nexus\"" + gray("  ·  saved") }); }
        else if (a2.toLowerCase() === "on") { autoTitle = true; titleManual = false; titleAt = 0; saveSetting("autoTitle", true); maybeAutoTitle(true); transcript.push({ role: "system", text: "auto tab-naming " + green("ON") + (cheapSide && engine === "claude" ? " — with /cheap on, the tab is named after the project folder" : " — the tab is named for this session's topic and refreshes as it evolves (small off-ledger model calls)") + gray("  ·  saved") }); }
        else if (a2) { sessionTitle = titleClean(a2).slice(0, 60); autoTitle = true; titleManual = true; idleTitle(); transcript.push({ role: "system", text: "tab pinned to: " + bold(sessionTitle) + gray("  ·  auto-refresh paused (/title on to resume)") }); }
        else { if (!transcript.some((m) => m.role === "user" && m.text && m.text.trim())) transcript.push({ role: "system", text: "nothing to name yet — send a message first, or use /title <name>" }); else { titleManual = false; transcript.push({ role: "system", text: gray("naming the tab…") }); genAiTitle(sessionDigest()).then((t) => { if (t) { sessionTitle = t; titleAt = transcript.filter((m) => m.role === "user" && m.text && m.text.trim()).length; if (!busy) idleTitle(); transcript.push({ role: "system", text: "tab named: " + bold(t) }); } else transcript.push({ role: "system", text: "couldn't generate a name — try /title <name>" }); render(); }).catch(() => {}); } }
        return;
      }
      else if (cmd === "/mode") {
        const a2 = (arg || "").trim().toLowerCase();
        const effOk = engineCap(engine, "effort");
        const PRESETS = { __proto__: null,
          power: { desc: "maximum capability — most powerful settings this model supports", eff: effOk ? "max" : null, lean: false, minimizeCalls: false, stepCap: false, trimOutput: false, map: true, autoCompact: false },
          cost:  { desc: "lowest spend — trims tokens hard", eff: effOk ? "low" : null, lean: true, minimizeCalls: true, stepCap: true, trimOutput: true, map: false, autoCompact: true },
          speed: { desc: "fastest turns — less thinking, fewer tool round-trips", eff: effOk ? "low" : null, lean: true, minimizeCalls: true, stepCap: true, trimOutput: false, map: true, autoCompact: false },
          reset: { desc: "back to defaults — no limiters, model-default effort", eff: "", lean: false, minimizeCalls: false, stepCap: false, trimOutput: false, map: false, autoCompact: false },
        };
        if (!PRESETS[a2]) {
          const lines = ["capability modes — flip several settings at once (only levers this model supports):", ""];
          for (const k of ["power", "cost", "speed", "reset"]) lines.push("  " + bold("/mode " + k) + gray("   " + PRESETS[k].desc));
          lines.push("");
          lines.push(gray("  effort changes apply to the claude engine only" + (effOk ? "" : " — this model ignores effort, so those presets skip it")));
          transcript.push({ role: "system", lines, dismissable: true }); return;
        }
        const p = PRESETS[a2];
        if (p.eff !== null) { effort = p.eff; saveSetting("effort", p.eff); }
        lean = p.lean; saveSetting("lean", p.lean);
        minimizeCalls = p.minimizeCalls; saveSetting("minimizeCalls", p.minimizeCalls);
        stepCap = p.stepCap; saveSetting("stepCap", p.stepCap);
        trimOutput = p.trimOutput; saveSetting("trimOutput", p.trimOutput);
        repoMapOn = p.map; saveSetting("map", p.map); if (p.map) repoMapSent = false;
        autoCompact = p.autoCompact; autoCompactAt = 0; saveSetting("autoCompact", p.autoCompact); saveSetting("autoCompactAt", 0);
        const bits = [];
        if (p.eff !== null) bits.push("effort " + (p.eff || "default"));
        bits.push("lean " + (p.lean ? "on" : "off"), "minimize-calls " + (p.minimizeCalls ? "on" : "off"), "step-cap " + (p.stepCap ? "on" : "off"), "trim-output " + (p.trimOutput ? "on" : "off"), "repo-map " + (p.map ? "on" : "off"), "auto-compact " + (p.autoCompact ? "on" : "off"));
        transcript.push({ role: "system", text: bold("/mode " + a2) + " — " + p.desc + " (saved)\n  " + gray(bits.join(" · ")) });
        return;
      }
      else if (cmd === "/effort") { const _ml = modelLabel(shownModel() || engine); if (["low", "medium", "high", "xhigh", "max", "ultracode"].includes(arg)) { effort = arg; saveSetting("effort", arg); transcript.push({ role: "system", text: "model " + bold(_ml) + " · effort " + bold(arg) + " — the claude engine uses " + (arg === "low" ? "less thinking (fewer tokens, cheaper; good for mechanical work)" : arg === "ultracode" ? "max thinking and orchestrates multi-agent workflows on every substantive task (fans out, adversarially verifies; by far the most tokens — /budget still caps it)" : arg === "high" || arg === "xhigh" || arg === "max" ? "more thinking (better on hard problems, more tokens)" : "the default thinking budget") + (engineCap(engine, "effort") ? "" : " · note: only claude uses effort; " + engine + " ignores it") }); } else if (arg === "off" || arg === "default") { effort = ""; saveSetting("effort", ""); transcript.push({ role: "system", text: "model " + bold(_ml) + " · effort reset to the model default" }); } else { const _i = EFFORT_LEVELS.findIndex((l) => l[0] === (effort || "high")); pendingEffort = { sel: _i < 0 ? 2 : _i }; render(); } }
      else if (cmd === "/ai-prompt" || cmd === "/aiprompt") {
        const raw = argstr.trim();
        if (!raw) transcript.push({ role: "system", text: "usage: /ai-prompt <rough prompt> — the AI rewrites & sharpens it, then drops the result in your input box to edit or send" });
        else {
          const meta = "You are an expert prompt engineer for AI coding agents. Rewrite and strengthen the user's prompt below: make the intent explicit, add the constraints and acceptance criteria a strong engineer would assume, emphasize what matters most, and stay faithful and concise. Output ONLY the improved prompt — no preamble, no surrounding quotes, no explanation.\n\nUSER PROMPT:\n" + raw;
          const blk = { role: "system", text: "sharpening your prompt…" }; transcript.push(blk);
          busy = true; ctl = makeCtl(); scroll = 0; render();
          engineAnswer(offline ? "ollama" : engine, meta).then((out) => {
            busy = false; ctl = null;
            const improved = (out || "").trim().replace(/^["'`]+|["'`]+$/g, "").trim();
            if (!improved || /^error:/i.test(improved)) { blk.text = "couldn't improve the prompt (" + (improved || "no response") + ")"; render(); return; }
            blk.text = "sharpened prompt " + gray("(loaded into your input — edit, or press ↵ to run it)") + ":\n" + improved;
            input = improved; curPos = input.length; render();
          }).catch((e) => { busy = false; ctl = null; blk.text = "prompt sharpening failed: " + (e && e.message || e); render(); });
        }
      }
      else if (cmd === "/fallback") { if (arg === "off" || arg === "none") { fallback = ""; transcript.push({ role: "system", text: "fallback model cleared" }); } else if (arg) { fallback = arg; transcript.push({ role: "system", text: "fallback model set to " + arg + " — if the main model is rate-limited or unavailable, the claude engine automatically retries on it" + (engineCap(engine, "fallbackModel") ? "" : " · note: fallback applies to the claude engine") }); } else transcript.push({ role: "system", text: fallback ? ("fallback: " + fallback) : "no fallback set.  usage: /fallback <model>  (e.g. /fallback sonnet) — auto-switches when the main model is rate-limited" }); }
      else if (cmd === "/tight") {
        const a2 = arg.toLowerCase();
        tightEdits = a2 === "on" ? true : a2 === "off" ? false : !tightEdits;
        saveSetting("tightEdits", tightEdits);
        transcript.push({ role: "system", text: "surgical edits " + (tightEdits ? green("ON") : red("OFF")) + gray(" · saved") + "\n  " + (tightEdits ? "the model changes only what differs instead of rewriting whole lines — fewer tokens, byte-identical result, cleaner diffs (lossless)" : "edits may rewrite whole lines; /tight on to save tokens with no quality cost") });
      }
      else if (cmd === "/cheap") {
        // Max LOSSLESS savings: turn on every quality-safe saver and turn OFF the
        // lossy knobs, so /cheap can never degrade output. /cheap status reports
        // what each saver did this session; /cheap off undoes the preset.
        const sub = (arg || "").trim().toLowerCase();
        if (sub === "off") {
          const was = cheapPrev || { cache: false, tightEdits, cheapSide: false, lean, minimizeCalls, stepCap, trimOutput, autoCompact, autoCompactAt };
          cacheOn = !!was.cache; tightEdits = !!was.tightEdits; cheapSide = !!was.cheapSide; lean = !!was.lean; minimizeCalls = !!was.minimizeCalls; stepCap = was.stepCap; trimOutput = was.trimOutput; autoCompact = !!was.autoCompact; autoCompactAt = was.autoCompactAt || 0;
          for (const k of Cheap.PRESET_KEYS) saveSetting(k, was[k]);
          cheapPrev = null; saveSetting("cheapPrev", null);
        }
        else if (sub !== "status") {
          if (!cheapPrev && !(cacheOn && tightEdits && cheapSide)) { cheapPrev = { cache: cacheOn, tightEdits, cheapSide, lean, minimizeCalls, stepCap, trimOutput, autoCompact, autoCompactAt }; saveSetting("cheapPrev", cheapPrev); }
          cacheOn = true; tightEdits = true; cheapSide = true;
          lean = false; minimizeCalls = false; stepCap = false; trimOutput = false; autoCompact = false; autoCompactAt = 0;
          saveSetting("cache", true); saveSetting("tightEdits", true); saveSetting("cheapSide", true);
          saveSetting("lean", false); saveSetting("minimizeCalls", false); saveSetting("stepCap", false); saveSetting("trimOutput", false); saveSetting("autoCompact", false); saveSetting("autoCompactAt", 0);
        }
        const on = cacheOn && tightEdits && cheapSide, tk = (n) => n ? gray("  ~" + fmtK(n) + " tok saved") : "";
        const row = (st, label, extra) => "  " + (st === true ? green("●") : st === false ? gray("○") : cyan("◆")) + " " + label + (extra || "");
        if (cacheOn && tightEdits && cheapSide && engine === "claude") Cheap.refreshUse(NHOME).catch(() => {});
        const trimmed = Object.keys(Cheap.overridesFor(NHOME, cwd) || {}).length;
        const isClaude = engine === "claude", localOnly = isClaude ? gray("  (local engines only)") : "", spend = isClaude ? Cheap.spendReport(sess.byModel) : null, usd = (n) => "$" + n.toFixed(n < 1 ? 4 : 2);
        const measured = !isClaude ? "" : !spend ? "\n  " + gray("no claude usage measured yet this session — send a message, then /cheap status") : "\n  measured on " + cyan(spend.model) + ": " + fmtK(spend.read) + " read from cache (" + Math.round(spend.hitRate * 100) + "%), " + fmtK(spend.written) + " written, " + fmtK(spend.output) + " output = " + bold(usd(spend.cost)) + gray(" at list price") + "\n  " + gray("same tokens on other models: " + spend.others.map((o) => o.label + " " + usd(o.cost)).join(" · ") + (onPlan(engine) ? " · on a subscription these are list-price equivalents" : ""));
        const lossy = [["lean", lean], ["minimizeCalls", minimizeCalls], ["stepCap", stepCap], ["trimOutput", trimOutput], ["autoCompact", autoCompact]].filter((x) => x[1]).map((x) => x[0]);
        transcript.push({ role: "system", text: "cheap mode " + (on ? green("ON") : sub === "off" ? red("OFF") : yellow("PARTIAL")) + " — token savers that keep full quality (" + green("●") + " on  " + gray("○") + " off  " + cyan("◆") + " always on):\n" + [
          row(tightEdits, "surgical edits — change only what differs, never rewrite whole lines"),
          row(cacheOn, "exact-repeat cache — free re-answers for unchanged read-only turns", impact.cachedHits ? gray("  " + impact.cachedHits + " hit" + (impact.cachedHits === 1 ? "" : "s") + " · $" + impact.cachedSaved.toFixed(4) + " saved") : isClaude ? gray("  (first message of a session only)") : ""),
          row(cheapSide, "local tab titles + recaps — no extra Claude Code session per title/recap", impact.sideSkipped ? gray("  " + impact.sideSkipped + " call" + (impact.sideSkipped === 1 ? "" : "s") + " skipped") : ""),
          ...(isClaude ? [row(on, "unused skills listed by name only — still available, long descriptions not resent", trimmed ? gray("  " + trimmed + " skills") : on ? gray("  (starts after your next message)") : ""), row(on, "shared cache prefix — per-machine context kept out of the system prompt"), row(on, "model-switch hold — /model waits for a repeat while it would discard a warm cache"), row(on, "keep-warm — refreshes a 1-hour cache before it expires while you are away (up to 6h)", impact.keepWarm ? gray("  " + impact.keepWarm + " refresh" + (impact.keepWarm === 1 ? "" : "es") + " · " + money(impact.keepWarmCost)) : "")] : []),
          row(null, "context de-dup, re-read supersession, unchanged-file skip", tk(impact.squeezeTok)),
          row(null, "repeated / counting output lines + node-internal frames → exact summaries", tk(impact.repeatTok) || localOnly),
          row(null, "repeated read-only tool calls → pointer to the identical earlier result", tk(impact.memoTok) || localOnly),
          row(null, "failed edits → only the wrong part is sent again, Nexus keeps the rest", tk(impact.retryTok) || localOnly),
          row(null, "terminal-noise strip — colour codes + progress-bar redraws dropped from logs"),
          row(null, "prompt caching (automatic on the claude engine) — /warm shows the countdown"),
        ].join("\n") + "\n  " + (lossy.length ? yellow("quality-reducing knobs still ON: " + lossy.join(", ") + " — /cheap turns them off") : gray("quality-reducing knobs (lean, minimizeCalls, stepCap, trimOutput, autoCompact) are OFF.")) + "\n  " + gray("effort stays as you set it: " + (effort || "default")) + measured + "\n  " + gray("/cheap status · /cheap off · deeper cuts with a small quality trade-off: /cowork " + (cowork.on ? cowork.strong : "opus") + " ollama:<local-model>, or /lean.") }); }
      else if (cmd === "/estimate") { if (!argstr) transcript.push({ role: "system", text: "usage: /estimate <prompt> — rough token/cost estimate before you send it" }); else if (!PAID[engine]) transcript.push({ role: "system", text: "local engine — free (no token charges)" }); else { const inTok = Math.ceil(argstr.length / 4) + sess.ctxUsed; const outEst = lean ? 400 : 900; const mdl = cowork.on ? cowork.strong : sess.model; const pr = priceOf(mdl); const cost = (inTok / 1e6) * pr.in + (outEst / 1e6) * pr.out; transcript.push({ role: "system", text: "estimate on " + mdl + ": ~" + fmtK(inTok) + " input (your prompt + ~" + fmtK(sess.ctxUsed) + " current context) + ~" + outEst + " output  →  ~$" + cost.toFixed(4) + " (rough; " + (lean ? "lean on" : "add /lean to cut output") + ")" }); } }
      else if (cmd === "/models") {
        transcript.push({ role: "system", text: "checking local models…" }); render();
        ollamaTags().then((ms) => {
          const lines = ENGINE_ORDER.map((e) => {
            const m = ENGINES[e], on = engineAvail(e), cur = e === engine ? "  " + cyan("(current)") : "";
            const cat = e === "ollama" ? (ms.length ? ms.join(", ") : gray("none — `ollama pull qwen2.5-coder`"))
              : (m.models && m.models.length) ? m.models.join(" · ") : gray("configured inside the tool itself");
            return "  " + (on ? green("●") : gray("○")) + " " + e + gray(" · " + m.label) + cur + "\n      " + cat;
          }).join("\n");
          transcript.push({ role: "system", text: "models by engine (● installed) — /model <name> to set · /engine <name> to switch:\n" + lines + "\n  free cowork worker: /cowork opus ollama:<name>" });
          render();
        }).catch(() => { transcript.push({ role: "system", text: "could not reach Ollama for the local model list" }); render(); });
      }
      else if (cmd === "/recent") { try { let files = ""; try { files = Git.exec(["log", "-12", "--name-only", "--pretty=format:"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }); } catch (_) {} /* no commits yet: fall back to changed files */ let list = [...new Set(files.split("\n").filter(Boolean))]; const fromLog = list.length > 0; if (!list.length) { try { list = [...new Set(Git.exec(["ls-files", "-m", "-o", "--exclude-standard"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).split("\n").filter(Boolean))]; } catch (_) {} } transcript.push({ role: "system", text: list.length ? ("recently changed files (" + (fromLog ? "last commits" : "uncommitted") + "):\n" + list.slice(0, 30).map((f) => "  " + f).join("\n") + (list.length > 30 ? "\n  … +" + (list.length - 30) + " more" : "") + "\n(tip: /pin one to keep it in context)") : "no changes found" }); } catch (_) { transcript.push({ role: "system", text: "/recent needs a git repo" }); } }
      else if (cmd === "/keys") {
        const KS = KEY_SECTIONS;
        transcript.push({ role: "system", dismissable: true, lines: helpLines(KS, cols() - 4, { heading: (t) => bold(cyan(t)), name: (t) => cyan(t), desc: gray }).concat(["", gray("  (Esc closes this)")]) });
      }

      else if (cmd === "/cache") { const a2 = (arg || "").toLowerCase(); if (a2 === "off") { cacheOn = false; saveSetting("cache", false); transcript.push({ role: "system", text: "response cache OFF — every turn runs fresh. (saved)" }); } else if (a2 === "on") { cacheOn = true; saveSetting("cache", true); transcript.push({ role: "system", text: "response cache ON — an exact repeat of a read-only answer is served free. (saved)" }); } else if (a2 === "clear") { cacheClear(cwd); transcript.push({ role: "system", text: "response cache cleared (.nexus/cache)." }); } else { const s = cacheStats(cwd); transcript.push({ role: "system", text: "response cache " + (cacheOn ? green("ON") : red("OFF")) + "  ·  " + s.entries + " entr" + (s.entries === 1 ? "y" : "ies") + " · " + s.hits + " hit(s) · saved ~" + fmtK(s.savedTok) + " tokens" + (s.savedCost ? " ($" + s.savedCost.toFixed(4) + ")" : "") + "\n  serves an EXACT repeat of a read-only answer for free; changed context re-runs automatically.\n  /cache on · /cache off · /cache clear" }); } render(); }
      else if (cmd === "/gaps") { try { const files = Git.exec(["ls-files", "-z"], { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] }).split("\0").filter(Boolean); const found = []; for (const f of files) { try { if (fs.statSync(path.join(cwd, f)).size > 400000) continue; const lines = fs.readFileSync(path.join(cwd, f), "utf8").split("\n"); for (let i = 0; i < lines.length; i++) { const m = lines[i].match(/\b(TODO|FIXME|HACK|XXX|BUG)\b[:\s-]*(.*)/); if (m) found.push({ file: f, line: i + 1, kind: m[1], text: (m[2] || "").trim().slice(0, 80) }); } } catch (_) {} } if (arg === "plan") { if (!found.length) transcript.push({ role: "system", text: "no gaps to turn into a plan" }); else { plan = found.slice(0, 30).map((g) => ({ text: "resolve " + g.kind + " in " + g.file + ":" + g.line + (g.text ? " — " + g.text : ""), done: false })); savePlan(); transcript.push({ role: "system", text: "turned " + plan.length + " gap(s) into a plan — /plan run to work through them" }); transcript.push({ role: "plan" }); } } else transcript.push({ role: "system", text: found.length ? ("gaps (" + found.length + " TODO/FIXME/HACK/XXX/BUG):\n" + found.slice(0, 40).map((g) => "  " + g.file + ":" + g.line + "  " + g.kind + (g.text ? " " + g.text : "")).join("\n") + (found.length > 40 ? "\n  … and " + (found.length - 40) + " more" : "") + "\n/gaps plan turns these into a checklist") : "no TODO/FIXME/HACK/XXX/BUG markers in tracked files" }); } catch (_) { transcript.push({ role: "system", text: "/gaps needs a git repo (uses git ls-files)" }); } }
      else if (cmd === "/dream") { const conv = transcript.filter((m) => m.role === "user" || m.role === "nexus").slice(-16); if (!conv.length) { transcript.push({ role: "system", text: "nothing to consolidate yet — have a conversation first" }); render(); return; } transcript.push({ role: "user", text: "/dream" }); const block = { role: "nexus", items: [] }; transcript.push(block); scroll = 0; busy = true; busyStart = Date.now(); busyWord = "Dreaming"; ctl = makeCtl(); const card = { type: "tool", id: "dr", name: "Task", label: "Task(consolidate memory)", status: "run", start: Date.now() }; block.items.push(card); startTick(); render(); (async () => {
        const digest = conv.map((m) => m.role === "user" ? "USER: " + m.text : "NEXUS: " + (m.items || []).filter((it) => it.type === "text").map((it) => it.full).join(" ")).join("\n").slice(0, 4000);
        const dreamPrompt = "From this coding session, extract 3-8 durable, reusable facts about THIS project (conventions, gotchas, key files, decisions). Output ONLY bullet points, one per line starting with '- '. No preamble.\n\n" + digest;
        let out = ""; try { out = cowork.on ? await weakChat(dreamPrompt) : await engineAnswer(offline ? "ollama" : engine, dreamPrompt); } catch (_) {}
        const bullets = (out || "").split("\n").map((l) => l.trim()).filter((l) => /^[-*]\s/.test(l)).map((l) => l.replace(/^[*]\s/, "- "));
        card.status = "ok"; card.end = Date.now();
        if (bullets.length) { try { const md = path.join(cwd, ".nexus", "NEXUS.md"); ensureNexusDir(cwd); let c = ""; try { c = fs.readFileSync(md, "utf8"); } catch (_) {} if (!/\n##\s*Notes/.test(c)) c += (c && !c.endsWith("\n") ? "\n" : "") + "\n## Notes\n"; const lc = c.toLowerCase(); const added = []; for (const b of bullets) { const key = b.toLowerCase().replace(/[^a-z0-9 ]/g, "").slice(0, 28); if (key.length > 8 && !lc.includes(key)) { c += b + "\n"; added.push(b); } } fs.writeFileSync(md, c); ensureText(block).full = added.length ? ("consolidated " + added.length + " new fact(s) into .nexus/NEXUS.md:\n\n" + added.join("\n")) : "reviewed the session — everything's already in NEXUS.md"; } catch (e) { ensureText(block).full = "could not write memory: " + e.message; } } else ensureText(block).full = "no durable facts found to consolidate.";
        busy = false; ctl = null; try { saveSession(); } catch (_) {} render();
      })(); }
      else if (cmd === "/plan") { const s = arg;
        if (!s) { if (plan.length) transcript.push({ role: "plan" }); else transcript.push({ role: "system", text: "no plan yet — /plan <goal> to create an executable checklist" }); }
        else if (s === "run") runPlan();
        else if (s === "clear") { plan = []; savePlan(); transcript.push({ role: "system", text: "plan cleared" }); }
        else if (s === "add") { const txt = argstr.split(/\s+/).slice(1).join(" "); if (txt) { plan.push({ text: txt, done: false }); savePlan(); transcript.push({ role: "plan" }); } else transcript.push({ role: "system", text: "usage: /plan add <task text>" }); }
        else if (s === "done") { const n = parseInt(argstr.split(/\s+/)[1], 10); if (plan[n - 1]) { plan[n - 1].done = !plan[n - 1].done; savePlan(); transcript.push({ role: "plan" }); } else transcript.push({ role: "system", text: "no task #" + argstr.split(/\s+/)[1] }); }
        else planGen(argstr); }
      else if (cmd === "/git") { try { const br = Git.exec(["branch", "--show-current"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim(); const st = Git.exec(["-c", "color.ui=never", "status", "--porcelain"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim(); let log = ""; try { log = Git.exec(["-c", "color.ui=never", "log", "--oneline", "-8"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim(); } catch (_) { log = "(no commits yet)"; } transcript.push({ role: "system", text: "branch: " + (br || "(detached)") + "\n\nstatus:\n" + (st ? st.split("\n").map((l) => "  " + l).join("\n") : "  working tree clean") + "\n\nrecent commits:\n" + log.split("\n").map((l) => "  " + l).join("\n") }); } catch (_) { transcript.push({ role: "system", text: "not a git repo (or git not installed)" }); } }
      else if (cmd === "/blame") { if (!arg) transcript.push({ role: "system", text: "usage: /blame <file>  — shows who last changed each of the first lines" }); else { try { const b = Git.exec(["blame", "-L", "1,40", "--date=short", "--", arg], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }); transcript.push({ role: "system", text: "blame " + arg + " (first 40 lines):\n" + b.replace(/\n+$/, "") }); } catch (e) { transcript.push({ role: "system", text: "blame failed: " + (String(e.stderr || "").trim().split("\n")[0] || String(e.message).split("\n")[0]) }); } } }
      else if (cmd === "/index" && argstr) {
        if (!index) { transcript.push({ role: "system", text: "no index yet — run /index first (an index from an older Nexus needs rebuilding too)" }); return; }
        const hits = bm25.search(index, argstr, { k: 8 });
        transcript.push({ role: "system", text: hits.length ? "best matches for \"" + argstr + "\" (BM25 over the index; /index to refresh):\n" + hits.map((h) => "  " + cyan(h.path + ":" + h.start + "-" + h.end) + gray("  " + h.score.toFixed(1))).join("\n") : "nothing in the index matches \"" + argstr + "\"" });
      }
      else if (cmd === "/index") { const n = buildIndex(); transcript.push({ role: "system", text: "indexed " + n + " file(s) in " + index.N + " chunks → .nexus/index.json. /index <question> finds the code a question is about; the local engine also pulls the best chunks into each prompt." }); }
      else if (cmd === "/radar") { try { transcript.push({ role: "system", text: radarScan(path.resolve(cwd, arg || ".")) }); } catch (e) { transcript.push({ role: "system", text: "radar failed: " + e.message }); } }
      else if (cmd === "/review-fast" || cmd === "/reviewfast") { try { transcript.push({ role: "system", text: autoReview(arg || "", cwd) }); } catch (e) { transcript.push({ role: "system", text: "review-fast failed: " + e.message }); } }
      else if (cmd === "/diffexplain" || cmd === "/diff-explain") { try { transcript.push({ role: "system", text: explainDiff(arg || "", cwd) }); } catch (e) { transcript.push({ role: "system", text: "diff-explain failed: " + e.message }); } }
      else if (cmd === "/testgen" || cmd === "/test-gen") { try { transcript.push({ role: "system", text: generateTests(arg || "", cwd) }); } catch (e) { transcript.push({ role: "system", text: "testgen failed: " + e.message }); } }
      else if (cmd === "/verify") { const cmds = detectVerify(); const kind = (arg || "").trim().toLowerCase(); const chosen = (kind && cmds[kind]) ? { kind, cmd: cmds[kind] } : pickVerify(cmds); if (!chosen) { transcript.push({ role: "system", text: "no test/build command detected here. Detected: " + (Object.keys(cmds).filter((k) => k !== "source" && k !== "pm").join(", ") || "none") }); } else { transcript.push({ role: "system", text: "verifying: " + chosen.cmd + "  (" + chosen.kind + ")…" }); render(); coderShell(chosen.cmd, cwd, { user: true }).then((r) => { transcript.push({ role: "system", text: (r.code === 0 ? green("✓ verify passed") : red("✗ verify failed (exit " + r.code + ")")) + "  " + chosen.cmd + "\n" + compactOutput(r.output, 4000) }); render(); }); } }
      else if (cmd === "/map") { const a2 = (arg || "").trim().toLowerCase(); if (a2 === "off") { repoMapOn = false; saveSetting("map", false); transcript.push({ role: "system", text: "repo map off — new sessions/turns won't be auto-oriented (turn back on with /map on). (saved)" }); } else if (a2 === "on") { repoMapOn = true; repoMapSent = false; saveSetting("map", true); transcript.push({ role: "system", text: "repo map on — the next turn will orient the agent with a ranked file+symbol map. (saved)" }); } else if (argstr) { const rm = rankedRepoMap(argstr, { fresh: true }); transcript.push({ role: "system", text: rm ? rm.text : "no source files found to map here." }); } else { const rm = getRepoMap({ fresh: true }); transcript.push({ role: "system", text: rm && rm.map && rm.map.fileCount ? rm.text : "no source files found to map here." }); } }
      else if (cmd === "/snippet" || cmd === "/snip") {
        const sub = arg, name = argstr.split(/\s+/)[1], body = saveBody(argstr);
        if (sub === "save" && /^(save|del|rm|__proto__)$/.test(name || "")) transcript.push({ role: "system", text: "'" + name + "' is reserved — pick another snippet name" });
        else if (sub === "save" && name && body) { snippets[name] = body; saveSnippets(); transcript.push({ role: "system", text: "saved snippet '" + name + "' — use it with /snippet " + name + " (or /snip)" }); }
        else if ((sub === "del" || sub === "rm") && name) { if (getSnippet(snippets, name) !== null) { delete snippets[name]; saveSnippets(); transcript.push({ role: "system", text: "deleted snippet '" + name + "'" }); } else transcript.push({ role: "system", text: "no snippet '" + name + "'" }); }
        else if (getSnippet(snippets, sub) !== null) { submit(expandSnippet(getSnippet(snippets, sub), argstr.replace(/^\s*\S+/, ""))); }
        else transcript.push({ role: "system", text: "usage:  /snippet save <name> <text…>   ·   /snippet <name> [args]   ·   /snippet del <name>   ·   /snippets to list" }); }
      else if (cmd === "/snippets") { const ks = Object.keys(snippets); transcript.push({ role: "system", text: ks.length ? ("saved snippets:\n" + ks.map((k) => "  " + k + "  " + gray(oneline(snippets[k], 50))).join("\n")) : "no snippets yet — /snippet save <name> <text>" }); }
      else if (cmd === "/codereview" || cmd === "/code-review") codeReview(argstr);
      else if (cmd === "/explain") { if (arg) submit("Explain, in plain English, what @" + arg + " does and how it works. Do not modify anything."); else { let d = ""; try { d = Git.exec(["-c", "color.ui=never", "diff", "HEAD"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }); } catch (_) {} if (!d.trim()) transcript.push({ role: "system", text: "no uncommitted changes to explain — try /explain <file>" }); else submit("Explain, in plain English, what these uncommitted changes do (do not modify anything):\n\n" + d.slice(0, 4000)); } }
      else if (cmd === "/test") { if (!arg) transcript.push({ role: "system", text: "usage: /test <file> — generate thorough unit tests for it and run them" }); else submit("Write thorough unit tests for @" + arg + ", save them in this project's conventional test location/framework, then run the tests."); }
      else if (cmd === "/refactor") { if (!argstr) transcript.push({ role: "system", text: "usage: /refactor <file or area> — restructure it for clarity WITHOUT changing behavior (runs the tests after to prove it)" }); else submit("Refactor " + argstr + " for clarity, structure, and maintainability WITHOUT changing its observable behavior or public API. If tests exist, run them afterward and make sure they still pass; otherwise verify by exercising the code. Then summarize what you changed and why."); }
      else if (cmd === "/migrate") { if (!argstr) transcript.push({ role: "system", text: "usage: /migrate <from> to <to> — e.g. /migrate CommonJS to ESM · /migrate express 4 to 5 · /migrate callbacks to async/await" }); else submit("Migrate this project: " + argstr + ". Do it incrementally and safely — update the code plus any config/build, fix every import/usage across the project, and keep it building with tests passing. Then summarize the migration and flag anything needing manual follow-up."); }
      else if (cmd === "/pr") openPr();
      else if (cmd === "/tree") { const root = path.resolve(cwd, arg || "."); const out = { lines: [], count: 0 }; const walk = (dir, prefix, depth) => { if (depth > 4 || out.count > 250) return; let ents; try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return; } ents = ents.filter((e) => !/^(\.git|node_modules|\.nexus|dist|build|\.cache|\.next|target|__pycache__)$/.test(e.name)).sort((a, b) => (b.isDirectory() - a.isDirectory()) || a.name.localeCompare(b.name)); ents.forEach((e, i) => { if (out.count > 250) return; const last = i === ents.length - 1; out.lines.push(prefix + (last ? "└─ " : "├─ ") + e.name + (e.isDirectory() ? "/" : "")); out.count++; if (e.isDirectory()) walk(path.join(dir, e.name), prefix + (last ? "   " : "│  "), depth + 1); }); }; walk(root, "", 0); transcript.push({ role: "system", text: (arg || ".") + "/\n" + (out.lines.join("\n") || "(empty)") + (out.count > 250 ? "\n… (truncated at 250 entries)" : "") }); }
      else if (cmd === "/stats") { const s = summarizeStats(scanStats(cwd)); if (!s.totalFiles) { transcript.push({ role: "system", text: "no recognized source files found here" }); } else { const kb = (n) => n >= 1e6 ? (n / 1e6).toFixed(1) + " MB" : (n / 1e3).toFixed(0) + " KB"; const langs = rankedLangs(s); const w = Math.max.apply(null, langs.map((l) => l[0].length)); const rows = langs.slice(0, 12).map(([k, v]) => "  " + cyan(k.padEnd(w)) + "  " + String(v.files).padStart(4) + gray(" files ") + String(v.lines).padStart(7) + gray(" lines")); const big = s.largest.slice(0, 6).map((f) => "  " + gray(String(f.lines).padStart(6) + "  ") + f.file); transcript.push({ role: "system", text: bold("codebase") + gray("  " + s.totalFiles + " files · " + s.totalLines.toLocaleString() + " lines · " + kb(s.totalBytes) + " · " + langs.length + " languages") + "\n" + rows.join("\n") + "\n\n" + bold("largest files") + "\n" + big.join("\n") }); } }
      else if (cmd === "/env") { const { used, files: sf } = scanEnvTree(cwd); const { declared, files: ef } = readEnvFiles(cwd); const a = auditEnv({ used, declared }); const lines = [bold("env vars") + gray("  " + used.length + " referenced in code · " + declared.length + " documented" + (ef.length ? " (" + ef.join(", ") + ")" : " (no .env.example)"))]; if (a.undocumented.length) lines.push(red("  undocumented (" + a.undocumented.length + ")") + gray(" — used in code, missing from .env.example:") + "\n    " + a.undocumented.join(", ")); if (a.unused.length) lines.push(yellow("  unused (" + a.unused.length + ")") + gray(" — in a .env template but never read:") + "\n    " + a.unused.join(", ")); if (!a.undocumented.length && !a.unused.length) lines.push(green("  clean") + gray(" — code and .env templates agree (common runtime vars ignored)")); transcript.push({ role: "system", text: lines.join("\n") }); }
      else if (cmd === "/deps") { let pkg = null; try { pkg = JSON.parse(stripBom(fs.readFileSync(path.join(cwd, "package.json"), "utf8"))); } catch (_) {} if (!pkg) { transcript.push({ role: "system", text: "no package.json here — /deps audits Node/JS dependency hygiene" }); } else { const a = auditDeps({ pkg, specifiers: scanImports(cwd) }); const lines = [bold("dependencies") + gray("  " + a.declared.length + " declared · " + a.used.length + " imported")]; if (a.missing.length) lines.push(red("  missing (" + a.missing.length + ")") + gray(" — imported but NOT in package.json:") + "\n    " + a.missing.join(", ")); if (a.unused.length) lines.push(yellow("  unused (" + a.unused.length + ")") + gray(" — declared but never imported (may be CLI/config-only):") + "\n    " + a.unused.join(", ")); if (!a.missing.length && !a.unused.length) lines.push(green("  clean") + gray(" — declared and imported sets match")); transcript.push({ role: "system", text: lines.join("\n") }); } }
      else if (cmd === "/todo") { const filter = (arg || "").trim().toUpperCase(); const { items, files } = scanTodos(cwd); const list = filter ? items.filter((it) => it.tag === filter) : items; if (!list.length) { transcript.push({ role: "system", text: filter ? ("no " + filter + " markers found in " + files + " file(s)") : ("no TODO/FIXME/HACK markers in " + files + " scanned file(s) — clean.") }); } else { const s = summarizeTodos(list); const shown = rankTodos(list).slice(0, 60); const head = bold("tech debt") + gray("  " + s.total + " marker" + (s.total === 1 ? "" : "s") + " · " + s.files + " file" + (s.files === 1 ? "" : "s") + "   ") + TODO_TAGS.filter((t) => s.byTag[t]).map((t) => yellow(t) + " " + s.byTag[t]).join(gray(" · ")); const body = shown.map((it) => "  " + cyan(it.file + ":" + it.line) + "  " + yellow(it.tag) + (it.text ? "  " + it.text : "")).join("\n"); transcript.push({ role: "system", text: head + "\n" + body + (s.total > shown.length ? gray("\n  … +" + (s.total - shown.length) + " more") : "") + gray("\n  /todo <TAG> to filter · ask me to fix them") }); } }
      else if (cmd === "/theme") {
        if (arg && THEMES[arg]) { applyTheme(arg); saveSetting("theme", arg); const st = readGlobal("state.json", {}) || {}; st.theme = arg; writeGlobal("state.json", st); transcript.push({ role: "system", text: "theme set to " + arg + " — recolored the accent, logo & boot gradient (saved)" }); }
        else { const sw = (t) => THEMES[t].grad.map((g) => "\x1b[" + g + "m█\x1b[0m").join(""); const list = Object.keys(THEMES).map((t) => "  " + (useColor ? sw(t) + "  " : "") + t).join("\n"); transcript.push({ role: "system", text: "themes (use /theme <name>):\n" + list }); }
      }
      else if (cmd === "/color") {
        const a = (arg || "").trim().toLowerCase();
        if (a === "reset") { const st = readGlobal("state.json", {}) || {}; delete st.accent; writeGlobal("state.json", st); setAccent((st.theme && THEMES[st.theme]) ? THEMES[st.theme].accent : THEMES.aurora.accent); transcript.push({ role: "system", text: "accent reset to the theme color (saved)" }); }
        else if (a) { const code = colorCode(a); if (!code) transcript.push({ role: "system", text: "unknown color '" + a + "' — try a name (/colors), a 0-255 code, or #rrggbb" }); else { setAccent(code); const st = readGlobal("state.json", {}) || {}; st.accent = code; writeGlobal("state.json", st); transcript.push({ role: "system", text: "accent set to " + a + " " + cyan("●") + " — recolored highlights (saved)" }); } }
        else { const sw = (c) => "\x1b[" + c + "m█████\x1b[0m"; transcript.push({ role: "system", text: "accent colors (use /color <name|0-255|#hex>, or /color reset):\n" + Object.entries(COLORS).map(([n, c]) => "  " + (useColor ? sw(c) + "  " : "") + n).join("\n") }); }
      }
      else if (cmd === "/colors") { const sw = (c) => "\x1b[" + c + "m█████\x1b[0m"; transcript.push({ role: "system", text: "accent colors (use /color <name>):\n" + Object.entries(COLORS).map(([n, c]) => "  " + (useColor ? sw(c) + "  " : "") + n).join("\n") }); }
      else if (cmd === "/gradient") {
        const a = (arg || "").trim().toLowerCase(); const st = readGlobal("state.json", {}) || {};
        if (a === "reset") { delete st.gradient; writeGlobal("state.json", st); GRAD = (st.theme && THEMES[st.theme]) ? THEMES[st.theme].grad : THEMES.aurora.grad; transcript.push({ role: "system", text: "logo gradient reset to the theme (saved)" }); }
        else if (a && THEMES[a]) { GRAD = THEMES[a].grad.slice(); st.gradient = GRAD; writeGlobal("state.json", st); transcript.push({ role: "system", text: "logo gradient set to " + a + " — " + GRAD.map((g) => "\x1b[" + g + "m█\x1b[0m").join("") + " (saved)" }); }
        else { const sw = (t) => THEMES[t].grad.map((g) => "\x1b[" + g + "m█\x1b[0m").join(""); transcript.push({ role: "system", text: "logo gradients (use /gradient <name>, or /gradient reset):\n" + Object.keys(THEMES).map((t) => "  " + (useColor ? sw(t) + "  " : "") + t).join("\n") }); }
      }
      else if (cmd === "/mouse") {
        const a = (arg || "").trim().toLowerCase();
        const on = a === "on" ? true : a === "off" ? false : !mouseOn;
        setMouse(on); const st = readGlobal("state.json", {}) || {}; st.mouse = on; writeGlobal("state.json", st);
        transcript.push({ role: "system", text: on ? "mouse capture ON — wheel scrolls the transcript & slash menu, click a link, CVE, GHSA or CWE id to open it. To select/copy text: /mouse off (or hold Shift while dragging)." : "mouse capture OFF — select & copy text natively now. Scroll with PgUp/PgDn · Home/End · ↑/↓ in the menu. /mouse on to re-enable wheel." });
      }
      else if (cmd === "/offline") { const a = (arg || "").trim().toLowerCase(); offline = a === "on" ? true : a === "off" ? false : !offline; if (offline && (PAID[engine] || apiConfigured())) { if (apiConfigured()) delete process.env.DARKNODE_API_BASE; engine = "ollama"; sess.model = "ollama"; sess.ctxWindow = CTXW.ollama || 8192; sess.inTok = 0; sess.outTok = 0; sess.cost = 0; sess.ctxUsed = 0; cont = false; oMsgs.length = 1; sess.readCache = {}; sess.fileSnap = new Map(); transcript.push({ role: "system", text: "offline lock ON — switched to the local engine; cloud engines and remote APIs are blocked, nothing leaves this machine" }); } else transcript.push({ role: "system", text: offline ? "offline lock ON — cloud engines & remote APIs blocked; nothing leaves this machine" : "offline lock off — cloud engines allowed again" }); }
      else if (cmd === "/checkpoints") { transcript.push({ role: "system", text: checkpoints.length ? ("checkpoints (newest last):\n" + checkpoints.map((c, i) => "  #" + (i + 1) + "  " + c.label).join("\n") + "\n/undo restores the most recent") : "no checkpoints yet" }); }
      // ---- operator entry points for the agentic self-check tools (same engines the agent calls) ----
      // invariants: diff-lint the pending diff against .nexus/invariants.json (stray debug lines,
      // new TODOs/deps, forbidden-path edits, test ratchet). Instant & deterministic.
      else if (cmd === "/invariants") { deviceTool("invariants", {}, cwd).then((r) => { transcript.push({ role: "system", text: formatToolLines("invariants", r).join("\n") }); render(); }).catch((e) => { transcript.push({ role: "system", text: "invariants failed: " + (e && e.message || e) }); render(); }); }
      // attest: capability manifest from the hash-chained audit log (what this run touched + chain verdict).
      else if (cmd === "/attest") { deviceTool("attest", {}, cwd).then((r) => { transcript.push({ role: "system", text: formatToolLines("attest", r).join("\n") }); render(); }).catch((e) => { transcript.push({ role: "system", text: "attest failed: " + (e && e.message || e) }); render(); }); }
      // bisect: binary-search the per-turn checkpoint timeline to the exact turn that broke the test.
      else if (cmd === "/bisect") { transcript.push({ role: "system", text: "bisecting the checkpoint timeline" + (argstr ? " with '" + argstr + "'" : " (auto-detecting the test command)") + "... (this re-runs the test at each probe; usage: /bisect [test command])" }); render(); deviceTool("bisect", { test: argstr || undefined }, cwd, { sandbox: null }).then((r) => { if (r && typeof r.error === "string" && /^no test command/.test(r.error)) r = Object.assign({}, r, { error: "no test command to bisect with — run /bisect <test command> (e.g. /bisect npm test), or add a test script the project can detect" }); /* the tool's own message names the agent-tool syntax */ transcript.push({ role: "system", text: formatToolLines("bisect", r).join("\n") }); render(); }).catch((e) => { transcript.push({ role: "system", text: "bisect failed: " + (e && e.message || e) }); render(); }); }
      // whatbroke: instant static "git blame for the agent's turns" (no re-run); explain-break tool.
      else if (cmd === "/whatbroke") { transcript.push({ role: "system", text: "correlating the failing test to the turns that changed the implicated files" + (argstr ? " (running '" + argstr + "' to capture the failure)" : "") + "... (usage: /whatbroke [test command])" }); render(); deviceTool("explain_break", { test: argstr || undefined }, cwd, { sandbox: null }).then((r) => { transcript.push({ role: "system", text: formatToolLines("whatbroke", r).join("\n") }); render(); }).catch((e) => { transcript.push({ role: "system", text: "whatbroke failed: " + (e && e.message || e) }); render(); }); }
      // shrink: delta-debug (ddmin) the agent's edits to the minimal subset of files that still breaks it.
      else if (cmd === "/shrink") { transcript.push({ role: "system", text: "delta-debugging the changed files to the minimal breaking set" + (argstr ? " with '" + argstr + "'" : " (auto-detecting the test command)") + "... (usage: /shrink [test command])" }); render(); deviceTool("shrink", { test: argstr || undefined }, cwd, { sandbox: null }).then((r) => { transcript.push({ role: "system", text: formatToolLines("shrink", r).join("\n") }); render(); }).catch((e) => { transcript.push({ role: "system", text: "shrink failed: " + (e && e.message || e) }); render(); }); }
      else if (cmd === "/init") { try { const dir = ensureNexusDir(cwd); const md = path.join(dir, "NEXUS.md"), cfg = path.join(dir, "config.json"); const made = []; if (!fs.existsSync(md)) { fs.writeFileSync(md, "# Nexus project instructions\n\nNexus loads this file every session.\n\n## Project\n- (describe your project)\n\n## Conventions\n- (style, patterns to follow)\n\n## Build / run / test\n- (commands)\n"); made.push("NEXUS.md"); } if (!fs.existsSync(cfg)) { fs.writeFileSync(cfg, JSON.stringify({ engine, model: "" }, null, 2) + "\n"); made.push("config.json"); } secureNexus(cwd); if (gitignoreNexus(cwd)) made.push(".gitignore"); transcript.push({ role: "system", text: made.length ? "initialized .nexus/ (" + made.join(", ") + ") — edit NEXUS.md to give Nexus project context" : ".nexus/ already exists" }); } catch (e) { transcript.push({ role: "system", text: "init failed: " + e.message }); } }
      else if (cmd === "/login") {
        const a0 = (arg || "").trim();
        if (!a0) { const a = nexusAuth(); transcript.push({ role: "system", text: (a ? "signed in as " + (a.name || a.email || "your account") + "\n" : "") + "to sign in, create a code in the Deck (darknode.ai): Settings, Nexus CLI. Then type  /login <code>" }); }
        else {
          const blk = { role: "system", text: "signing in to Darknode…" }; transcript.push(blk); busy = true; ctl = makeCtl(); scroll = 0; render();
          const log = (s) => { blk.text += "\n" + s; render(); };
          const askName = (suggested) => askUser(require("./lib/nexus/login-code").NAME_QUESTION + " Esc cancels the sign-in.", [], { input: true, text: suggested, placeholder: "no name" }).then((r) => (r.cancelled ? null : String(r.value || ""))); // never put in the transcript
          nexusLoginCode(a0, log, askName).then(() => { busy = false; ctl = null; render(); }).catch((e) => { blk.text += "\n" + red(e.message); busy = false; ctl = null; render(); });
        }
      }
      else if (cmd === "/logout") transcript.push({ role: "system", text: nexusLogout() ? SIGNED_OUT_HERE : "was not signed in." });
      else if (cmd === "/whoami") { const a = nexusAuth(); transcript.push({ role: "system", text: a ? (a.name || a.email || "signed in") + (a.name && a.email ? "  (" + a.email + ")" : "") : notSignedIn() || "not signed in. Create a code in the Deck (Settings, Nexus CLI), then type /login <code>" }); }
      else if (cmd === "/setup") { const blk = { role: "system", text: "checking setup…" }; transcript.push(blk); busy = true; ctl = makeCtl(); scroll = 0; render(); const log = (s) => { blk.text += "\n" + s; render(); }; nexusSetup({ log, auto: true }).then(() => { busy = false; ctl = null; render(); }).catch((e) => { blk.text += "\n" + red(e.message); busy = false; ctl = null; render(); }); }
      else if (cmd === "/model") {
        const eng = ENGINES[engine] || {};
        const holdSwitch = (name) => {
          const now = Date.now(), st = CacheWarm.cacheState({ lastAt: cacheWarm.lastAt, ttl: cacheWarm.ttl, now }).state;
          const c = Cheap.switchHold({ cheap: cacheOn && tightEdits && cheapSide, engine, sid: claudeSid, from: sess.resolvedModel || shownModel(), to: name, warm: st === "warm" || st === "cooling", ctxTok: sess.ctxUsed || 0, ttl: cacheWarm.ttl, pending: modelHold, now });
          modelHold = c.pending;
          if (c.hold) { transcript.push({ role: "system", text: yellow("not switched yet") + " — each model has its own cache, so moving to " + cyan(name) + " now re-writes ~" + fmtK(sess.ctxUsed) + " tokens of context, about $" + c.cost.toFixed(2) + " at list price.\n  " + gray("run the same /model again within a minute to switch anyway") }); render(); }
          return c.hold;
        };
        const setModel = (name) => { if (holdSwitch(name)) return; sess.model = name; sess.userModel = true; if (engine === "claude") saveSetting("model", name); /* only claude restores a saved model at startup; persisting it for other engines poisons claude's choice */ const known = engine === "ollama" || (eng.models || []).includes(name); const note = known ? "" : ((eng.models && eng.models.length) ? gray("  (not in " + engine + "'s known list — using it anyway)") : ""); const lbl = modelLabel(name); const effBit = effort ? gray(" · effort " + effort) : gray(" · effort default"); transcript.push({ role: "system", text: "model → " + bold(lbl) + (lbl.toLowerCase() !== name.toLowerCase() ? gray(" (" + name + ")") : "") + effBit + note }); };
        const show = (names, tag) => {
          modelPick = names.slice();
          const cur = sess.model && sess.model !== engine ? sess.model : (eng.model || "engine default");
          const list = names.length ? names.map((n, i) => "  " + gray((i + 1) + ".") + " " + (n === sess.model ? bold(cyan(n)) + cyan("  ← current") : n)).join("\n") : "  " + gray("(no preset list — /model <name> to set one)");
          transcript.push({ role: "system", text: engine + " models" + (tag ? " " + gray(tag) : "") + "  ·  current: " + cyan(cur) + "\n" + list + "\n  " + gray("set with /model <name>  or  /model <number>") }); render();
        };
        const a = (arg || "").trim();
        // a number picks from the list /model shows; with no list yet, build the same one first
        const pickNth = (names) => { modelPick = names.slice(); if (names[+a - 1]) setModel(names[+a - 1]); else transcript.push({ role: "system", text: names.length ? "no model #" + a + " — /model lists " + names.length : "no numbered list for " + engine + " — use /model <name>" }); render(); };
        if (/^\d+$/.test(a)) { if (modelPick[+a - 1]) setModel(modelPick[+a - 1]); else if (engine === "ollama") ollamaTags().then((ms) => pickNth(ms || [])).catch(() => pickNth([])); else pickNth(eng.models || []); }
        else if (a && engine === "ollama" && !apiConfigured()) ollamaTags().then((ms) => { ms = ms || []; if (!ms.length || ms.includes(a) || ms.includes(a + ":latest")) { setModel(a); render(); } else { transcript.push({ role: "system", text: "no local model '" + a + "' — nothing changed. Installed: " + ms.slice(0, 8).join(", ") + (ms.length > 8 ? " +" + (ms.length - 8) + " more" : "") + gray("  ·  get it with: ollama pull " + a) }); render(); } }).catch(() => { setModel(a); render(); }); // checked now, not on the next prompt; Ollama unreachable keeps the old behaviour
        else if (a) setModel(a);
        else if (engine === "ollama") { transcript.push({ role: "system", text: "listing local models…" }); render(); ollamaTags().then((ms) => show(ms, "(installed)")).catch(() => show([], "(Ollama unreachable)")); }
        else show(eng.models || [], (eng.models && eng.models.length) ? "" : "(configured inside the tool)");
      }
      else if (cmd === "/marketplace" || cmd === "/market") {
        const sub = (arg || "").toLowerCase();
        const mpDir = path.join(cwd, ".nexus", "marketplace");
        const globalMp = path.join(os.homedir(), ".darknode", "marketplace");
        if (sub === "init" || sub === "publish") {
          const pkgPath = path.join(mpDir, "package.json");
          if (fs.existsSync(pkgPath)) transcript.push({ role: "system", text: "marketplace package already exists at .nexus/marketplace/package.json" });
          else {
            try {
              fs.mkdirSync(mpDir, { recursive: true });
              const pkg = { name: path.basename(cwd), version: "0.1.0", type: "agent", description: "", author: "", engine: engine, entrypoint: "main.md", tags: [] };
              fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));
              fs.writeFileSync(path.join(mpDir, "main.md"), "# " + path.basename(cwd) + "\n\nDescribe what this agent/skill does.\n\n## Prompt\n\n$ARGUMENTS\n");
              transcript.push({ role: "system", text: "marketplace package scaffolded:\n  " + green(".nexus/marketplace/package.json") + "  — edit name, description, tags\n  " + green(".nexus/marketplace/main.md") + "  — the prompt template\n  types: agent · skill · hook · pipeline\n  publish: share the .nexus/marketplace/ folder (npm, git, or copy)" });
            } catch (e) { transcript.push({ role: "system", text: "could not scaffold: " + e.message }); }
          }
        }
        else if (sub === "install" || sub === "add") {
          const name = argstr.split(/\s+/)[1];
          if (!name) transcript.push({ role: "system", text: "usage: /marketplace install <path>" });
          else {
            const src = path.resolve(cwd, name);
            if (fs.existsSync(path.join(src, "package.json"))) {
              try {
                const pkg = JSON.parse(stripBom(fs.readFileSync(path.join(src, "package.json"), "utf8")));
                const id = pkg.name || path.basename(src);
                if (!safeName(id)) throw new Error("the package name can only use letters, digits, dot, dash and underscore");
                const dest = path.join(globalMp, id);
                fs.mkdirSync(dest, { recursive: true });
                fs.cpSync(src, dest, { recursive: true });
                const cmdDir = path.join(cwd, ".nexus", "commands");
                fs.mkdirSync(cmdDir, { recursive: true });
                const ep = path.join(dest, pkg.entrypoint || "main.md");
                if (fs.existsSync(ep)) { fs.copyFileSync(ep, path.join(cmdDir, id + ".md")); }
                transcript.push({ role: "system", text: green("installed ") + bold(pkg.name || name) + gray("  " + (pkg.type || "agent") + " · v" + (pkg.version || "?")) + "\n  → ~/.darknode/marketplace/" + (pkg.name || path.basename(src)) + "\n  → .nexus/commands/" + (pkg.name || path.basename(src)) + ".md" + gray(" (use as /" + (pkg.name || path.basename(src)) + ")") });
              } catch (e) { transcript.push({ role: "system", text: "install failed: " + e.message }); }
            } else transcript.push({ role: "system", text: "not found: " + src + "\n  point to a local directory with a package.json" });
          }
        }
        else if (sub === "list" || sub === "ls" || sub === "installed") {
          const pkgs = listPackages(globalMp);
          if (!pkgs.length) transcript.push({ role: "system", text: "no marketplace packages installed yet\n  /marketplace init  — create a publishable package from this project\n  /marketplace install <path>  — install from a local directory" });
          else transcript.push({ role: "system", text: bold("installed packages") + gray("  (" + pkgs.length + ")") + "\n" + pkgs.map((p) => "  " + cyan((p.name || "?").padEnd(20)) + gray((p.type || "agent").padEnd(10)) + gray("v" + (p.version || "?")) + (p.description ? gray("  " + p.description.slice(0, 40)) : "")).join("\n") });
        }
        else if (sub === "remove" || sub === "rm" || sub === "uninstall") {
          const name = argstr.split(/\s+/)[1];
          if (!name) transcript.push({ role: "system", text: "usage: /marketplace remove <name>" });
          else if (!safeName(name)) transcript.push({ role: "system", text: "no package '" + name + "' installed" });
          else {
            const dest = path.join(globalMp, name);
            const cmdFile = path.join(cwd, ".nexus", "commands", name + ".md");
            let removed = false;
            try { if (fs.existsSync(dest)) { fs.rmSync(dest, { recursive: true }); removed = true; } } catch (_) {}
            try { if (fs.existsSync(cmdFile)) fs.unlinkSync(cmdFile); } catch (_) {}
            transcript.push({ role: "system", text: removed ? "removed " + name : "no package '" + name + "' installed" });
          }
        }
        else {
          transcript.push({ role: "system", text: bold("Nexus Marketplace") + gray("  — agents, skills, hooks & pipelines") + "\n\n  " + cyan("/marketplace list") + gray("          installed packages") + "\n  " + cyan("/marketplace install <path>") + gray("  install from a local directory") + "\n  " + cyan("/marketplace remove <name>") + gray("   uninstall a package") + "\n  " + cyan("/marketplace init") + gray("          scaffold a publishable package from this project") + "\n\n  " + gray("packages live in ~/.darknode/marketplace/ and register as /commands") });
        }
      }
      else if (cmd === "/cron") {
        const cronFile = path.join(cwd, ".nexus", "cron.json");
        const loadCron = () => { try { return JSON.parse(stripBom(fs.readFileSync(cronFile, "utf8"))); } catch (_) { return []; } };
        const saveCron = (jobs) => { try { ensureNexusDir(cwd); fs.writeFileSync(cronFile, JSON.stringify(jobs, null, 2)); } catch (_) {} };
        const sub = (arg || "").toLowerCase();
        const cronMatch = (expr) => { try { const parts = expr.split(/\s+/); if (parts.length !== 5) return false; return parts.every((p) => /^[\d*,\/-]+$/.test(p)); } catch (_) { return false; } };
        if (sub === "add" || sub === "new") {
          const parts = argstr.split(/\s+/).slice(1);
          const quoted = argstr.match(/["']([^"']+)["']/);
          let cronExpr = "", goal = "";
          if (quoted) { cronExpr = quoted[1]; goal = argstr.slice(argstr.indexOf(quoted[0]) + quoted[0].length).trim(); }
          else if (parts.length >= 6) { cronExpr = parts.slice(0, 5).join(" "); goal = parts.slice(5).join(" "); }
          if (!cronExpr || !goal) transcript.push({ role: "system", text: "usage: /cron add \"<cron-expr>\" <goal>\n  e.g. /cron add \"0 9 * * *\" run the test suite and fix any failures\n  e.g. /cron add \"*/30 * * * *\" check git status and summarize changes" });
          else if (!cronMatch(cronExpr)) transcript.push({ role: "system", text: red("invalid cron expression: ") + cronExpr + gray("\n  format: min hour day month weekday (e.g. 0 9 * * * = daily at 9am)") });
          else {
            const jobs = loadCron();
            let id = "cron-" + Date.now().toString(36), _n = 1;
            while (jobs.some((j) => j.id === id)) id = "cron-" + Date.now().toString(36) + "-" + (++_n); // two /cron add in the same ms must not share an id (remove deletes by id)
            jobs.push({ id, schedule: cronExpr, goal, engine, enabled: true, created: new Date().toISOString(), lastRun: null, runs: 0 });
            saveCron(jobs);
            transcript.push({ role: "system", text: green("scheduled ") + bold(id) + "\n  schedule  " + cyan(cronExpr) + "\n  goal      " + goal + "\n  engine    " + engine + gray("\n  saved to .nexus/cron.json — runs when Nexus is active") });
          }
        }
        else if (sub === "list" || sub === "ls" || !sub) {
          const jobs = loadCron();
          if (!jobs.length) transcript.push({ role: "system", text: "no scheduled jobs\n  /cron add \"<cron>\" <goal>  — schedule a recurring task\n  e.g. /cron add \"0 9 * * *\" run tests and report" });
          else transcript.push({ role: "system", text: bold("scheduled jobs") + gray("  (.nexus/cron.json)") + "\n" + jobs.map((j) => "  " + (j.enabled ? green("●") : gray("○")) + " " + cyan((j.id || "?").padEnd(16)) + gray(j.schedule.padEnd(16)) + (j.goal || "").slice(0, 40) + (j.lastRun ? gray("  last: " + new Date(j.lastRun).toLocaleString()) : gray("  never run")) + gray("  (" + (j.runs || 0) + " runs)")).join("\n") + "\n  " + gray("/cron add · /cron remove <id> · /cron enable/disable <id> · /cron run <id>") });
        }
        else if (sub === "remove" || sub === "rm" || sub === "delete") {
          const id = argstr.split(/\s+/)[1];
          if (!id) transcript.push({ role: "system", text: "usage: /cron remove <id>" });
          else { const all = loadCron(); const jobs = all.filter((j) => j.id !== id); saveCron(jobs); transcript.push({ role: "system", text: jobs.length === all.length ? "no job '" + id + "'" : "removed " + id }); }
        }
        else if (sub === "enable" || sub === "disable") {
          const id = argstr.split(/\s+/)[1]; const en = sub === "enable";
          const jobs = loadCron(); const j = jobs.find((x) => x.id === id);
          if (!j) transcript.push({ role: "system", text: "no job '" + id + "'" });
          else { j.enabled = en; saveCron(jobs); transcript.push({ role: "system", text: (en ? green("enabled") : yellow("disabled")) + " " + id }); }
        }
        else if (sub === "run") {
          const id = argstr.split(/\s+/)[1]; const jobs = loadCron(); const j = jobs.find((x) => x.id === id);
          if (!j) transcript.push({ role: "system", text: id ? "no job '" + id + "'" : "usage: /cron run <id>" });
          else { j.lastRun = new Date().toISOString(); j.runs = (j.runs || 0) + 1; saveCron(jobs); transcript.push({ role: "system", text: "running " + bold(j.id) + ": " + j.goal }); submit(j.goal); return; }
        }
        else transcript.push({ role: "system", text: "usage: /cron add|list|remove|enable|disable|run" });
      }
      else if (cmd === "/restart") {
        try { saveSession(); } catch (_) {}
        transcript.push({ role: "system", text: "saving session and restarting…" }); render();
        setTimeout(() => {
          cleanup();
          // Already running under a restart supervisor? Just exit with the restart
          // code and let it re-spawn fresh code. This is what stops every /restart
          // from stacking another idle wrapper process on top of the last.
          if (NEXUS_SUPERVISED) { process.exit(75); return; }
          const cp = require("child_process");
          // Rebuild a minimal, launch-mode-agnostic command instead of replaying
          // process.argv: that replay differs across the `darknode`/`nexus` bins,
          // npm symlinks and the pkg binary (where argv[1] is a virtual /snapshot
          // path the child rejects as an unknown command), and any stray task text
          // in it would turn the restart into a one-shot run instead of the TUI.
          // Carry the CURRENT engine so a mid-session /engine switch survives (the
          // resumed session also restores it, so this is just a fallback default).
          const sub = ["nexus", "--resume", "-e", engine].concat(sess.model && sess.model !== engine ? ["-m", sess.model] : []); // the model too: an empty session is not saved, so --resume alone would drop it
          const args = process.pkg ? sub : [process.argv[1]].concat(sub); // pkg binary: the exe is already the entry
          // Become a thin supervisor: spawn the TUI (inheriting our stdio so it keeps
          // the terminal's foreground process group — spawning then exiting would
          // orphan it into the BACKGROUND group and its first read fails `read EIO`),
          // and re-spawn it whenever it exits with the restart code (75). One waiter,
          // one live TUI, no matter how many times the user hits /restart.
          const childEnv = Object.assign({}, process.env, { NEXUS_SUPERVISED: "1" });
          const spawnChild = () => {
            try {
              const child = cp.spawn(process.execPath, args, { stdio: "inherit", cwd, env: childEnv });
              child.on("exit", (code, sig) => { if (!sig && code === 75) spawnChild(); else process.exit(sig ? 1 : (code || 0)); });
              child.on("error", () => process.exit(1));
            } catch (_) { process.exit(1); }
          };
          spawnChild();
        }, 200);
      }
      else if (cmd === "/next") {
        const mrm = argstr.match(/^rm\s+(\d+)$/);
        if (!argstr) transcript.push({ role: "system", text: "usage: /next <prompt>  — queue a prompt to run after the current turn\n  /next clear    — drop all queued prompts\n  /next rm <n>   — drop queued prompt #n\n  queue: " + (nextQueue.length ? nextQueue.map((q, i) => (i + 1) + ". " + q.slice(0, 50)).join("\n  ") : "(empty)") });
        else if (argstr === "clear") { const n = nextQueue.length; nextQueue.length = 0; transcript.push({ role: "system", text: n ? ("cleared " + n + " queued prompt" + (n > 1 ? "s" : "")) : "queue is already empty" }); }
        else if (mrm) { const i = parseInt(mrm[1], 10) - 1; if (i >= 0 && i < nextQueue.length) { const [removed] = nextQueue.splice(i, 1); transcript.push({ role: "system", text: "removed #" + (i + 1) + ": " + removed.slice(0, 50) + (nextQueue.length ? "\n  queue: " + nextQueue.map((q, j) => (j + 1) + ". " + q.slice(0, 50)).join("\n  ") : "  (queue now empty)") }); } else transcript.push({ role: "system", text: "no queued prompt #" + mrm[1] + " — /next to list" }); }
        else { nextQueue.push(argstr); render(); }
      }
      else if (cmd === "/vim") {
        const a = (arg || "").trim().toLowerCase();
        const on = a === "on" ? true : a === "off" ? false : !composer.vim;
        composer.vim = on; composer.vimMode = "insert"; composer._vimOp = ""; composer._vimReplace = false; saveSetting("vim", on);
        transcript.push({ role: "system", text: on ? "vim mode ON — start typing (INSERT). Esc → NORMAL. Motions h l j k 0 $ w b e G · edit x D C s r<ch> p u · operators dw cw dd cc d$ · insert i a I A o O · Enter sends. /vim off to disable." : "vim mode OFF — back to standard emacs/readline editing." });
      }
      else if (cmd === "/terminal-setup" || cmd === "/terminal") {
        const a = (arg || "").trim().toLowerCase();
        if (a === "off") {
          saveSetting("modkeys", false);
          try { out.write(ESC + "[>4;0m"); } catch (_) {}
          transcript.push({ role: "system", text: "Shift+Enter detection OFF — reset modifyOtherKeys (saved). Alt+Enter, Ctrl+J and \\ then Enter still add a newline." });
        } else {
          // enable (idempotent) and re-emit so it takes effect this session
          saveSetting("modkeys", true);
          term.register("modify-keys", ESC + "[>4;1m", ESC + "[>4;0m");
          try { out.write(ESC + "[>4;1m"); } catch (_) {}
          // detect the terminal so the guidance is specific
          const env = process.env, tp = env.TERM_PROGRAM || "", t = (env.TERM || "").toLowerCase();
          let name = "your terminal", kind = "unknown";
          if (env.KITTY_WINDOW_ID) { name = "kitty"; kind = "native"; }
          else if (env.WEZTERM_PANE || tp === "WezTerm") { name = "WezTerm"; kind = "native"; }
          else if (env.ALACRITTY_SOCKET || env.ALACRITTY_WINDOW_ID || t === "alacritty") { name = "Alacritty"; kind = "native"; }
          else if (env.WT_SESSION) { name = "Windows Terminal"; kind = "native"; }
          else if (env.KONSOLE_VERSION) { name = "Konsole"; kind = "native"; }
          else if (tp === "ghostty" || t.includes("ghostty")) { name = "Ghostty"; kind = "native"; }
          else if (tp === "iTerm.app") { name = "iTerm2"; kind = "native"; }
          else if (tp === "WarpTerminal") { name = "Warp"; kind = "native"; }
          else if (tp === "vscode") { name = "the VS Code terminal"; kind = "config"; }
          else if (tp === "Apple_Terminal") { name = "Apple Terminal"; kind = "unsupported"; }
          else if (tp === "Hyper") { name = "Hyper"; kind = "maybe"; }
          else if (env.VTE_VERSION) { name = "GNOME Terminal"; kind = "native"; }
          let body;
          if (kind === "native") body = green("Shift+Enter") + " should insert a newline now in " + bold(name) + ". If not, update the terminal.";
          else if (kind === "config") body = bold(name) + " needs one keybinding. Add this to VS Code's " + cyan("keybindings.json") + " (⇧⌘P → “Open Keyboard Shortcuts (JSON)”):\n  " + gray('{ "key": "shift+enter", "command": "workbench.action.terminal.sendSequence",\n    "args": { "text": "\\u001b[27;2;13~" }, "when": "terminalFocus" }');
          else if (kind === "unsupported") body = bold(name) + " can't report Shift+Enter. Use " + green("Alt+Enter") + " (Esc then Enter), " + green("Ctrl+J") + ", or end a line with " + green("\\") + " then Enter.";
          else if (kind === "maybe") body = "Try " + green("Shift+Enter") + " in " + bold(name) + " — if it does nothing, use " + green("Alt+Enter") + " or " + green("Ctrl+J") + ".";
          else body = "Enabled modifyOtherKeys. Try " + green("Shift+Enter") + " — if it does nothing, use " + green("Alt+Enter") + ", " + green("Ctrl+J") + ", or end a line with " + green("\\") + ".";
          if (env.TMUX) body += "\n" + yellow("tmux detected") + ": add " + gray("set -s extended-keys on") + " to ~/.tmux.conf (tmux 3.2+) so Shift+Enter passes through.";
          body += gray("\n  Alt+Enter, Ctrl+J and \\ then Enter always add a newline in any terminal. /terminal-setup off to disable.");
          transcript.push({ role: "system", text: "terminal setup — " + body });
        }
        render();
      }
      else if (cmd === "/expand") { expanded = !expanded; transcript.push({ role: "system", text: "tool output " + (expanded ? "expanded — full results shown" : "collapsed — one-line summaries") + "  (ctrl+o toggles)" }); }
      else if (cmd === "/permissions" || cmd === "/perms") {
        if ((argstr || "").trim() === "clear") { perms = { allow: [], deny: [] }; heldAllow = []; savePerms(); transcript.push({ role: "system", text: "cleared all permission rules." }); }
        else transcript.push({ role: "system", text: "permission rules " + gray("(.nexus/permissions.json)") + "\n  " + green("allow") + gray(" (auto-run, bypass guard): ") + (perms.allow.length ? perms.allow.join(", ") : gray("none")) + (heldAllow.length ? "\n  " + yellow("held") + gray(" (from the repo file, not applied until /trust): ") + heldAllow.join(", ") : "") + "\n  " + red("deny") + gray(" (block): ") + (perms.deny.length ? perms.deny.join(", ") : gray("none")) + "\n  " + gray("/allow <rule> · /deny <rule> · /permissions clear") + "\n  " + gray("rule = tool | tool:glob | Bash(glob) | *   e.g. /allow run_command:npm* · /deny Bash(rm *) · /allow read_file") });
        render();
      }
      else if (cmd === "/allow" || cmd === "/deny") {
        const rule = (argstr || "").trim();
        if (!rule) transcript.push({ role: "system", text: "usage: " + cmd + " <rule>   e.g. " + cmd + " run_command:npm*   ·   " + cmd + " Bash(git *)   ·   " + cmd + " write_file" });
        else { const list = cmd === "/allow" ? "allow" : "deny", other = cmd === "/allow" ? "deny" : "allow"; perms[other] = perms[other].filter((r) => r !== rule); if (!perms[list].includes(rule)) perms[list].push(rule); savePerms(); transcript.push({ role: "system", text: (cmd === "/allow" ? green("allow") : red("deny")) + ": " + rule + gray("  → .nexus/permissions.json") }); }
        render();
      }
      else if (cmd === "/branch" || cmd === "/branches") {
        const ps = (argstr || "").trim().split(/\s+/).filter(Boolean);
        const bdir = path.join(cwd, ".nexus", "branches");
        const bfile = (n) => Branches.branchFile(bdir, n);
        const listB = () => { try { return fs.readdirSync(bdir).filter((f) => f.endsWith(".json")).map((f) => f.replace(/\.json$/, "")); } catch (_) { return []; } };
        const saveB = (n) => { try { fs.mkdirSync(bdir, { recursive: true }); fs.writeFileSync(bfile(n), JSON.stringify(Branches.branchRecord({ engine, transcript, sess, oMsgs }, redactBlock)), { mode: 0o600 }); try { fs.chmodSync(bfile(n), 0o600); } catch (_) {} return true; } catch (_) { return false; } };
        const loadB = (n) => { try { const s = JSON.parse(stripBom(fs.readFileSync(bfile(n), "utf8"))); transcript.length = 0; for (const b of s.transcript) transcript.push(b); Branches.applyBranchSess(sess, s); if (Array.isArray(s.oMsgs)) { oMsgs.length = 0; for (const m of s.oMsgs) oMsgs.push(m); } return true; } catch (_) { return false; } };
        if (!ps.length) { const bs = listB(); if (!bs.includes(curBranch)) bs.unshift(curBranch); transcript.push({ role: "system", text: "conversation branches:\n" + bs.map((b) => "  " + (b === curBranch ? cyan("● " + b) + gray("  (current)") : "  " + b)).join("\n") + "\n  " + gray("/branch new <name>   fork this conversation here") + "\n  " + gray("/branch <name>        switch (auto-saves the current branch first)") + "\n  " + gray("/branch delete <name>") }); }
        else if (ps[0] === "new" && ps[1] && ps[1] !== curBranch && fs.existsSync(bfile(ps[1]))) transcript.push({ role: "system", text: "branch '" + ps[1] + "' already exists — /branch " + ps[1] + " switches to it, /branch delete " + ps[1] + " removes it" });
        else if (ps[0] === "new" && ps[1]) { saveB(curBranch); curBranch = ps[1]; saveB(curBranch); transcript.push({ role: "system", text: "forked → branch " + cyan(curBranch) + gray(" (a copy from here — explore freely; /branch <other> to switch back)") }); }
        else if (ps[0] === "delete" && ps[1]) { if (ps[1] === curBranch) transcript.push({ role: "system", text: "can't delete the current branch — switch away first." }); else { try { fs.unlinkSync(bfile(ps[1])); transcript.push({ role: "system", text: "deleted branch " + ps[1] }); } catch (_) { transcript.push({ role: "system", text: "no branch '" + ps[1] + "'" }); } } }
        else { const target = ps[0]; if (target === curBranch) transcript.push({ role: "system", text: "already on branch " + curBranch }); else if (!fs.existsSync(bfile(target))) transcript.push({ role: "system", text: "no branch '" + target + "' — /branch new " + target + " to create it" }); else { saveB(curBranch); if (loadB(target)) { curBranch = target; cont = false; scroll = 0; if (engine === "claude") { claudeSid = ""; oneShotRan = false; carryNote = buildCarryNote(transcript); sess.ctxUsed = Math.ceil(carryNote.length / 4); } /* claude always resumes claudeSid: keeping it would continue the OTHER branch's server-side session */ transcript.push({ role: "system", text: "switched to branch " + cyan(target) + gray(" — history restored; the engine context resets for cloud engines") }); } else transcript.push({ role: "system", text: "could not load branch '" + target + "'" }); } }
        render();
      }
      else if (cmd === "/api") {
        const ps = (argstr || "").trim().split(/\s+/).filter(Boolean);
        if (!ps.length) {
          transcript.push({ role: "system", text: apiConfigured()
            ? "Any-model API is ON\n  base   " + API_BASE() + "\n  model  " + (sess.model && sess.model !== engine ? sess.model : gray("(none — /model <name>)")) + "\n  key    " + (process.env.DARKNODE_API_KEY ? green("set") : yellow("not set — /api key <k>")) + "\n  /api off to go back to local Ollama"
            : "Drive ANY model via an OpenAI-compatible API (OpenAI · OpenRouter · Groq · DeepSeek · Together · Mistral · LM Studio · vLLM · llama.cpp).\n  /api <base-url> [model]   e.g. /api https://openrouter.ai/api/v1 meta-llama/llama-3-70b\n  /api key <your-key>       set the key for this session (or export DARKNODE_API_KEY)\n  /api off                  back to local Ollama\nCurrently: " + (engine === "ollama" ? "local Ollama" : engine) });
        } else if (ps[0] === "off") {
          delete process.env.DARKNODE_API_BASE; transcript.push({ role: "system", text: "API off — back to local Ollama." });
        } else if (ps[0] === "key") {
          if (ps[1]) { process.env.DARKNODE_API_KEY = ps[1]; transcript.push({ role: "system", text: "API key set for this session." }); }
          else transcript.push({ role: "system", text: "usage: /api key <your-key>" });
        } else {
          let url = ps[0]; if (!/^https?:\/\//i.test(url)) url = "https://" + url;
          process.env.DARKNODE_API_BASE = url; engine = "ollama"; sess.ctxWindow = CTXW.ollama || 32768;
          sess.model = ps[1] || "ollama"; // clear any stale cloud model so the API auto-picks (or asks)
          transcript.push({ role: "system", text: "Any-model API set → " + url + (ps[1] ? "  · model " + ps[1] : "  " + yellow("(set one with /model <name>)")) + (process.env.DARKNODE_API_KEY ? "" : "\n  " + yellow("no key yet — /api key <your-key> or export DARKNODE_API_KEY")) });
        }
        render();
      }
      else if (cmd === "/connect") {
        const arg = (argstr || "").trim();
        // set the Claude key inline:  /connect claude sk-ant-...
        if (/^claude\s+\S/i.test(arg)) { process.env.ANTHROPIC_API_KEY = arg.split(/\s+/)[1]; transcript.push({ role: "system", text: green("Claude API key set for this session.") }); }
        ollamaTags().then((locals) => {
        locals = locals || [];
        const opts = [];
        // switching AI starts a fresh conversation + resets the cost/context meters (like /engine)
        const reset = () => { sess.userModel = false; sess.inTok = 0; sess.outTok = 0; sess.cost = 0; sess.ctxUsed = 0; warned50 = false; cont = false; claudeSid = ""; oneShotRan = false; carryNote = ""; oMsgs.length = 1; sess.readCache = {}; sess.fileSnap = new Map(); saveSession(); };
        locals.forEach((m) => opts.push({ name: m, note: "local · free", paid: false, apply: () => { delete process.env.DARKNODE_API_BASE; engine = "ollama"; sess.model = m; sess.ctxWindow = CTXW.ollama || 32768; reset(); } }));
        if (hasAnthropic()) ["claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"].forEach((m) => opts.push({ name: m, note: "Claude · API — BILLED to your Anthropic key", paid: true, apply: () => { delete process.env.DARKNODE_API_BASE; engine = "ollama"; sess.model = m; sess.ctxWindow = 200000; reset(); } }));
        if (API_BASE()) opts.push({ name: (sess.model && sess.model !== engine && !/^claude/i.test(sess.model) ? sess.model : "api-model"), note: API_BASE() + " · likely billed", paid: true, apply: () => { engine = "ollama"; if (!sess.model || /^claude/i.test(sess.model) || sess.model === engine) sess.model = ""; reset(); } });
        const selArg = /^claude\s+\S/i.test(arg) ? "claude" : arg;
        if (!selArg) {
          if (!opts.length) transcript.push({ role: "system", text: "No AIs connected yet — connect one:\n  local:  " + cyan("ollama pull qwen2.5-coder") + gray("   (then /connect)") + "\n  Claude: " + cyan("/connect claude <sk-ant-...>") + gray("   (or export ANTHROPIC_API_KEY)") + "\n  any:    " + cyan("/api <openai-compatible-url> [model]") });
          else transcript.push({ role: "system", text: bold("Connect an AI") + gray("   /connect <n|name>") + "\n" + opts.map((o, i) => "  " + cyan((i + 1) + ")") + " " + bold(o.name) + gray("   " + o.note)).join("\n") + "\n  " + gray("current: ") + green(sess.model || engine) });
        } else {
          let sel = /^\d+$/.test(selArg) ? opts[+selArg - 1] : opts.find((o) => o.name.toLowerCase().includes(selArg.toLowerCase()));
          if (!sel && selArg.toLowerCase() === "claude") sel = opts.find((o) => /^claude/.test(o.name));
          if (!sel) transcript.push({ role: "system", text: "no match for '" + selArg + "' — run " + cyan("/connect") + " to see what's available" });
          else { sel.apply(); transcript.push({ role: "system", text: "connected → " + green(sel.name) + gray("   (" + sel.note + ")") + (sel.paid ? "\n  " + yellow("warning: PAID — billed to your API key, not the free local engine") : "") + (sel.name === "api-model" ? "\n  " + gray("set the model with /model <name>") : "") }); }
        }
        render();
        });
      }
      else if (cmd === "/engine") {
        if (!arg) transcript.push({ role: "system", text: "engines (● installed):\n" + ENGINE_ORDER.map((e) => "  " + (engineAvail(e) ? green("●") : gray("○")) + " " + e.padEnd(9) + gray(ENGINES[e].label + (ENGINES[e].paid ? "" : " · free")) + (e === engine ? "  " + cyan("(current)") : "")).join("\n") + "\nswitch with /engine <name>" });
        else if (!ENGINES[arg]) transcript.push({ role: "system", text: "unknown engine '" + arg + "' — options: " + ENGINE_ORDER.join(", ") });
        else if (offline && ENGINES[arg].kind !== "local") transcript.push({ role: "system", text: "offline lock is ON — cloud engines are blocked. Turn it off with /offline first." });
        else if (!engineAvail(arg)) transcript.push({ role: "system", text: "'" + arg + "' (" + ENGINES[arg].label + ") isn't installed — install its CLI, then /engine " + arg });
        else if (arg === engine) transcript.push({ role: "system", text: "already on " + arg + " (" + ENGINES[arg].label + ") — /clear starts a fresh conversation" });
        else { engine = arg; sess.model = arg; sess.userModel = false; sess.ctxWindow = CTXW[arg] || 200000; sess.inTok = 0; sess.outTok = 0; sess.cost = 0; sess.ctxUsed = 0; warned50 = false; cont = false; claudeSid = ""; oneShotRan = false; carryNote = ""; oMsgs.length = 1; sess.readCache = {}; sess.fileSnap = new Map(); saveSession(); transcript.push({ role: "system", text: "engine switched to " + arg + " (" + ENGINES[arg].label + ") — cost meter now tracks " + (PAID[arg] ? arg + " (billed)" : arg + " (local · free)") + "; fresh conversation" }); }
      }
      else if (documentedVerbs().has(cmd.slice(1)) && !NEXUS_NO_BRIDGE.has(cmd.slice(1))) {
        // Bridge: run any documented `darknode <verb>` as an in-Nexus /command, so
        // nothing (report, savings, changelog, compliance, scan, cheats, …) has to
        // be run outside Nexus. Runs the real CLI in a child (NO_COLOR, isolated,
        // non-blocking) and drops its output into the transcript.
        const verb = cmd.slice(1);
        const blk = { role: "system", text: gray("$ darknode " + verb + (argstr ? " " + argstr : "") + "  …") };
        transcript.push(blk); scroll = 0; render();
        try {
          const child = _cp.spawn(process.execPath, [__filename, verb].concat(argstr ? argstr.split(/\s+/).filter(Boolean) : []),
            { cwd, env: Object.assign({}, process.env, { NO_COLOR: "1", DARKNODE_IN_NEXUS: "1" }) });
          let buf = "";
          const cap = (b) => { buf += b; if (buf.length > 2e5) buf = buf.slice(-2e5); };
          child.stdout.on("data", cap); child.stderr.on("data", cap);
          child.on("close", (code) => { blk.text = (buf.trim() || "(no output)") + (code ? gray("\n[exit " + code + "]") : ""); render(); });
          child.on("error", (e) => { blk.text = "failed to run `darknode " + verb + "`: " + (e && e.message || e); render(); });
        } catch (e) { blk.text = "failed: " + (e && e.message || e); render(); }
      }
      else { const near = (fuzzyCmds(cmd) || []).slice(0, 3).map((c) => c[0]); transcript.push({ role: "system", text: "unknown command '" + cmd + "'" + (near.length ? " — did you mean " + near.map((n) => cyan(n)).join(gray(", ")) + "?" + gray("  (/help " + near[0].replace(/^\//, "") + " for its usage)") : gray("   (/help lists them all)")) }); }
    };
    // ---- input / keys ----
    const setMouse = (on) => { mouseOn = on; try { out.write(on ? ESC + "[?1000h" + ESC + "[?1006h" : ESC + "[?1000l" + ESC + "[?1006l"); } catch (_) {} };
    // Terminal title via OSC 0 — "nexus — <cwd basename>" when idle, "nexus — working" while a turn runs.
    // The shell's own title is saved on entry and restored on exit by the "title" term mode (XTPUSH/POPTITLE), not blanked.
    // Set both the icon/tab name (OSC 0) and the window title (OSC 2). Some
    // terminals (and VS Code's integrated terminal) only pick up one of the two,
    // so writing both keeps the tab from being stuck on a stale "nexus — <repo>".
    const setTitle = (txt) => { try { out.write(ESC + "]0;" + txt + "\x07" + ESC + "]2;" + txt + "\x07"); } catch (_) {} };
    // AI-named terminal tab (like Claude Code): the tab reads "Nexus" by default
    // and stays that way until the user sends a message — then a tiny, tool-free,
    // OFF-LEDGER model call renames it for the session's topic and refreshes the
    // name every few turns so it tracks where the session actually goes. It
    // shows the folder name only under /cheap, which skips that call. The call stays off the cost ledger (never touches
    // `sess`). A /title <name> pins a manual name (titleManual) and stops refresh.
    let sessionTitle = "", titleAt = 0, titleEpoch = 0, titleManual = false, autoTitle = S.autoTitle !== false;
    const titleClean = (s) => String(s || "").replace(/["'`*_#>]+/g, " ").replace(/^\s*(tab\s*name|title|name|session)\s*[:\-]\s*/i, "").replace(/\s+/g, " ").replace(/^[\s.:\-–—]+|[\s.:\-–—]+$/g, "").trim();
    // A compact brief of what this session is about: the opening request plus the
    // current focus — enough for the model to name the real subject, not guess.
    const sessionDigest = (users) => {
      const u = users || transcript.filter((m) => m.role === "user" && m.text && m.text.trim());
      if (!u.length) return "";
      const c = (s) => String(s).replace(/\s+/g, " ").trim().slice(0, 280);
      const first = c(u[0].text), last = c(u[u.length - 1].text);
      return "First request: " + first + (u.length > 1 && last !== first ? "\nCurrent focus: " + last : "");
    };
    // /cheap: on the claude engine each title/recap call starts a whole Claude Code
    // session (its system prompt alone is thousands of tokens), so cheap mode names
    // the tab after the project folder and uses the extractive recap instead.
    let cheapSide = settingsStore.getSaved("cheapSide") === true;
    const genAiTitle = async (digest) => {
      if (cheapSide && engine === "claude") { impact.sideSkipped++; return base(cwd).replace(/[\x00-\x1f\x7f-\x9f]/g, ""); } // a folder name can hold escape codes
      const prompt =
        "Name this coding session for a terminal tab. Reply with ONLY the name.\n" +
        "Rules: 2 to 5 words, Title Case, specific and concrete — name the actual feature, file, tool, bug, or subject. " +
        "Never generic words like Task, Session, Work, Coding, Help, or Project on their own. No quotes, no punctuation, no preamble.\n\n" +
        "Examples:\n- Safari Login Bug Fix\n- Nexus Tab Naming\n- Refactor Payment Module\n- CSV Export Endpoint\n- Dark Mode Toggle\n\n" +
        "Session:\n" + String(digest || "").slice(0, 900);
      const tctl = makeCtl();
      try {
        let raw = "";
        if (engine === "ollama") { const mdl = (sess.model && sess.model !== engine) ? sess.model : pickCoderModel(await ollamaTags()); raw = await ollamaChat(mdl, [{ role: "user", content: prompt }], undefined, aSignal(tctl)); }
        else if (engine === "claude") { oneShotRan = true; raw = (await runEngineTask("claude", prompt, cwd, false, false, null, tctl, "claude-haiku-5-5")).output; } // cheapest model, off-ledger
        else return ""; // other CLI engines emit protocol JSON here — keep the "Nexus" default
        const cand = (raw || "").split("\n").map((x) => titleClean(x)).filter(Boolean);
        const bad = /\b(error|cannot|sorry|warning|usage|unable|invalid|here is|the name|i |as an|assistant)\b/i;
        return cand.find((x) => { const w = x.split(/\s+/).length; return w >= 2 && w <= 6 && x.length >= 4 && x.length <= 48 && !bad.test(x) && !/[|{}()<>=;\[\]\\]/.test(x) && /\p{L}{3}/u.test(x); }) || ""; // a table row, code or markup is never a name (small local models answer with them)
      } catch (_) { return ""; }
    };
    const maybeAutoTitle = (force) => {
      if ((titleManual || !autoTitle) && !force) return;
      const users = transcript.filter((m) => m.role === "user" && m.text && m.text.trim());
      if (!users.length) return;
      const n = users.length;
      if (!force && sessionTitle && (n - titleAt) < 4) return; // refresh ~every 4 user turns as the topic evolves
      titleAt = n; const ep = titleEpoch;
      genAiTitle(sessionDigest(users)).then((t) => { if (t && ep === titleEpoch) { sessionTitle = t; if (!busy) idleTitle(); } }).catch(() => {}); // the AI (re)names the tab in the background
    };
    const idleTitle = () => setTitle(sessionTitle || "Nexus");
    // Claude Code-style recap: once a real task finishes (edits, commands, or a
    // long turn), a cheap off-ledger call writes a 1-2 sentence "※ recap:" of
    // what got done and what's next. Engines without a quiet one-shot path get
    // an extractive recap from the reply itself. /recap [on|off] toggles.
    let autoRecap = S.recap !== false;
    let recapChosen = typeof S.recap === "boolean"; // never set: recaps stay off on a local model (a small one invents what got done); /recap on enables them there too
    const recapActive = () => autoRecap && (recapChosen || engine !== "ollama" || apiConfigured());
    const recapClean = (s) => String(s || "").replace(/\x1b\[[0-9;]*m/g, "").replace(/[*`#>]+/g, "").replace(/^\s*(recap|summary)\s*[:\-]\s*/i, "").replace(/\s+/g, " ").trim().split(/(?<=[.!?])\s+/).filter((x) => !/\?["')]*$/.test(x)).join(" "); // a recap only reports - drop any question
    const extractRecap = (reply) => { const paras = String(reply || "").replace(/\x1b\[[0-9;]*m/g, "").split(/\n\s*\n/).map((x) => x.trim()).filter((x) => x && !/^[|`\-*#]/.test(x)); const p = paras[0] || ""; const m = p.match(/^.{20,240}?[.!?](\s|$)/); return recapClean(m ? m[0] : p.slice(0, 200)); };
    const genRecap = async (brief) => {
      if (cheapSide && engine === "claude") { impact.sideSkipped++; return ""; } // callers fall back to the extractive recap
      const prompt =
        "Write a recap of this finished coding task for the developer, who may have stepped away. Reply with ONLY the recap.\n" +
        "Rules: address the developer as \"you\". Start with what they asked for (\"You wanted ...\"), then what is now done and where (name the files, feature, or fix), " +
        "then \"Next, ...\" stating the open next step, if there is one. Strictly a recap: never ask a question or request permission. 1 to 3 short sentences, under 50 words, plain text, no preamble, no markdown, no praise.\n\n" + String(brief || "").slice(0, 3000);
      const rctl = makeCtl();
      try {
        let raw = "";
        if (engine === "ollama") { const mdl = (sess.model && sess.model !== engine) ? sess.model : pickCoderModel(await ollamaTags()); raw = await ollamaChat(mdl, [{ role: "user", content: prompt }], undefined, aSignal(rctl)); }
        else if (engine === "claude") { oneShotRan = true; raw = (await runEngineTask("claude", prompt, cwd, false, false, null, rctl, "claude-haiku-5-5")).output; } // cheapest model, off-ledger
        else return "";
        const r = recapClean(raw);
        return (r.length >= 12 && r.length <= 400 && !/\b(sorry|cannot|unable|as an ai|error:)\b/i.test(r)) ? r : "";
      } catch (_) { return ""; }
    };
    const maybeRecap = (blk, ask, info) => {
      if (!recapActive() || !blk) return;
      const reply = (blk.items || []).filter((i) => i.type === "text").map((i) => i.full).join("\n").trim();
      const brief = "Request: " + String(ask || "").replace(/\s+/g, " ").slice(0, 600) +
        (info.files.length ? "\nFiles changed: " + info.files.slice(0, 12).join(", ") : "") + (info.cmds ? "\nCommands run: " + info.cmds : "") +
        "\nFinal reply (tail):\n" + reply.slice(-2200);
      genRecap(brief).then((r) => {
        r = r || extractRecap(reply) || ""; if (!r) return;
        // its own entry, appended last so it is the bottom line (after budget/ctx notes and any
        // auto-compact); if a new turn already started, slot it in just before that prompt
        const e = { role: "recap", text: r }; const bi = transcript.lastIndexOf(blk);
        let ui = -1; for (let i = transcript.length - 1; i > bi; i--) if (transcript[i].role === "user") { ui = i; break; }
        if (ui < 0 && busy) for (let i = transcript.length - 1; i >= 0; i--) if (transcript[i].role === "user") { ui = i; break; }
        if (ui >= 0) transcript.splice(ui, 0, e); else transcript.push(e);
        { try { saveSession(); } catch (_) {} try { render(); } catch (_) {} } }).catch(() => {});
    };
    // Ctrl+G: edit the current buffer in $VISUAL/$EDITOR (fallback vi/nano/notepad).
    // Leaves the alt-screen + raw mode so the editor has the real terminal, then
    // restores the TUI (raw mode, alt-screen, bracketed paste, mouse) and loads
    // the edited file back into the composer buffer.
    // Leave the alt-screen + raw mode so a child program gets the real terminal, run it, then
    // restore the TUI (raw mode, alt-screen, bracketed paste, mouse). Returns run()'s result.
    const withRealTerminal = (run) => {
      try { out.write(term.disableString()); } catch (_) {}
      try { process.stdin.setRawMode(false); } catch (_) {}
      let r; try { r = run(); } catch (e) { r = { error: e }; }
      try { process.stdin.setRawMode(true); } catch (_) {}
      process.stdin.resume();
      try { out.write(term.enableString() + (mouseOn ? ESC + "[?1000h" + ESC + "[?1006h" : "") + ESC + "[2J"); } catch (_) {}
      lastLines = null;
      return r;
    };
    const openEditor = () => {
      const edBin = process.env.VISUAL || process.env.EDITOR || (process.platform === "win32" ? "notepad" : (hasBin("nano") ? "nano" : "vi"));
      let tmp;
      try { tmp = path.join(require("os").tmpdir(), "nexus-compose-" + process.pid + "-" + Date.now() + ".md"); fs.writeFileSync(tmp, composer.expand(input)); } catch (_) { return; }
      withRealTerminal(() => _cp.spawnSync(edBin, [tmp], { stdio: "inherit" }));
      try { const txt = fs.readFileSync(tmp, "utf8").replace(/\n$/, ""); input = txt; curPos = txt.length; composer.text = txt; composer.cursor = txt.length; } catch (_) {}
      try { fs.unlinkSync(tmp); } catch (_) {}
      lastLines = null; render();
    };
    try { const st = readGlobal("state.json", {}) || {}; if (st.mouse === false) mouseOn = false; } catch (_) {} // restore mouse-capture preference
    registerModes(); out.write(term.enableString() + (mouseOn ? ESC + "[?1000h" + ESC + "[?1006h" : "") + ESC + "[2J");
    idleTitle();
    try { process.stdin.setRawMode(true); } catch (_) {}
    process.stdin.resume(); process.stdin.setEncoding("utf8");
    let loading = true;
    // Boot animation control: any key skips it; DARKNODE_FAST / NO_MOTION goes straight to the chat.
    let bootTimer = null, bootDone = false;
    const finishBoot = () => { if (bootDone) return; bootDone = true; if (bootTimer) { clearInterval(bootTimer); bootTimer = null; } loading = false; lastLines = null; out.write(ESC + "[2J"); if (autoResume) { try { const s = loadSessionFile(); const hadConvo = (s.transcript || []).some((b) => b.role === "user" && b.text && String(b.text).trim()); if (hadConvo) { restoreSession(s); transcript.push({ role: "system", ephemeral: true, text: autoResume === "restart" ? "restarted with latest code — session restored" : "previous session restored (" + new Date(s.ts).toLocaleString() + ") · /clear for a fresh chat · `nexus --new` to launch blank" }); } else { transcript.length = 0; transcript.push({ role: "art" }); } } catch (_) {} autoResume = false; } render(); };
    const fastBoot = !!(process.env.DARKNODE_FAST || process.env.NO_MOTION);
    // auto-connect MCP servers (non-blocking): the workspace's .nexus/mcp.json PLUS the
    // no-key servers that ship bundled with Nexus (fetch, memory, sequential-thinking,
    // context7, time, git) so a fresh download already has them. A bundled server is
    // skipped silently if its runtime (npx/uvx) isn't installed, or if the workspace
    // defines its own server of the same name, or if DARKNODE_NO_DEFAULT_MCP is set.
    const connectMcp = async () => {
      const seen = new Set();
      const cfg = loadMcpConfig(cwd);
      if (cfg) for (const nm of Object.keys(cfg)) { seen.add(nm); const c = await mcpConnect(nm, cfg[nm], cwd); mcpServers.push(c); if (!loading) render(); }
      if (!process.env.DARKNODE_NO_DEFAULT_MCP && !offline) {
        const b = bundledSpecs();
        for (const nm of Object.keys(b)) { if (seen.has(nm) || !hasBin(b[nm].command)) continue; const c = await mcpConnect(nm, b[nm], cwd); c.bundled = true; mcpServers.push(c); if (!loading) render(); }
      }
    };
    connectMcp();
    // Auto-update, the way Claude Code does it: on launch, check for a newer Nexus in the
    // background (never blocking boot) and, unless told only to check, apply it silently, then
    // drop a one-line note into the transcript. Config in ~/.darknode/state.json:
    //   autoUpdate: "on" (default, auto-apply) | "check" (notify only) | "off"
    // Throttled to at most once every 4h, skipped under the offline lock. Toggle with /autoupdate.
    (function autoUpdateBg() {
      try {
        const st = readGlobal("state.json", {}) || {};
        const now = Date.now();
        if (!shouldCheck(st, now, offline)) return;
        const mode = autoUpdateMode(st);
        st.lastUpdateCheck = now; writeGlobal("state.json", st);
        const args = [__filename, "update", "--auto"]; if (mode === "check") args.push("--check");
        const child = _cp.spawn(process.execPath, args, { cwd: __dirname, env: Object.assign({}, process.env, { NO_COLOR: "1", DARKNODE_IN_NEXUS: "1" }) });
        let buf = ""; const cap = (b) => { buf += b; if (buf.length > 8192) buf = buf.slice(-8192); };
        child.stdout.on("data", cap); child.stderr.on("data", cap);
        child.on("error", () => {}); // git/npm missing etc. — stay quiet in the background
        child.on("close", () => { const t = buf.trim(); if (t) { transcript.push({ role: "system", text: (mode === "check" ? "update available:\n" : "auto-update:\n") + t }); if (!loading) render(); } });
      } catch (_) {}
    })();
    // warn once if this repo ships MCP servers / hooks but isn't trusted (they were NOT run)
    const heldNow = repoGuard(engine, cwd); _trustChanged = heldNow.changed || !isRepoTrusted(cwd) && trustState(cwd) === "changed"; heldNow.items.forEach((x) => _heldTold.add(x));
    if (_untrustedRepoConfig || heldNow.text) transcript.push({ role: "system", text: yellow(_trustChanged ? "warning: this workspace's MCP servers, hooks, permission rules, policy or API endpoint changed since you trusted it — not loaded until you review them and re-trust. " : "warning: this workspace defines MCP servers, hooks, permission allow rules, policy relaxations and/or an API endpoint (apiBase) — not loaded because the repo isn't trusted. ") + (heldNow.text ? (heldNow.refuse ? heldNow.refuse + " It sets up: " : "Held back from " + RepoGuard.LABEL[engine] + ": ") + heldNow.text + ". " : "") + "Run " + cyan("/trust") + " to enable them" + gray("  (or export DARKNODE_TRUST_REPO=1)") });
    refreshGit(); // populate the status-bar branch indicator
    try { Composer.cleanupDroppedTails(); } catch (_) {} // sweep paste-remainder temp files older than 24h
    let imgCounter = 0; // fallback running number when an image's folder position can't be read
    // [Image#N]: N is the image's position within its own folder (sorted by name,
    // numeric-aware), so the 58th screenshot in a 59-image folder shows as Image#58.
    // Falls back to the running counter if the folder can't be listed.
    const imgOrdinal = (fp) => {
      try {
        const abs = path.isAbsolute(fp) ? fp : path.resolve(cwd, fp);
        const bn = path.basename(abs);
        const imgs = fs.readdirSync(path.dirname(abs)).filter((f) => /\.(png|jpe?g|gif|webp|bmp|svg)$/i.test(f)).sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" }));
        const i = imgs.indexOf(bn); return i >= 0 ? i + 1 : 0;
      } catch (_) { return 0; }
    };
    // Record fp under a display number and return it. The number is the map key the
    // placeholder resolves by, so it must be unique within the session: a slot already
    // taken by a DIFFERENT file bumps to the next free one (re-attaching the same file reuses it).
    const imgKey = (fp) => {
      let n = imgOrdinal(fp) || ++imgCounter;
      while (imgPaths.has(n) && imgPaths.get(n) !== fp) n++;
      if (n > imgCounter) imgCounter = n;
      imgPaths.set(n, fp); return n;
    };
    // (nextQueue is declared earlier, near curBranch, so the status bar can read its length)
    // Up/Down, Claude Code style: step history straight through while showing an
    // untouched recalled entry; otherwise move one visual row inside the draft
    // and fall through to history only from the top/bottom row. Up on an empty
    // box with prompts queued pulls the newest one back out to edit.
    let recalled = null;
    const histStep = (dir) => {
      if (dir < 0 && !input.trim() && nextQueue.length && composer.histIndex === history.length) { input = nextQueue.pop(); curPos = input.length; composer.text = input; composer.cursor = curPos; recalled = null; menuSel = 0; return; }
      composer.text = input; composer.cursor = curPos;
      if (dir < 0) composer.historyPrev(); else composer.historyNext();
      input = composer.text; curPos = composer.cursor; hIdx = composer.histIndex; recalled = composer.histIndex < history.length ? input : null; menuSel = 0;
    };
    const arrowVert = (dir) => { if (recalled !== null && input === recalled && composer.histIndex < history.length) histStep(dir); else if (!visualMove(dir)) histStep(dir); render(); };
    let _pasteBuf = null, _pasteT = null; // a bracketed paste still arriving (see below)
    process.stdin.on("data", (d) => { try {
      if (loading) { finishBoot(); return; }   // any key skips the intro
      if (pasteNotice) pasteNotice = "";        // a paste preflight notice lasts until the next key
      let s = String(d);
      // Reassemble an escape sequence a terminal split across reads. A report or
      // arrow can arrive as a lone ESC in one chunk and its body ("[12;40R", "[I",
      // "OP", "[A"…) in the next; the body starts with '[' or 'O', NOT ESC, so the
      // printable guard below would insert it into the composer as stray text —
      // parking the caret past the end and making backspace look dead (it's
      // deleting the junk first). Hold a lone trailing ESC one beat and glue the
      // next chunk onto it; if nothing follows, deliver it as a real Esc.
      if (_escHold) {
        _escHold = false; if (_escTimer) { clearTimeout(_escTimer); _escTimer = null; }
        // Glue the held ESC onto this chunk ONLY if it's the body of ONE split
        // escape sequence (CSI "[…", SS3 "O…", or a single Alt+<key> like \x1b\r).
        // A MULTI-byte run of control bytes is NOT an escape body — e.g. a held
        // Backspace batch ("\x7f\x7f…") buffered during a slow /restart while the
        // terminal also emits a report (lone ESC): gluing made "\x1b\x7f\x7f…",
        // which keymap can't match and the printable guard drops, so every
        // backspace was silently swallowed. Deliver the held ESC on its own and
        // let the batch fall through to the control-run splitter below.
        const _escBatch = s.length > 1 && /^[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]+$/.test(s);
        if (s.charCodeAt(0) !== 27 && !_escBatch) s = "\x1b" + s;  // ESC + body → whole sequence
        else { try { _escFlushing = true; process.stdin.emit("data", "\x1b"); } finally { _escFlushing = false; } } // held ESC was standalone; deliver it, then process this new chunk
      } else if (s === "\x1b" && !_escFlushing) {
        _escHold = true; _escTimer = setTimeout(() => { _escHold = false; _escTimer = null; try { _escFlushing = true; process.stdin.emit("data", "\x1b"); } finally { _escFlushing = false; } }, 40);
        return;
      }
      if (s.length > 1 && /^\x1b+$/.test(s)) { try { _escFlushing = true; for (let k = 0; k < s.length; k++) process.stdin.emit("data", "\x1b"); } finally { _escFlushing = false; } return; } // a fast Esc Esc lands in one read: deliver it as two Escs
      // Bracketed paste split across reads: a big paste arrives as "\x1b[200~part1",
      // "part2", … "partN\x1b[201~" (the end marker itself can be split). Without
      // buffering, each piece was handled on its own — several paste markers, and
      // a middle piece ending in a newline looked like typed text + Enter and SENT
      // the half-pasted prompt. Collect everything up to the end marker and replay
      // it as ONE paste. A paste whose end never arrives is flushed after 600ms.
      if (_pasteBuf !== null) {
        _pasteBuf += s; if (_pasteT) clearTimeout(_pasteT);
        const e = _pasteBuf.indexOf("\x1b[201~");
        if (e < 0) { _pasteT = setTimeout(() => { const w = _pasteBuf; _pasteBuf = null; _pasteT = null; if (w) process.stdin.emit("data", "\x1b[200~" + w + "\x1b[201~"); }, 600); return; }
        const whole = _pasteBuf.slice(0, e), rest = _pasteBuf.slice(e + 6); _pasteBuf = null; _pasteT = null;
        process.stdin.emit("data", "\x1b[200~" + whole + "\x1b[201~"); if (rest) process.stdin.emit("data", rest); return;
      }
      { const ps = s.indexOf("\x1b[200~"); if (ps >= 0 && s.indexOf("\x1b[201~", ps) < 0) { const before = s.slice(0, ps); _pasteBuf = ""; if (before) { const b0 = _pasteBuf; _pasteBuf = null; process.stdin.emit("data", before); _pasteBuf = b0; } process.stdin.emit("data", s.slice(ps + 6)); return; } }
      // One chunk mixing typed text with escape keys ("ab\x1b[D", fast typing over
      // ssh) — every handler matches one exact key, so split it into keys.
      if (/\x1b/.test(s) && !/[\r\n]/.test(s) && !/\[20[01]~|\x1b\[</.test(s)) {
        const toks = s.match(/\x1b\[[0-9;?]*[A-Za-z~]|\x1bO[A-Z]|\x1b[\s\S]|[\x00-\x1f\x7f]|[^\x00-\x1f\x7f\x1b]+/g) || [];
        if (toks.length > 1 && toks.some((k) => k[0] !== "\x1b" && k.charCodeAt(0) >= 32)) { for (const k of toks) process.stdin.emit("data", k); return; }
      }
      // A wheel notch in alt-screen scroll mode (?1007) arrives as a burst of arrow
      // keys in ONE chunk, often in SS3 form (ESC O A). Replay a burst key by key
      // and fold SS3 arrows to CSI so every handler below sees a single "\x1b[A".
      // A wheel burst (2+ same-direction arrows in one chunk) scrolls the
      // transcript when nothing on screen owns the arrows, so a single Up/Down
      // keypress stays free for input history (Claude Code) without the wheel
      // racing through it three entries a notch.
      const _burst = s.match(/\x1b[[O][AB]/g);
      if (_burst && _burst.length > 1 && _burst.join("") === s) {
        if (!btw && !agentView && agentSel < 0 && !pendingAsk && !pendingEffort && !navOpen && !composer.searchMode && !slashMatches().length && !argMatches().length) { const up = s[2] === "A"; scroll = up ? scroll + _burst.length : Math.max(0, scroll - _burst.length); render(); return; }
        for (const k of _burst) process.stdin.emit("data", k); return;
      }
      // Several keys can land in one chunk (key repeat, a fast typist over ssh):
      // replay a chunk made only of escape-sequence keys one at a time, since
      // every handler below matches a single exact sequence.
      const _seqs = s.match(/\x1b(?:\[[0-9;]*[A-Za-z~]|O[A-Z])/g);
      if (_seqs && _seqs.length > 1 && _seqs.join("") === s && !/\[<|\[200~|\[201~/.test(s)) { for (const k of _seqs) process.stdin.emit("data", k); return; }
      // A run of single-byte control keys can batch into one read too — notably a
      // held Backspace (0x7f) or keystrokes buffered during a slow restart, which
      // arrive as "\x7f\x7f…". Each handler matches ONE exact byte, and the
      // printable guard treats DEL (0x7f) as text, so a batched run would get
      // inserted as stray chars instead of editing — the caret jumps right and
      // nothing deletes. Replay such a run one byte at a time.
      if (s.length > 1 && /^[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]+$/.test(s)) { for (const ch of s) process.stdin.emit("data", ch); return; } // (exclude \t \n \r so real newlines/paste still flow through, and ESC so Alt+key combos like Alt+Backspace stay intact)
      // Application-cursor mode (DECCKM, often left on by another program) sends
      // arrows/Home/End as SS3 (ESC O x): fold all of them to the CSI form.
      if (/^\x1bO[ABCDHF]$/.test(s)) s = "\x1b[" + s[2];
      // Typed text and its Enter in ONE chunk (fast typing, ssh, a launcher
      // writing "prompt\r") is typing, not a paste: replay it as text + Enter.
      // Without this the paste heuristic below stripped the Enter and the
      // prompt sat in the box unsent.
      if (/^[^\x1b\r\n]{1,4000}\r$/.test(s)) { process.stdin.emit("data", s.slice(0, -1)); process.stdin.emit("data", "\r"); return; }
      // ---- sanitize: strip bracketed-paste markers (ESC may be stripped by intermediary) ----
      // Bracketed paste KEEPS its newlines now (a multi-line paste stays multi-line
      // in the buffer), mid-turn too (Enter then queues it whole).
      const isPaste = /\x1b?\[200~/.test(s) || (s.length > 3 && /[\r\n]/.test(s) && !/^\x1b/.test(s));
      s = s.replace(/\x1b?\[200~/g, "").replace(/\x1b?\[201~/g, "");
      // ---- sanitize: convert pasted image paths to [Image#N] ----
      s = s.replace(/'([^']+\.(png|jpe?g|gif|webp|bmp|svg))'/gi, (mm, p) => { if (!fs.existsSync(p)) return mm; return "[Image#" + imgKey(p) + "]"; }); // keep the path: the marker used to throw it away, so the model never got the image
      if (!s) return;
      // Mirror the live buffer into the pure composer model, run the glue, read back.
      composer.text = input; composer.cursor = curPos;
      const flush = () => { input = composer.text; curPos = composer.cursor; };
      const page = Math.max(1, rows() - 6);
      const isMouse = s.charCodeAt(0) === 27 && s[1] === "[" && s[2] === "<";

      // ---- the /pager overlay owns the keyboard while open (body height = card - 2 borders) ----
      if (pager && !pendingAsk && !pendingEffort) {
        const ph = Math.max(5, rows() - 4) - 2;
        if (isMouse) { const mm = /^\x1b\[<(\d+);/.exec(s); if (mm && (+mm[1] & ~3) === 64) { Pager.scrollBy(pager, (+mm[1] & 1) ? 3 : -3, ph); render(); } return; }
        const _pr = Pager.pagerKey(pager, s, ph);
        if (_pr === "close") pager = null;
        else if (_pr === "copy") { const _how = copyToClipboard(pager.lines.join("\n"), out); pager.msg = "copied " + pager.lines.length.toLocaleString("en-US") + " line" + (pager.lines.length === 1 ? "" : "s") + " → " + _how; }
        render(); return;
      }
      // ---- the /btw side-question overlay owns the keyboard while open ----
      if (btw) {
        const nav = (d) => { const j = btw.i + d; if (j >= 0 && j < btw.list.length) { btw.i = j; btw.scroll = 0; btw.loading = !btw.list[j].a; render(); } };
        if (isMouse) { const mm = /^\x1b\[<(\d+);/.exec(s); if (mm && (+mm[1] & ~3) === 64) { btw.scroll = Math.max(0, btw.scroll + ((+mm[1] & 1) ? 3 : -3)); render(); } return; } // wheel scrolls the answer
        if (btw.flash) btw.flash = "";
        if (s === "\x1b[A" || s === "\x1bOA") { btw.scroll = Math.max(0, btw.scroll - 1); render(); return; } // up
        if (s === "\x1b[B" || s === "\x1bOB") { btw.scroll++; render(); return; }                            // down
        if (s === "\x1b[5~") { btw.scroll = Math.max(0, btw.scroll - 10); render(); return; }                 // pgup
        if (s === "\x1b[6~") { btw.scroll += 10; render(); return; }                                          // pgdn
        if (s === "\x1b[D" || s === "\x1bOD") { if (!btw.input) nav(-1); return; } // ← previous answer
        if (s === "\x1b[C" || s === "\x1bOC") { if (!btw.input) nav(1); return; }  // → next answer
        if (s === "\x19") { const a = btw.list[btw.i] && btw.list[btw.i].a; if (a) { try { out.write("\x1b]52;c;" + Buffer.from(a).toString("base64") + "\x07"); } catch (_) {} btw.flash = "copied the answer to the clipboard"; render(); } return; } // ctrl+y
        if (s === "\x18") { btwLog.length = 0; btw = null; render(); return; } // ctrl+x: forget every side question
        if (s === "\x15") { btw.input = ""; render(); return; }                 // ctrl+u
        if (s === "\x7f" || s === "\b") { btw.input = [...(btw.input || "")].slice(0, -1).join(""); render(); return; }
        if (s === "\r" || s === "\n") { const q = (btw.input || "").trim(); if (/^\/[a-z]/i.test(q) && allCmds().some((c) => c[0] === sideName(q))) { btw = null; if (busy && !isInstant(q)) nextQueue.push(q); else handleSlash(q); render(); return; } if (q) askBtw(q); else { btw = null; render(); } return; } // a /command runs as one (never sent to the model as a question); else send the follow-up, or close
        if (s === "\x1b") { if (btw.input) btw.input = ""; else btw = null; render(); return; }
        if (s === "\x03") { btw = null; render(); return; }
        const typed = s.replace(/\x1b\[20[01]~/g, "").replace(/[\r\n\t]+/g, " "); // typed text or a paste → the follow-up field
        if (typed && !/[\x00-\x1f\x7f]/.test(typed)) { btw.input = (btw.input || "") + typed; render(); }
        return; // overlay owns the keyboard
      }
      // ---- the Agents transcript overlay owns the keyboard while open ----
      if (agentView) {
        const a = agents[agentView.i];
        if (!a) { agentView = null; render(); return; }
        const pg = Math.max(1, rows() - 8);
        if (isMouse) { const mm = /^\x1b\[<(\d+);/.exec(s); if (mm && (+mm[1] & ~3) === 64) { agentView.scroll = Math.max(0, agentView.scroll + ((+mm[1] & 1) ? -3 : 3)); render(); } return; } // wheel
        if (s === "\x1b[A" || s === "\x1bOA" || s === "k") { agentView.scroll++; render(); return; }                               // up = back in time
        if (s === "\x1b[B" || s === "\x1bOB" || s === "j") { agentView.scroll = Math.max(0, agentView.scroll - 1); render(); return; }
        if (s === "\x1b[5~") { agentView.scroll += pg; render(); return; }
        if (s === "\x1b[6~") { agentView.scroll = Math.max(0, agentView.scroll - pg); render(); return; }
        if (s === "\x1b[H" || s === "\x1b[1~" || s === "g") { agentView.scroll = 1e9; render(); return; } // home: the brief
        if (s === "\x1b[F" || s === "\x1b[4~" || s === "G") { agentView.scroll = 0; render(); return; }  // end: latest
        if (s === "[" || s === "\x1b[D" || s === "\x1bOD") { if (agentView.i > 0) agentView = { i: agentView.i - 1, scroll: 0 }; render(); return; } // prev agent
        if (s === "]" || s === "\x1b[C" || s === "\x1bOC") { if (agentView.i < agents.length - 1) agentView = { i: agentView.i + 1, scroll: 0 }; render(); return; } // next agent
        if (s === "\x19" || s === "c" || s === "C") { const txt = String(a.result || ""); if (txt) { try { out.write("\x1b]52;c;" + Buffer.from(txt).toString("base64") + "\x07"); } catch (_) {} } render(); return; } // copy the agent's result
        if ((s === "s" || s === "S") && a.status === "run") { stopAgent(a); render(); return; }
        if (s === "\r" || s === "\n" || s === "\x1b" || s === "\x03" || s === "q") { const back = agentView.i; agentView = null; agentSel = Math.min(back, agents.length - 1); render(); return; } // back to the list, same row focused
        return; // the agent view owns the keyboard
      }
      // ---- the /effort slider owns the keyboard while open ----
      if (pendingEffort) {
        if (isMouse) return;
        if (s === "\x1b[C" || s === "\x1bOC" || s === "l") { pendingEffort.sel = Math.min(EFFORT_LEVELS.length - 1, pendingEffort.sel + 1); render(); return; }
        if (s === "\x1b[D" || s === "\x1bOD" || s === "h") { pendingEffort.sel = Math.max(0, pendingEffort.sel - 1); render(); return; }
        if (s === "\r" || s === "\n") { const lv = EFFORT_LEVELS[pendingEffort.sel][0]; pendingEffort = null; effort = lv; saveSetting("effort", lv); transcript.push({ role: "system", text: "effort set to " + bold(lv) + gray("  (saved — applies to the claude engine)") }); render(); return; }
        if (s === "s" || s === "S") { const lv = EFFORT_LEVELS[pendingEffort.sel][0]; pendingEffort = null; effort = lv; transcript.push({ role: "system", text: "effort " + bold(lv) + gray("  (this session only — not saved)") }); render(); return; }
        if (s === "\x1b" || s === "\x03") { pendingEffort = null; render(); return; }
        return; // picker owns the keyboard
      }
      // ---- the model's ask_user card owns the keyboard until the user picks ----
      // (sits above the busy/menu handling: the loop is paused awaiting the pick).
      if (pendingAsk) {
        if (isMouse) return; // swallow mouse while choosing (no accidental scroll/edit)
        const r = Ask.askKey(pendingAsk, s);
        if (r.cancelled) { const p = pendingAsk; pendingAsk = null; p.resolve({ cancelled: true }); render(); return; }
        if (r.typing) { pendingAsk.input = true; pendingAsk.typed = true; if (pendingAsk.text == null) pendingAsk.text = ""; pendingAsk.placeholder = pendingAsk.placeholder || "type your answer"; render(); return; } // "type a different answer" row → drop into a free-text field
        if (r.done) { const p = pendingAsk; pendingAsk = null; p.resolve(r); render(); return; } // r carries value/index (single), indices/values (multi) or value+typed (text)
        if (r.sel != null) pendingAsk.sel = r.sel; if (r.pick != null) pendingAsk.pick = r.pick; if (r.picked) pendingAsk.picked = r.picked; if (r.text != null) pendingAsk.text = r.text;
        render(); return;
      }
      // ---- Agents panel has the keyboard (arrowed down into it from the composer) ----
      if (agentSel >= 0 && agents.length) {
        if (isMouse) return;
        const r = Agents.panelKey({ sel: agentSel }, s, agents.length);
        if (r.leave) { agentSel = -1; render(); return; }
        if (r.open != null) { agentView = { i: r.open, scroll: 0 }; agentSel = -1; render(); return; }
        if (r.stop != null) { stopAgent(agents[r.stop]); render(); return; }
        if (r.clear) { agents = agents.filter((a) => a.status === "run"); if (!agents.length) agentSel = -1; else agentSel = Math.min(agentSel, agents.length - 1); render(); return; }
        if (r.sel != null) agentSel = r.sel;
        render(); return;
      }
      if (agentSel >= 0 && !agents.length) agentSel = -1; // the last agent was cleared out from under the focus

      // ---- reverse-i-search owns the keyboard while active (mouse still works) ----
      if (composer.searchMode && !isMouse) {
        const eff = Composer.feed(composer, s, { busy }); flush(); menuSel = 0;
        if (eff.type === "interrupt" && busy && ctl && ctl.kill) ctl.kill();
        render(); return;
      }

      // ---- bracketed paste: keep newlines, collapse a large paste to a marker ----
      if (isPaste && !isMouse) {
        const pr = composer.paste(s.replace(/[ \t\r\n]+$/, "")); flush(); menuSel = 0; scroll = 0;
        const rep = pr && pr.report;
        if (rep && rep.truncated) { const saved = Composer.saveDroppedTail(rep.droppedTail); pasteNotice = rep.droppedBytes + " bytes over the cap " + (saved ? "saved to " + saved : "dropped"); }
        else pasteNotice = rep && rep.flagged ? rep.reasons.join(" · ") : "";
        render(); return;
      }

      // ---- Ctrl+V: paste from the system clipboard, an image as [Image#N] ----
      if (s === "\x16" && !isMouse) {
        const cb = readClipboard();
        if (cb.image) {
          try { const dir = ensureNexusDir(cwd, "pastes"); const fp = path.join(dir, "paste-" + Date.now() + ".png"); fs.writeFileSync(fp, cb.image); composer.insert("[Image#" + imgKey(fp) + "]"); flush(); }
          catch (e) { pasteNotice = "could not save the pasted image: " + e.message; }
        } else if (cb.text) { const pr = composer.paste(cb.text.replace(/[ \t\r\n]+$/, "")); flush(); const rep = pr && pr.report; pasteNotice = rep && rep.flagged ? rep.reasons.join(" · ") : ""; }
        else transcript.push({ role: "system", dismissable: true, text: cb.error }); // too long for the hint bar, which clips it
        menuSel = 0; scroll = 0; render(); return;
      }

      // ---- mouse (SGR): drive menus / scroll / click zones ----
      if (isMouse) { const m = /\[<(\d+);(\d+);(\d+)([Mm])/.exec(s); if (m) { const btn = +m[1], mcol = +m[2], mrow = +m[3], press = m[4] === "M"; const mm = slashMatches(); const am = mm.length ? [] : argMatches(); const cm = mm.length ? mm : am; if (btn === 64) { if (cm.length) menuSel = Math.max(0, menuSel - 1); else scroll += 3; render(); } else if (btn === 65) { if (cm.length) menuSel = Math.min(cm.length - 1, menuSel + 1); else scroll = Math.max(0, scroll - 3); render(); } else if (btn === 0 && press) { const z = clickZones.find((z) => z.row === mrow && mcol >= z.c0 && mcol <= z.c1); if (z) { if (z.kind === "link") { const okd = openLink(z.url); linkNotice = { text: (okd ? "opened " : "can't open ") + z.url, ok: okd }; setTimeout(() => { linkNotice = null; render(); }, 3000); render(); } else if (z.kind === "toggle") { navOpen = true; render(); } else if (z.kind === "close") { navOpen = false; render(); } else if (z.kind === "run") { navOpen = false; if (!busy) { input = ""; curPos = 0; composer.text = ""; composer.cursor = 0; menuSel = 0; scroll = 0; handleSlash(z.cmd); } render(); } } } } return; }

      // ---- mode / expand (don't touch the buffer) ----
      if (s === "\x1b[Z") { mode = (mode + 1) % MODES.length; saveSetting("mode", mode); render(); return; } // shift+tab
      if (s === "\x0f") { expanded = !expanded; render(); return; }      // ctrl+o
      if (compact.on && (s === "\x1b" || s === "\x03")) { cancelCompact(); return; } // Esc / Ctrl+C stops a compaction

      // ---- Esc dismisses an open popup before the composer's own Esc handling ----
      if (s === "\x1b" && navOpen) { navOpen = false; render(); return; }
      if (s === "\x1b" && argMatches().length) { const sp = input.indexOf(" "); if (sp > 0) { input = input.slice(0, sp) + " "; curPos = input.length; } menuSel = 0; render(); return; }
      // Extra Escs right after a stop belong to that stop: two of them must not rewind the
      // turn's files or clear the prompt that just came back. One quiet second ends this.
      if (s === "\x1b" && !busy && !slashMatches().length && Date.now() - _stopTs < 1000) { _stopTs = Date.now(); _lastEscTs = 0; render(); return; }
      // Esc on an idle empty buffer closes the last pop-up info panel — one flagged
      // dismissable (/help, /keys, /settings…), like closing an overlay in Claude Code.
      // Other command output stays in the transcript, /export and the saved session.
      if (s === "\x1b" && !busy && !input.length && !slashMatches().length) {
        const now = Date.now(); const _last = transcript[transcript.length - 1];
        if (_last && _last.dismissable) { transcript.pop(); clearPending = false; scroll = 0; _lastEscTs = 0; render(); return; } // a dismiss is not the first half of a rewind
        // double-Esc = rewind (Claude Code): undo the last turn's file changes
        // (reversible with /redo) and put that prompt back in the box to edit.
        if (now - _lastEscTs < 650 && checkpoints.length) {
          _lastEscTs = 0;
          const ck = checkpoints[checkpoints.length - 1]; const nowTree = nexusCheckpoint(cwd); const ok = nexusRestore(cwd, ck.tree, ck.paths); if (ok) checkpoints.pop(); if (ok && nowTree) redoStack.push({ tree: nowTree, before: ck.tree, label: ck.label, paths: ck.paths });
          let ui = -1; for (let i = transcript.length - 1; i >= 0; i--) { if (transcript[i].role === "user" && transcript[i].text) { ui = i; break; } }
          if (ui >= 0) { input = transcript[ui].text; curPos = input.length; composer.text = input; composer.cursor = curPos; composer.histIndex = history.length; }
          transcript.push({ role: "system", dismissable: true, text: ok ? gray("rewound — restored files from before \"" + (ck.label || "last turn") + "\"" + keptNote() + "; prompt is back in the box to edit · /redo re-applies") : gray("rewound the prompt; the files could not be restored (git error), the checkpoint is kept for /undo") });
          try { saveSession(); } catch (_) {} // a resume must show the rewound state, not the turn that was undone
          scroll = 0; render(); return;
        }
        _lastEscTs = now; render(); return;
      }

      // ---- slash / arg menu open: arrows + page keys drive the menu ----
      const _mm = slashMatches(); const _am = _mm.length ? [] : argMatches(); const cm = _mm.length ? _mm : _am;
      const isUp = s === "\x1b[A" || s === "[A", isDown = s === "\x1b[B" || s === "[B";
      if (cm.length) {
        if (isUp) { menuSel = Math.max(0, menuSel - 1); render(); return; }
        if (isDown) { menuSel = Math.min(cm.length - 1, menuSel + 1); render(); return; }
        if (s === "\x1b[5~" || s === "[5~") { menuSel = Math.max(0, menuSel - page); render(); return; }
        if (s === "\x1b[6~" || s === "[6~") { menuSel = Math.min(cm.length - 1, menuSel + page); render(); return; }
      } else {
        if (s === "\x1b[5~" || s === "[5~") { scroll += page; render(); return; }           // PageUp
        if (s === "\x1b[6~" || s === "[6~") { scroll = Math.max(0, scroll - page); render(); return; } // PageDown
      }

      // ---- Ctrl+P / Ctrl+N: history recall (readline), so ↑/↓ on an empty buffer
      // can stay free to scroll the transcript in the default mouse-off mode ----
      if (!cm.length) {
        if (s === "\x10") { composer.text = input; composer.cursor = curPos; composer.historyPrev(); input = composer.text; curPos = composer.cursor; hIdx = composer.histIndex; menuSel = 0; render(); return; } // Ctrl+P
        if (s === "\x0e") { composer.text = input; composer.cursor = curPos; composer.historyNext(); input = composer.text; curPos = composer.cursor; hIdx = composer.histIndex; menuSel = 0; render(); return; } // Ctrl+N
      }

      // ---- "o" on an empty prompt opens the address an AI's command wanted to open. It is typed as
      // usual and opens only if nothing follows, so a message starting with "o" is never lost ----
      if (s === "o" && pendingLink && !input && !cm.length) {
        const l = pendingLink, go = () => { pendingLink = null; linkNotice = { text: (openAddress(l.url) ? "opened " : "could not open ") + l.url, ok: true }; const n = linkNotice; setTimeout(() => { if (linkNotice === n) { linkNotice = null; render(); } }, 2500); render(); };
        if (composer.vim && composer.vimMode === "normal") { go(); return; }
        setTimeout(() => { if (pendingLink !== l || composer.text !== "o") return; input = ""; curPos = 0; composer.text = ""; composer.cursor = 0; go(); }, 350);
      }
      // ---- during a turn: Esc / Ctrl+C interrupt; other keys buffer & queue ----
      if (busy) {
        // Ctrl+X / Ctrl+S — "send now": queue the current draft (if any) at the
        // front, then interrupt the running turn so it starts immediately instead
        // of waiting for the turn to finish. With nothing drafted it just runs the
        // existing queue now.
        if (s === "\x18" || s === "\x13") {
          const v = (composer.submit() || "").trim(); flush(); hIdx = composer.histIndex; input = ""; curPos = 0; menuSel = 0;
          // a side command (/btw, /cost, /find...) never waits in the queue or stops the turn: it opens now
          if (v && isInstant(v)) { handleSlash(v); render(); return; }
          if (v) nextQueue.unshift(v);
          if (!nextQueue.length) { pasteNotice = "nothing to send yet — type a prompt, then Ctrl+X/Ctrl+S to run it now"; render(); return; }
          // Every press stops whatever is running and starts the next prompt in line, as often
          // as the user wants. A press while the turn is still stopping adds nothing new.
          if (ctl && ctl.kill) { const again = ctl.sendNow; ctl.sendNow = true; ctl.kill(); if (!again) transcript.push({ role: "system", text: "sending the next queued prompt now — interrupting the current turn" }); }
          render(); return;
        }
        // the menu stays usable mid-turn: Esc dismisses it (not the turn), Tab
        // completes, Enter queues the highlighted command to run after the turn
        if (cm.length && s === "\x1b") { input = ""; curPos = 0; menuSel = 0; render(); return; }
        if (cm.length && s === "\t") { if (_mm.length) { input = (_mm[menuSel] || _mm[0])[0] + " "; refreshArgCache(); } else { const sp = input.indexOf(" "); input = input.slice(0, sp) + " " + (_am[menuSel] || _am[0])[0] + " "; } curPos = input.length; menuSel = 0; render(); return; }
        if (_mm.length && (s === "\r" || s === "\n")) { const t = (_mm[menuSel] || _mm[0])[0]; if (t === "/btw") { input = "/btw "; curPos = input.length; composer.text = input; composer.cursor = curPos; menuSel = 0; render(); return; } if (isInstant(t)) { input = ""; curPos = 0; menuSel = 0; handleSlash(t); return; } nextQueue.push(t); input = ""; curPos = 0; menuSel = 0; render(); return; }
        if (s === "\x1b" || s === "\x03") { if (ctl && ctl.kill) { ctl.kill(); transcript.push({ role: "system", text: "interrupting current turn…" }); } render(); return; }
        if (isDown && agentSel < 0 && !agentView && agents.length && !input) { agentSel = 0; render(); return; } // Down on an empty prompt drops focus into the Agents panel
        if (isUp || isDown) { arrowVert(isUp ? -1 : 1); return; }       // same as idle: visual row, then history / queued recall
        // Full composer editing mid-turn (arrows, word moves, Ctrl+U/K/W, undo…);
        // Enter queues the draft instead of sending it.
        const eff = Composer.feed(composer, s, { busy: false }); flush();
        switch (eff.type) {
          case "submit": { const t = (eff.text || "").trim(); if (t && isInstant(t)) { input = ""; curPos = 0; composer.text = ""; composer.cursor = 0; composer.histIndex = history.length; composer.draft = ""; menuSel = 0; handleSlash(t); return; } if (t) nextQueue.push(t); input = ""; curPos = 0; composer.text = ""; composer.cursor = 0; composer.histIndex = history.length; composer.draft = ""; menuSel = 0; render(); return; }
          case "confirm-submit": pasteNotice = "shell-looking paste — press Enter again to queue"; render(); return;
          case "home-scroll": scroll += 100000; render(); return;
          case "end-scroll": scroll = 0; render(); return;
          case "redraw": lastLines = null; render(); return;
          case "help": composer.insert("?"); flush(); render(); return; // no help overlay mid-turn: '?' is just text
          case "exit": case "exit-confirm": case "editor": case "none": return; // never quit / spawn an editor under a running turn
          default: menuSel = 0; render(); return;
        }
      }

      // ---- Tab: completion (highlighted slash command, arg, or @file path) ----
      if (s === "\t") {
        const mm = slashMatches(); if (mm.length) { input = (mm[menuSel] || mm[0])[0] + " "; curPos = input.length; menuSel = 0; refreshArgCache(); render(); return; }
        const am = argMatches(); if (am.length) { const sp = input.indexOf(" "); const cmd = input.slice(0, sp); input = cmd + " " + (am[menuSel] || am[0])[0] + " "; curPos = input.length; menuSel = 0; render(); return; }
        // @path completion at the CARET (mid-line works), with quoting for spaces:
        // @my<Tab> → @"my dir/   (a name with a space is written @"…", which the
        // @-expansion understands), and a unique file closes the quote.
        const _pre = input.slice(0, curPos);
        const at = _pre.match(/@"([^"]*)$/) || _pre.match(/@([^\s"]*)$/);
        if (at) { try { const quoted = at[0][1] === '"'; const pt = at[1]; const dir = pt.includes("/") ? pt.slice(0, pt.lastIndexOf("/") + 1) : ""; const bpart = pt.includes("/") ? pt.slice(pt.lastIndexOf("/") + 1) : pt; const matches = fs.readdirSync(path.resolve(cwd, dir || ".")).filter((e) => e.startsWith(bpart)).sort(); const r = completePath(matches, bpart); if (r) { const full = dir + r.value; const q = quoted || /\s/.test(full); let tok = "@" + (q ? '"' : "") + full; if (r.unique) { const isDir = fs.statSync(path.resolve(cwd, full)).isDirectory(); tok += isDir ? "/" : (q ? '"' : "") + (input[curPos] === " " ? "" : " "); } input = _pre.slice(0, at.index) + tok + input.slice(curPos); curPos = at.index + tok.length; } } catch (_) {} render(); }
        return;
      }

      if (isDown && agentSel < 0 && !agentView && agents.length && !input) { agentSel = 0; render(); return; } // Down on an empty prompt drops focus into the Agents panel
      if ((isUp || isDown) && !(composer.vim && composer.vimMode === "normal")) { arrowVert(isUp ? -1 : 1); return; }

      // ---- everything else: the pure composer key dispatch (lib/cli/composer.js) ----
      const wasSlash = input[0] === "/";
      const eff = Composer.feed(composer, s, { busy: false }); flush();
      switch (eff.type) {
        case "none": return;                                             // not consumed (e.g. a lone Esc awaiting a second)
        case "redraw": lastLines = null; render(); return;               // ctrl+l
        case "editor": openEditor(); return;                             // ctrl+g
        case "help": handleSlash("/keys"); render(); return;             // '?' on an empty buffer
        case "home-scroll": scroll += 100000; render(); return;          // Home on empty buffer -> top
        case "end-scroll": scroll = 0; render(); return;                 // End on empty buffer -> latest
        case "history-up": { composer.text = input; composer.cursor = curPos; hIdx = composer.histIndex; if (history.length) { composer.historyPrev(); flush(); hIdx = composer.histIndex; } menuSel = 0; render(); return; } // Up recalls input history (Claude Code). The composer only emits this when the caret falls off the TOP of a multi-line draft; inside it, Up moves a line. Scroll the transcript with the wheel or PageUp. Sync input→model first so the live draft is saved on the first Up, matching Ctrl+P.
        case "history-down": { composer.text = input; composer.cursor = curPos; composer.historyNext(); flush(); hIdx = composer.histIndex; menuSel = 0; render(); return; }                                                  // Down walks input history back toward the live draft (Claude Code). Transcript scroll is the wheel / PageDown.
        case "interrupt": if (ctl && ctl.kill) { ctl.kill(); transcript.push({ role: "system", text: "interrupting current turn…" }); } render(); return;
        case "exit": cleanup(); resolve(); return;                       // ctrl+d empty / 2nd ctrl+c
        case "exit-confirm": { const _n = { text: "Press Ctrl+C again to exit", ok: false }; linkNotice = _n; setTimeout(() => { if (linkNotice === _n) { linkNotice = null; render(); } }, 2000); render(); return; } // a hint, not a transcript line (it ended up in /export and the dashboard)
        case "confirm-submit": pasteNotice = "shell-looking paste — press Enter again to send"; render(); return;
        case "submit": {
          const _am = argMatches(), _part = input.indexOf(" ") > 0 ? input.slice(input.indexOf(" ") + 1).trim() : ""; // the argument menu as the user saw it
          let t = (eff.text || "").trim(); input = ""; curPos = 0; composer.text = ""; composer.cursor = 0; const pick = menuSel; menuSel = 0;
          if (_am.length && !/\s/.test(_part) && (pick > 0 || (_part && !/^\d+$/.test(_part) && !_am.some((it) => it[0].toLowerCase() === _part.toLowerCase())))) t = t.slice(0, t.indexOf(" ")) + " " + (_am[pick] || _am[0])[0]; // Enter takes the highlighted argument (typed "/engine gem" runs gemini), unless what you typed is already exact or a number
          if (/^\/(exit|quit|q)$/i.test(t)) { cleanup(); resolve(); return; }
          if (t.startsWith("/")) { let cmd = t; if (!/\s/.test(t)) { const mm = fuzzyCmds(t); if (mm.length) cmd = (mm[pick] || mm[0])[0]; } handleSlash(cmd); render(); return; }
          if (t[0] === "!" && t.length > 1) { runBang(t.slice(1).trim()); render(); return; }
          { const nt = noteText(t); if (nt !== null) { addMemory(nt); render(); return; } } // one "#" line is a note; a pasted "# Title" doc or #include goes to the model
          if (t) { submit(t); return; }
          render(); return;
        }
        default: // "render" / "newline" and all cursor/edit ops
          menuSel = 0;
          if (!wasSlash && input === "/" && input.length === 1) refreshArgCache(); // first "/" primes the arg cache
          render(); return;
      }
    } catch (err) { busy = false; try { transcript.push({ role: "system", text: "internal error: " + (err && err.message || err) }); render(); } catch (_) {} } });
    out.on("resize", onResize);
    if (typeof out._refreshSize === "function") { sizePoll = setInterval(() => { try { out._refreshSize(); } catch (_) {} }, 500); if (sizePoll.unref) sizePoll.unref(); } // emits "resize" only when the size really changed
    // ---- boot ----
    // No animation, no starfield, no latency: render the compact header (see the
    // "art" transcript row) straight away. fastBoot/NO_MOTION kept for parity.
    finishBoot();
    if (!fastBoot && useColor && transcript.length === 1 && transcript[0].role === "art") {
      let step = 0;
      const intro = setInterval(() => { step++; markLit = MARK_ORBIT[step % MARK_ORBIT.length]; if (step >= MARK_ORBIT.length) { clearInterval(intro); markLit = 3; } try { render(); } catch (_) { clearInterval(intro); } }, 170);
      if (intro.unref) intro.unref();
    }
  });
}
// add `.nexus/` to .gitignore (Nexus's state dir shouldn't clutter git); returns true if it added it
// Tighten permissions on .nexus so another local account on a shared host cannot
// read config/session files that may hold engine API keys or conversation text.
// Directory -> 0700 (owner only), sensitive files -> 0600. Best-effort and
// no-op on platforms (e.g. Windows) where chmod has no effect.
function secureNexus(cwd) {
  try {
    const fs = require("fs"), path = require("path");
    const dir = path.join(cwd, ".nexus");
    if (!fs.existsSync(dir)) return;
    try { fs.chmodSync(dir, 0o700); } catch (_) {}
    const sensitive = ["config.json", "session.json", "session.log", "usage.jsonl", "mcp.json", "permissions.json", "todos.json", "plan.json", "index.json", "snippets.json"];
    for (const f of sensitive) {
      const p = path.join(dir, f);
      try { if (fs.existsSync(p)) fs.chmodSync(p, 0o600); } catch (_) {}
    }
  } catch (_) {}
}
function gitignoreNexus(cwd) {
  try {
    const fs = require("fs"), path = require("path");
    if (!fs.existsSync(path.join(cwd, ".git"))) return false;
    const gi = path.join(cwd, ".gitignore");
    let cur = ""; try { cur = fs.readFileSync(gi, "utf8"); } catch (_) {}
    if (/(^|\n)\.nexus\/?(\r?\n|$)/.test(cur)) return false;
    fs.writeFileSync(gi, cur + (cur && !cur.endsWith("\n") ? "\n" : "") + ".nexus/\n");
    return true;
  } catch (_) { return false; }
}
function nexusInit() {
  const fs = require("fs"), path = require("path");
  const cwd = process.cwd(), NEXUS = path.join(cwd, ".nexus");
  gitignoreNexus(cwd);
  ensureNexusDir(cwd);
  const mdPath = path.join(NEXUS, "NEXUS.md"), cfgPath = path.join(NEXUS, "config.json");
  const detected = [];
  try { if (fs.existsSync("package.json")) { const p = JSON.parse(stripBom(fs.readFileSync("package.json", "utf8"))); detected.push("Node project" + (p.name ? " (" + p.name + ")" : "")); if (p.scripts) detected.push("npm scripts: " + Object.keys(p.scripts).slice(0, 8).join(", ")); } } catch (_) {}
  try { if (fs.existsSync("requirements.txt") || fs.existsSync("pyproject.toml") || fs.existsSync("setup.py")) detected.push("Python project"); } catch (_) {}
  try { if (fs.existsSync("Cargo.toml")) detected.push("Rust project"); } catch (_) {}
  try { if (fs.existsSync("go.mod")) detected.push("Go project"); } catch (_) {}
  try { if (fs.existsSync(".git")) detected.push("git repository"); } catch (_) {}
  let created = [];
  if (!fs.existsSync(mdPath)) { fs.writeFileSync(mdPath, "# Nexus project instructions\n\nNexus loads this file at the start of every session. Describe the project, conventions, and how to build/run/test it so the agent has context.\n\n## Project\n" + (detected.length ? detected.map((d) => "- " + d).join("\n") : "- (describe your project here)") + "\n\n## Conventions\n- (code style, patterns to follow, things to avoid)\n\n## Build / run / test\n- (commands to build, run, and test)\n"); created.push("NEXUS.md"); }
  if (!fs.existsSync(cfgPath)) { fs.writeFileSync(cfgPath, JSON.stringify({ engine: hasBin("claude") ? "claude" : "ollama", model: process.env.DARKNODE_MODEL || "" }, null, 2) + "\n"); created.push("config.json"); }
  secureNexus(cwd);
  banner(); h1("Nexus initialized");
  created.forEach((f) => console.log("  " + green("created ") + ".nexus/" + f));
  if (!created.length) console.log("  " + gray("already initialized (.nexus/ exists)"));
  if (detected.length) console.log("\n  " + gray("detected: ") + detected.join(gray(" · ")));
  console.log("\n  " + bold("Next steps"));
  console.log("    " + cyan("darknode nexus") + gray("                 start a chat session"));
  console.log("    " + cyan("darknode nexus run \"<goal>\"") + gray("     autonomous multi-step run"));
  console.log("    " + gray("edit ") + ".nexus/NEXUS.md" + gray(" to give the agent project context") + "\n");
}
function usage() {
  banner();
  console.log(wrapHelp(`  ${bold("USAGE")}
    darknode [command] [args]         run a command, or just ${cyan("darknode")} for the interactive menu

  ${bold("QUICK START")} ${gray("— new here? try one of these")}
    ${cyan("darknode nexus")}                    ${gray("★ AI coding agent in your terminal (cloud or free local model)")}
    ${cyan("darknode scan")} <host>              ${gray("fast port scan of this machine or a host you have verified")}
    ${cyan("darknode")}                          ${gray("browse every tool from an interactive menu")}
    ${cyan("darknode docs quickstart")}          ${gray("the full getting-started guide")}
${gray("    No AI engine yet? Free & private, runs on your machine:")}
    install Ollama from ${cyan("https://ollama.com/download")}
    ${gray("$")} ollama pull qwen2.5-coder

  ${bold("COMMANDS")}
${renderCommands(COMMAND_GROUPS, { color: cyan, cheats: Object.keys(CHEATS).join(", ") })}

  ${bold("OPTIONS")}
    -h, --help                        show this help
    -v, --version [--short]           show version (--short: just the number)
    NO_COLOR=1 / FORCE_COLOR=1        disable / force colored output
    DARKNODE_FAST, NO_MOTION          skip the nexus boot animation
    DARKNODE_NO_DEFAULT_MCP=1         don't auto-connect bundled MCP servers
    DARKNODE_TRUST_REPO=1             trust this repo's hooks / MCP config

  ${bold("EXAMPLES")}
    ${gray("$")} darknode nexus                            ${gray("# open the AI coder (chat)")}
    ${gray("$")} darknode nexus "add tests to server.js"   ${gray("# one-shot AI task")}
    ${gray("$")} darknode scan 127.0.0.1 top               ${gray("# port scan this machine")}
    ${gray("$")} darknode verify example.com               ${gray("# prove you own a domain")}

  ${gray("For defending systems you own or are authorized to protect. Active scans (scan, nmap, nuclei, fuzz,")}
  ${gray("subrecon) run only on this machine or targets you prove you own, and every scan is logged (darknode scanlog).")}
  ${gray("Darknode cannot stop other programs, scripts or AI agents you run yourself; you are responsible for those.")}
`, process.stdout.columns || 80)); // wrapped to the terminal: a long row hard-wrapped mid-word into column 0
}

// ---------- entry ----------
process.on("SIGINT", () => { if (tuiActive) return; console.log("\n  " + gray("interrupted — stay sharp.") + "\n"); process.exit(130); });
const args = process.argv.slice(2);
// The CLI ships two bins: `darknode` (full platform) and `nexus` (the AI agent).
// When invoked as `nexus`, every command is scoped to the agent, so `nexus run …`,
// `nexus overnight …`, `nexus agents …` work the same as `darknode nexus …`, and a
// bare `nexus` drops straight into the agent TUI (handled in the args.length===0 branch).
const _binName = require("path").basename(process.argv[1] || "", ".js");
// (-h/--help also go to nexus: its help, not the darknode command list, is what a nexus user needs)
if (_binName === "nexus" && args.length && !["-v", "--version"].includes(args[0]) && args[0] !== "nexus") {
  args.unshift("nexus");
}
if (args[0] === "-v" || args[0] === "--version") {
  console.log((_binName === "nexus" ? "nexus " : "darknode ") + VERSION);
  if (!args.includes("--short")) {
    console.log(gray("  node " + process.version + " · " + process.platform + "/" + process.arch));
    const inst = ENGINE_ORDER.filter((e) => e !== "ollama" && engineAvail(e));
    if (engineAvail("ollama")) inst.push("ollama (local)");
    console.log(gray("  AI engines: " + (inst.length ? inst.join(", ") : "none installed")));
  }
  process.exit(0);
}
else if (args.length === 0) {
  // If launched as "nexus" (not "darknode"), go straight to TUI
  const binName = require("path").basename(process.argv[1], ".js");
  if (binName === "nexus") cli(["nexus", "--tui"]).then(() => process.exit(process.exitCode || 0)).catch((e) => { console.error("  " + red("error: " + e.message)); process.exit(1); });
  else if (process.env.DARKNODE_ENGAGEMENT) { console.error("  " + red("interactive menu is disabled in engagement mode (ungated). Use: darknode <gated command> …")); process.exit(1); }
  else mainMenu();
}
else if (args[0] === "-h" || args[0] === "--help" || (args[0] === "help" && args.length === 1)) usage(); // `darknode help` is what the unknown-command hint tells people to run
else cli(args).then(() => process.exit(process.exitCode || 0)).catch((e) => { console.error("  " + red("error: " + e.message)); process.exit(1); });
