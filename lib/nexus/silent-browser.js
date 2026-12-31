"use strict";
// ============================================================================
// silent-browser — keeps an AI from opening a window or taking focus while the
// user works. Pure rules; the socket, the popup and the processes live in
// browser-host.js, and browser-mcp.js is the small go-between that runs in front
// of a browser MCP server.
//
//   silent   the AI's browser is invisible; the user's real browser needs a yes
//   ask      a yes is needed before any browser starts
//   visible  nothing is changed
//
// prepareServer() is the ONE place a browser MCP server is rewritten. mcpConnect()
// and buildEngineMcpServers() both call it, so every engine gets the same rules.
// It returns a new spec for this run and never touches a config file.
// ============================================================================
const fs = require("fs");
const path = require("path");

const MODES = ["silent", "ask", "visible"];
const normMode = (v) => { const s = String(v == null ? "" : v).trim().toLowerCase(); return MODES.includes(s) ? s : ""; };

// Tested versions, used by the MCP catalog instead of @latest.
const PINNED = { cdt: "chrome-devtools-mcp@1.17.0", pw: "@playwright/mcp@0.0.88" };

// ---- which server is this? By package name, never by the label the user gave it --------------
const PKG = [["cdt", "chrome-devtools-mcp"], ["pw", "@playwright/mcp"], ["pup", "@modelcontextprotocol/server-puppeteer"]];
const BIN = { "chrome-devtools-mcp": "cdt", "playwright-mcp": "pw", "mcp-server-playwright": "pw", "mcp-server-puppeteer": "pup" };
const LABEL = { cdt: "Chrome DevTools", pw: "Playwright", pup: "Puppeteer" };
const MENTION = /(?:npm:|github:[\w.-]+\/)?(?:chrome-devtools-mcp|@playwright\/mcp|@modelcontextprotocol\/server-puppeteer|mcp-server-playwright|playwright-mcp|mcp-server-puppeteer)(?:@[\w.^~<>=*+-]+)?/;

function kindOf(word) {
  const w = String(word).replace(/\\/g, "/").replace(/^(?:npm:|github:[\w.-]+\/)/, "");
  for (const [k, p] of PKG) {
    if (w === p) return { kind: k, version: "" };
    if (w.startsWith(p + "@") && !w.includes("/", p.length)) return { kind: k, version: w.slice(p.length + 1) };
    if (w.includes("/node_modules/" + p + "/")) return { kind: k, version: "" };
  }
  const b = w.split("/").pop().replace(/\.(cmd|exe|ps1|js|mjs|cjs)$/i, "");
  return Object.prototype.hasOwnProperty.call(BIN, b) ? { kind: BIN[b], version: "" } : null;
}

// -> null, or { kind, version, at, inShell }. `at`: index in args of the word that names the
// server (-1 = the command itself); its own flags come after it. inShell: args[at] is a whole
// shell command line (sh -c "npx ...").
function identify(spec) {
  if (!spec || !spec.command) return null;
  const words = [String(spec.command)].concat((spec.args || []).map(String));
  if (/^(docker|podman)(\.exe)?$/i.test(path.basename(words[0]))) return null; // a container has no screen to open a window on
  for (let i = 0; i < words.length; i++) {
    const k = kindOf(words[i].replace(/^--package=/, ""));
    if (k) {
      // npx -p <package> <binary>: the server's flags follow the binary
      if (/^--package=/.test(words[i]) || words[i - 1] === "-p" || words[i - 1] === "--package") { for (let j = i + 1; j < words.length; j++) if (kindOf(words[j])) { i = j; break; } }
      return Object.assign(k, { at: i - 1, inShell: false });
    }
    if (i && /\s/.test(words[i])) { const m = MENTION.exec(words[i]); const s = m && kindOf(m[0]); if (s) return Object.assign(s, { at: i - 1, inShell: true }); }
  }
  return null;
}

// ---- the server's own flags --------------------------------------------------------------------
const camel = (s) => s.replace(/-([a-z])/gi, (_, c) => c.toUpperCase());
const SHORT = { u: "browserUrl", w: "wsEndpoint", e: "executablePath" };
function parseFlags(args) {
  const out = {};
  for (let i = 0; i < args.length; i++) {
    const m = /^--?([A-Za-z][\w-]*)(?:=([\s\S]*))?$/.exec(args[i]); if (!m) continue;
    let k = camel(m[1]), v = m[2];
    if (args[i][1] !== "-" && SHORT[k]) k = SHORT[k];
    if (v === undefined && args[i + 1] !== undefined && !/^-/.test(args[i + 1])) v = args[i + 1];
    out[k] = v === undefined ? true : v;
  }
  return out;
}
const on = (v) => v !== undefined && !/^(false|0|no|)$/i.test(String(v));
const readJson = (f, cwd) => { try { return JSON.parse(fs.readFileSync(path.resolve(cwd || ".", String(f)), "utf8").replace(/^\uFEFF/, "")) || {}; } catch (_) { return {}; } };

// What the user's own settings say, wherever they put them: flags, environment, a config file.
function facts(kind, flags, env, cwd) {
  env = env || {};
  if (kind === "cdt") {
    const f = Object.assign({}, flags.config ? readJson(flags.config, cwd) : {}, flags);
    const real = on(f.autoConnect) ? "--autoConnect" : on(f.browserUrl) ? "--browserUrl" : on(f.wsEndpoint) ? "--wsEndpoint" : "";
    return { real, profile: on(f.userDataDir) };
  }
  if (kind === "pw") {
    const c = flags.config || env.PLAYWRIGHT_MCP_CONFIG ? readJson(flags.config || env.PLAYWRIGHT_MCP_CONFIG, cwd) : {}, b = c.browser || {};
    const extension = on(flags.extension) || on(env.PLAYWRIGHT_MCP_EXTENSION) || c.extension === true;
    const cdp = on(flags.cdpEndpoint) || on(env.PLAYWRIGHT_MCP_CDP_ENDPOINT) || !!b.cdpEndpoint, ep = on(flags.endpoint) || on(env.PLAYWRIGHT_MCP_ENDPOINT) || !!b.remoteEndpoint;
    return { real: extension ? "--extension" : cdp ? "--cdp-endpoint" : ep ? "--endpoint" : "", extension, profile: on(flags.userDataDir) || on(env.PLAYWRIGHT_MCP_USER_DATA_DIR) || !!b.userDataDir };
  }
  return { real: "", profile: false };
}

// The oldest release that knows a flag; an older pinned version would refuse to start with it.
const SINCE = { "--backgroundNewPages": [1, 14, 0], "--background": [0, 0, 85] };
function knows(flag, version) {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(version || ""), s = SINCE[flag];
  if (!m || !s) return true; // @latest, a range or no version: browser-mcp.js drops the flag if the server refuses it
  for (let i = 0; i < 3; i++) if (+m[i + 1] !== s[i]) return +m[i + 1] > s[i];
  return true;
}

// Everything known about one server, or null when it is not a browser server.
function inspect(spec, opts) {
  const id = identify(spec); if (!id) return null;
  const args = (spec.args || []).map(String);
  const own = id.inShell ? args[id.at].slice(args[id.at].search(MENTION)).split(/[;|&<>\n]/)[0].split(/\s+/).slice(1) : args.slice(id.at + 1);
  const flags = parseFlags(own);
  return Object.assign(id, { flags }, facts(id.kind, flags, Object.assign({}, (opts && opts.env) || process.env, spec.env || {}), opts && opts.cwd));
}

const NOTE = "This browser is invisible to the user and has no logins: if a site needs a sign-in, ask the user instead of retrying.";
const NOTE_PROFILE = "This browser is invisible to the user and uses its own profile: if a site needs a sign-in, ask the user instead of retrying.";
const NOTE_REAL = "This is the user's own browser, with their tabs and logins: work in new background tabs and leave theirs alone.";

// The one shared rewrite. ctx (from browser-host.js): { mode, sock, node, script, env, cwd }.
function prepareServer(name, spec, ctx) {
  const mode = normMode(ctx && ctx.mode) || "silent";
  if (mode === "visible") return spec;
  const s = inspect(spec, ctx); if (!s) return spec;
  const add = [], maybe = [];
  if (s.real) { // the user's real Chrome: never headless, and no focus stealing once they agree
    const bg = s.kind === "cdt" ? "--backgroundNewPages" : s.extension ? "--background" : "";
    if (bg && !on(s.flags[camel(bg.slice(2))]) && knows(bg, s.version)) maybe.push(bg);
  } else if (mode === "silent" && s.kind !== "pup") {
    add.push("--headless");
    if (!s.profile && !on(s.flags.isolated)) add.push("--isolated"); // without it a second agent fails: "browser is already running"
  }
  const out = Object.assign({}, spec, { args: (spec.args || []).map(String) });
  if (spec.env) out.env = Object.assign({}, spec.env);
  if (s.inShell) out.args[s.at] = out.args[s.at].replace(MENTION, (m) => [m].concat(add, maybe).join(" "));
  else {
    const head = out.args.slice(0, s.at + 1); let tail = out.args.slice(s.at + 1);
    if (add.length) tail = tail.filter((a) => !/^--(no-)?headless(=.*)?$/.test(a)); // "--headless=false" must not undo it
    out.args = head.concat(tail, add, maybe);
  }
  if (s.kind === "pup" && mode === "silent") { // archived, but still in some configs: its only switch is an environment variable
    let lo = {}; try { lo = JSON.parse((spec.env && spec.env.PUPPETEER_LAUNCH_OPTIONS) || "{}") || {}; } catch (_) {}
    out.env = Object.assign({}, out.env, { PUPPETEER_LAUNCH_OPTIONS: JSON.stringify(Object.assign({}, lo, { headless: true })) });
  }
  if (!ctx || !ctx.script) return out;
  const o = { name: String(name), kind: s.kind, sock: ctx.sock || "", real: s.real || undefined, consent: s.real ? "real" : mode === "ask" ? "any" : undefined, headless: mode === "silent" && !s.real || undefined,
    maybe: maybe.length && !s.inShell ? maybe : undefined, note: s.real ? NOTE_REAL : mode !== "silent" ? undefined : s.profile || on(s.flags.storageState) ? NOTE_PROFILE : NOTE };
  out.args = [ctx.script, JSON.stringify(o), String(spec.command)].concat(out.args);
  out.command = ctx.node || process.execPath;
  if (ctx.env) out.env = Object.assign({}, out.env, ctx.env);
  return out;
}

// ---- addresses ---------------------------------------------------------------------------------
// What may be shown in a chip or written to the log: no query string, fragment or password.
function safeUrl(u) {
  let p; try { p = new URL(String(u)); } catch (_) { return ""; }
  if (p.protocol === "file:") return "file://" + p.pathname;
  return /^https?:$/.test(p.protocol) ? p.origin + p.pathname : "";
}
function siteOf(u) { let p; try { p = new URL(String(u)); } catch (_) { return ""; } return p.protocol === "file:" ? path.basename(decodeURIComponentSafe(p.pathname)) || "file" : p.host; }
function decodeURIComponentSafe(s) { try { return decodeURIComponent(s); } catch (_) { return s; } }
// An address as text for the terminal: one line, no control characters.
const cleanUrl = (u) => String(u == null ? "" : u).replace(/[\x00-\x20\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, "").slice(0, 4000);

// ---- sign-ins ----------------------------------------------------------------------------------
// A command line that signs in through the browser -> a short name for the popup, else "".
const LOGIN_WORD = /^(login|signin|sign-in|log-in)$/;
const LOGIN_PAIR = { gcloud: /^(auth|init)$/, snyk: /^auth$/, neonctl: /^auth$/, neon: /^auth$/, gh: /^refresh$/, tailscale: /^up$/, claude: /^setup-token$/, npm: /^adduser$/ };
function signIn(cmdline) {
  let words = Array.isArray(cmdline) ? cmdline.map(String) : String(cmdline || "").trim().split(/\s+/);
  if (words.some((w) => /\s/.test(w))) return ""; // a shell holding a whole script: its own child is the command
  const base = (w) => w.replace(/\\/g, "/").split("/").pop().replace(/\.(exe|cmd|js|cjs|mjs|py)$/i, "");
  while (words.length > 1 && /^(node|nodejs|bun|deno|python[\d.]*|ruby|sudo|env|npx|sh|bash)$/.test(base(words[0]))) words = words.slice(1);
  const prog = base(words[0] || ""), rest = [];
  for (const w of words.slice(1)) { if (/^-/.test(w)) break; rest.push(w); if (rest.length === 3) break; }
  if (/^(run|run-script|test|exec|x)$/.test(rest[0] || "")) return "";
  const own = Object.prototype.hasOwnProperty.call(LOGIN_PAIR, prog) ? LOGIN_PAIR[prog] : null;
  const i = rest.findIndex((w) => LOGIN_WORD.test(w) || (own && own.test(w)));
  return prog && i >= 0 && !/[./]/.test(rest.slice(0, i + 1).join("")) ? [prog].concat(rest.slice(0, i + 1)).join(" ") : "";
}
function signInUrl(u) {
  let p; try { p = new URL(String(u)); } catch (_) { return false; }
  if (!/^https?:$/.test(p.protocol)) return false;
  return /\/(oauth2?|login\/device|device|sso|authorize)(\/|$)/i.test(p.pathname) || /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(p.searchParams.get("redirect_uri") || "");
}

// ---- commands the PATH stand-ins cannot catch ----------------------------------------------------
const OPENERS = ["xdg-open", "open", "sensible-browser", "x-www-browser"];
const MORE_OPENERS = ["www-browser", "gnome-open", "kde-open", "kde-open5", "gvfs-open", "wslview", "gio"]; // given a stand-in only where the real one exists
const BROWSER = /^(google[- ]chrome([- ](stable|beta|unstable|canary))?|chrome|chromium([- ]browser)?|firefox([- ](esr|developer-edition|nightly))?|brave([- ]browser)?|microsoft[- ]edge([- ](stable|beta|dev))?|msedge|opera|vivaldi([- ]stable)?|epiphany|safari|iexplore|librewolf|zen([- ]browser)?)$/i;
const QUIET = /^--?(headless(=.*)?|version|help|product-version)$/i;
const WEBBY = /^(https?|file|mailto|ftp|microsoft-edge|vscode|slack):/i, PAGE = /\.(x?html?|pdf|svg|png|jpe?g|gif|webp)$/i;
const HINT = /open|browser|chrom|firefox|brave|edge|opera|vivaldi|safari|epiphany|librewolf|\bzen\b|osascript|wslview|explore|rundll32|start|invoke-item|\bii\b|\bsaps\b/i;
const WRAP = { sudo: /^-[ugCDhprtUR]$/, doas: /^-[uC]$/, env: /^-[uCS]$/, nohup: null, time: /^-[fo]$/, timeout: /^-[sk]$/, setsid: null, exec: /^-a$/, command: null, nice: /^-n$/, stdbuf: /^-[ioe]$/, caffeinate: /^-[tw]$/, xargs: /^-[aEILnPsd]$/ };
const baseOf = (w) => String(w).replace(/\\/g, "/").split("/").pop().replace(/\.exe$/i, "");
const firstTarget = (args) => { const a = args.find((x) => !/^-/.test(x)); return a == null ? "" : a; };

// -> null, or { what, target }: this command would open a window and must not run as written.
function opensWindow(cmd, platform, depth) {
  const s = String(cmd || ""); depth = depth || 0;
  if (!HINT.test(s) || depth > 3) return null;
  return posix(s, depth, platform || process.platform) || (platform === "win32" || /\.exe\b/i.test(s) ? windows(s, depth) : null);
}
function posix(s, depth, platform) {
  const { segments } = require("../governance/shell-scan-guard").lex(s);
  for (const seg of segments) {
    const w = seg.words.map((x) => x.text); let i = 0, fresh = false; // fresh: PATH is reset, so the stand-ins are not found
    for (;;) {
      while (i < w.length && /^[A-Za-z_]\w*=/.test(w[i])) { if (/^PATH=/.test(w[i])) fresh = true; i++; }
      const b = baseOf(w[i] || "");
      if (!Object.prototype.hasOwnProperty.call(WRAP, b) || (b === "command" && /^-[vV]/.test(w[i + 1] || ""))) break;
      if (b === "sudo" || b === "doas") fresh = true;
      i++;
      while (i < w.length && /^-/.test(w[i])) { if (b === "env" && /^(-i|-|--ignore-environment)$/.test(w[i])) fresh = true; if (b === "command" && w[i] === "-p") fresh = true; i += WRAP[b] && WRAP[b].test(w[i]) ? 2 : 1; }
      if (b === "timeout") i++;
    }
    const word = w[i]; if (!word) continue;
    const b = baseOf(word), rest = w.slice(i + 1), full = /[\\/]/.test(word) && !/nexus-web-[^/]+\/bin\//.test(word);
    if (/^(sh|bash|zsh|dash|ksh|fish)$/.test(b)) { const k = rest.findIndex((x) => /^-[a-z]*c$/.test(x)); const r = k >= 0 && opensWindow(rest[k + 1], platform, depth + 1); if (r) return r; continue; }
    if (rest.length && rest.every((x) => QUIET.test(x))) continue;
    if ((OPENERS.includes(b) || MORE_OPENERS.includes(b)) && (full || fresh)) { if (b === "gio" && rest[0] !== "open") continue; return { what: b, target: firstTarget(b === "gio" ? rest.slice(1) : rest) }; }
    if (BROWSER.test(b) && !(b === "open") && !rest.some((x) => QUIET.test(x)) && (full || !/^(zen|opera|safari)$/i.test(b) || rest.length)) return { what: b, target: firstTarget(rest) };
    if (/^(flatpak|snap)$/.test(b) && rest[0] === "run") { const a = rest.slice(1).find((x) => !/^-/.test(x)) || ""; if (/firefox|chrom|brave|edge|opera|vivaldi|librewolf|epiphany/i.test(a) && !rest.some((x) => QUIET.test(x))) return { what: b + " run " + a, target: firstTarget(rest.slice(rest.indexOf(a) + 1)) }; }
    if (b === "osascript") { const t = rest.join(" "), m = /open location\s+"([^"]+)"/i.exec(t); if (m || /tell app(lication)?\s+"(Safari|Google Chrome|Chromium|Firefox|Microsoft Edge|Brave Browser|Arc|Opera)/i.test(t)) return { what: "osascript", target: m ? m[1] : "" }; }
  }
  return null;
}
// cmd.exe and PowerShell. Quotes are the only grouping either needs here.
function windows(s, depth) {
  for (const part of s.match(/(?:"[^"]*"|'[^']*'|[^;&|\n"'])+/g) || []) {
    const raw = part.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) || []; const w = raw.map((x) => x.replace(/^(['"])([\s\S]*)\1$/, "$2")); if (!w.length) continue;
    const b = baseOf(w[0].replace(/^["']|["']$/g, "")).toLowerCase(); let rest = w.slice(1);
    if (/^(cmd|powershell|pwsh)$/.test(b)) { const k = rest.findIndex((x) => /^(\/[ck]|-c|-command)$/i.test(x)); if (k >= 0) { const r = windows(rest.slice(k + 1).length === 1 ? rest[k + 1] : raw.slice(k + 2).join(" "), depth + 1); if (r) return r; } continue; }
    if (/^(start|start-process|saps|invoke-item|ii)$/.test(b)) {
      if (b === "start" && /^"/.test(raw[1] || "")) rest = rest.slice(1); // start "title" target
      const t = rest.filter((x) => !/^(\/|-[a-z]+$)/i.test(x));
      if (t[0] && (WEBBY.test(t[0]) || PAGE.test(t[0]) || (BROWSER.test(baseOf(t[0])) && !rest.some((x) => /headless/i.test(x))))) return { what: b, target: WEBBY.test(t[0]) || PAGE.test(t[0]) ? t[0] : t[1] || "" };
      continue;
    }
    if (b === "explorer" && rest.length) return { what: b, target: rest[0] };
    if (b === "rundll32" && /FileProtocolHandler/i.test(rest.join(" "))) return { what: b, target: rest[rest.length - 1] };
    if (/^(python|python3|py)$/.test(b) && /^-m webbrowser\b/.test(rest.join(" "))) return { what: "python -m webbrowser", target: firstTarget(rest.slice(2)) };
    if (BROWSER.test(b) && rest.length && !rest.some((x) => QUIET.test(x))) return { what: b, target: firstTarget(rest) };
  }
  return null;
}
const refusal = (hit) => "Not run: \"" + hit.what + "\" would open a window on the user's screen, and Nexus's silent browser is on. Nothing in this command ran, so leave that part out and run the rest."
  + (hit.target ? " The user was shown " + (WEBBY.test(hit.target) ? "the link" : "what it wanted to open") + " and can open it themselves." : "") + " To look at a page yourself, use a browser tool, a --headless browser or curl.";

module.exports = { MODES, normMode, PINNED, LABEL, OPENERS, MORE_OPENERS, WEBBY, PAGE, NOTE, identify, inspect, prepareServer, safeUrl, siteOf, cleanUrl, signIn, signInUrl, opensWindow, refusal };
