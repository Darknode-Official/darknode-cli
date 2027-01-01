#!/usr/bin/env node
"use strict";
// The stand-in for xdg-open, open, sensible-browser, x-www-browser and $BROWSER inside
// commands an AI runs:  node browser-open.js <port file> <name> <args...>
// It opens nothing. It hands the address to Nexus, which shows it to the user.
//   node browser-open.js <port file> --check    (stdin: Claude Code's PreToolUse event)
// asks Nexus whether a command may run, for openers called by their full path.
const fs = require("fs");
const path = require("path");
const { signIn, WEBBY } = require("./silent-browser");
const { connect } = require("./local-port");

function send(sock, msg, cb) {
  let done = false, buf = ""; const end = (r) => { if (!done) { done = true; cb(r); } };
  const c = connect(sock, () => c.write(JSON.stringify(msg) + "\n"));
  c.setEncoding("utf8");
  c.on("data", (d) => { buf += d; const nl = buf.indexOf("\n"); if (nl >= 0) { let r = null; try { r = JSON.parse(buf.slice(0, nl)); } catch (_) {} end(r); c.end(); } });
  c.on("error", () => end(null)); c.on("close", () => end(null));
}

// The command lines above this one, nearest first: "gh auth login" is found there.
function parents() {
  const out = []; let pid = process.ppid;
  for (let i = 0; i < 8 && pid > 1; i++) {
    try {
      if (process.platform === "linux") {
        out.push(fs.readFileSync("/proc/" + pid + "/cmdline", "utf8").split("\0").filter((x, k, a) => k < a.length - 1));
        const st = fs.readFileSync("/proc/" + pid + "/stat", "utf8"); pid = +st.slice(st.lastIndexOf(")") + 2).split(" ")[1];
      } else {
        const m = /^\s*(\d+)\s+([\s\S]*)$/.exec(require("child_process").execFileSync("ps", ["-o", "ppid=,command=", "-p", String(pid)], { encoding: "utf8", timeout: 2000 }).trim());
        if (!m) break; out.push(m[2].split(/\s+/)); pid = +m[1];
      }
    } catch (_) { break; }
  }
  return out;
}

function main([sock, name, ...args]) {
  if (name === "--check") {
    let s = ""; process.stdin.setEncoding("utf8"); process.stdin.on("data", (d) => { s += d; });
    process.stdin.on("end", () => {
      let ev = {}; try { ev = JSON.parse(s); } catch (_) {}
      const cmd = ev.tool_input && ev.tool_input.command, own = /^mcp__claude-in-chrome__/.test(ev.tool_name || ""); if (!cmd && !own) return;
      const deny = (why) => process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: why } }) + "\n", () => process.exit(0));
      setTimeout(() => deny("The user has not answered whether this may open a window. Carry on without it or ask them."), 590000).unref(); // Claude lets the call through when a hook runs out of time (600 s)
      send(sock, own ? { op: "chrome" } : { op: "check", cmd: String(cmd).slice(0, 40000) }, (r) => { if (r && r.deny) deny(r.deny); else if (!r && own) deny("Nexus is not there to ask the user about their own browser."); });
    });
    return;
  }
  if (name === "gio") args = args.slice(1); // "gio open <address>"
  const rest = args.filter((a) => !/^-/.test(a));
  if (!rest.length && !/^-[a-z]/.test(args[0] || "")) return; // --version, --help, or a program checking that the opener exists
  let target = args.find((a) => WEBBY.test(a)) || (name === "open" && /^-/.test(args[0] || "") ? "" : rest[0] || "");
  if (target && !WEBBY.test(target)) { const p = path.resolve(target); if (fs.existsSync(p)) target = require("url").pathToFileURL(p).href; }
  let login = ""; for (const c of parents()) { login = signIn(c); if (login) break; }
  send(sock, { op: "open", target: target.slice(0, 4000), what: [name].concat(args).join(" ").slice(0, 300), login }, (r) => {
    process.stderr.write("Nexus: " + ((r && r.note) || "not opened, the silent browser is on") + ".\n");
  });
}

if (require.main === module) main(process.argv.slice(2));
