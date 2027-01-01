"use strict";
// coderShell — run one shell command for the agent and return {code, output}.
// Output is kept head+tail so a noisy build can't flood memory; stdin is closed
// (a command that waits for input gets EOF instead of hanging the turn); git
// never prompts for credentials; and on timeout or interrupt the WHOLE process
// group is killed, so a background child holding the pipe can't keep it open.

const { spawn } = require("child_process");

// opts.user: the user typed this command. Anything else is an AI's: it may not open a window (browser-host.js),
// and runs in the screen's sandbox when that is on (sandbox.js); opts.sandbox: null leaves only the sandbox out.
async function coderShell(command, cwd, opts) {
  opts = opts || {};
  const web = opts.user ? null : require("./browser-host").host(), held = web ? await web.check(command) : {};
  if (held.deny) return { code: 126, output: held.deny };
  if (opts.user) require("./sandbox").look(); // it can be a git command
  const sandbox = opts.sandbox !== undefined ? opts.sandbox : opts.user ? null : require("./sandbox").screen();
  return new Promise((resolve) => {
    let see = null, watch = (p) => p, left = ""; const win = process.platform === "win32";
    // Own process group (POSIX) so a timeout/interrupt kills the whole tree — killing only
    // `sh` left a dev server or test runner holding the output pipe, and the turn hung.
    // GIT_TERMINAL_PROMPT=0 + a closed stdin make prompts fail fast instead of waiting
    // for input that can never come.
    let bin = win ? "cmd.exe" : "/bin/sh", argv = [win ? "/c" : "-c", command], env = Object.assign({}, web ? web.env() : process.env, { GIT_TERMINAL_PROMPT: "0" });
    if (sandbox && !win) { const w = require("./sandbox").prepare(bin, argv, env, Object.assign({ cwd }, sandbox)); if (sandbox.required && !w.sandbox) return resolve({ code: 126, output: "not run, the sandbox can't hold it: " + w.why }); bin = w.cmd; argv = w.args; env = w.env; see = w.see; watch = w.watch; if (w.sandbox && /[^&>|]&(?![&>\d])/.test(command)) left = "\n[in the sandbox, what a command leaves running with & ends with the command. For servers/watchers use run_background, then wait_for]"; } // /sandbox: the same Landlock fence as engine turns
    const p = watch(spawn(bin, argv, { cwd, detached: !win, env }));
    try { p.stdin.end(); } catch (_) {}
    // Keep the HEAD and (crucially) the TAIL: test/build runners print the failing
    // assertions and the "N failed" summary at the END, so a head-only cap hid every
    // real failure from diagnose and the agent. Collapse the middle, bounded by MAX.
    const HEAD = 8000, TAIL = 4000, MAX = 400000;
    let out = "", total = 0, timedOut = false, interrupted = false, orphan = false, exitCode = null, grace = null;
    const add = (s) => { if (opts.onData) { try { opts.onData(s); } catch (_) {} } total += s.length; out += s; if (out.length > MAX) out = out.slice(0, HEAD) + out.slice(-TAIL); };
    const killTree = () => { require("./sandbox").stop(p, "SIGKILL"); };
    const ms = Math.max(1000, Math.min(600000, opts.timeoutMs || 120000));
    const to = setTimeout(() => { timedOut = true; killTree(); }, ms);
    const iv = opts.ctl ? setInterval(() => { if (opts.ctl.stopped) { interrupted = true; killTree(); } }, 200) : null;
    if (p.stdout) { p.stdout.setEncoding("utf8"); p.stdout.on("data", add); }
    if (p.stderr) { p.stderr.setEncoding("utf8"); p.stderr.on("data", add); }
    // `server &` / `sleep 60 &`: the shell exits at once but the background child still holds the
    // output pipe, so "close" waited for the full timeout and the run was reported as timed out.
    // Once the shell itself has exited, give the pipes a moment, then stop what was left behind.
    p.on("exit", (code) => { exitCode = code; grace = setTimeout(() => { orphan = true; killTree(); try { p.stdout && p.stdout.destroy(); p.stderr && p.stderr.destroy(); } catch (_) {} }, 1500); });
    p.on("close", (code, sig) => {
      clearTimeout(to); clearTimeout(grace); if (iv) clearInterval(iv);
      if (orphan) { code = exitCode; sig = null; }
      let output = total > HEAD + TAIL ? out.slice(0, HEAD) + "\n...[" + (total - HEAD - TAIL) + " bytes trimmed]...\n" + out.slice(-TAIL) : (out || "(no output)");
      if (timedOut) output += "\n[timed out after " + Math.round(ms / 1000) + "s — the command and its child processes were killed. For servers/watchers use run_background, then wait_for]";
      else if (interrupted) output += "\n[interrupted — the command and its child processes were stopped]";
      else if (orphan) output += "\n[the command finished but left a background process holding its output (started with &) — it was stopped. For servers/watchers use run_background, then wait_for]";
      else if (code == null && sig) output += "\n[killed by " + sig + "]";
      if (code === 0 && !timedOut && !interrupted) output += left;
      if (see) see(output);
      resolve({ code: timedOut ? 124 : interrupted ? 130 : code == null ? 128 : code, output, timedOut, interrupted });
    });
    p.on("error", (e) => { clearTimeout(to); if (iv) clearInterval(iv); resolve({ code: -1, output: "spawn error: " + e.message }); });
  });
}

module.exports = { coderShell };
