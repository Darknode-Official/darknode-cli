"use strict";
// nexus --print: --sandbox holds the run or nothing starts, one line says that nobody is asked, and a prompt
// that a hook blocked is an error. Also: trust notices changed packages of a trusted plugin or hook.
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process"), http = require("http"), net = require("net");
const B = require("../lib/nexus/prompt-block"), S = require("../lib/nexus/sandbox"), Trust = require("../lib/nexus/repo-trust"), F = require("../lib/nexus/repo-files");
const NEXUS = path.join(__dirname, "..", "darknode.js");
let pass = 0, fail = 0; const ok = (n, c, extra) => { if (c) pass++; else { fail++; console.log("  FAIL " + n + (extra === undefined ? "" : "\n       " + JSON.stringify(extra))); } };
const put = (f, o, x) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, typeof o === "string" ? o : JSON.stringify(o)); if (x) fs.chmodSync(f, 0o755); };

// ---- a blocked prompt, as each engine prints it ----
const CX = (...items) => [{ type: "thread.started" }, { type: "item.completed", item: { type: "error", message: "a warning" } }, { type: "turn.started" }].concat(items).map((x) => JSON.stringify(x)).join("\n") + "\n";
const turn = (i, o) => ({ type: "turn.completed", usage: { input_tokens: i, output_tokens: o } });
const SAID = {
  claude: ["UserPromptSubmit operation blocked by hook:\n[/x/h.sh]: NOT-TODAY\n\n\nOriginal prompt: hi\n", "UserPromptSubmit operation blocked by hook:\nNOT-TODAY\n\nOriginal prompt: hi", "Operation stopped by hook: NOT-TODAY\n"],
  gemini: ["blocked", "stopped"].map((w) => JSON.stringify({ response: "", stats: {}, warnings: ["x", "Agent execution " + w + ": NOT-TODAY"] })),
  codex: [CX(turn(0, 0))],
};
for (const e of Object.keys(SAID)) ok(e + ": a blocked prompt is recognised, with the reason", SAID[e].every((s) => { const r = B.reason(e, s); return e === "codex" ? r === "" : /NOT-TODAY$/.test(r); }), SAID[e].map((s) => B.reason(e, s)));
ok("an answer that only talks about it is an answer", B.reason("claude", "It says: Operation stopped by hook: x") === null && B.reason("gemini", JSON.stringify({ response: "ok", warnings: ["Agent execution blocked: x"] })) === null && B.reason("gemini", "x") === null
  && B.reason("codex", CX({ type: "item.completed", item: { type: "agent_message", text: "hi" } }, turn(0, 0))) === null && B.reason("codex", CX(turn(5, 0))) === null && B.reason("codex", CX()) === null && B.reason("aider", SAID.claude[0]) === null);
ok("the reason cannot carry terminal codes", !/[\x1b\x07]/.test(B.blocked("claude", "Claude Code", "Operation stopped by hook: \x1b[2Jx\x07")));

// ---- packages of a trusted plugin or hook ----
const T = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "nxps-")));
{
  const home = path.join(T, "h"), repo = path.join(home, "r"), git = (...a) => cp.execFileSync("git", ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com"].concat(a), { stdio: "pipe" });
  fs.mkdirSync(path.join(home, ".darknode"), { recursive: true }); fs.mkdirSync(repo); git("init", "-q");
  const tr = Trust.create({ dir: () => path.join(home, ".darknode"), home }), f = (...a) => path.join(repo, ...a), after = (file, body) => { put(f(file), body); const s = tr.state(repo); tr.trust(repo); return s; };
  put(f("node_modules/a/i.js"), "1"); git("add", "-A", "-f"); tr.trust(repo);
  ok("a repo without setup files: its packages don't matter", after("node_modules/a/i.js", "2") === "ok" && F.modules([]) === "");
  put(f(".opencode/plugin/x.js"), "x"); put(f(".opencode/plugin/node_modules/p/i.js"), "1"); put(f(".opencode/node_modules/q/i.js"), "1"); git("add", "-A", "-f"); put(f(".opencode/node_modules/own/i.js"), "1"); tr.trust(repo);
  ok("a changed package inside a trusted plugin folder asks again", after(".opencode/plugin/node_modules/p/i.js", "2") === "changed");
  ok("... and so does a new one, committed or not", after(".opencode/plugin/node_modules/n/i.js", "1") === "changed");
  ok("... a committed one next to it", after(".opencode/node_modules/q/i.js", "2") === "changed");
  ok("... and one at the top of the repo", after("node_modules/a/i.js", "3") === "changed");
  ok("one opencode installed by itself does not", after(".opencode/node_modules/own/i.js", "2") === "ok" && after(".opencode/node_modules/own2/i.js", "2") === "ok");
  ok("nothing changed, nothing asked", tr.state(repo) === "ok");
  const old = () => fs.utimesSync(f("node_modules/a/i.js"), 1e9, 1e9); old(); tr.trust(repo); fs.writeFileSync(f("node_modules/a/i.js"), "4"); old(); ok("a change with the old size and date is noticed", tr.state(repo) === "changed"); tr.trust(repo);
  fs.rmSync(f(".opencode"), { recursive: true }); put(f(".nexus/hooks.json"), "{}"); tr.trust(repo); ok("Nexus's own hooks count as setup", after("node_modules/a/i.js", "5") === "changed");
}

// ---- the real Nexus, with stand-ins for the engines ----
const run = (args, dir, env) => new Promise((res) => cp.execFile(process.execPath, [NEXUS, "nexus"].concat(args), { cwd: dir, env, timeout: 60000 }, (e, out, err) => res({ code: e ? e.code : 0, out, err })).stdin.end());
(async () => {
  if (process.platform === "win32") {
    const d = path.join(T, "w"); fs.mkdirSync(d); const a = await run(["--print", "--sandbox", "hi"], d, Object.assign({}, process.env, { USERPROFILE: path.join(T, "h") }));
    ok("Windows: --sandbox doesn't start anything", a.code === 2 && /didn't start: the sandbox needs Linux/.test(a.err), a);
  } else {
    // outside /tmp, which the sandbox leaves writable
    const W = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), ".nxps-"))), H = path.join(W, "home"), bin = path.join(W, "bin"), repo = path.join(W, "repo"), none = path.join(W, "none"), log = path.join(repo, "log"), sock = path.join(T, "s"), out = path.join(W, "outside"), key = path.join(H, ".gnupg", "k");
    try {
      for (const d of [".claude", ".darknode", ".nexus"]) put(path.join(H, d, "state.json"), { setupDone: true });
      put(key, "PRIVATE"); fs.mkdirSync(repo); put(path.join(none, "python3"), "#!/bin/sh\necho 'nexus-sandbox: Landlock is not enabled in this kernel' >&2\nexit 3\n", true);
      const TRY = "const t=(f)=>{try{return f()}catch(e){return e.code}},fs=require('fs');const r={arg:process.argv.slice(1).join(' '),inside:t(()=>fs.writeFileSync('in','x')),outside:t(()=>fs.writeFileSync(" + JSON.stringify(out) + ",'x')),key:t(()=>fs.readFileSync(" + JSON.stringify(key) + ",'utf8'))};const c=require('net').connect(" + JSON.stringify(sock) + ");const end=(s)=>{r.sock=s;fs.appendFileSync('log',JSON.stringify(r)+'\\n');console.log(process.env.SAY||'all done');process.exit(0)};c.on('connect',()=>end('connected'));c.on('error',(e)=>end(e.code));";
      for (const e of ["claude", "codex", "gemini", "opencode"]) put(path.join(bin, e), "#!" + process.execPath + "\nif(process.argv.includes('--version')){console.log('" + { claude: "2.1.358", codex: "0.157.1", gemini: "0.74.1", opencode: "1.17.9" }[e] + "');process.exit(0)}\n" + TRY, true);
      const door = net.createServer((c) => { c.on("error", () => {}); c.end(); }); await new Promise((r) => door.listen(sock, r));
      const env = Object.assign({}, process.env, { HOME: H, PATH: bin + path.delimiter + process.env.PATH, DARKNODE_NO_DEFAULT_MCP: "1", NO_COLOR: "1", NEXUS_SANDBOX: "off" });
      for (const k of ["DARKNODE_TRUST_REPO", "CLAUDE_CONFIG_DIR", "CLAUDECODE", "NEXUS_BROWSER", "DARKNODE_API_BASE", "DARKNODE_API_KEY", "DARKNODE_MODEL"]) delete env[k];
      const go = async (args, o) => { o = o || {}; const a = await run(args, o.dir || repo, Object.assign({}, env, o.env)); a.log = []; try { a.log = fs.readFileSync(log, "utf8").trim().split("\n").map((x) => JSON.parse(x)); fs.unlinkSync(log); } catch (_) {} a.wrote = fs.existsSync(out); fs.rmSync(out, { force: true }); return a; };
      const LINE = /^  this folder isn't trusted, and the AI can run any command here without asking\. .*$/mg, lines = (a) => (a.err.match(LINE) || []).length;

      let a = await go(["--print", "-e", "claude", "hi"]);
      ok("--print without --sandbox runs as before, and one line on stderr says that nobody is asked", a.code === 0 && a.out.trim() === "all done" && lines(a) === 1 && a.log.length === 1 && a.log[0].outside === undefined && a.log[0].sock === "connected" && a.wrote, a);
      a = await go(["--print", "-e", "claude", "hi"], { env: { DARKNODE_TRUST_REPO: "1" } }); ok("a trusted folder: no such line", a.code === 0 && lines(a) === 0, a);
      a = await go(["-y", "-e", "claude", "hi"]); ok("without --print: no such line", a.code === 0 && lines(a) === 0, a);
      for (const e of ["claude", "codex", "gemini"]) for (const s of SAID[e]) { a = await go(["--print", "-e", e, "hi"], { env: { SAY: s } }); ok(e + " --print: a blocked prompt ends with an error that says so, and nothing on stdout", a.code === 1 && a.out.trim() === "" && /the prompt was blocked before .* sent it, so nothing was done/.test(a.err) && (e === "codex" || /The hook said: .*NOT-TODAY/.test(a.err)), a); }
      a = await go(["--print", "-e", "claude", "hi"], { env: { SAY: "UserPromptSubmit operation blocked by hook:\n" + "line\n".repeat(20) + "NOT-TODAY" } }); ok("a long reason doesn't push out what happened", a.code === 1 && /the prompt was blocked/.test(a.err) && /NOT-TODAY/.test(a.err), a);
      a = await go(["-e", "claude", "hi"], { env: { SAY: SAID.claude[0] } }); ok("... and without --print", a.code === 1 && /the prompt was blocked/.test(a.out + a.err), a);

      a = await go(["--print", "--sandbox", "-e", "claude", "hi"], { env: { PATH: none + path.delimiter + env.PATH } });
      ok("no Landlock: --sandbox doesn't start anything and says why", a.code === 2 && !a.log.length && a.out === "" && /--sandbox can't hold this run, so it didn't start: .*(Landlock|needs Linux)/.test(a.err), a);
      a = await go(["--print", "-e", "claude", "hi"], { env: { PATH: none + path.delimiter + env.PATH } }); ok("... and the line doesn't promise it", lines(a) === 1 && /but not on this computer/.test(a.err) && a.log.length === 1, a);
      a = await go(["--sandbox"]); ok("--sandbox without a task is refused", a.code === 2 && /for one task/.test(a.err) && !a.log.length, a);
      a = await go(["--sandbox", "serve"]); ok("... and with serve", a.code === 2 && /for one task/.test(a.err), a);
      a = await go(["--print", "--no-sandbox", "hi"]); ok("an unknown spelling runs nothing", a.code === 2 && !a.log.length, a);

      if (!S.probe().ok) console.log("print-sandbox: " + S.probe().why + ", the live checks are skipped");
      else {
        for (const dir of [H, W]) { a = await go(["--print", "--sandbox", "-e", "claude", "hi"], { dir }); ok("a folder with the home folder in it is refused", a.code === 2 && /your home folder is in it/.test(a.err), a); }
        const held = (x) => x && x.inside === undefined && x.outside === "EACCES" && x.key === "EACCES" && x.sock === "EACCES";
        for (const e of ["claude", "codex", "opencode"]) { a = await go(["--print", "--sandbox", "-e", e, "hi"]); ok(e + " --print --sandbox: writes the project, not beside it; no keys, no sockets; NEXUS_SANDBOX=off doesn't undo it", a.code === 0 && /all done/.test(a.out) && a.log.length === 1 && held(a.log[0]) && !a.wrote && lines(a) === 0, a); }
        a = await go(["--sandbox", "-y", "-e", "claude", "hi"]); ok("--sandbox with a task but without --print", a.code === 0 && held(a.log[0]) && !a.wrote, a);
        a = await go(["--print", "--sandbox", "-e", "claude", "hi"], { env: { SAY: SAID.claude[0] } }); ok("a blocked prompt is an error in the sandbox too", a.code === 1 && /NOT-TODAY/.test(a.err), a);
        // the local model's own commands
        let n = 0; const model = http.createServer((q, r) => { let b = ""; q.on("data", (d) => (b += d)); q.on("end", () => { r.setHeader("content-type", "application/json"); if (/tags/.test(q.url)) return r.end(JSON.stringify({ models: [{ name: "m1:latest" }] })); if (!/chat/.test(q.url)) return r.end("{}"); r.end(JSON.stringify({ message: { role: "assistant", content: JSON.stringify(n++ ? { thought: "x", action: "final", final: "all done" } : { thought: "x", action: "tool", tool: "run_command", args: { command: "echo x > in2; echo x > '" + out + "'; cat '" + key + "' > got; true" } }) }, done: true }) + "\n"); }); });
        await new Promise((r) => model.listen(0, "127.0.0.1", r));
        a = await go(["--print", "--sandbox", "-e", "ollama", "-m", "m1:latest", "run the tests"], { env: { OLLAMA_HOST: "127.0.0.1", OLLAMA_PORT: String(model.address().port) } }); model.close();
        ok("the local model's commands are held too", a.code === 0 && n >= 2 && fs.existsSync(path.join(repo, "in2")) && !a.wrote && fs.readFileSync(path.join(repo, "got"), "utf8") === "", [a, n]);
        // what the launcher closes
        const py = "import socket,ctypes\nl=ctypes.CDLL(None,use_errno=True)\ndef t(f):\n  try: f(); return 'open'\n  except OSError as e: return e.errno\na,b=socket.socketpair(); a.send(b'x')\nprint(t(lambda: socket.socket(socket.AF_UNIX)), t(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)), b.recv(1).decode(), t(lambda: socket.socket(socket.AF_INET)), l.syscall(425,1,None), ctypes.get_errno())";
        const w = S.prepare("python3", ["-c", py], env, Object.assign({ cwd: repo, home: H }, S.demand(repo, H).opts)), r = cp.spawnSync(w.cmd, w.args, { cwd: repo, env: w.env, encoding: "utf8" });
        ok("Unix sockets and io_uring are closed; socket pairs and the network are not", r.stdout.trim() === "13 13 x open -1 38", r.stdout + r.stderr);
        ok("the screen's sandbox is as it was", !("unix" in S.policy({ cwd: repo, home: H, writable: true })));
      }
      door.close();
    } finally { fs.rmSync(W, { recursive: true, force: true }); }
  }
  fs.rmSync(T, { recursive: true, force: true });
  console.log("print-sandbox: " + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
