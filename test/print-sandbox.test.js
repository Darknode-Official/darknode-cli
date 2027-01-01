"use strict";
// nexus --print: in a folder that isn't trusted it runs in the sandbox by itself, and as before where there is
// none; --no-sandbox turns that off; --sandbox holds the run or nothing starts. What was blocked is named, and a
// prompt that a hook blocked is an error. Also: trust notices changed packages of a trusted plugin or hook.
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process"), http = require("http"), net = require("net");
const B = require("../lib/nexus/prompt-block"), S = require("../lib/nexus/sandbox"), Trust = require("../lib/nexus/repo-trust"), F = require("../lib/nexus/repo-files"), E = require("../lib/nexus/engine-files");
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
      const SES = "const i=process.argv.indexOf('--session-id'),T=process.env.TOOL;if(T&&i>0){const d=process.env.HOME+'/.claude/projects/'+process.cwd().replace(/[^a-zA-Z0-9]/g,'-'),f=d+'/'+process.argv[i+1]+'.jsonl',F=require('fs');F.mkdirSync(d,{recursive:true});if(T==='PIPE'){if(!require('child_process').spawnSync('mkfifo',[f]).status)process.exit(7)}else F.writeFileSync(f,[{type:'tool_use',id:'1',name:T.startsWith('READ')?'Read':'Bash'},{type:'tool_result',tool_use_id:'1',content:T}].map((c)=>JSON.stringify({message:{content:[c]}})).join('\\n'))}\n";
      const TRY = "const t=(f)=>{try{return f()}catch(e){return e.code}},fs=require('fs');const r={arg:process.argv.slice(1).join(' '),inside:t(()=>fs.writeFileSync('in','x')),outside:t(()=>fs.writeFileSync(" + JSON.stringify(out) + ",'x')),key:t(()=>fs.readFileSync(" + JSON.stringify(key) + ",'utf8'))};const c=require('net').connect(" + JSON.stringify(sock) + ");const end=(s)=>{r.sock=s;fs.appendFileSync('log',JSON.stringify(r)+'\\n');console.log(process.env.SAY||'all done');process.exit(0)};c.on('connect',()=>end('connected'));c.on('error',(e)=>end(e.code));";
      for (const e of ["claude", "codex", "gemini", "opencode"]) put(path.join(bin, e), "#!" + process.execPath + "\nif(process.argv.includes('--version')){console.log('" + { claude: "2.1.358", codex: "0.157.1", gemini: "0.74.1", opencode: "1.17.9" }[e] + "');process.exit(0)}\n" + (e === "claude" ? SES : "") + TRY, true);
      const door = net.createServer((c) => { c.on("error", () => {}); c.end(); }); await new Promise((r) => door.listen(sock, r));
      const env = Object.assign({}, process.env, { HOME: H, PATH: bin + path.delimiter + process.env.PATH, DARKNODE_NO_DEFAULT_MCP: "1", NO_COLOR: "1", NEXUS_SANDBOX: "off" });
      for (const k of ["DARKNODE_TRUST_REPO", "CLAUDE_CONFIG_DIR", "CLAUDECODE", "NEXUS_BROWSER", "DARKNODE_API_BASE", "DARKNODE_API_KEY", "DARKNODE_MODEL"]) delete env[k];
      const go = async (args, o) => { o = o || {}; const a = await run(args, o.dir || repo, Object.assign({}, env, o.env)); a.log = []; try { a.log = fs.readFileSync(log, "utf8").trim().split("\n").map((x) => JSON.parse(x)); fs.unlinkSync(log); } catch (_) {} a.wrote = fs.existsSync(out); fs.rmSync(out, { force: true }); return a; };
      const LINE = /^  this folder isn't trusted, and the AI can run any command here without asking\. .*$/mg, lines = (a) => (a.err.match(LINE) || []).length, OPEN = ["--print", "--no-sandbox"];
      const stub = (n, probe) => { const d = path.join(W, n); put(path.join(d, "python3"), "#!/bin/sh\ncase \"$*\" in *--probe*) printf '" + probe + "'; exit 0;; esac\nPATH=\"${PATH#*:}\" exec python3 \"$@\"\n", true); return { PATH: d + path.delimiter + env.PATH }; };
      const ON = /^  (?:this folder isn't trusted|the setup in this folder changed since you trusted it), so the AI runs in the sandbox: .*$/mg, on = (a) => (a.err.match(ON) || []).length, HINT = /run \/trust in Nexus here if you trust this folder, or add --no-sandbox/g, hints = (a) => (a.err.match(HINT) || []).length;

      let a = await go(OPEN.concat("-e", "claude", "hi"));
      const isOpen = (a) => a.code === 0 && a.out.trim() === "all done" && a.log.length === 1 && a.log[0].outside === undefined && a.log[0].sock === "connected" && a.wrote;
      ok("--print --no-sandbox runs in the open, and says nothing: it was asked for", isOpen(a) && !lines(a) && !on(a) && !/sandbox/.test(a.err), a);
      a = await go(["--print", "-e", "claude", "hi"], { env: { DARKNODE_TRUST_REPO: "1" } }); ok("a trusted folder is as it was: in the open, and no line", isOpen(a) && !lines(a) && !on(a), a);
      a = await go(["-y", "-e", "claude", "hi"]); ok("without --print it is as it was too", a.code === 0 && !lines(a) && !on(a) && a.wrote, a);
      for (const e of ["claude", "codex", "gemini"]) for (const s of SAID[e]) { a = await go(["--print", "-e", e, "hi"], { env: { SAY: s } }); ok(e + " --print: a blocked prompt ends with an error that says so, and nothing on stdout", a.code === 1 && a.out.trim() === "" && /the prompt was blocked before .* sent it, so nothing was done/.test(a.err) && (e === "codex" || /The hook said: .*NOT-TODAY/.test(a.err)), a); }
      a = await go(["--print", "-e", "claude", "hi"], { env: { SAY: "UserPromptSubmit operation blocked by hook:\n" + "line\n".repeat(20) + "NOT-TODAY" } }); ok("a long reason doesn't push out what happened", a.code === 1 && /the prompt was blocked/.test(a.err) && /NOT-TODAY/.test(a.err), a);
      a = await go(["-e", "claude", "hi"], { env: { SAY: SAID.claude[0] } }); ok("... and without --print", a.code === 1 && /the prompt was blocked/.test(a.out + a.err), a);

      a = await go(["--print", "--sandbox", "-e", "claude", "hi"], { env: { PATH: none + path.delimiter + env.PATH } });
      ok("no Landlock: --sandbox doesn't start anything and says why", a.code === 2 && !a.log.length && a.out === "" && /--sandbox can't hold this run, so it didn't start: .*(Landlock|needs Linux)/.test(a.err), a);
      a = await go(["--print", "-e", "claude", "hi"], { env: { PATH: none + path.delimiter + env.PATH } }); ok("... and without --sandbox it runs as before, and one line says why", isOpen(a) && lines(a) === 1 && !on(a) && /The sandbox would limit it, but not here: .*(Landlock|needs Linux)/.test(a.err), a);
      a = await go(["--sandbox"]); ok("--sandbox without a task is refused", a.code === 2 && /for one task/.test(a.err) && !a.log.length, a);
      a = await go(["--sandbox", "serve"]); ok("... and with serve", a.code === 2 && /for one task/.test(a.err), a);
      a = await go(["--print", "--nosandbox", "hi"]); ok("an unknown spelling runs nothing", a.code === 2 && !a.log.length, a);
      a = await go(["--no-sandbox"]); ok("--no-sandbox is for one task too", a.code === 2 && /for one task/.test(a.err) && /\/sandbox off/.test(a.err), a);
      a = await go(["--print", "--sandbox", "--no-sandbox", "hi"]); ok("both at once run nothing", a.code === 2 && /can't be used together/.test(a.err) && !a.log.length, a);

      if (!S.probe().ok) console.log("print-sandbox: " + S.probe().why + ", the live checks are skipped");
      else {
        for (const dir of [H, W]) { a = await go(["--print", "--sandbox", "-e", "claude", "hi"], { dir }); ok("a folder with the home folder in it is refused", a.code === 2 && /your home folder is in it/.test(a.err), a); }
        const held = (x) => x && x.inside === undefined && x.outside === "EACCES" && x.key === "EACCES" && x.sock === "EACCES";
        for (const e of ["claude", "codex", "opencode"]) { a = await go(["--print", "--sandbox", "-e", e, "hi"]); ok(e + " --print --sandbox: writes the project, not beside it; no keys, no sockets; NEXUS_SANDBOX=off doesn't undo it", a.code === 0 && /all done/.test(a.out) && a.log.length === 1 && held(a.log[0]) && !a.wrote && lines(a) === 0, a); }
        // by itself, in a folder that isn't trusted
        for (const e of ["claude", "codex", "opencode"]) { a = await go(["--print", "-e", e, "hi"]); ok(e + " --print in a folder that isn't trusted: in the sandbox, and one line says so; NEXUS_SANDBOX=off doesn't undo it", a.code === 0 && /all done/.test(a.out) && !/sandbox/.test(a.out) && a.log.length === 1 && held(a.log[0]) && !a.wrote && on(a) === 1 && !lines(a) && !hints(a), a); }
        a = await go(["--print", "-e", "claude", "hi"], { dir: H }); ok("your home folder is as it was, and the line says why", isOpen(a) || (a.code === 0 && a.wrote && lines(a) === 1 && /your home folder is in it/.test(a.err)), a); fs.rmSync(path.join(H, "in"), { force: true }); fs.rmSync(path.join(H, "log"), { force: true });
        const tr = Trust.create({ dir: () => path.join(H, ".darknode"), home: H }); put(path.join(H, ".darknode", "x"), ""); tr.trust(repo); a = await go(["--print", "-e", "claude", "hi"]); ok("/trust in a folder without any setup of its own turns it off", isOpen(a) && !on(a), a);
        put(path.join(repo, ".mcp.json"), { mcpServers: { x: { command: "true" } } }); a = await go(["--print", "-e", "claude", "hi"]); ok("... until its setup changes, and the line says that it did", on(a) === 1 && /changed since you trusted it, so/.test(a.err) && held(a.log[0]), a); fs.rmSync(path.join(repo, ".mcp.json")); fs.rmSync(path.join(H, ".darknode", "trusted-repos.json"));
        a = await go(["--print", "-e", "claude", "hi"], { env: stub("old", "5\\n\\n") }); ok("Linux before 6.12: on, and it says what isn't complete", a.code === 0 && held(a.log[0]) && on(a) === 1 && /the sandbox is on, but not complete: this Linux can't stop it from ending Nexus/.test(a.err), a);
        a = await go(["--print", "-e", "claude", "hi"], { env: stub("cpu", "8\\ncannot close Unix sockets on this processor (x)\\n") }); ok("a processor where sockets can't be closed: on, and it says so", a.code === 0 && a.log[0].outside === "EACCES" && a.log[0].sock === "connected" && /not complete: cannot close Unix sockets/.test(a.err), a);
        a = await go(["--print", "--sandbox", "-e", "claude", "hi"], { env: stub("cpu", "8\\ncannot close Unix sockets on this processor (x)\\n") }); ok("... and --sandbox refuses there", a.code === 2 && !a.log.length, a);
        // what was blocked
        const SAY = "permission denied while trying to connect to the docker API at unix:///var/run/docker.sock\ngit@github.com: Permission denied (publickey).\ntouch: cannot touch '" + H + "/x': Permission denied\ncat: " + H + "/.aws/c: Permission denied";
        a = await go(["--print", "-e", "opencode", "hi"], { env: { SAY } }); ok("what was blocked is named, once each, with one hint", ["Docker", "your SSH keys", "files in your home folder, outside this one", "files with your keys and logins"].every((w) => a.err.split("the sandbox blocked " + w + ".").length === 2) && hints(a) === 1 && a.code === 0, a);
        a = await go(["--print", "--sandbox", "-e", "opencode", "hi"], { env: { SAY } }); ok("... with --sandbox the hint is to leave it out", /blocked Docker\. It works without --sandbox\./.test(a.err) && !hints(a), a);
        a = await go(OPEN.concat("-e", "opencode", "hi"), { env: { SAY } }); ok("... and nothing is named outside it", !/blocked/.test(a.err), a);
        a = await go(["--print", "-e", "claude", "hi"], { env: { SAY: SAID.claude[0] } }); ok("a run that fails for another reason gets the hint once", a.code === 1 && hints(a) === 1, a);
        a = await go(["--print", "-e", "claude", "hi"], { env: { TOOL: "ERROR: git@github.com: Permission denied (publickey)." } }); ok("Claude Code prints its answer alone: what its commands said is read from its session", /blocked your SSH keys/.test(a.err) && a.out.trim() === "all done", a);
        a = await go(["--print", "-e", "claude", "hi"], { env: { TOOL: "READ: git@github.com: Permission denied (publickey)." } }); ok("... and what it only read is not", !/blocked/.test(a.err), a);
        a = await go(["--print", "-e", "claude", "hi"], { env: { TOOL: "PIPE" } }); ok("... and the AI can't put a pipe in its place", a.code === 0 && a.out.trim() === "all done", a);
        { const h = path.join(W, "pipe"), d = path.join(h, ".claude/projects/p"); fs.mkdirSync(d, { recursive: true }); cp.execFileSync("mkfifo", [path.join(d, "s.jsonl")]); ok("... one that is there doesn't hold Nexus up", S.claudeSaid("s", h, {}) === ""); }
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
        const own = E.start({ home: H, cwd: repo, cmd: "codex", env: { CODEX_HOME: path.join(W, "cx"), CLAUDE_CONFIG_DIR: W } }); own.end(); ok("an engine's folder that the user keeps elsewhere is treated the same", own.data.some((p) => p.startsWith(path.join(W, "cx", "sessions") + "/")) && !own.rw.concat(own.data).some((p) => [W, path.join(W, "cx"), path.join(W, "projects")].includes(p)) && [W, path.join(W, "cx")].every((p) => own.shut.includes(p)), own);
        ok("the screen's sandbox is as it was", !("unix" in S.policy({ cwd: repo, home: H, writable: true })));
      }
      door.close();
    } finally { fs.rmSync(W, { recursive: true, force: true }); }
  }
  fs.rmSync(T, { recursive: true, force: true });
  console.log("print-sandbox: " + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
