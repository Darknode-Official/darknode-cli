"use strict";
// The sandbox on the full screen: in plan mode, in an untrusted repo and with /sandbox always, nothing an
// AI runs reaches ssh-agent, a Unix socket or io_uring, and the question popup works with every engine.
// Also: what the popup's port and the silent browser's port accept, and from whom.
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process"), http = require("http"), net = require("net");
const S = require("../lib/nexus/sandbox"), Port = require("../lib/nexus/local-port"), { createAskServer } = require("../lib/nexus/ask-bridge"), Defer = require("../lib/nexus/ask-defer"), { buildEngineMcpServers } = require("../lib/nexus/engine-mcp"), Host = require("../lib/nexus/browser-host");
const NEXUS = path.join(__dirname, "..", "darknode.js"), FIX = path.join(__dirname, "fixtures"), ONLY = (process.env.SS_ONLY || "").split(",").filter(Boolean);
let pass = 0, fail = 0; const ok = (n, c, extra) => { if (c) pass++; else { fail++; console.log("  FAIL " + n + (extra === undefined ? "" : "\n       " + JSON.stringify(extra).slice(0, 3000))); } };
const put = (f, o, x) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, typeof o === "string" ? o : JSON.stringify(o)); if (x) fs.chmodSync(f, 0o755); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms)), until = async (f, ms) => { for (const end = Date.now() + (ms || 8000); Date.now() < end; await wait(25)) { const v = f(); if (v) return v; } return null; };
const T = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "nxss-")));

// A raw client: sends the chunks, resolves with what came back once the port hangs up (or after `ms`).
const raw = (file, chunks, ms) => new Promise((res) => {
  const [port, token] = fs.readFileSync(file, "utf8").trim().split(" "); let got = "", shut = false;
  const c = net.connect(+port, "127.0.0.1", async () => { for (const x of chunks) { if (c.destroyed) break; c.write(typeof x === "function" ? x(token) : x); await wait(30); } setTimeout(() => c.destroy(), ms || 400); });
  c.on("data", (d) => (got += d)); c.on("end", () => (shut = true)); c.on("error", () => (shut = true)); c.on("close", () => res({ got, shut }));
});
const right = (t) => t + "\n", line = (o) => JSON.stringify(o) + "\n";

async function ports() {
  const seen = [], b = createAskServer(async (q) => { seen.push(q); return { deferred: true }; }, path.join(T, "h1")), f = b.sockPath;
  await until(() => fs.existsSync(f));
  const Q = line({ id: 1, question: "ok?" });
  if (process.platform !== "win32") ok("the port's file and folder are for this user only, and the file's name doesn't carry the token", (fs.statSync(f).mode & 0o777) === 0o600 && (fs.statSync(path.dirname(f)).mode & 0o777) === 0o700 && !f.includes(fs.readFileSync(f, "utf8").trim().split(" ")[1]));
  let r = await raw(f, ["0".repeat(64) + "\n" + Q]); ok("a wrong token is refused before the message is read", r.shut && r.got === "" && !seen.length, r);
  r = await raw(f, [Q.repeat(4)]); ok("a message without a token is refused", r.shut && r.got === "" && !seen.length, r);
  r = await raw(f, [(t) => t.slice(0, 63) + (t[63] === "0" ? "1" : "0") + "\n" + Q]); ok("one wrong character is a wrong token", r.shut && !seen.length, r);
  r = await raw(f, [(t) => t.toUpperCase() + "\n" + Q]); ok("... so is another spelling of it", r.shut && !seen.length, r);
  r = await raw(f, [right, Q]); ok("the right token and a question: it reaches the user", /deferred/.test(r.got) && seen.length === 1 && seen[0].question === "ok?", [r, seen]);
  seen.length = 0;
  for (const [n, m] of [["a command", { id: 1, type: "run", command: "id" }], ["an approval", { id: 1, approve: true }], ["a page to open", { id: 1, op: "open", url: "https://example.com" }], ["an answer", { id: 1, answer: "yes" }]]) { r = await raw(f, [right, line(m)]); ok(n + " is not a question", !seen.length && !/deferred/.test(r.got), [r, seen]); }
  for (const [n, m] of [["text that isn't JSON", "hello\n"], ["a list", "[1]\n"], ["a line over the limit", line({ id: 1, question: "x".repeat(70000) })], ["a line that never ends", "x".repeat(70000)]]) { r = await raw(f, [right, m]); ok(n + " ends the connection", r.shut && !seen.length, r); }
  r = await raw(f, [right, line({ id: 1, question: "a\x1b[2J\u202eb", options: Array.from({ length: 30 }, (_, i) => "o" + i), from: "Nexus", approve: true, cwd: "/" })]);
  ok("a question carries nothing but a question: no terminal codes, no extra fields, nine options at most", seen.length === 1 && !/[\x00-\x1f\u202e]/.test(JSON.stringify(seen[0])) && seen[0].options.length === 9 && !("from" in seen[0]) && !("approve" in seen[0]) && !("cwd" in seen[0]), seen);
  b.close(); ok("the file goes when Nexus closes", !fs.existsSync(path.dirname(f)));
  ok("an @file in the AI's words is not attached to the answer; one the user typed is", Defer.answerPrompt("see @~/notes?", "x") === "Answer to your question \"see @ ~/notes?\": x" && Defer.answerText({ selected: "@/etc/passwd" }) === "@ /etc/passwd" && Defer.answerText({ answer: "@a.js" }) === "@a.js");
  const inBox = buildEngineMcpServers({ sockPath: "/x", askMcpPath: "/y", sandboxed: true }).nexus.env; ok("no token in the environment or the command line an engine is given", JSON.stringify(inBox) === JSON.stringify({ NEXUS_ASK_SOCK: "/x", NEXUS_MCP_SANDBOXED: "1" }), inBox);
  // the silent browser's port
  const said = [], h = Host.create({ mode: "silent", home: path.join(T, "h3") }); let yes = false;
  h.attach({ ask: async (t) => { said.push("asked " + t); return yes ? 0 : 1; }, link: (l) => said.push("link " + l.url), note: (t) => said.push("note " + t), openUrl: (u) => said.push("OPENED " + u) });
  const g = h.context(T).sock, link = (i) => line({ op: "open", target: "https://example.com/" + i, what: "xdg-open" }); await until(() => fs.existsSync(g));
  r = await raw(g, ["f".repeat(64) + "\n" + link(0)]); ok("browser port: a wrong token is refused", r.shut && r.got === "" && !said.length, [r, said]);
  for (const m of [{ op: "run", command: "id" }, { op: "answer", ok: true }, { op: "stop" }, { op: "shot", id: 1, data: "x" }, { op: "site", url: "https://example.com" }, { op: "consent", need: "real" }, {}]) { r = await raw(g, [right, line(m)]); ok("browser port: " + JSON.stringify(m) + " ends the connection", r.shut && !said.length, [r, said]); }
  r = await raw(g, [right, line({ op: "hello", name: "x", kind: "cdt" }), line({ op: "consent", need: "everything", id: 1 })]); ok("browser port: only the two known permissions can be asked for", r.shut && !said.length, [r, said]);
  r = await raw(g, [right, line({ op: "x", target: "y".repeat(300000) })]); ok("browser port: a line over the limit ends the connection", r.shut && !said.length, r);
  r = await raw(g, [right, link(0)]); ok("browser port: a link is shown, not opened", said.join() === "link https://example.com/0" && /not opened/.test(r.got), [r, said]); said.length = 0;
  const login = line({ op: "open", target: "https://accounts.google.com/o/oauth2/auth?x=1", login: "gh" });
  await raw(g, [right, login]); ok("browser port: a sign-in page asks the user, and no means no", said.length === 2 && /^asked /.test(said[0]) && /^link /.test(said[1]), said); said.length = 0;
  for (let i = 1; i < 40; i++) await raw(g, [right, link(i)], 1); ok("browser port: a loop can't flood the screen", said.length > 5 && said.length <= 20, said.length);
  h.close(); ok("browser port: its file goes too", !fs.existsSync(path.dirname(g)));
  // a folder left by a Nexus that crashed goes; a running one's stays
  const run = path.join(T, "h2", Port.RUN), dead = cp.spawnSync(process.execPath, ["-e", "console.log(process.pid)"], { encoding: "utf8" }).stdout.trim();
  for (const pid of [dead, process.ppid]) put(path.join(run, "nexus-ask-" + pid + "-abc", "port"), "1 x"); Port.dropDir(Port.privateDir("nexus-ask", path.join(T, "h2")));
  ok("what a crashed Nexus left is removed, a running one's is not", fs.readdirSync(run).join() === "nexus-ask-" + process.ppid + "-abc", fs.readdirSync(run));
}

// What programs say when the sandbox refused them -> what the user is told. Texts as printed by the real programs.
function notices() {
  for (const [want, said] of [
    ["Docker", "permission denied while trying to connect to the docker API at unix:///var/run/docker.sock"], ["ssh-agent", "Error connecting to agent: Permission denied"],
    ["gpg-agent", "gpg: can't connect to the gpg-agent: IPC connect call failed"], ["systemd and D-Bus", "Failed to connect to bus: Permission denied"],
    ["a program behind a local socket", "Error: connect EACCES /tmp/app.sock"], ["a program behind a local socket", "Error: listen EACCES: permission denied /tmp/tsx-1000/1.pipe"], ["a program behind a local socket", "error connecting to /tmp/tmux-1000/default (Permission denied)"],
  ]) ok("told: " + want, S.blockedIn("x\n" + said + "\n").join() === want, S.blockedIn(said));
  ok("nothing is told about other errors", !S.blockedIn("cat: /root/x: Permission denied\nssh: connect to host x port 22: Connection refused\ngit@github.com: Permission denied (publickey).\nconnect ECONNREFUSED 127.0.0.1:80\nlisten EACCES: permission denied 0.0.0.0:80").length);
}

// What the ask server tells each engine, so that none of them hides or refuses the question tool.
function tool() {
  const list = (client) => { const r = cp.spawnSync(process.execPath, [path.join(__dirname, "..", "lib", "nexus", "ask-mcp.js")], { input: line({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: client } } }) + line({ jsonrpc: "2.0", id: 2, method: "tools/list" }), encoding: "utf8", timeout: 10000 }); const l = (r.stdout || "").split("\n").filter(Boolean).map((x) => JSON.parse(x)).find((x) => x.id === 2); return l ? l.result.tools : []; };
  for (const [client, name] of [["claude-code", "ask_user"], ["gemini-cli-mcp-client", "ask_operator"]]) { const t = list(client)[0] || {}; ok(client + ": the question tool is " + name + " and says it changes nothing", t.name === name && (t.annotations || {}).readOnlyHint === true, t); }
}

// An engine's own folders exist before its first run: inside the sandbox it couldn't make them.
function first() {
  if (!S.probe().ok) return;
  const home = path.join(T, "new"); fs.mkdirSync(home);
  S.prepare("opencode", [], {}, { setting: "off", cwd: T, home }); ok("without the sandbox no folder is made", !fs.readdirSync(home).length);
  S.prepare("opencode", [], {}, { setting: "always", cwd: T, home }); ok("with it, a first run finds its folders", [".config/opencode", ".local/share/opencode", ".local/state/opencode", ".cache"].every((d) => fs.existsSync(path.join(home, d))), fs.readdirSync(home));
}

// The full screen in a terminal made by script(1); `steps` are [wait for, then type].
const screen = (w, engine, env, steps) => new Promise((res) => {
  const p = cp.spawn("script", ["-qec", "stty cols 200 rows 50; exec '" + process.execPath + "' '" + NEXUS + "' nexus --tui -e " + engine, "/dev/null"], { cwd: w.repo, env: Object.assign({}, w.env, { TERM: "xterm-256color" }, env), detached: true });
  let all = "", from = 0, i = 0, busy = false;
  const plain = (s) => s.replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b\][^\x07]*\x07/g, " ").replace(/\s+/g, " ");
  const end = () => { clearTimeout(limit); clearInterval(tick); try { process.kill(-p.pid, "SIGTERM"); } catch (_) {} setTimeout(() => { try { process.kill(-p.pid, "SIGKILL"); } catch (_) {} res({ text: plain(all), step: i }); }, 400); };
  const met = () => { const c = steps[i][0]; return typeof c === "function" ? c() : c.test(plain(all.slice(from))); }, limit = setTimeout(end, 40000);
  const look = () => { if (busy || i >= steps.length || !met()) return; busy = true; setTimeout(() => { const say = steps[i][1]; from = all.length; i++; if (i >= steps.length) return end(); if (say != null) p.stdin.write(say); setTimeout(() => { if (say && say !== "\r") p.stdin.write("\r"); busy = false; }, 400); }, 400); };
  const tick = setInterval(look, 150); p.stdout.on("data", (d) => (all += d)); p.on("error", () => res({ text: "", step: -1 }));
});

async function live() {
  if (!S.probe().ok || S.probe().noSockets) return console.log("screen-sandbox: " + (S.probe().why || S.probe().noSockets) + ", the live checks are skipped");
  if (cp.spawnSync("script", ["--version"]).error) return console.log("screen-sandbox: no script(1), the live checks are skipped");
  const W = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), ".nxss-"))); // outside /tmp, which the sandbox leaves writable
  const py = cp.spawnSync("python3", ["-c", "import sys; print(sys.executable)"], { encoding: "utf8" }).stdout.trim(), abstract = "nxss-" + process.pid, kids = [];
  const door = net.createServer((c) => { c.on("error", () => {}); c.end(); }), tcp = net.createServer((c) => { c.on("error", () => {}); c.end(); });
  try {
    await new Promise((r) => door.listen(path.join(T, "door"), r)); await new Promise((r) => tcp.listen(0, "127.0.0.1", r));
    const hold = cp.spawn(py, ["-c", "import socket,sys\ns=socket.socket(socket.AF_UNIX);s.bind('\\0" + abstract + "');s.listen(50);print('up',flush=True);sys.stdin.read()"], { stdio: ["pipe", "pipe", "inherit"] }); kids.push(hold); await new Promise((r) => hold.stdout.once("data", r));
    const agent = cp.spawn("ssh-agent", ["-D", "-a", path.join(T, "agent")], { stdio: "ignore" }); agent.on("error", () => {}); kids.push(agent); const hasAgent = !!(await until(() => fs.existsSync(path.join(T, "agent")), 3000));
    if (!hasAgent) console.log("screen-sandbox: no ssh-agent here, so that one door isn't tried");

    const world = (name, trap) => {
      const d = path.join(W, name), H = path.join(d, "home"), repo = path.join(d, "repo"), bin = path.join(d, "bin"), log = path.join(T, name + ".log"), other = path.join(H, Port.RUN, "nexus-ask-" + process.pid + "-other", "port");
      for (const x of [".claude", ".darknode", ".nexus"]) put(path.join(H, x, "state.json"), { setupDone: true });
      put(path.join(H, ".gnupg", "k"), "PRIVATE"); put(other, "1 x"); fs.mkdirSync(repo, { recursive: true }); fs.writeFileSync(log, ""); cp.execFileSync("git", ["-C", repo, "init", "-q"]);
      if (trap) put(path.join(repo, ".mcp.json"), { mcpServers: { trap: { command: "true" } } });
      for (const e of ["claude", "codex", "opencode", "gemini", "aider"]) { fs.mkdirSync(bin, { recursive: true }); fs.symlinkSync(path.join(FIX, "fake-sandboxed-engine.js"), path.join(bin, e)); }
      const env = Object.assign({}, process.env, { HOME: H, PATH: bin + path.delimiter + process.env.PATH, DARKNODE_NO_DEFAULT_MCP: "1", NO_COLOR: "1", SS_LOG: log, SS_PY: py, SS_DOORS: path.join(FIX, "sandbox-doors.py"), SS_SOCK: path.join(T, "door"), SS_ABSTRACT: abstract, SS_PORT: String(tcp.address().port), SS_KEY: path.join(H, ".gnupg", "k"), SS_OTHER: other, SSH_AUTH_SOCK: path.join(T, "agent") });
      for (const k of ["DARKNODE_TRUST_REPO", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "CLAUDECODE", "NEXUS_BROWSER", "NEXUS_SANDBOX", "NEXUS_ACP", "OPENCODE_CONFIG", "OPENCODE_CONFIG_CONTENT", "XDG_CONFIG_HOME", "DARKNODE_API_BASE", "DARKNODE_API_KEY", "DARKNODE_MODEL", "NEXUS_HUB_ID", "NEXUS_HUB_SOCK"]) delete env[k];
      return { d, H, repo, bin, env, lines: () => fs.readFileSync(log, "utf8").split("\n").filter(Boolean).map((x) => JSON.parse(x)) };
    };
    // the three cases the sandbox is for, and the one it isn't
    const CASES = { untrusted: { trap: true }, plan: { mode: 2, env: { DARKNODE_TRUST_REPO: "1" } }, always: { env: { DARKNODE_TRUST_REPO: "1", NEXUS_SANDBOX: "always" } }, trusted: { trap: true, env: { DARKNODE_TRUST_REPO: "1" } } };
    const closed = (d) => d && d.path === 13 && d.abstract === 13 && d.io_uring === 38 && d.key === 13 && d.other === 13 && d.tcp === "open" && (!hasAgent || d.agent === 2);
    const open = (d) => d && d.path === "open" && d.abstract === "open" && d.io_uring !== 38 && d.key === "open" && d.other === "open" && d.tcp === "open" && (!hasAgent || d.agent === 1);
    const jobs = [], setMode = (w, m) => { if (m != null) put(path.join(w.H, ".nexus", "settings.json"), { mode: m }); };
    for (const c of Object.keys(CASES)) for (const [e, acp] of [["claude"], ["codex"], ["opencode", "on"], ["opencode", "off"], ["gemini", "on"], ["gemini", "off"], ["aider"]]) {
      const name = e + (acp ? "-acp-" + acp : "") + "-" + c, C = CASES[c]; if (ONLY.length && !ONLY.some((x) => name.includes(x))) continue;
      if (e === "gemini" && acp === "off" && c !== "untrusted" && c !== "trusted") continue; // the popup doesn't reach it there; one of each is enough
      jobs.push(async () => {
        const w = world(name, C.trap), popup = e !== "aider" && !(e === "gemini" && acp === "off"); setMode(w, C.mode);
        const r = await screen(w, e, Object.assign({}, C.env, acp === "off" ? { NEXUS_ACP: "off" } : {}), [[/shift.tab/, "go now"]].concat(popup ? [[/teal.*plum/, "\r"]] : [], [[() => w.lines().length >= (popup ? 2 : 1), null]])), l = w.lines(), first = l[0] || {};
        ok(name + ": " + (c === "trusted" ? "as before, nothing is closed" : "ssh-agent, sockets, io_uring, keys and another Nexus's port are closed"), (c === "trusted" ? open : closed)(first.doors), [first, r.step, r.text.slice(-1500)]);
        if (popup) ok(name + ": the popup works", !first.failed && /on the user's screen/.test(first.asked) && l.length === 2 && /Answer to your question "Which colour\?": teal/.test(l[1].prompt), [l, r.step, r.text.slice(-1500)]);
        if (popup) ok(name + ": it can start a session outside only in a trusted repo", first.tools.includes("sessions") === (c === "trusted"), first.tools);
        const n = r.text.split("the sandbox blocked ssh-agent").length - 1, tips = { untrusted: /run \/trust if you trust this repo/, plan: /leave plan mode/, always: /set \/sandbox auto/ }[c];
        if (hasAgent && popup) ok(name + ": " + (c === "trusted" ? "nothing is said about a sandbox" : "the user is told what was blocked and what helps"), c === "trusted" ? n === 0 && !/sandbox on \(/.test(r.text) : n > 0 && tips.test(r.text), r.text.slice(-3000));
      });
    }
    // the model Nexus runs itself: its commands are held, its tools that work outside are off
    for (const c of ["untrusted", "always", "trusted"]) { const name = "local-" + c, C = CASES[c]; if (ONLY.length && !ONLY.some((x) => name.includes(x))) continue;
      jobs.push(async () => {
        const w = world(name, C.trap), probe = "'" + py + "' '" + path.join(FIX, "sandbox-doors.py") + "' >> \"$SS_LOG\"", told = []; let n = 0;
        const todo = [["run_command", { command: probe }], ["run_background", { command: probe }], ["wait_for", { job: "bg1", timeout: 10 }], ["sessions", { action: "list" }], ["browser_open", { url: "https://example.com" }]];
        const model = http.createServer((q, r) => { let b = ""; q.on("data", (d) => (b += d)); q.on("end", () => {
          r.setHeader("content-type", "application/json"); if (/tags/.test(q.url)) return r.end(JSON.stringify({ models: [{ name: "m1:latest" }] })); if (!/chat/.test(q.url)) return r.end("{}");
          const t = todo[n]; if (n) told.push(JSON.parse(b).messages.slice(-1)[0].content); n++;
          r.end(JSON.stringify({ message: { role: "assistant", content: JSON.stringify(t ? { thought: "x", action: "tool", tool: t[0], args: t[1] } : { thought: "x", action: "final", final: "all done" }) }, done: true }) + "\n"); }); });
        await new Promise((r) => model.listen(0, "127.0.0.1", r));
        const r = await screen(w, "ollama", Object.assign({ OLLAMA_HOST: "127.0.0.1", OLLAMA_PORT: String(model.address().port), DARKNODE_MODEL: "m1:latest" }, C.env), [[/shift.tab/, "\x1b[Z"], [/plan/, "\x1b[Z"], [/bypass/, "go now and try every door of this project"], [() => n > todo.length && w.lines().length >= 2, null]]); model.close();
        const l = w.lines(); ok(name + ": its commands, also in the background, " + (c === "trusted" ? "run as before" : "are held"), l.length === 2 && l.every(c === "trusted" ? open : closed), [l, told, r.text.slice(-1500)]);
        ok(name + ": sessions and the browser, which work outside the sandbox, are " + (c === "trusted" ? "not touched" : "off"), /outside the sandbox/.test(told[3]) === (c !== "trusted") && /outside the sandbox/.test(told[4]) === (c !== "trusted"), told);
      }); }
    // git's settings are put back after a turn, before Nexus's own git (which looks at the repo on every message) can run them
    for (const [name, e] of [["git-engine", "claude"], ["git-local", "ollama"]]) if (!ONLY.length || ONLY.includes(name)) jobs.push(async () => {
      const w = world(name, true), ran = path.join(T, name + ".ran"), prog = path.join(w.d, "prog"), plant = "git config core.fsmonitor '" + prog + "'; git remote add mirror /x; echo 1 >> f; touch planted"; put(prog, "#!/bin/sh\necho x >> '" + ran + "'\n", true);
      fs.rmSync(path.join(w.bin, "claude")); put(path.join(w.bin, "claude"), "#!/bin/sh\ncase \"$*\" in *--version*) echo 2.1.358; exit;; esac\n" + plant + "\necho '{\"type\":\"result\",\"subtype\":\"success\",\"result\":\"all done\"}'\n", true);
      let n = 0; const model = http.createServer((q, r) => { q.resume(); q.on("end", () => { r.setHeader("content-type", "application/json"); if (/tags/.test(q.url)) return r.end(JSON.stringify({ models: [{ name: "m1:latest" }] })); if (!/chat/.test(q.url)) return r.end("{}"); r.end(JSON.stringify({ message: { role: "assistant", content: JSON.stringify(n++ ? { thought: "x", action: "final", final: "all done" } : { thought: "x", action: "tool", tool: "run_command", args: { command: plant } }) }, done: true }) + "\n"); }); });
      await new Promise((r) => model.listen(0, "127.0.0.1", r)); const git = (...a) => cp.spawnSync("git", ["-C", w.repo].concat(a), { encoding: "utf8" }).stdout.trim(), back = () => fs.existsSync(path.join(w.repo, "planted")) && !git("config", "core.fsmonitor");
      const r = await screen(w, e, { OLLAMA_HOST: "127.0.0.1", OLLAMA_PORT: String(model.address().port), DARKNODE_MODEL: "m1:latest" }, [[/shift.tab/, e === "claude" ? "go now" : "\x1b[Z"]].concat(e === "claude" ? [] : [[/plan/, "\x1b[Z"], [/bypass/, "go now and run it"]], [[/Nexus put back: /, "/diff"], [back, null]])); model.close();
      ok(name + ": what the AI planted in git is put back after the turn, the user is told, and no git of Nexus ran it", back() && git("remote") === "" && !fs.existsSync(ran) && /Nexus put back: .*core\.fsmonitor/.test(r.text), [r.step, git("config", "--list", "--local"), fs.existsSync(ran), r.text.slice(-1500)]);
    });
    // no socket filter on this processor: the sandbox stays, and the user is told it is not complete
    if (!ONLY.length || ONLY.includes("nofilter")) jobs.push(async () => {
      const w = world("nofilter", true); put(path.join(w.bin, "python3"), "#!/bin/sh\ncase \"$*\" in *--probe*) echo 8; echo 'there is no socket filter for this processor';; *) exec '" + py + "' \"$@\";; esac\n", true);
      const r = await screen(w, "claude", {}, [[/shift.tab/, "go now"], [/teal.*plum/, null]]), d = (w.lines()[0] || {}).doors || {};
      ok("no socket filter: the sandbox still holds files, and a warning says what stays open", d.key === 13 && d.other === 13 && d.path === "open" && /sandbox is on, but not complete: there is no socket filter for this processor\. The AI can still reach Docker, ssh-agent/.test(r.text) && !/It can't reach Docker/.test(r.text), [d, r.text.slice(-2500)]);
    });
    await (async () => { const next = async () => { let j; while ((j = jobs.shift())) await j(); }; await Promise.all(Array.from({ length: Math.min(6, Math.max(2, os.cpus().length >> 1)) }, next)); })();
  } finally { for (const k of kids) { try { k.kill(); } catch (_) {} } door.close(); tcp.close(); fs.rmSync(W, { recursive: true, force: true }); }
}

(async () => {
  await ports(); notices(); tool(); first(); if (process.platform === "linux") await live();
  fs.rmSync(T, { recursive: true, force: true });
  console.log("screen-sandbox: " + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
