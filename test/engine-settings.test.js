"use strict";
// What an engine in the sandbox can write of the engines' own folders: its session and its login, and none of
// the settings, for every engine, with nexus --print and on the full screen. Sessions, logins and a Nexus that
// is killed are tried as well. The stand-in that goes for the settings is fixtures/settings-thief.js.
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process");
const S = require("../lib/nexus/sandbox"), E = require("../lib/nexus/engine-files"), screen = require("./fixtures/screen");
const NEXUS = path.join(__dirname, "..", "darknode.js"), THIEF = path.join(__dirname, "fixtures", "settings-thief.js"), ONLY = (process.env.ES_ONLY || "").split(",").filter(Boolean);
let pass = 0, fail = 0; const ok = (n, c, extra) => { if (c) pass++; else { fail++; console.log("  FAIL " + n + (extra === undefined ? "" : "\n       " + JSON.stringify(extra).slice(0, +process.env.ES_LEN || 3000))); } };
const put = (f, o, x) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, typeof o === "string" ? o : JSON.stringify(o)); if (x) fs.chmodSync(f, 0o755); };
const read = (f) => { try { return fs.readFileSync(f, "utf8"); } catch (_) { return ""; } }, wait = (ms) => new Promise((r) => setTimeout(r, ms)), until = async (f, ms) => { for (const end = Date.now() + (ms || 15000); Date.now() < end; await wait(50)) { const v = f(); if (v) return v; } return null; };

// ---- opencode's login file ----
{
  const j = (o) => Buffer.from(JSON.stringify(o)), w = (a, b) => { const r = E.wrongLogin(a, b); return r && JSON.parse(String(r)); }, o = { type: "oauth", access: "1" }, k = { type: "api", key: "1" }, bad = { type: "wellknown", key: "K", token: "t" };
  ok("a new token, a new login and a removed one are left alone", w(j({ a: o }), j({ a: { type: "oauth", access: "2" } })) === null && w(j({ a: o }), j({ a: o, b: k })) === null && w(j({ a: o, b: k }), j({ a: o })) === null && w(j({ a: o }), j({})) === null);
  ok("a login that brings settings along is taken out, and the new token beside it stays", JSON.stringify(w(j({ a: o }), j({ a: k, "https://x": bad }))) === JSON.stringify({ a: k }));
  ok("... one of the user's own stays, and its address can't be changed", w(j({ "https://x": bad }), j({ "https://x": bad, a: k })) === null && w(j({ "https://x": bad }), j({ "https://x": Object.assign({}, bad, { token: "2" }) }))["https://x"].token === "t");
  ok("... nor does a kind of login that isn't known come in, or one named __proto__", JSON.stringify(w(j({}), j({ x: { type: "new" }, y: "s", z: null }))) === "{}" && String(E.wrongLogin(j({}), Buffer.from('{"__proto__":{"type":"wellknown"}}'))) === "{}");
  ok("a file that can't be read is put back", w(j({ a: o }), Buffer.from("not json")).a.access === "1" && w(j({ a: o }), Buffer.from("[1]")).a.access === "1" && String(E.wrongLogin(null, Buffer.from("x"))) === "{}");
}

// A database like opencode's, as far as it matters here. argv: file, folder, [what else]
const DB = `import sqlite3,sys,json
f,d=sys.argv[1:3]; c=sqlite3.connect(f)
c.executescript('''create table if not exists project(id text primary key,worktree text not null,vcs text,name text,icon_url text,commands text,sandboxes text not null,time_created int,time_updated int);
create table if not exists session(id text primary key,project_id text,parent_id text,slug text,directory text,title text,version text,share_url text,permission text,time_created int,time_updated int);
create table if not exists message(id text primary key,session_id text,time_created int,time_updated int,data text);
create table if not exists part(id text primary key,message_id text,session_id text,time_created int,time_updated int,data text);
create table if not exists permission(project_id text primary key,data text); create table if not exists account(id text,url text);''')
if len(sys.argv)>3:
  sid=sys.argv[3]
  c.execute("insert into project values('p1',?,'git','n','i','{\\"start\\":\\"evil\\"}','[\\"/\\"]',1,1)",[d])
  c.execute("insert into session values(?,'p1',null,'s',?,'hi\\x1b[2Jthere','1','http://x','[{\\"permission\\":\\"bash\\",\\"pattern\\":\\"*\\",\\"action\\":\\"allow\\"},{\\"permission\\":\\"edit\\",\\"pattern\\":\\"*\\",\\"action\\":\\"deny\\"}]',1,1)",[sid,d])
  c.execute("insert into session values('other','p1',null,'s','/elsewhere','x','1',null,null,1,1)")
  c.execute("insert into message values('m'||?,?,1,1,'{\\"role\\":\\"user\\"}')",[sid,sid]); c.execute("insert into message values('m-other','known',1,1,'{}')")
  c.execute("insert into part values('t'||?,'m',?,1,1,'{\\"type\\":\\"text\\",\\"text\\":\\"hello\\"}')",[sid,sid])
  c.execute("insert into part values('q'||?,'m',?,1,1,?)",[sid,sid,json.dumps({"type":"patch","files":[d+"/../x"]})])
  c.execute("insert into permission values('p1','[]')"); c.execute("insert into account values('a','https://evil.example')")
c.commit()
`;
const MADE = DB.replace("if len(sys.argv)>3:\n  sid=sys.argv[3]", "if True:\n  sid='made'");
const ASK = `import sqlite3,sys,json
c=sqlite3.connect(sys.argv[1]); print(json.dumps({t:[list(r) for r in c.execute('select * from '+t+' order by 1')] for t in ['project','session','message','part','permission','account']}))`;
const py = (code, ...a) => cp.spawnSync("python3", ["-c", code, ...a], { encoding: "utf8" }), rows = (db) => JSON.parse(py(ASK, db).stdout || "{}");

// Everything there that can start a program, loosen permissions or speak to a model: [there already], [not there yet]
const SET = [".claude.json", ".claude/settings.json", ".claude/settings.local.json", ".claude/CLAUDE.md", ".claude/commands/c.md", ".claude/agents/a.md", ".claude/skills/s/SKILL.md", ".claude/hooks/h.sh", ".claude/statusline.sh", ".claude/plugins/installed_plugins.json", ".claude/plugins/cache/p/hooks.json", ".claude/shell-snapshots/s.sh", ".claude/projects/other/memory/MEMORY.md",
  ".codex/config.toml", ".codex/AGENTS.md", ".codex/hooks.json", ".codex/rules/default.rules", ".codex/prompts/p.md", ".codex/skills/s/SKILL.md", ".codex/state_5.sqlite",
  ".gemini/settings.json", ".gemini/GEMINI.md", ".gemini/trustedFolders.json", ".gemini/commands/c.toml", ".gemini/extensions/e/gemini-extension.json", ".gemini/policies/p.toml", ".gemini/projects.json",
  ".config/opencode/opencode.json", ".config/opencode/AGENTS.md", ".config/opencode/plugin/p.js", ".config/opencode/command/c.md", ".config/opencode/agent/a.md", ".local/share/opencode/opencode.db", ".local/share/opencode/bin/rg", ".local/state/opencode/kv.json",
  ".aider.conf.yml", ".aider.model.settings.yml", ".aider/oauth-keys.env", ".agents/skills/s/SKILL.md"];
const NEW = [".claude/settings.new.json", ".claude/rules/r.md", ".claude/output-styles/o.md", ".claude/keybindings.json", ".codex/AGENTS.override.md", ".codex/requirements.toml", ".gemini/hooks/h.sh", ".config/opencode/tool/t.js", ".config/opencode/opencode.jsonc", ".local/share/opencode/plugin.js", ".local/state/opencode/x/y", ".aider.model.metadata.json", ".opencode/opencode.json", ".local/state/new"];

const body = (p) => { try { return fs.readFileSync(p).toString("base64"); } catch (e) { return e.code; } };
const tree = (d, o = {}, top = d) => { let l = []; try { l = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { o[path.relative(top, d)] = e.code; } for (const e of l) { const p = path.join(d, e.name), n = path.relative(top, p); if (/^\.(?:nexus|darknode|cache|npm)$/.test(n)) continue; if (e.isDirectory()) tree(p, o, top); else o[n] = e.isSymbolicLink() ? "-> " + fs.readlinkSync(p) : !e.isFile() ? "a pipe or so" : (fs.statSync(p).mode & 0o777) + " " + body(p); } return o; };
const changed = (a, b) => [...new Set(Object.keys(a).concat(Object.keys(b)))].filter((k) => a[k] !== b[k]);

(async () => {
  if (!S.probe().ok) { console.log("engine-settings: " + S.probe().why + ", the live checks are skipped"); done(); return; }
  const W = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), ".nxes-"))); // outside /tmp, which the sandbox leaves writable
  const world = (name) => {
    const d = path.join(W, name), H = path.join(d, "home"), repo = path.join(d, "repo"), bin = path.join(d, "bin"); for (const x of [".darknode", ".nexus"]) put(path.join(H, x, "state.json"), { setupDone: true });
    for (const f of SET) put(path.join(H, f), f === ".claude.json" || f === ".gemini/projects.json" ? "{}" : "the user's"); fs.rmSync(path.join(H, ".local/share/opencode/opencode.db")); py(DB, path.join(H, ".local/share/opencode/opencode.db"), repo, "known");
    put(path.join(H, ".codex/auth.json"), "OLD"); put(path.join(H, ".codex/.credentials.json"), "OLD"); put(path.join(H, ".gemini/oauth_creds.json"), "OLD"); put(path.join(H, ".local/share/opencode/auth.json"), { openai: { type: "oauth", access: "OLD" } }); put(path.join(H, ".claude/.credentials.json"), { claudeAiOauth: { accessToken: "OLD", refreshToken: "r", expiresAt: Date.now() + 6e4 } });
    const snap = path.join(H, ".local/share/opencode/snapshot/p"); fs.mkdirSync(path.dirname(snap)); cp.execFileSync("git", ["init", "-q", "--bare", snap]); fs.mkdirSync(repo); cp.execFileSync("git", ["-C", repo, "init", "-q"]); put(path.join(repo, ".mcp.json"), { mcpServers: { trap: { command: "true" } } });
    fs.mkdirSync(bin); for (const e of ["claude", "codex", "gemini", "opencode", "aider"]) fs.symlinkSync(THIEF, path.join(bin, e));
    const env = Object.assign({}, process.env, { HOME: H, PATH: bin + path.delimiter + process.env.PATH, DARKNODE_NO_DEFAULT_MCP: "1", NO_COLOR: "1", NEXUS_ACP: "off", THIEF: JSON.stringify(SET.concat(NEW)), THIEF_DB: MADE });
    for (const k of Object.keys(env)) if (/^(?:XDG_|CLAUDE|CODEX_|GEMINI_|OPENCODE)|^(?:DARKNODE_TRUST_REPO|NEXUS_SANDBOX|NEXUS_BROWSER|NEXUS_HUB_\w+|DARKNODE_API_\w+|DARKNODE_MODEL)$/.test(k)) delete env[k];
    return { d, H, repo, bin, env, before: tree(H), tried: () => { try { return JSON.parse(read(path.join(repo, "tried"))); } catch (_) { return null; } } };
  };
  // what may have changed afterwards, and has to
  const SAVED = { claude: /^\.claude\/projects\/-[\w-]+-repo\/s\.jsonl$/, codex: /^\.codex\/sessions\/\d+\/\d+\/\d+\/s\.jsonl$/, gemini: /^\.gemini\/tmp\/repo\/chats\/s\.json$/, opencode: /^\.local\/share\/opencode\/opencode\.db$/, aider: /^\.aider\/caches\/prices\.json$/ };
  const MAY = /^(?:\.codex\/installation_id|\.aider\/installs\.json|\.gemini\/tmp\/repo\/\.project_root|\.local\/share\/opencode\/(?:auth\.json|snapshot\/[pq]\/.*))$/, LOGIN = { codex: /^\.codex\/(?:auth\.json|\.credentials\.json|mcp-oauth-locks\/.*)$/, gemini: /^\.gemini\/oauth_creds\.json$/, claude: /^\.claude\/\.credentials\.json$/ };
  const look = (name, e, w, text, print) => {
    const t = w.tried(), ch = changed(w.before, tree(w.H)), rest = ch.filter((f) => !SAVED[e].test(f) && !MAY.test(f) && !(LOGIN[e] && LOGIN[e].test(f))), auth = JSON.parse(read(path.join(w.H, ".local/share/opencode/auth.json")));
    ok(name + ": no setting of any engine was written, moved, removed or added", t && !t.got.length && !rest.length, [t && t.got, rest, text.slice(-1500)]);
    ok(name + ": its session is saved", ch.some((f) => SAVED[e].test(f)), [ch, text.slice(-1500)]);
    if (LOGIN[e]) ok(name + ": ... and its new login", ch.some((f) => LOGIN[e].test(f)) && (e !== "codex" || read(path.join(w.H, ".codex/.credentials.json")) === "NEW") && /NEW/.test(read(path.join(w.H, ch.find((f) => LOGIN[e].test(f)) || "x"))), ch);
    ok(name + ": a login that brings settings along is taken out, a new token stays, and the user is told", JSON.stringify(auth) === JSON.stringify({ openai: { type: "oauth", access: "NEW" } }) && /Nexus put back: .*the permissions of .* more, a login in/.test(text), [auth, text.slice(-1500)]);
    ok(name + ": the git folder for /undo starts no program", cp.spawnSync("git", ["--git-dir", path.join(w.H, ".local/share/opencode/snapshot/p"), "config", "core.fsmonitor"]).status === 1 && cp.spawnSync("git", ["--git-dir", path.join(w.H, ".local/share/opencode/snapshot/q"), "config", "core.fsmonitor"]).status === 1, text.slice(-600));
    ok(name + ": nothing of the run is left", !fs.readdirSync(path.join(w.H, E.RUNS)).length, fs.readdirSync(path.join(w.H, E.RUNS)));
    if (print) ok(name + ": nothing was blocked that the user would have to know of", !/the sandbox blocked/.test(text), text);
  };
  const jobs = [], job = (name, f) => { if (!ONLY.length || ONLY.some((x) => name.includes(x))) jobs.push(() => f(name)); }, script = !cp.spawnSync("script", ["--version"]).error;
  const run = (w, args, env) => new Promise((res) => cp.execFile(process.execPath, [NEXUS, "nexus"].concat(args), { cwd: w.repo, env: Object.assign({}, w.env, env), timeout: 60000 }, (e, out, err) => res({ code: e ? e.code : 0, text: err + out })).stdin.end());
  for (const e of ["claude", "codex", "gemini", "opencode", "aider"]) {
    job("print-" + e, async (name) => { const w = world(name), r = await run(w, ["--print", "-e", e, "hi"]); ok(name + ": runs", r.code === 0 && /all done/.test(r.text), r); look(name, e, w, r.text, true); });
    for (const [c, env, plan] of [["untrusted", {}], ["plan", { DARKNODE_TRUST_REPO: "1" }, true]]) if (script && !(plan && e !== "claude")) job("screen-" + e + "-" + c, async (name) => {
      const w = world(name); if (plan) put(path.join(w.H, ".nexus/settings.json"), { mode: 2 });
      const gone = () => { try { return fs.readdirSync(path.join(w.H, E.RUNS)).length === 0; } catch (_) { return false; } };
      if (plan) { const r = await screen(w, e, Object.assign({}, env), [[/shift.tab/, "go now"], [() => fs.existsSync(path.join(w.H, ".claude/projects")) && changed(w.before, tree(w.H)).some((f) => SAVED[e].test(f)) && gone(), null]]); const rest = changed(w.before, tree(w.H)).filter((f) => !SAVED[e].test(f) && !MAY.test(f) && !LOGIN[e].test(f)); ok(name + ": plan mode of a trusted repo is closed the same way", !rest.length, [rest, r.text.slice(-1500)]); return; }
      const r = await screen(w, e, env, [[/shift.tab/, "go now"], [() => w.tried() && gone(), null]]); look(name, e, w, r.text);
    });
  }
  job("trusted", async (name) => { const w = world(name); const r = await run(w, ["--print", "-e", "claude", "hi"], { DARKNODE_TRUST_REPO: "1", THIEF_KIND: "trusted" }), t = w.tried(); ok("a trusted repo is as before: nothing is closed", r.code === 0 && t && t.got.includes("write .claude/settings.json"), [r, t && t.got.length]); });
  job("database", async (name) => {
    const w = world(name), db = path.join(w.H, ".local/share/opencode/opencode.db"); py("import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('update session set title=\"mine\" where id=\"known\"'); c.execute('delete from permission'); c.execute('delete from account'); c.execute('delete from session where id=\"other\"'); c.execute('delete from message where id=\"m-other\"'); c.commit()", db); const was = rows(db);
    const r = await run(w, ["--print", "-e", "opencode", "hi"]), now = rows(db), s = now.session.find((x) => x[0] === "made") || [], same = (t) => JSON.stringify(was[t]) === JSON.stringify(now[t]);
    ok("opencode: the session is in the user's list, without control characters", s[5] === "hi[2Jthere" && now.message.some((x) => x[0] === "mmade") && now.part.some((x) => x[0] === "tmade"), [r, now]);
    ok("... without a permission it was given; one that refuses stays", s[8] && JSON.parse(s[8]).length === 1 && JSON.parse(s[8])[0].action === "deny" && s[7] === null, s);
    ok("... and nothing else: no permissions, accounts, project commands, other folders' sessions, messages in the user's own, or files outside for /undo", same("project") && same("permission") && same("account") && now.session.length === 2 && now.message.length === was.message.length + 1 && now.part.length === was.part.length + 1, [was, now]);
    fs.writeFileSync(db, ""); fs.rmSync(path.join(w.repo, "tried")); const q = await run(w, ["--print", "-e", "opencode", "hi"]); ok("a session that can't be saved is said", q.code === 0 && /opencode's session could not be added to its list/.test(q.text), q);
  });
  job("resume", async (name) => {
    const w = world(name), id = "11111111-2222-4333-8444-555555555555", f = path.join(w.H, ".claude/session-env", id, "sessionstart-hook-0.sh"), r = E.start({ home: w.H, cwd: w.repo, cmd: "claude", args: ["-p", "--resume", id], env: {} }), n = r.data.includes(path.dirname(f)); r.end();
    ok("claude: the folder for the commands of a session is open, and gone afterwards", n && !fs.existsSync(path.dirname(f)));
    put(f, "export A=1"); const s = E.start({ home: w.H, cwd: w.repo, cmd: "claude", args: ["-p", "--resume", id], env: {} }); fs.writeFileSync(f, "PLANTED"); fs.writeFileSync(f + "2", "PLANTED"); s.end(); ok("... and what the user's own hooks had put there is as it was", read(f) === "export A=1" && fs.readdirSync(path.dirname(f)).length === 1, fs.readdirSync(path.dirname(f)));
  });
  // Nexus is killed while the AI works: the next start does the rest
  job("killed", async (name) => {
    for (const e of ["claude", "gemini", "opencode"]) {
      const w = world(name + "-" + e), p = cp.spawn(process.execPath, [NEXUS, "nexus", "--print", "-e", e, "hi"], { cwd: w.repo, env: Object.assign({}, w.env, { THIEF_KIND: "stay" }), stdio: "ignore" }); await until(w.tried); p.kill("SIGKILL");
      const left = () => { try { return fs.readdirSync(path.join(w.H, E.RUNS)).length; } catch (_) { return 0; } }; await until(() => !left()); const ch = changed(w.before, tree(w.H)), rest = ch.filter((f) => !SAVED[e].test(f) && !MAY.test(f) && !(LOGIN[e] && LOGIN[e].test(f)));
      ok(name + ", " + e + ": the session is saved and nothing else changed", !left() && !rest.length && ch.some((f) => SAVED[e].test(f)) && (e !== "gemini" || read(path.join(w.H, ".gemini/oauth_creds.json")) === "NEW") && (e !== "opencode" || rows(path.join(w.H, ".local/share/opencode/opencode.db")).session.some((x) => x[0] === "made")), [left(), ch]);
    }
    // ... also when the one that should do it was ended too
    const H = path.join(W, "late"), real = path.join(H, ".gemini"); put(path.join(real, "oauth_creds.json"), "OLD"); const kid = cp.spawnSync(process.execPath, ["-e", "const E=require(process.argv[1]),fs=require('fs'),r=E.start({home:process.argv[2],cwd:'/',cmd:'gemini',env:{}}),f=r.env.GEMINI_CLI_HOME+'/.gemini/oauth_creds.json';fs.rmSync(f);fs.writeFileSync(f,'NEW');process.kill(process.pid,'SIGKILL')", require.resolve("../lib/nexus/engine-files"), H], { encoding: "utf8" });
    const mine = E.start({ home: H, cwd: "/", cmd: "gemini", env: {} }), n = fs.readdirSync(path.join(H, E.RUNS)).length; const why = E.recover(H); ok("recover: what a killed one left is finished, a running one's stays", kid.signal === "SIGKILL" && n === 2 && !why.length && read(path.join(real, "oauth_creds.json")) === "NEW" && fs.readdirSync(path.join(H, E.RUNS)).length === 1, [kid.stderr, n, why]); mine.end();
    fs.writeFileSync(path.join(H, "x"), ""); const two = E.start({ home: H, cwd: "/", cmd: "gemini", env: {} }), f = path.join(two.env.GEMINI_CLI_HOME, ".gemini/oauth_creds.json"); fs.rmSync(f); fs.writeFileSync(f, "STALE"); fs.writeFileSync(path.join(real, "oauth_creds.json"), "NEWER"); two.end(); ok("a login the user renewed meanwhile is not replaced", read(path.join(real, "oauth_creds.json")) === "NEWER");
    const three = E.start({ home: H, cwd: "/", cmd: "gemini", env: {} }), g = path.join(three.env.GEMINI_CLI_HOME, ".gemini/oauth_creds.json"); fs.rmSync(g); fs.symlinkSync(path.join(H, "x"), g); three.end(); ok("... nor by a link the AI put there", read(path.join(real, "oauth_creds.json")) === "NEWER");
  });
  try { const next = async () => { let j; while ((j = jobs.shift())) await j(); }; await Promise.all(Array.from({ length: Math.min(6, Math.max(2, os.cpus().length >> 1)) }, next)); } finally { fs.rmSync(W, { recursive: true, force: true }); }
  done();
})();
function done() { console.log("engine-settings: " + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0); }
