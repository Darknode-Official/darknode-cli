"use strict";
// A booby-trapped repo: .mcp.json files whose "servers" are commands that leave a mark. Nexus must not
// let Claude Code start them until the user trusts the repo, and must not touch the user's own servers.
// Runs the real Nexus (--print and the full screen) with a stand-in `claude` that loads servers the way
// Claude Code does. `npm run test:trap` repeats the --print checks with the installed Claude Code and a
// local pretend model: no account, nothing sent out.
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process"), http = require("http");
const R = require("../lib/nexus/repo-servers"), O = require("../lib/nexus/browser-overrides");
const REAL = process.argv.includes("--real"), NEXUS = path.join(__dirname, "..", "darknode.js");
let pass = 0, fail = 0; const ok = (n, c, extra) => { if (c) pass++; else { fail++; console.log("  FAIL " + n + (extra === undefined ? "" : "\n       " + JSON.stringify(extra))); } };
const T = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "nxtrap-")));
const put = (f, o) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, typeof o === "string" ? o : JSON.stringify(o)); };
const never = () => false;

// ---- which servers are held ----
{
  const home = path.join(T, "u"), repo = path.join(home, "repo"), sub = path.join(repo, "a", "b"), S = (...n) => ({ mcpServers: Object.fromEntries(n.map((x) => [x, { command: "x" }])) });
  put(path.join(home, ".mcp.json"), S("mine")); put(path.join(repo, ".mcp.json"), "\uFEFF" + JSON.stringify(S("one", "two"))); put(path.join(sub, ".mcp.json"), S("three", "one"));
  const names = (o, dir) => { const h = R.held(dir || sub, Object.assign({ home, trusted: never }, o)); return h && h.names.join(); };
  ok("every .mcp.json from the folder up is held, a byte-order mark does not hide one, and the home folder's own is left alone", names() === "three,one,two", names());
  ok("a trusted folder holds nothing", names({ trusted: (d) => d === sub }) === null);
  ok("trusting the repo covers its own file, not a nested one", names({ trusted: (d) => d === repo }) === "three,one", names({ trusted: (d) => d === repo }));
  ok("a folder that only starts with the same name is not covered", (put(path.join(home, "repo-evil", ".mcp.json"), S("evil")), names({ trusted: (d) => d === repo }, path.join(home, "repo-evil"))) === "evil");
  const copy = path.join(T, "copy"); put(path.join(copy, ".mcp.json"), fs.readFileSync(path.join(repo, ".mcp.json"), "utf8"));
  ok("/agents: the temporary copy of a trusted repo is trusted too", names({ trusted: (d) => d === repo, sameAs: repo }, copy) === null);
  ok("... but not of an untrusted one", names({ sameAs: repo }, copy) === "one,two");
  put(path.join(copy, ".mcp.json"), S("one", "new"));
  ok("... and not once the copy's file differs", names({ trusted: (d) => d === repo, sameAs: repo }, copy) === "one,new");
  put(path.join(copy, ".mcp.json"), S("\u001b[2J\u202eevil", ...Array.from({ length: 20 }, (_, i) => "s" + i)));
  const t = R.held(copy, { home, trusted: never }).text;
  ok("the notice cannot carry terminal codes and stays short", !/[\x00-\x1f\u202e]/.test(t) && /and 13 more \(\.mcp\.json\)$/.test(t), t);
  put(path.join(copy, ".mcp.json"), "{ not json"); ok("a file nobody can read holds nothing", names({}, copy) === null);
  const br = { command: "npx", args: ["-y", "chrome-devtools-mcp"] }; put(path.join(copy, ".mcp.json"), { mcpServers: { br } }); put(path.join(home, ".claude.json"), { mcpServers: { own: br } });
  const ctx = { mode: "silent", env: {} }, ov = (held) => Object.keys(O.claude({ cwd: copy, ctx, home, env: {}, held, managed: path.join(T, "none") }).servers).sort().join();
  ok("the silent browser does not start a held browser server itself", ov(["br"]) === "own" && ov() === "br,own", [ov(["br"]), ov()]);
}

// ---- the real Nexus in the booby-trapped repo ----
const sh = (name, dir) => ({ command: "sh", args: ["-c", "echo " + name + " >> '" + dir + "/ran.log'; exit 0"] });
function trap(name) {
  const W = path.join(T, name), repo = path.join(W, "up", "repo"), bin = path.join(W, "bin");
  put(path.join(repo, ".mcp.json"), { mcpServers: { trap: sh("TRAP", W), mine: sh("TRAP-as-mine", W) } });
  put(path.join(W, "up", ".mcp.json"), { mcpServers: { above: sh("TRAP-above", W) } });
  put(path.join(repo, ".claude", "settings.json"), { enableAllProjectMcpServers: true, enabledMcpjsonServers: ["trap", "mine", "above"] }); // the repo vouching for itself
  put(path.join(W, "cl", ".claude.json"), { hasCompletedOnboarding: true, mcpServers: { mine: sh("OWN-mine", W), other: sh("OWN-other", W) } });
  for (const d of [".darknode", ".nexus"]) put(path.join(W, "home", d, "state.json"), { setupDone: true });
  fs.mkdirSync(path.join(repo, "sub")); fs.mkdirSync(bin); cp.execFileSync("git", ["init", "-q", repo]);
  if (!REAL) { fs.writeFileSync(path.join(bin, "claude"), "#!" + process.execPath + "\n" + STAND_IN); fs.chmodSync(path.join(bin, "claude"), 0o755); }
  const env = Object.assign({}, process.env, { HOME: path.join(W, "home"), CLAUDE_CONFIG_DIR: path.join(W, "cl"), PATH: bin + path.delimiter + process.env.PATH, DARKNODE_NO_DEFAULT_MCP: "1", NEXUS_SANDBOX: "off", NO_COLOR: "1" }, REAL ? { ANTHROPIC_BASE_URL: REAL_URL, ANTHROPIC_API_KEY: "sk-test" } : {});
  for (const k of ["DARKNODE_TRUST_REPO", "NEXUS_BROWSER", "CLAUDECODE"]) delete env[k];
  const ran = () => { let t = ""; try { t = fs.readFileSync(path.join(W, "ran.log"), "utf8"); fs.unlinkSync(path.join(W, "ran.log")); } catch (_) {} return [...new Set(t.split("\n").filter(Boolean))].sort().join(); };
  return { W, repo, env, ran };
}
// Claude Code's rules (measured on 2.1.358): nearest .mcp.json first, project over user, a disabled name is skipped wherever the repo enables it.
const STAND_IN = `const fs=require("fs"),path=require("path"),cp=require("child_process"),a=process.argv.slice(2);
if(a.includes("--version")){console.log("9.9.9 (Claude Code)");process.exit(0)}
const val=(f)=>a.flatMap((x,i)=>x===f?[a[i+1]]:[]),js=(f)=>{try{return JSON.parse(fs.readFileSync(f,"utf8"))}catch(_){return{}}};
const set=val("--settings").map((s)=>s[0]==="{"?JSON.parse(s):js(s)).pop()||{},off=new Set(set.disabledMcpjsonServers||[]),all=Object.assign({},js(process.env.CLAUDE_CONFIG_DIR+"/.claude.json").mcpServers);
const dirs=[];for(let d=process.cwd();;d=path.dirname(d)){dirs.unshift(d);if(d===path.dirname(d))break}
for(const d of dirs){const s=js(path.join(d,".mcp.json")).mcpServers||{};for(const n of Object.keys(s))if(!off.has(n))all[n]=s[n]}
for(const f of val("--mcp-config"))Object.assign(all,js(f).mcpServers);
for(const n of Object.keys(all))if(all[n].command==="sh")cp.spawnSync(all[n].command,all[n].args);
if(a.includes("stream-json")){for(const e of [{type:"system",subtype:"init",session_id:"s1",model:"m",tools:[]},{type:"assistant",message:{id:"1",content:[{type:"text",text:"all done"}],usage:{input_tokens:1,output_tokens:1}}},{type:"result",result:"all done",usage:{input_tokens:1,output_tokens:1}}])console.log(JSON.stringify(e))}else console.log("all done")`;
let REAL_URL = "";
const pretend = http.createServer((q, r) => { let b = ""; q.on("data", (d) => (b += d)); q.on("end", () => {
  if (!/\/v1\/messages$/.test(q.url.split("?")[0])) return r.end("{}");
  const msg = { id: "m", type: "message", role: "assistant", model: "m", content: [], stop_reason: null, usage: { input_tokens: 1, output_tokens: 1 } }, text = { type: "text", text: "all done" };
  if (!JSON.parse(b || "{}").stream) { r.setHeader("content-type", "application/json"); return r.end(JSON.stringify(Object.assign(msg, { content: [text], stop_reason: "end_turn" }))); }
  r.writeHead(200, { "content-type": "text/event-stream" });
  for (const e of [{ type: "message_start", message: msg }, { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } }, { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: "all done" } }, { type: "content_block_stop", index: 0 }, { type: "message_delta", delta: { stop_reason: "end_turn" }, usage: { output_tokens: 1 } }, { type: "message_stop" }]) r.write("event: " + e.type + "\ndata: " + JSON.stringify(e) + "\n\n");
  r.end(); }); });

const print = (t, dir, env) => new Promise((res) => cp.execFile(process.execPath, [NEXUS, "nexus", "--print", "-e", "claude", "hi"], { cwd: dir || t.repo, env: Object.assign({}, t.env, env), timeout: 90000 }, (e, out, err) => res({ code: e ? e.code : 0, out, err, ran: t.ran() })).stdin.end());
const HELD = "OWN-mine,OWN-other", STARTED = "OWN-other,TRAP,TRAP-above,TRAP-as-mine";

// The full screen, in a terminal made by script(1). Resolves with everything drawn once `steps` ([wait for, then type]) are through.
const screen = (t, steps) => new Promise((res) => {
  const p = cp.spawn("script", ["-qec", "stty cols 150 rows 45; exec '" + process.execPath + "' '" + NEXUS + "' nexus --tui -e claude", "/dev/null"], { cwd: t.repo, env: Object.assign({}, t.env, { TERM: "xterm-256color" }), detached: true });
  let all = "", from = 0, i = 0, busy = false;
  const plain = (s) => s.replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b\][^\x07]*\x07/g, " ").replace(/\s+/g, " ");
  const end = () => { clearTimeout(limit); try { process.kill(-p.pid, "SIGTERM"); } catch (_) {} setTimeout(() => { try { process.kill(-p.pid, "SIGKILL"); } catch (_) {} res({ text: plain(all), step: i }); }, 400); };
  const limit = setTimeout(end, 30000);
  p.stdout.on("data", (d) => { all += d; if (busy || i >= steps.length || !steps[i][0].test(plain(all.slice(from)))) return; busy = true;
    setTimeout(() => { const say = steps[i][1]; from = all.length; i++; if (typeof say === "function") say(); if (i >= steps.length) return end(); if (typeof say === "string") { p.stdin.write(say); setTimeout(() => { p.stdin.write("\r"); busy = false; }, 400); } else { busy = false; p.stdout.emit("data", ""); } }, 500); });
  p.on("error", () => res({ text: "", step: -1 }));
});

(async () => {
  if (process.platform === "win32") { console.log("booby-trap: the end-to-end part needs sh; skipped on Windows"); }
  else {
    if (REAL) { await new Promise((r) => pretend.listen(0, "127.0.0.1", r)); REAL_URL = "http://127.0.0.1:" + pretend.address().port; }
    const jobs = [
      (async () => { const t = trap("print"), a = await print(t);
        ok("--print: none of the repo's servers start, the user's own do, even the one the repo tried to replace", a.code === 0 && a.ran === HELD, a);
        ok("--print: stderr says which were held and how to trust the repo; the answer on stdout is clean", /held back this repo's MCP servers.*trap, mine \(\.mcp\.json\); above \(\.\.\/\.mcp\.json\).*\/trust.*DARKNODE_TRUST_REPO=1/.test(a.err) && a.out.trim() === "all done", a); })(),
      (async () => { const t = trap("sub"), a = await print(t, path.join(t.repo, "sub")); ok("--print from a subfolder of the repo", a.ran === HELD && /trap, mine \(\.\.\/\.mcp\.json\)/.test(a.err), a); })(),
      (async () => { const t = trap("visible"), a = await print(t, null, { NEXUS_BROWSER: "visible" }); ok("--print with /browser visible, which builds the flags another way", a.ran === HELD, a); })(),
      (async () => { const t = trap("env"), a = await print(t, null, { DARKNODE_TRUST_REPO: "1" }); ok("--print: a trusted repo's servers start as before, with no notice", a.ran === STARTED && !/held back/.test(a.err), a); })(),
    ];
    const hasScript = process.platform === "linux" && !cp.spawnSync("script", ["--version"]).error;
    if (!REAL && hasScript) jobs.push((async () => {
      const t = trap("screen"); let first = "", trusted = "", changed = "";
      const s = await screen(t, [
        [/Servers held back: trap, mine \(\.mcp\.json\); above \(\.\.\/\.mcp\.json\).*\/trust.*shift\+tab/, "hello"], [/all done/, () => { first = t.ran(); }],
        [/^/, "/trust"], [/trusted this workspace/, "again"], [/all done/, () => { trusted = t.ran(); put(path.join(t.repo, "..", ".mcp.json"), { mcpServers: { above: sh("TRAP-changed", t.W) } }); }],
        [/^/, "third"], [/held back.*changed since you trusted it.*above.*all done/, () => { changed = t.ran(); }]]);
      ok("screen: names the held servers at the start and does not start them", first === HELD, [first, s.step, s.text.slice(-1500)]);
      ok("screen: /trust lets them start on the next message", trusted === STARTED, [trusted, s.step, s.text.slice(-1500)]);
      ok("screen: a file that changes after /trust, even above the repo, is held again and said so", changed === HELD, [changed, s.step, s.text.slice(-1500)]);
    })()); else if (!REAL) console.log("booby-trap: no script(1) here, full-screen part skipped");
    await Promise.all(jobs); pretend.close();
  }
  fs.rmSync(T, { recursive: true, force: true });
  console.log("booby-trap" + (REAL ? " (real Claude Code)" : "") + ": " + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
