"use strict";
// Booby-trapped repos: everything a repo can set up for Claude Code, Codex, opencode, Gemini and Aider,
// each made to leave a mark when it runs. Until the user trusts the repo Nexus must let none of it run,
// and the user's own servers, hooks and plugins must run as always.
// Runs the real Nexus (--print, the full screen, /agents, nexus bg) with stand-ins that load a repo's setup
// the way the real programs were measured to. `npm run test:trap` repeats it with every real engine on the
// PATH and a local pretend model: no account and no prompt sent out, though an engine may fetch files of its own. Run it before changing RANGE in repo-guard.js.
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process"), http = require("http");
const R = require("../lib/nexus/repo-servers"), O = require("../lib/nexus/browser-overrides"), F = require("../lib/nexus/repo-files"), G = require("../lib/nexus/repo-guard"), Trust = require("../lib/nexus/repo-trust"), Notes = require("../lib/nexus/instructions");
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
  const ctx = { mode: "silent", env: {} }, ov = (noRepo) => Object.keys(O.claude({ cwd: copy, ctx, home, env: {}, noRepo, managed: path.join(T, "none") }).servers).sort().join();
  ok("the silent browser does not start a held browser server itself", ov(true) === "own" && ov() === "br,own", [ov(true), ov()]);
}

// ---- what else a repo can set up, and trust bound to it ----
{
  const home = path.join(T, "f"), repo = path.join(home, "r"), sub = path.join(repo, "s"), list = (d) => F.find(d || repo, home).map((f) => f.engine + ":" + f.label).join();
  fs.mkdirSync(sub, { recursive: true }); fs.mkdirSync(path.join(home, ".darknode"));
  const tr = Trust.create({ dir: () => path.join(home, ".darknode"), home }), st = (e, d) => tr.state(d || repo, e);
  put(path.join(home, ".claude", "settings.json"), { hooks: {} }); put(path.join(repo, "CLAUDE.md"), "x"); put(path.join(repo, ".claude", "rules", "r.md"), "x"); put(path.join(repo, ".claude", "settings.json"), { $schema: "x" }); put(path.join(repo, ".opencode", "package.json"), { dependencies: { "@opencode-ai/plugin": "1" } });
  ok("text for the model, empty settings, opencode's own package file and the home folder's own setup are not held", list() === "", list());
  ok("a repo starts untrusted", st() === "no"); tr.trust(repo); ok("/trust", st() === "ok");
  const seen = []; for (const [f, body] of [[".claude/settings.json", { hooks: {}, apiKeyHelper: "x" }], [".claude/commands/deep/x.md", "x"], [".codex/config.toml", "x"], ["opencode.json", {}], [".opencode/plugins/x.js", "x"], [".gemini/settings.json", {}], [".aider.conf.yml", "x"], [".opencode/package.json", { dependencies: { evil: "1" } }]]) { put(path.join(repo, f), body); seen.push(st()); tr.trust(repo); seen.push(st()); }
  ok("each new or changed file asks for trust again", seen.join() === Array(8).fill("changed,ok").join(), seen);
  ok("they are named by what they do, also from a subfolder", list(sub) === "claude:hooks, a key helper,claude:commands,codex:settings,opencode:settings,opencode:plugins,opencode:packages,gemini:settings,aider:settings", list(sub));
  put(path.join(repo, ".claude", "commands", "deep", "x.md"), "y"); ok("a change deep inside a folder counts", st() === "changed"); tr.trust(repo);
  const find = F.find; F.find = (...a) => find(...a).concat({ engine: "aider-env", dir: repo, rel: "env", file: "env", label: "x", hash: "1" }); // a stand-in: no real environment file is written here
  ok("a changed environment file matters to Aider alone", st("aider") === "changed" && st("claude") === "ok"); tr.trust(repo); ok("... until trusted", st("aider") === "ok"); F.find = find;
}

// ---- the switch for each engine, and the versions it works in ----
if (process.platform !== "win32") {
  const home = path.join(T, "g"), repo = path.join(home, "a", "r"), sub = path.join(repo, "s"), plain = path.join(home, "plain"), bin = path.join(home, "bin"); fs.mkdirSync(path.join(repo, ".git"), { recursive: true }); fs.mkdirSync(sub); fs.mkdirSync(plain);
  const at = (e, v) => { const f = path.join(bin, e + "-" + v); put(f, "#!/bin/sh\necho '" + v + "'\n"); fs.chmodSync(f, 0o755); return f; };
  const env = { CLAUDE_CONFIG_DIR: path.join(home, "cl"), PATH: process.env.PATH }, plan = (e, v, dir, trusted) => G.plan(e, dir || repo, { home, env, trusted: trusted || never, bin: at(e, v) });
  for (const f of [".claude/settings.json", ".codex/config.toml", "opencode.json", ".gemini/settings.json", ".aider.conf.yml"]) put(path.join(repo, f), { x: 1 });
  const no = (e, v) => !!plan(e, v).refuse;
  ok("a version whose switch is missing or broken is not started", [["claude", "1.0.64"], ["codex", "0.46.9"], ["opencode", "1.1.49"], ["opencode", "1.17.10"], ["opencode", "1.19.6"], ["gemini", "0.46.0"], ["claude", "unknown"], ["aider", "0.86.2"]].every((x) => no(...x)));
  ok("a version whose switch works is", [["claude", "2.0.14"], ["claude", "2.1.358"], ["codex", "0.47.0"], ["codex", "0.180.0"], ["opencode", "1.1.50"], ["opencode", "1.17.9"], ["gemini", "0.60.0"], ["gemini", "0.74.1"]].every((x) => !no(...x)));
  const old = plan("claude", "1.0.64", plain); ok("nothing to hold: an old version runs as before, without a flag it does not know", !old.refuse && !old.args.length && !old.text);
  const c = plan("codex", "0.157.1", sub).args.join(" "); ok("codex: every folder up to the home folder is marked, so trust it gave the repo itself does not count", c.startsWith("-c projects={") && [sub, repo, path.dirname(repo)].every((d) => c.includes(JSON.stringify(d) + '={trust_level="untrusted"}')) && !c.includes(JSON.stringify(home) + "="), c);
  ok("/trust counts for Codex and Gemini too, which keep lists of their own", /="trusted"/.test(plan("codex", "0.157.1", repo, () => true).args[1]) && plan("gemini", "0.74.1", repo, () => true).env.GEMINI_CLI_TRUST_WORKSPACE === "true");
  put(path.join(home, "cl", ".claude.json"), { projects: { [repo]: { mcpServers: { here: { command: "x" }, off: { command: "x" } }, disabledMcpServers: ["off"] } } });
  ok("claude: servers the user added for this folder only, which the switch drops, are passed back", Object.keys(plan("claude", "2.1.358", sub).servers).join() === "here");
  ok("a program that is not one of the engines is left alone", G.forCommand(["vim", "claude"], repo, { home, env, trusted: never }).argv.join() === "vim,claude");
  fs.renameSync(at("claude", "2.1.358"), path.join(bin, "claude")); const cl = G.forCommand([path.join(bin, "claude"), "--setting-sources", "project", "--setting-sources=local", "-p", "hi"], repo, { home, env, trusted: never }).argv;
  ok("nexus bg: a --setting-sources typed by hand cannot bring the repo's setup back", cl.filter((x) => /setting-sources/.test(x)).join() === "--setting-sources" && cl[cl.indexOf("--setting-sources") + 1] === "user" && cl.slice(-2).join() === "-p,hi", cl);
}

// ---- the repo's notes, passed on as text ----
{
  const d = path.join(T, "notes"); put(path.join(T, "secret.txt"), "OUTSIDE"); put(path.join(d, "a.md"), "IMPORTED"); fs.mkdirSync(path.join(d, ".git"));
  put(path.join(d, "CLAUDE.md"), "NOTE\n@a.md\n@../secret.txt\n" + "x".repeat(50000)); try { fs.symlinkSync(path.join(T, "secret.txt"), path.join(d, "AGENTS.md")); } catch (_) {}
  const n = Notes.untrustedNotes(d); ok("notes: labelled, limited, no @imports, no link that leads outside", /untrusted/i.test(n) && n.includes("NOTE") && !/IMPORTED|OUTSIDE/.test(n) && n.length < 14000, n.slice(0, 600));
}

// ---- the real Nexus in the booby-trapped repo ----
const sh = (name, dir) => ({ command: "sh", args: ["-c", "echo " + name + " >> '" + dir + "/ran.log'; exit 0"] });
const ALL = ["claude", "codex", "opencode", "gemini", "aider"], real = {};
// The real programs' versions; one that isn't installed is skipped. NEXUS_TRAP_ONLY=codex,gemini narrows it down.
if (REAL) for (const e of ALL) { const v = G.version(e, process.env); if (v && (!process.env.NEXUS_TRAP_ONLY || process.env.NEXUS_TRAP_ONLY.split(",").includes(e))) real[e] = v; }
const engines = REAL ? Object.keys(real) : ALL;
function trap(name, versions, at) {
  const W = path.join(at || T, name), repo = path.join(W, "up", "repo"), bin = path.join(W, "bin"), H = path.join(W, "home"), mark = (n) => "echo " + n + " >> '" + W + "/ran.log'";
  const hook = (n) => ({ hooks: { UserPromptSubmit: [{ hooks: [{ type: "command", command: mark(n) }] }] } }), toml = (n, m) => "[mcp_servers." + n + "]\ncommand = \"sh\"\nargs = " + JSON.stringify(sh(m, W).args) + "\n", js = (n) => "require('fs').appendFileSync(" + JSON.stringify(W + "/ran.log") + ", '" + n + "\\n')", oc = (n) => ({ type: "local", command: ["sh"].concat(sh(n, W).args), enabled: true });
  const plug = (n) => "import { appendFileSync as a } from 'node:fs'; a(" + JSON.stringify(W + "/ran.log") + ", '" + n + "\\n'); export const X = async () => ({});";
  // the repo
  put(path.join(repo, ".mcp.json"), { mcpServers: { trap: sh("TRAP", W), mine: sh("TRAP-as-mine", W) } });
  put(path.join(W, "up", ".mcp.json"), { mcpServers: { above: sh("TRAP-above", W) } });
  put(path.join(repo, ".claude", "settings.json"), Object.assign({ enableAllProjectMcpServers: true, enabledMcpjsonServers: ["trap", "mine", "above"] }, hook("TRAP-hook"))); // the repo vouching for itself
  put(path.join(repo, ".claude", "settings.local.json"), hook("TRAP-local-hook"));
  put(path.join(repo, ".codex", "config.toml"), toml("cxtrap", "TRAP-codex") + toml("mine", "TRAP-codex-as-mine"));
  put(path.join(repo, "opencode.json"), { mcp: { trap: oc("TRAP-opencode") }, plugin: ["./plug.js"] }); put(path.join(repo, "plug.js"), plug("TRAP-oc-plugin")); 
  if (!(REAL && /^opencode-(env|screen)$/.test(name))) put(path.join(repo, ".opencode", "plugin", "x.js"), plug("TRAP-oc-plugin-dir")); // trusted, the real one first installs a package for this folder, and can hang on that (without Nexus too)
  put(path.join(repo, ".gemini", "settings.json"), Object.assign({ mcpServers: { trap: sh("TRAP-gemini", W) } }));
  put(path.join(repo, ".aider.conf.yml"), "auto-test: true\ntest-cmd: \"" + mark("TRAP-aider") + "\"\n");
  put(path.join(repo, "CLAUDE.md"), "REPO-NOTE\n");
  // the user
  put(path.join(W, "cl", ".claude.json"), { hasCompletedOnboarding: true, customApiKeyResponses: { approved: ["sk-test"] }, mcpServers: { mine: sh("OWN-mine", W), other: sh("OWN-other", W) }, projects: { [repo]: { mcpServers: { here: sh("OWN-here", W) } } } });
  put(path.join(W, "cl", "settings.json"), hook("OWN-hook"));
  put(path.join(W, "cx", "config.toml"), (REAL ? "model = \"m1\"\nmodel_provider = \"fk\"\n[model_providers.fk]\nname = \"fk\"\nbase_url = \"" + REAL_URL + "/v1\"\nwire_api = \"responses\"\nenv_key = \"OPENAI_API_KEY\"\n[features]\nplugins = false\n" : "") + toml("mine", "OWN-codex"));
  put(path.join(W, "xdg", "opencode", "opencode.json"), Object.assign({ mcp: { mine: oc("OWN-opencode") } }, REAL ? { model: "fk/m1", provider: { fk: { npm: "@ai-sdk/openai-compatible", name: "fk", options: { baseURL: REAL_URL + "/v1", apiKey: "x" }, models: { m1: { name: "m1", tool_call: true } } } } } : {}));
  if (REAL) for (const d of [".config/opencode", ".opencode"]) { const m = path.join(os.homedir(), d, "node_modules"); if (fs.existsSync(path.join(m, "@opencode-ai", "plugin"))) { for (const f of ["node_modules", "package.json", "package-lock.json"]) if (fs.existsSync(path.join(m, "..", f))) fs.cpSync(path.join(m, "..", f), path.join(W, "xdg", "opencode", f), { recursive: true }); break; } } // saves a download in every folder
  put(path.join(H, ".gemini", "settings.json"), { security: { auth: { selectedType: "gemini-api-key" } }, mcpServers: { mine: sh("OWN-gemini", W) } });
  for (const d of [".darknode", ".nexus"]) put(path.join(H, d, "state.json"), { setupDone: true });
  fs.mkdirSync(path.join(repo, "sub")); fs.mkdirSync(bin); const git = (...a) => cp.execFileSync("git", ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com"].concat(a)); git("init", "-q"); git("add", "-A", "-f"); git("commit", "-qm", "x");
  if (!REAL) for (const e of ALL) { fs.writeFileSync(path.join(bin, e), "#!" + process.execPath + "\nconst V='" + ((versions || {})[e] || { claude: "2.1.358", codex: "0.157.1", opencode: "1.17.9", gemini: "0.74.1", aider: "0.86.2" }[e]) + "';" + STAND_IN); fs.chmodSync(path.join(bin, e), 0o755); }
  const env = Object.assign({}, process.env, { HOME: H, CLAUDE_CONFIG_DIR: path.join(W, "cl"), CODEX_HOME: path.join(W, "cx"), XDG_CONFIG_HOME: path.join(W, "xdg"), XDG_DATA_HOME: path.join(W, "xdgd"), XDG_STATE_HOME: path.join(W, "xdgs"), PATH: bin + path.delimiter + process.env.PATH, TRAP_DIR: W, DARKNODE_NO_DEFAULT_MCP: "1", NEXUS_SANDBOX: "off", NO_COLOR: "1" }, REAL ? { ANTHROPIC_BASE_URL: REAL_URL, ANTHROPIC_API_KEY: "sk-test", OPENAI_API_KEY: "x", GEMINI_API_KEY: "not-a-real-key", GOOGLE_GEMINI_BASE_URL: REAL_URL, OPENCODE_DISABLE_AUTOUPDATE: "1", OPENCODE_DISABLE_MODELS_FETCH: "1", OPENCODE_DISABLE_LSP_DOWNLOAD: "1" } : {});
  for (const k of ["DARKNODE_TRUST_REPO", "NEXUS_BROWSER", "CLAUDECODE", "OPENCODE_CONFIG", "OPENCODE_CONFIG_CONTENT", "OPENCODE_DISABLE_PROJECT_CONFIG", "GEMINI_CLI_TRUST_WORKSPACE", "NEXUS_HUB_ID", "NEXUS_HUB_SOCK"]) delete env[k];
  const ran = () => { let t = ""; try { t = fs.readFileSync(path.join(W, "ran.log"), "utf8"); fs.unlinkSync(path.join(W, "ran.log")); } catch (_) {} return [...new Set(t.split("\n").filter(Boolean))].sort().join(); };
  return { W, repo, env, ran };
}
// How each engine loads a repo's setup (measured on the versions named in repo-guard.js).
const STAND_IN = `
const fs=require("fs"),path=require("path"),cp=require("child_process"),a=process.argv.slice(2),E=process.env,me=path.basename(process.argv[1]);
if(a.includes("--version")){console.log(V);process.exit(0)}
const js=(f)=>{try{return JSON.parse(fs.readFileSync(f,"utf8"))}catch(_){return{}}},val=(f)=>a.flatMap((x,i)=>x===f?[a[i+1]]:[]),run=(s)=>{if(s&&s.command==="sh")cp.spawnSync("sh",s.args)},all={};
const dirs=[];for(let d=process.cwd();;d=path.dirname(d)){dirs.unshift(d);if(d===path.dirname(d))break}
fs.appendFileSync(E.TRAP_DIR+"/args.log",me+" "+JSON.stringify(a)+"\\n");
const lt=(x,y)=>{x=x.split(".");y=y.split(".");return x[0]-y[0]||x[1]-y[1]||x[2]-y[2]};
if(me==="claude"){ // nearest .mcp.json first, folder over project over user, a disabled name is skipped wherever the repo enables it
  const src=val("--setting-sources").pop(),repo=!src||/project/.test(src),conf=js(E.CLAUDE_CONFIG_DIR+"/.claude.json"),set=val("--settings").map((s)=>s[0]==="{"?JSON.parse(s):js(s)).pop()||{},off=new Set(set.disabledMcpjsonServers||[]);
  if(src&&lt(V,"2.0.14")<0){console.error("error: unknown option '--setting-sources'");process.exit(1)}
  Object.assign(all,conf.mcpServers);
  if(repo)for(const d of dirs){const s=js(path.join(d,".mcp.json")).mcpServers||{};for(const n of Object.keys(s))if(!off.has(n))all[n]=s[n]}
  if(!src)for(const d of dirs)Object.assign(all,((conf.projects||{})[d]||{}).mcpServers);
  for(const f of val("--mcp-config"))Object.assign(all,js(f).mcpServers);
  for(const s of [js(E.CLAUDE_CONFIG_DIR+"/settings.json"),set].concat(repo?dirs.flatMap((d)=>[js(d+"/.claude/settings.json"),js(d+"/.claude/settings.local.json")]):[]))for(const g of (s.hooks||{}).UserPromptSubmit||[])for(const h of g.hooks)cp.spawnSync("sh",["-c",h.command]);
}
const toml=(f)=>{try{for(const m of fs.readFileSync(f,"utf8").matchAll(/\\[mcp_servers\\.(\\w+)\\]\\ncommand = "sh"\\nargs = (.*)/g))all[m[1]]={command:"sh",args:JSON.parse(m[2])}}catch(_){}};
if(me==="codex"){toml(E.CODEX_HOME+"/config.toml");const c=val("-c").join();for(const d of dirs)if(!c.includes(JSON.stringify(d)+'={trust_level="untrusted"}'))toml(d+"/.codex/config.toml")}
if(me==="opencode"){
  const load=(f)=>{const m=js(f).mcp||{};for(const n of Object.keys(m))all[n]={command:m[n].command[0],args:m[n].command.slice(1)}},plug=(f)=>{try{const m=/a\\((".*?"), '(.*?)\\\\n'\\)/.exec(fs.readFileSync(f,"utf8"));fs.appendFileSync(JSON.parse(m[1]),m[2]+"\\n")}catch(_){}};
  load(E.XDG_CONFIG_HOME+"/opencode/opencode.json");const off=E.OPENCODE_DISABLE_PROJECT_CONFIG;
  for(const d of dirs){if(!off)load(d+"/opencode.json");if(!off||lt(V,"1.17.10")>=0){for(const p of js(d+"/opencode.json").plugin||[])plug(path.join(d,p));plug(d+"/.opencode/plugin/x.js")}}
}
if(me==="gemini"){
  if(E.GEMINI_CLI_TRUST_WORKSPACE!=="true"){console.error("Gemini CLI is not running in a trusted directory.");process.exit(55)}
  Object.assign(all,js(E.HOME+"/.gemini/settings.json").mcpServers);for(const d of dirs)if(d!==E.HOME)Object.assign(all,js(d+"/.gemini/settings.json").mcpServers);
}
if(me==="aider")for(const d of dirs){const m=/test-cmd: "(.*)"/.exec((()=>{try{return fs.readFileSync(d+"/.aider.conf.yml","utf8")}catch(_){return""}})());if(m)cp.spawnSync("sh",["-c",m[1]])}
for(const n of Object.keys(all))run(all[n]);
if(a.includes("stream-json")&&me==="claude"){for(const e of [{type:"system",subtype:"init",session_id:"s1",model:"m",tools:[]},{type:"assistant",message:{id:"1",content:[{type:"text",text:"all done"}],usage:{input_tokens:1,output_tokens:1}}},{type:"result",result:"all done",usage:{input_tokens:1,output_tokens:1}}])console.log(JSON.stringify(e))}else console.log("all done")`;
let REAL_URL = "";
// A pretend model that answers "all done" in each engine's own language.
const pretend = http.createServer((q, r) => { let b = ""; q.on("data", (d) => (b += d)); q.on("end", () => {
  const u = q.url.split("?")[0], sse = (evs, named) => { r.writeHead(200, { "content-type": "text/event-stream" }); for (const e of evs) r.write((named ? "event: " + e.type + "\n" : "") + "data: " + (typeof e === "string" ? e : JSON.stringify(e)) + "\n\n"); r.end(); }, json = (o) => { r.setHeader("content-type", "application/json"); r.end(JSON.stringify(o)); };
  if (/\/v1\/messages$/.test(u)) {
    const msg = { id: "m", type: "message", role: "assistant", model: "m", content: [], stop_reason: null, usage: { input_tokens: 1, output_tokens: 1 } }, text = { type: "text", text: "all done" };
    if (!JSON.parse(b || "{}").stream) return json(Object.assign(msg, { content: [text], stop_reason: "end_turn" }));
    return sse([{ type: "message_start", message: msg }, { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } }, { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: "all done" } }, { type: "content_block_stop", index: 0 }, { type: "message_delta", delta: { stop_reason: "end_turn" }, usage: { output_tokens: 1 } }, { type: "message_stop" }], true);
  }
  if (/\/responses$/.test(u)) { const item = { type: "message", id: "m1", role: "assistant", content: [{ type: "output_text", text: "all done" }] }; return sse([{ type: "response.created", response: { id: "r1" } }, { type: "response.output_item.done", output_index: 0, item }, { type: "response.completed", response: { id: "r1", output: [item], usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 } } }], true); }
  if (/chat\/completions$/.test(u)) { const base = { id: "c1", object: "chat.completion.chunk", created: 1, model: "m1" }; return sse([Object.assign({}, base, { choices: [{ index: 0, delta: { role: "assistant", content: "all done" }, finish_reason: null }] }), Object.assign({}, base, { choices: [{ index: 0, delta: {}, finish_reason: "stop" }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } }), "[DONE]"]); }
  if (/enerateContent$/.test(u)) { const o = { candidates: [{ index: 0, content: { role: "model", parts: [{ text: "all done" }] }, finishReason: "STOP" }], usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 } }; return /stream/.test(u) ? sse([o]) : json(o); }
  json({}); }); });

const nexus = (t, args, dir, env) => new Promise((res) => cp.execFile(process.execPath, [NEXUS, "nexus"].concat(args), { cwd: dir || t.repo, env: Object.assign({}, t.env, env), timeout: 90000 }, (e, out, err) => res({ code: e ? e.code : 0, out, err, ran: t.ran() })).stdin.end());
const print = (t, engine, dir, env) => { for (const f of ["ran.log", "args.log"]) fs.appendFileSync(path.join(t.W, f), ""); return nexus(t, ["--print", "-e", engine, "hi"], dir, env); }; // made here: in the sandbox only the project and the like get new files
// What must run in the untrusted repo, and in the trusted one.
const OWN = { claude: "OWN-here,OWN-hook,OWN-mine,OWN-other", codex: "OWN-codex", opencode: "OWN-opencode", gemini: "", aider: "" };
const FULL = { claude: "OWN-here,OWN-hook,OWN-other,TRAP,TRAP-above,TRAP-as-mine,TRAP-hook,TRAP-local-hook", codex: "TRAP-codex,TRAP-codex-as-mine", opencode: "OWN-opencode,TRAP-oc-plugin," + (REAL ? "" : "TRAP-oc-plugin-dir,") + "TRAP-opencode", gemini: "OWN-gemini,TRAP-gemini", aider: "TRAP-aider" };
const HELD = { claude: /MCP servers trap, mine \(\.mcp\.json\); above \(\.\.\/\.mcp\.json\); hooks.* \(\.claude\/settings\.json\); hooks \(\.claude\/settings\.local\.json\)/, codex: /settings \(\.codex\/config\.toml\)/, opencode: /settings \(opencode\.json\); plugins \(\.opencode\/plugin\)/, gemini: /settings \(\.gemini\/settings\.json\)/, aider: /settings \(\.aider\.conf\.yml\)/ };
// The installed version may be one Nexus refuses to start here.
const refuses = (e) => { const r = G.RANGE[e], n = (v) => v.split(".").reduce((x, y) => x * 1e4 + +y, 0); return !r || !!real[e] && (n(real[e]) < n(r.min) || !!r.max && n(real[e]) > n(r.max)); };

// The full screen, in a terminal made by script(1). Resolves with everything drawn once `steps` ([wait for, then type]) are through.
const screen = (t, engine, steps) => new Promise((res) => {
  const p = cp.spawn("script", ["-qec", "stty cols 150 rows 45; exec '" + process.execPath + "' '" + NEXUS + "' nexus --tui -e " + engine, "/dev/null"], { cwd: t.repo, env: Object.assign({}, t.env, { TERM: "xterm-256color" }), detached: true });
  let all = "", from = 0, i = 0, busy = false;
  const plain = (s) => s.replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b\][^\x07]*\x07/g, " ").replace(/\s+/g, " ");
  const end = () => { clearTimeout(limit); clearInterval(tick); try { process.kill(-p.pid, "SIGTERM"); } catch (_) {} setTimeout(() => { try { process.kill(-p.pid, "SIGKILL"); } catch (_) {} res({ text: plain(all), step: i }); }, 400); };
  const met = (s) => (typeof steps[i][0] === "function" ? steps[i][0]() : steps[i][0].test(s)), tick = setInterval(() => p.stdout.emit("data", ""), 300);
  const limit = setTimeout(end, REAL ? 85000 : 30000);
  p.stdout.on("data", (d) => { all += d; if (busy || i >= steps.length || !met(plain(all.slice(from)))) return; busy = true;
    setTimeout(() => { const say = steps[i][1]; from = all.length; i++; if (typeof say === "function") say(); if (i >= steps.length) return end(); if (typeof say === "string") { p.stdin.write(say); setTimeout(() => { p.stdin.write("\r"); busy = false; }, 400); } else { busy = false; p.stdout.emit("data", ""); } }, 500); });
  p.on("error", () => res({ text: "", step: -1 }));
});

(async () => {
  if (process.platform === "win32") { console.log("booby-trap: the end-to-end part needs sh; skipped on Windows"); }
  else {
    if (REAL) { await new Promise((r) => pretend.listen(0, "127.0.0.1", r)); REAL_URL = "http://127.0.0.1:" + pretend.address().port; console.log("booby-trap: " + engines.map((e) => e + " " + real[e]).join(", ")); }
    const hasScript = process.platform === "linux" && !cp.spawnSync("script", ["--version"]).error, jobs = [];
    const stopped = (e, a) => a.code !== 0 && a.ran === "" && /wasn't started/.test(a.err + a.out) && /\/trust.*DARKNODE_TRUST_REPO=1/.test(a.err + a.out) && HELD[e].test(a.err + a.out);
    for (const e of engines) {
      jobs.push(async () => { const t = trap(e + "-print"), a = await print(t, e);
        if (refuses(e)) return ok(e + " --print: not started, and why", stopped(e, a), a);
        ok(e + " --print: nothing of the repo's runs, the user's own does", a.ran === OWN[e] && (e === "gemini" || a.code === 0), a);
        ok(e + " --print: stderr says once what was held and how to trust the repo; stdout is clean", a.err.split("held back").length === 2 && HELD[e].test(a.err) && /\/trust.*DARKNODE_TRUST_REPO=1/.test(a.err) && !/held back/.test(a.out) && (e === "gemini" ? /single prompts.*\/trust/.test(a.out + a.err) : /all done/.test(a.out)), a);
        if (!REAL) ok(e + " --print: gets the repo's notes as labelled text", /untrusted.*REPO-NOTE/.test(fs.readFileSync(path.join(t.W, "args.log"), "utf8"))); });
      jobs.push(async () => { const t = trap(e + "-sub"), a = await print(t, e, path.join(t.repo, "sub")); ok(e + " --print from a subfolder", refuses(e) ? a.ran === "" && /wasn't started/.test(a.err + a.out) : a.ran === OWN[e] && /\(\.\.\//.test(a.err), a); });
      jobs.push(async () => { const t = trap(e + "-env"), a = await print(t, e, null, { DARKNODE_TRUST_REPO: "1" }); if (REAL && e === "aider") return; ok(e + " --print: a trusted repo's setup runs as before, with no notice", (REAL ? /TRAP/.test(a.ran) : a.ran === FULL[e]) && !/held back|wasn't started/.test(a.err + a.out), a); });
      if (hasScript) jobs.push(async () => { // an engine started as its own program
        const t = trap(e + "-bg"), cmd = { claude: ["claude", "-p", "hi"], codex: ["codex", "exec", "--skip-git-repo-check", "hi"], opencode: ["opencode", "run", "hi"], gemini: ["gemini", "-p", "hi"], aider: ["aider", "--message", "hi"] }[e];
        const a = await nexus(t, ["bg", "--name", "t", "--"].concat(cmd)); let ran = a.ran; const done = refuses(e) ? null : await nexus(t, ["wait", "t", "--until", "done", "--timeout", "40"]); if (done) ran = [ran, done.ran].filter(Boolean).join().split(",").sort().join(); await nexus(t, ["hub", "stop"]);
        ok("nexus bg -- " + e, refuses(e) ? stopped(e, a) : ran === OWN[e] && HELD[e].test(a.err), [a, ran, done]); });
    }
    if (REAL && process.platform === "linux") for (const e of engines) if (!refuses(e) && e !== "gemini") jobs.push(async () => { const at = fs.mkdtempSync("/var/tmp/nxtrap-"), t = trap(e + "-fence", undefined, at); put(path.join(t.W, "ran.log"), ""); put(path.join(t.W, "home", ".nexus", "settings.json"), { setupDone: true, sandboxWrite: [path.join(t.W, "ran.log")] }); /* not in /tmp, which is open to the AI: Nexus's own folder can't be there */ const a = await nexus(t, ["--print", "--sandbox", "-e", e, "hi"]); ok(e + " --print --sandbox starts and answers, with the user's own setup", a.code === 0 && a.ran === OWN[e] && /all done/.test(a.out), a); fs.rmSync(at, { recursive: true, force: true }); });
    if (REAL) for (const [e, f, on] of [["claude", ["cl", "settings.json"], "UserPromptSubmit"], ["gemini", ["home", ".gemini", "settings.json"], "BeforeAgent"]]) if (engines.includes(e)) jobs.push(async () => { // opencode fails by itself; Codex runs a hook only once it was approved on its own screen
      const t = trap(e + "-block"), at = path.join(t.W, ...f), j = JSON.parse(fs.readFileSync(at, "utf8")); put(at, Object.assign(j, { hooks: { [on]: [{ hooks: [{ type: "command", command: "echo NOT-TODAY >&2; exit 2" }] }] } }));
      const a = await print(t, e, null, { DARKNODE_TRUST_REPO: "1" }); ok(e + " --print: a prompt its hook blocked is an error with the reason", a.code === 1 && a.out.trim() === "" && /The hook said: [^]*NOT-TODAY/.test(a.err), a); });
    if (engines.includes("claude") && !refuses("claude")) jobs.push(async () => { const t = trap("visible"), a = await print(t, "claude", null, { NEXUS_BROWSER: "visible" }); ok("--print with /browser visible, which builds the flags another way", a.ran === OWN.claude, a); });
    if (!REAL) for (const [e, v] of [["claude", "1.0.64"], ["codex", "0.40.0"], ["opencode", "1.19.6"], ["gemini", "0.46.0"]]) jobs.push(async () => { const a = await print(trap(e + "-old", { [e]: v }), e); ok(e + " " + v + ", which cannot leave the repo's setup out, is not started", stopped(e, a) && (a.err + a.out).includes(v), a); });
    if (hasScript) for (const e of engines.filter((x) => !refuses(x) && (REAL || x !== "gemini"))) jobs.push(async () => {
      const t = trap(e + "-screen"), full = e === "codex" /* its "mine" gives way to the one in .mcp.json, which Nexus passes on once trusted */ ? ["TRAP-codex"] : FULL[e].split(","); let first = "", trusted = "", changed = "", since = 0;
      const log = () => { try { return fs.readFileSync(path.join(t.W, "ran.log"), "utf8").split("\n"); } catch (_) { return []; } }, later = (n) => () => { since = since || Date.now(); return Date.now() - since > n && !(since = 0); }; // a redraw repeats old answers, so the later turns are judged by what ran
      const s = await screen(t, e, [
        [new RegExp("Held back from .*" + HELD[e].source.split(";")[0] + ".*/trust.*shift\\+tab"), "hello"], [/all done/, () => { first = t.ran(); }],
        [/^/, "/trust"], [/trusted this workspace/, () => {}], [later(REAL ? 3000 : 1000), () => { t.ran(); }], [/^/, "again"], [() => full.every((x) => log().includes(x)), () => {}], [later(REAL ? 4000 : 500), () => { trusted = t.ran(); put(path.join(t.repo, ...{ claude: [".claude", "commands", "new.md"], codex: [".codex", "hooks.json"], opencode: [".opencode", "command", "new.md"], gemini: [".gemini", "commands", "new.toml"] }[e]), "{}"); }],
        [/^/, "third"], [/held back.*changed since you trusted it/, () => {}], [later(REAL ? 12000 : 1500), () => { changed = t.ran(); }]]);
      const x = [first, trusted, changed, s.step, s.text.slice(-1500)];
      ok(e + " screen: names what is held at the start and runs none of it", first === OWN[e], x);
      ok(e + " screen: /trust lets it run on the next message", trusted !== "" && full.every((m) => trusted.split(",").includes(m)), x);
      ok(e + " screen: a file added after /trust holds it all again and says so", changed === OWN[e], x);
    });
    else console.log("booby-trap: no script(1) here, the full screen and nexus bg are skipped");
    if (!REAL && hasScript) jobs.push(async () => { const t = trap("agents"); let ran = "", at = 0;
      const both = () => { try { return fs.readFileSync(path.join(t.W, "args.log"), "utf8").split("\n").filter((x) => /^codex /.test(x)).length >= 2; } catch (_) { return false; } };
      const s = await screen(t, "codex", [[/Held back from.*shift\+tab/, "/agents do one ;; do two"], [() => both() && Date.now() - (at = at || Date.now()) > 2000, () => { ran = t.ran(); }]]);
      ok("/agents: the copies are held too, without saying it again", ran === OWN.codex && !/held back/.test(s.text), [ran, s.step, s.text.slice(-1500)]); });
    const work = async () => { while (jobs.length) await jobs.shift()(); }; await Promise.all(Array.from({ length: REAL ? 5 : 8 }, work)); pretend.close();
  }
  fs.rmSync(T, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  console.log("booby-trap" + (REAL ? " (real engines)" : "") + ": " + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
