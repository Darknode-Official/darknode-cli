"use strict";
// Silent browser (/browser): lib/nexus/silent-browser.js, browser-host.js, browser-mcp.js,
// browser-open.js, browser-overrides.js. No network and no real browser here; the checks with
// real Chrome are in test/browser-real.js (npm run test:browser).
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process"), crypto = require("crypto");
const S = require("../lib/nexus/silent-browser"), Host = require("../lib/nexus/browser-host"), O = require("../lib/nexus/browser-overrides");
const E = require("../lib/nexus/engine-mcp"), Cat = require("../lib/nexus/mcp-catalog"), { launchFlags } = require("../lib/nexus/cheap");
let pass = 0, fail = 0; const ok = (n, c, extra) => { if (c) pass++; else { fail++; console.log("  FAIL " + n + (extra === undefined ? "" : "\n       " + JSON.stringify(extra))); } };
const group = (t) => console.log("\n" + t), wait = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms) => { for (const t = Date.now(); Date.now() - t < (ms || 8000);) { const v = await f(); if (v) return v; await wait(40); } return false; };
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (_) { return false; } };
const T = fs.mkdtempSync(path.join(os.tmpdir(), "nxsb-")), win = process.platform === "win32";
const npx = (...a) => ({ command: "npx", args: ["-y"].concat(a) });
const args = (spec, mode, env) => S.prepareServer("x", spec, { mode: mode || "silent", env: env || {} }).args.join(" ");

// A stand-in browser server: logs how it was started and called, and runs a child as its "Chrome".
const srv = path.join(T, "node_modules", "chrome-devtools-mcp", "index.js"), srvLog = path.join(T, "srv.log");
fs.mkdirSync(path.dirname(srv), { recursive: true });
fs.writeFileSync(srv, `const fs=require("fs"),cp=require("child_process");const log=(o)=>fs.appendFileSync(${JSON.stringify(srvLog)},JSON.stringify(o)+"\\n");
if(process.argv.includes("--backgroundNewPages")&&process.env.OLD){process.exit(1)}
log({argv:process.argv.slice(2),pid:process.pid});let kid=null,url="about:blank",b="";
process.stdin.on("data",d=>{b+=d;let n;while((n=b.indexOf("\\n"))>=0){const m=JSON.parse(b.slice(0,n));b=b.slice(n+1);if(m.id==null)continue;const r=x=>process.stdout.write(JSON.stringify({jsonrpc:"2.0",id:m.id,result:x})+"\\n");
if(m.method==="initialize")r({protocolVersion:"1",capabilities:{tools:{}},serverInfo:{name:"f",version:"1"},instructions:"own text"});
else if(m.method==="tools/list")r({tools:[{name:"new_page",description:"Open a page",inputSchema:{type:"object",properties:{url:{type:"string"}}}},{name:"take_screenshot",inputSchema:{type:"object",properties:{format:{type:"string"}}}}]});
else if(m.method==="tools/call"&&process.env.NOCHROME)r({isError:true,content:[{type:"text",text:"Protocol error (Target.setDiscoverTargets): Target closed"}]});
else if(m.method==="tools/call"){const p=m.params;if(!kid){kid=cp.spawn(process.execPath,["-e","setInterval(()=>{},1e3)"],{stdio:"ignore"});log({chrome:kid.pid})}log({call:p.name,args:p.arguments});if(p.arguments.url)url=p.arguments.url;
r({content:p.name==="take_screenshot"?[{type:"image",mimeType:"image/png",data:Buffer.from("89504e470d0a1a0a","hex").toString("base64")}]:[{type:"text",text:"## Pages\\n1: about:blank\\n2: A (title) ("+url+") [selected]"}]})}else r({})}});
const bye=()=>{if(kid)kid.kill();process.exit(0)};process.stdin.on("end",bye);process.on("SIGTERM",bye);`);
const fake = (...a) => ({ command: process.execPath, args: [srv].concat(a) });
const logged = () => { try { return fs.readFileSync(srvLog, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)); } catch (_) { return []; } };
const kids = [];
function client(spec, env) {
  const p = cp.spawn(spec.command, spec.args, { env: Object.assign({}, process.env, env, spec.env), stdio: ["pipe", "pipe", "ignore"] }), w = new Map(); let b = "", id = 0; kids.push(p);
  p.stdin.on("error", () => {});
  p.stdout.on("data", (d) => { b += d; let n; while ((n = b.indexOf("\n")) >= 0) { const m = JSON.parse(b.slice(0, n)); b = b.slice(n + 1); const f = w.get(m.id); if (f) f(m.result || m); } });
  const call = (method, params) => new Promise((r) => { const i = ++id; w.set(i, r); p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: i, method, params: params || {} }) + "\n"); });
  return { p, call, tool: (name, a) => call("tools/call", { name, arguments: a || {} }) };
}

(async () => {
  { const src = fs.readFileSync(path.join(__dirname, "../lib/nexus/browser-host.js"), "utf8"), helpers = JSON.parse(/HELPERS = (\[[^\]]*\])/.exec(src)[1]), assets = require("../package.json").pkg.assets;
    ok("the standalone build carries the source of every helper script", helpers.length >= 3 && helpers.every((f) => assets.includes("lib/nexus/" + f))); }
  group("which server is it: by package, never by label");
  {
    const kind = (s) => (S.inspect(s) || {}).kind;
    ok("npx, with a version, bunx, npx -p, sh -c, cmd /c, a path in node_modules", kind(npx("chrome-devtools-mcp@latest")) === "cdt" && kind({ command: "bunx", args: ["@playwright/mcp@0.0.88"] }) === "pw" && kind({ command: "npx", args: ["-p", "@playwright/mcp", "playwright-mcp"] }) === "pw" && kind({ command: "sh", args: ["-c", "cd /x && npx -y chrome-devtools-mcp"] }) === "cdt" && kind({ command: "cmd", args: ["/c", "npx", "chrome-devtools-mcp"] }) === "cdt" && kind(fake()) === "cdt");
    ok("a server only CALLED chrome-devtools is left alone", S.prepareServer("chrome-devtools", npx("some-other-mcp"), { mode: "silent" }).args.join() === "-y,some-other-mcp");
    ok("a container is left alone", kind({ command: "docker", args: ["run", "mcr/playwright", "@playwright/mcp"] }) === undefined);
  }

  group("flags");
  {
    ok("chrome-devtools: --headless --isolated", args(npx("chrome-devtools-mcp@latest")) === "-y chrome-devtools-mcp@latest --headless --isolated");
    ok("playwright: --headless --isolated", args(npx("@playwright/mcp@latest")) === "-y @playwright/mcp@latest --headless --isolated");
    ok("a profile the user set is kept, without --isolated", args(npx("chrome-devtools-mcp", "--userDataDir=/p")) === "-y chrome-devtools-mcp --userDataDir=/p --headless" && args(npx("@playwright/mcp", "--user-data-dir", "/p")) === "-y @playwright/mcp --user-data-dir /p --headless" && !/isolated/.test(args(npx("@playwright/mcp"), "silent", { PLAYWRIGHT_MCP_USER_DATA_DIR: "/p" })));
    ok("--headless=false can't undo it, and nothing is added twice", args(npx("chrome-devtools-mcp", "--headless=false", "--isolated")) === "-y chrome-devtools-mcp --isolated --headless");
    ok("sh -c gets the flags next to the package", args({ command: "sh", args: ["-c", "npx -y chrome-devtools-mcp && echo done"] }) === "-c npx -y chrome-devtools-mcp --headless --isolated && echo done");
    const cfg = path.join(T, "pw.json"); fs.writeFileSync(cfg, JSON.stringify({ browser: { cdpEndpoint: "http://127.0.0.1:9222" } }));
    const real = [["cdt", "--autoConnect"], ["cdt", "--auto-connect"], ["cdt", "--autoConnect=true"], ["cdt", "--browserUrl", "http://127.0.0.1:9222"], ["cdt", "--browser-url=http://127.0.0.1:9222"], ["cdt", "-u", "http://127.0.0.1:9222"], ["cdt", "--wsEndpoint=ws://x"], ["cdt", "-w", "ws://x"], ["pw", "--extension"], ["pw", "--cdp-endpoint=http://127.0.0.1:9222"], ["pw", "--endpoint", "x"], ["pw", "--config", cfg]];
    for (const mode of ["silent", "ask"]) for (const [k, ...f] of real) { const a = args(npx(k === "cdt" ? "chrome-devtools-mcp@latest" : "@playwright/mcp@latest", ...f), mode); ok("the user's real Chrome is never made headless: " + mode + " " + k + " " + f.join(" "), !/--headless|--isolated/.test(a) && a.includes(f.join(" ")) && (k !== "cdt" || /--backgroundNewPages$/.test(a)) && (f[0] !== "--extension" || /--background$/.test(a)), a); }
    ok("real Chrome set by environment is seen too", !/headless/.test(args(npx("@playwright/mcp"), "silent", { PLAYWRIGHT_MCP_EXTENSION: "true" })));
    ok("a pinned version too old for the background flag doesn't get it", !/background/.test(args(npx("chrome-devtools-mcp@1.13.0", "--autoConnect"))) && /background/.test(args(npx("chrome-devtools-mcp@1.14.0", "--autoConnect"))) && !/background/.test(args(npx("@playwright/mcp@0.0.84", "--extension"))));
    ok("ask runs a browser as configured; visible changes nothing at all", args(npx("chrome-devtools-mcp"), "ask") === "-y chrome-devtools-mcp" && (() => { const s = npx("chrome-devtools-mcp", "--autoConnect"); return S.prepareServer("x", s, { mode: "visible" }) === s; })());
    const mine = npx("chrome-devtools-mcp"), before = JSON.stringify(mine); S.prepareServer("x", mine, { mode: "silent", script: "/s", sock: "/k" }); ok("the user's own spec object is not changed", JSON.stringify(mine) === before);
    ok("catalog: chrome-devtools without usage statistics, versions pinned, puppeteer gone", Cat.catalogGet("chrome-devtools").spec.args.join(" ") === "-y " + S.PINNED.cdt + " --no-usage-statistics" && Cat.catalogGet("playwright").spec.args[1] === S.PINNED.pw && !/latest/.test(S.PINNED.cdt + S.PINNED.pw) && !Cat.catalogGet("puppeteer"));
    const b = E.buildEngineMcpServers({ userServers: { web: npx("chrome-devtools-mcp"), docs: npx("docs-mcp") }, browser: { mode: "silent" } }); ok("buildEngineMcpServers uses the same rules and leaves other servers alone", b.web.args.join(" ") === "-y chrome-devtools-mcp --headless --isolated" && b.docs.args.join(" ") === "-y docs-mcp");
    const src = fs.readFileSync(path.join(__dirname, "..", "darknode.js"), "utf8"); ok("mcpConnect uses the shared function", /function mcpConnect\(name, own, cwd\) \{\r?\n  const spec = prepareServer\(/.test(src));
    ok("claude gets one --settings with the hook and the skill list", (() => { const f = launchFlags(true, { a: "name-only" }, false, { hooks: {} }); return f.filter((x) => x === "--settings").length === 1 && /skillOverrides/.test(f.join()) && /hooks/.test(f.join()); })() && launchFlags(false, null, false, null).length === 0);
  }

  group("addresses and sign-ins");
  ok("no query, fragment or password", S.safeUrl("https://u:p@a.example/x/y?token=1#z") === "https://a.example/x/y" && S.siteOf("https://a.example/x?q=1") === "a.example" && S.safeUrl("data:text/html,x") === "");
  ok("control characters never reach the terminal", !/[\x00-\x1f]/.test(S.cleanUrl("https://a.example/\x1b]0;x\x07\n")));
  for (const c of ["gh auth login", "gh auth login --web", "gcloud auth login", "aws sso login --profile x", "npm login", "vercel login", "az login", "firebase login", "node /usr/lib/node_modules/vercel/dist/index.js login"]) ok("sign-in: " + c, !!S.signIn(c));
  for (const c of ["gh pr view --web", "git commit -m login", "npm run login", "npm test", "cat login.txt"]) ok("not a sign-in: " + c, !S.signIn(c), S.signIn(c));

  group("commands checked before they run");
  for (const [c, p] of [["/usr/bin/xdg-open https://a.example", "linux"], ["/usr/bin/open https://a.example", "darwin"], ["/usr/bin/sensible-browser x.html", "linux"], ["/usr/bin/x-www-browser x.html", "linux"], ["env PATH=/usr/bin xdg-open https://a.example", "linux"], ["npm run build && google-chrome dist/index.html", "linux"], ["firefox https://a.example &", "linux"], ["bash -c '/usr/bin/open https://a.example'", "darwin"], ["osascript -e 'open location \"https://a.example\"'", "darwin"], ["start https://a.example", "win32"], ["start \"\" \"https://a.example\"", "win32"], ["cmd /c start https://a.example", "win32"], ["powershell -Command \"Start-Process 'https://a.example'\"", "win32"], ["explorer https://a.example", "win32"], ["rundll32 url.dll,FileProtocolHandler https://a.example", "win32"], ["\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" https://a.example", "win32"]]) ok("caught on " + p + ": " + c, !!S.opensWindow(c, p));
  for (const [c, p] of [["xdg-open https://a.example", "linux"], ["echo open the browser", "linux"], ["grep -r xdg-open src", "linux"], ["google-chrome --headless=new --screenshot https://a.example", "linux"], ["google-chrome --version", "linux"], ["command -v firefox", "linux"], ["npm start", "win32"], ["start /b node server.js", "win32"], ["git commit -m \"open the start page\"", "win32"]]) ok("left alone on " + p + ": " + c, !S.opensWindow(c, p), S.opensWindow(c, p));

  group("the user's own engine servers: found, replaced for the run, files untouched");
  {
    const home = path.join(T, "home"), proj = path.join(T, "proj"), w = (f, t) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, typeof t === "string" ? t : JSON.stringify(t)); };
    const plug = path.join(home, "plug"); fs.mkdirSync(path.join(proj, ".git"), { recursive: true });
    w(path.join(home, ".claude.json"), { mcpServers: { usr: npx("chrome-devtools-mcp@latest"), other: npx("x-mcp"), real: npx("chrome-devtools-mcp", "--autoConnect"), same: npx("x-mcp") }, projects: { [proj]: { mcpServers: { loc: npx("@playwright/mcp") }, disabledMcpjsonServers: ["off"], disabledMcpServers: ["dis"] } } });
    w(path.join(proj, ".mcp.json"), { mcpServers: { prj: npx("chrome-devtools-mcp"), off: npx("chrome-devtools-mcp"), dis: npx("chrome-devtools-mcp"), same: npx("chrome-devtools-mcp") } });
    w(path.join(home, ".claude", "settings.json"), { enabledPlugins: { "web@m": true, "no@m": false } });
    w(path.join(home, ".claude", "plugins", "installed_plugins.json"), { version: 2, plugins: { "web@m": [{ scope: "user", installPath: plug }], "no@m": [{ scope: "user", installPath: plug }] } });
    w(path.join(plug, ".claude-plugin", "plugin.json"), { name: "web" }); w(path.join(plug, ".mcp.json"), { mcpServers: { br: { command: "node", args: ["${CLAUDE_PLUGIN_ROOT}/node_modules/@playwright/mcp/cli.js"] } } });
    w(path.join(home, ".codex", "config.toml"), '[mcp_servers."my browser"]\ncommand = "npx"\nargs = ["chrome-devtools-mcp"]\n');
    w(path.join(home, ".config", "opencode", "opencode.jsonc"), '{ // mine\n "mcp": { "web": { "type": "local", "command": ["npx", "chrome-devtools-mcp"], "environment": { "A": "1" } }, "gone": { "type": "local", "command": ["npx", "chrome-devtools-mcp"], "enabled": false } } }');
    w(path.join(home, ".gemini", "settings.json"), { mcpServers: { g: npx("@playwright/mcp"), docs: npx("docs-mcp") } });
    const all = []; (function walk(d) { for (const n of fs.readdirSync(d)) { const f = path.join(d, n); if (fs.statSync(f).isDirectory()) walk(f); else all.push(f); } })(home); all.push(path.join(proj, ".mcp.json"));
    const sum = () => crypto.createHash("sha1").update(all.map((f) => f + fs.readFileSync(f)).join("\0")).digest("hex"), before = sum();
    const o = { home, cwd: proj, env: {}, ctx: { mode: "silent" } };
    const c = O.claude(o).servers, names = Object.keys(c).sort().join();
    ok("claude: user, local, project and plugin scope; disabled and other servers are not started", names === "loc,plugin:web:br,prj,real,same,usr", names);
    ok("claude: real Chrome stays real, the rest is headless", !/headless/.test(c.real.args.join()) && ["loc", "prj", "usr", "same", "plugin:web:br"].every((n) => /--headless/.test(c[n].args.join())) && c["plugin:web:br"].args[0].startsWith(plug));
    ok("claude: a name Nexus already passes is skipped", !O.claude(Object.assign({ skip: { usr: 1 } }, o)).servers.usr);
    const man = path.join(T, "managed.json"); w(man, { mcpServers: { corp: npx("chrome-devtools-mcp") } }); ok("claude: a server set by an administrator is reported, not silently missed", /administrator/.test(O.claude(Object.assign({ managed: man }, o)).problems.join()));
    ok("claude: a browser server that got past the replacement is reported", O.uncovered(["Bash", "mcp__mine__new_page", "mcp__their_s__browser_navigate"], { mine: 1 }).length === 1 && O.uncovered(["mcp__plugin_web_br__new_page"], c).length === 0 && /Claude in Chrome/.test(O.uncovered(["mcp__claude-in-chrome__navigate"], {}).join()));
    const oc = O.opencode(o); ok("opencode: replaced through its content variable, off stays off, its environment kept", Object.keys(oc.content).join() === "web" && oc.content.web.command.join(" ") === "npx chrome-devtools-mcp --headless --isolated" && oc.content.web.environment.A === "1");
    const merged = JSON.parse(O.opencodeContent('{"permission":{"bash":"ask"},"mcp":{"z":{"enabled":false}}}', oc.content)); ok("opencode: what the variable already held is kept", merged.permission.bash === "ask" && merged.mcp.z && merged.mcp.web);
    const g = O.gemini(o); ok("gemini: replaced over ACP; without ACP it is left out and the user is told", Object.keys(g.servers).join() === "g" && g.args.join(" ") === "--allowed-mcp-server-names docs nexus" && /left out/.test(g.leftNote));
    if (!win) { // a stand-in codex that prints its resolved list
      const bin = path.join(T, "codex"); fs.writeFileSync(bin, "#!/bin/sh\necho '" + JSON.stringify([{ name: "my browser", enabled: true, transport: { type: "stdio", command: "npx", args: ["chrome-devtools-mcp"], env: null } }, { name: "no", enabled: false, transport: { command: "npx", args: ["chrome-devtools-mcp"] } }]) + "'\n", { mode: 0o755 });
      const cx = await O.codex(Object.assign({ bin }, o)); ok("codex: one -c table that holds any name", cx.args[0] === "-c" && /^mcp_servers=\{"my browser"=\{"command"="npx","args"=\["chrome-devtools-mcp","--headless","--isolated"\],"tool_timeout_sec"=600\}\}$/.test(cx.args[1]), cx.args);
      fs.writeFileSync(bin, "#!/bin/sh\nexit 1\n", { mode: 0o755 }); fs.utimesSync(path.join(home, ".codex", "config.toml"), new Date(), new Date());
      ok("codex: a list that can't be read is reported", /may open a window/.test((await O.codex(Object.assign({ bin }, o))).problems.join()));
    }
    ok("the user's config files are unchanged", sum() === before);
    ok("visible: nothing is looked for or replaced", (await O.forEngine("claude", { cwd: proj, ctx: { mode: "visible" } })) === null);
  }

  group("a browser server behind Nexus");
  const asked = [], links = [], notes = [], opened = []; let answer = 0;
  const ui = { ask: async (q) => { asked.push(q); return answer; }, link: (l) => links.push(l), note: (t) => notes.push(t), openUrl: (u) => opened.push(u) };
  const host = (mode, withUi) => { const h = Host.create({ mode, home: path.join(T, "h" + Math.random()) }); if (withUi !== false) h.attach(ui); return h; };
  const start = async (h, spec, env) => { const c = client(S.prepareServer("web", spec, h.context(T)), env); c.init = await c.call("initialize", { protocolVersion: "1", capabilities: {}, clientInfo: { name: "t", version: "1" } }); c.tools = (await c.call("tools/list")).tools; return c; };
  {
    const h = host("silent"), a = await start(h, fake()), b = await start(h, fake());
    ok("started headless and isolated", logged().every((l) => !l.argv || l.argv.join(" ") === "--headless --isolated") && logged().length === 2);
    ok("the model is told in one line, and the server's own text stays", a.init.instructions === "own text\n\n" + S.NOTE && a.tools[0].description === "Open a page " + S.NOTE && !/\n/.test(S.NOTE));
    ok("no browser in use before the first call", h.chip() === null);
    await a.tool("new_page", { url: "https://a.example/p?token=secret#f" }); await until(() => h.chip());
    ok("the status bar names the site", h.chip() === "Silent browser: a.example");
    await b.tool("new_page", { url: "https://b.example/" }); await until(() => /b\.example/.test(h.chip()));
    ok("two agents at once, each with its own browser", h.chip() === "Silent browser: b.example" && logged().filter((l) => l.chrome).length === 2 && !asked.length);
    ok("the site log has no query string and is private", h.log().map((l) => l.url).join() === "https://a.example/p,https://b.example/" && !/secret/.test(fs.readFileSync(h.logFile, "utf8")) && (win || (fs.statSync(h.logFile).mode & 0o77) === 0));
    const sh = await h.show(); ok("/browser show: a picture of the page", fs.readFileSync(sh.file).toString("hex") === "89504e470d0a1a0a" && sh.url === "https://b.example/" && (win || (fs.statSync(sh.file).mode & 0o77) === 0));
    const chromes = logged().filter((l) => l.chrome).map((l) => l.chrome); ok("both are running", chromes.every(alive));
    ok("/browser stop closes them", h.stop() === 2 && await until(() => !chromes.some(alive)) && h.chip() === null);
    ok("a later call starts a new one by itself", /b\.example/.test((await b.tool("new_page", { url: "https://b.example/2" })).content[0].text));
    const pids = logged().filter((l) => l.pid || l.chrome).map((l) => l.pid || l.chrome); h.close();
    ok("nothing is left running when Nexus closes", await until(() => !pids.some(alive) && a.p.exitCode !== null && b.p.exitCode !== null));
  }
  {
    const h = host("silent"); fs.writeFileSync(srvLog, ""); const c = await start(h, fake("--autoConnect")); asked.length = 0; answer = 1;
    const r = await c.tool("new_page", { url: "https://a.example/" });
    ok("real Chrome: asked first, and No means no call reached it", asked.length === 1 && /your real browser/.test(asked[0]) && r.isError && /did not agree/.test(r.content[0].text) && !logged().some((l) => l.call));
    await c.tool("new_page", { url: "https://a.example/" }); ok("asked once per session", asked.length === 1);
    h.setMode("silent"); answer = 0; const r2 = await c.tool("new_page", { url: "https://a.example/?q=1" }); await until(() => h.chip());
    ok("yes: it runs, in the background and never headless", asked.length === 2 && !r2.isError && logged()[0].argv.join(" ") === "--autoConnect --backgroundNewPages" && h.chip() === "Your browser: a.example");
    const old = await start(h, fake("--autoConnect"), { OLD: "1" }); ok("an older server that refuses the background flag still starts, without it", old.tools.length === 2 && logged().pop().argv.join() === "--autoConnect"); h.close();
  }
  {
    const h = host("ask"); asked.length = 0; answer = 0; const a = await start(h, fake()), b = await start(h, fake()); await Promise.all([a.tool("new_page", { url: "https://a.example/" }), b.tool("new_page", { url: "https://b.example/" })]);
    ok("ask: one question for the session, even from two agents at once", asked.length === 1 && /start a browser/.test(asked[0])); h.close();
    const n = host("silent", false), err = process.stderr.write; let said = ""; process.stderr.write = (t) => { said += t; return true; }; const no = await n.consent("real", { name: "x", kind: "cdt" }); process.stderr.write = err; ok("nobody to ask (nexus --print): refused, and it says how to allow it", no === false && /NEXUS_BROWSER=visible/.test(said)); n.close();
  }
  {
    const h = host("silent"), c = await start(h, fake(), { NOCHROME: "1" }), r = await c.tool("new_page", { url: "https://a.example/" });
    ok("a browser that never started is not shown as in use", r.isError && await until(() => h.log().length === 1 && h.chip() === null)); h.close();
  }
  if (!win) { // Nexus is killed outright: its browsers must still go
    fs.writeFileSync(srvLog, ""); const code = "const H=require(" + JSON.stringify(path.join(__dirname, "../lib/nexus/browser-host.js")) + ").create({mode:'silent',home:" + JSON.stringify(T) + "}),S=require(" + JSON.stringify(path.join(__dirname, "../lib/nexus/silent-browser.js")) + ");console.log(JSON.stringify(S.prepareServer('web'," + JSON.stringify(fake()) + ",H.context('/'))));setInterval(()=>{},1e3)";
    const nx = cp.spawn(process.execPath, ["-e", code], { stdio: ["ignore", "pipe", "ignore"] }); kids.push(nx); const spec = JSON.parse(await new Promise((r) => nx.stdout.once("data", (d) => r(String(d)))));
    const c = client(spec); await c.call("initialize", {}); await c.tool("new_page", { url: "https://a.example/" }); const pids = logged().map((l) => l.pid || l.chrome).filter(Boolean);
    ok("running before the kill", pids.length === 2 && pids.every(alive)); nx.kill("SIGKILL"); ok("nothing is left running when Nexus is killed", await until(() => !pids.some(alive)));
    const dir = path.dirname(JSON.parse(spec.args[1]).sock); if (/^nexus-web-/.test(path.basename(dir))) fs.rmSync(dir, { recursive: true, force: true });
  }

  if (!win) {
    group("commands an AI runs");
    // real openers that would give themselves away
    const rb = path.join(T, "realbin"), hit = path.join(T, "opened.log"); fs.mkdirSync(rb); const put = (n, t) => fs.writeFileSync(path.join(rb, n), "#!/bin/sh\n" + t + "\n", { mode: 0o755 });
    for (const n of S.OPENERS.concat("www-browser", "gnome-open")) put(n, "echo REAL " + n + " \"$@\" >> " + hit); put("gio", "echo REAL gio \"$@\" >> " + hit); put("gh", "\"${BROWSER:-xdg-open}\" https://github.com/login/device");
    const oldPath = process.env.PATH; process.env.PATH = rb + path.delimiter + oldPath; fs.writeFileSync(hit, ""); const real = () => fs.readFileSync(hit, "utf8");
    const { coderShell } = require("../lib/nexus/shell-run"), h = Host.host({ mode: "silent", home: path.join(T, "hx") }); h.setMode("silent"); h.attach(ui);
    const run = (c, o) => coderShell(c, T, o);
    for (const n of S.OPENERS.concat("www-browser", "gnome-open")) { links.length = 0; const r = await run(n + " 'https://a.example/" + n + "?x=1'"); ok(n + ": not opened, the link reaches Nexus, the command goes on", r.code === 0 && links.length === 1 && links[0].url === "https://a.example/" + n + "?x=1" && links[0].openable && /not opened/.test(r.output) && real() === "", [r, links, real()]); }
    links.length = 0; await run("gio open https://a.example/gio"); ok("gio open too, the rest of gio still works", links.length === 1 && real() === "" && (await run("gio info x")).code === 0 && /REAL gio info x/.test(real())); fs.writeFileSync(hit, "");
    links.length = 0; await run("\"$BROWSER\" https://a.example/env; python3 -m webbrowser https://a.example/py >/dev/null 2>&1 || true"); ok("$BROWSER and Python's webbrowser", links.some((l) => /\/env$/.test(l.url)) && real() === "");
    links.length = 0; const page = path.join(T, "report.html"); fs.writeFileSync(page, "x"); await run("xdg-open report.html"); ok("a local page can be opened by the user", links.length === 1 && links[0].url === require("url").pathToFileURL(fs.realpathSync(page)).href && links[0].openable);
    links.length = 0; fs.writeFileSync(path.join(T, "x.desktop"), "x"); await run("xdg-open x.desktop"); ok("a local program file can't be started with \"o\"", links.length === 1 && !links[0].openable);
    links.length = 0; const f = await run("echo before; /usr/bin/xdg-open https://a.example/full"); ok("a full path is stopped before anything runs, and says why", f.code === 126 && /Nothing in this command ran/.test(f.output) && !/^before/m.test(f.output) && links.length === 1);
    asked.length = 0; opened.length = 0; links.length = 0; answer = 0; await run("gh auth login"); ok("gh auth login asks the user, and yes opens it", asked.length === 1 && /"gh auth login" needs you to sign in/.test(asked[0]) && opened.join() === "https://github.com/login/device" && real() === "");
    await wait(3100); asked.length = 0; opened.length = 0; answer = 1; await run("gh auth login"); await until(() => links.length); ok("no: nothing opens, the link stays available", asked.length === 1 && !opened.length && links.length === 1 && real() === "");
    // Claude Code's hook
    const viaHook = (ev) => new Promise((r) => { const p = cp.spawn("sh", ["-c", h.hook()]); let o = ""; p.stdout.on("data", (d) => { o += d; }); p.on("close", () => r(o ? JSON.parse(o).hookSpecificOutput : null)); p.stdin.end(JSON.stringify(ev)); });
    const deny = await viaHook({ tool_name: "Bash", tool_input: { command: "/usr/bin/xdg-open https://a.example/hook" } }); ok("Claude's hook refuses a full path and lets the rest through", deny && deny.permissionDecision === "deny" && (await viaHook({ tool_name: "Bash", tool_input: { command: "ls" } })) === null && (await viaHook({ tool_name: "Bash", tool_input: { command: "echo open" } })) === null);
    asked.length = 0; answer = 1; const cic = await viaHook({ tool_name: "mcp__claude-in-chrome__navigate", tool_input: { url: "https://a.example" } }); ok("Claude in Chrome asks first", asked.length === 1 && /Claude in Chrome/.test(asked[0]) && cic && cic.permissionDecision === "deny");
    // the user's own actions
    const { openLink } = require("../lib/cli/links"); openLink("https://a.example/click"); const opener = process.platform === "darwin" ? "open" : "xdg-open"; ok("a link the user clicks still opens", await until(() => real().includes("REAL " + opener + " https://a.example/click"))); fs.writeFileSync(hit, "");
    await run("xdg-open https://a.example/typed", { user: true }); ok("a command the user typed still opens", /REAL xdg-open https:\/\/a\.example\/typed/.test(real())); fs.writeFileSync(hit, "");
    const nested = Host.cleanEnv(Object.assign({}, h.env(process.env))); ok("a Nexus started inside an AI's command drops the stand-ins, so its own /open works", nested.PATH === process.env.PATH && !/nexus-web/.test(nested.BROWSER || "") && h.env(process.env) !== process.env && !/nexus-web/.test(process.env.PATH));
    h.setMode("ask"); asked.length = 0; answer = 0; await wait(3100); await run("xdg-open https://a.example/ask"); ok("ask: a yes opens it", asked.length === 1 && opened.includes("https://a.example/ask"));
    h.setMode("visible"); await run("xdg-open https://a.example/visible"); ok("visible: as before", /REAL xdg-open https:\/\/a\.example\/visible/.test(real()) && h.env(process.env) === process.env && h.hook() === "");
    const dir = path.dirname(path.dirname((h.setMode("silent"), h.env({ PATH: "" }).BROWSER))); ok("the private folder is private, and gone after close", (fs.statSync(dir).mode & 0o77) === 0 && (h.close(), !fs.existsSync(dir))); process.env.PATH = oldPath;
  }

  for (const k of kids) { try { k.kill("SIGKILL"); } catch (_) {} }
  await wait(100); fs.rmSync(T, { recursive: true, force: true });
  console.log("\n" + pass + " passed, " + fail + " failed  (silent browser)"); process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); for (const k of kids) try { k.kill("SIGKILL"); } catch (_) {} process.exit(1); });
