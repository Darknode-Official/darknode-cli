"use strict";
// login-code: a one-time code from the Deck becomes a Nexus key on this computer.
const http = require("http"), fs = require("fs"), os = require("os"), path = require("path"), { spawn } = require("child_process");
const { signInWithCode, cleanCode, cleanName, suggestName, readSignIn, signInAgain } = require("../lib/nexus/login-code");
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) pass++; else { fail++; console.log("  FAIL " + name); } };
const CODE = "ABCDEFGHJKMN2345";
const KEY = "dnx_" + "aB3-_".repeat(9).slice(0, 43);
const API = { status: 200, json: { key: KEY, email: "test@darknode.ai", name: "Test" } };
const run = async (input, api = API, more = {}) => {
  const calls = [];
  const post = async (url, body) => { calls.push({ url, body }); if (api instanceof Error) throw api; return api; };
  try { return { user: await signInWithCode(input, { post, now: 5, ...more }), calls }; } catch (e) { return { error: e.message, calls }; }
};
const cli = (args, home, env) => new Promise((res) => {
  const p = spawn(process.execPath, [path.join(__dirname, "..", "darknode.js"), ...args], { env: Object.assign({}, process.env, { HOME: home, USERPROFILE: home, NO_COLOR: "1" }, env) });
  let out = ""; p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (out += d)); p.stdin.end(); p.on("close", () => res(out));
});

(async () => {
  for (const v of [CODE, "abcd-efgh-jkmn-2345", " /login ABCD EFGH JKMN 2345 ", "login " + CODE]) ok("accepts " + v, cleanCode(v) === CODE);
  for (const v of ["", null, "google", "ABCD", CODE + "6", "ABCDEFGHJKMN2340", "ABCDEFGHJKMN234/"]) ok("refuses " + v, cleanCode(v) === "");
  { const r = await run("abcd-efgh-jkmn-2345");
    ok("sends the code to Darknode and nowhere else", r.calls.length === 1 && r.calls[0].url.endsWith("/api/account/cli-login") && r.calls[0].body.code === CODE);
    ok("keeps what the plan and usage checks read", JSON.stringify(r.user) === JSON.stringify({ key: KEY, email: "test@darknode.ai", name: "Test", ts: 5 })); }
  { const r = await run("some long pasted secret"); ok("anything else is never sent anywhere", r.calls.length === 0 && /Settings, Nexus CLI/.test(r.error)); }
  { const r = await run(CODE, { status: 404, json: { error: "That code is wrong." } }); ok("shows Darknode's reason", r.error === "That code is wrong." && r.calls.length === 1); }
  { const r = await run(CODE, { status: 502, json: null }); ok("a reply without a reason still reads well", /HTTP 502/.test(r.error)); }
  { const r = await run(CODE, new Error("ENOTFOUND")); ok("offline is said plainly", /Could not reach Darknode \(ENOTFOUND\)/.test(r.error)); }
  { const r = await run(CODE, { status: 200, json: { token: "x.y.z", uid: "u1" } }); ok("a reply without a Nexus key is not a sign-in", !r.user && r.error); }
  // the computer name
  for (const [v, want] of [["  Work laptop ", "Work laptop"], ["a\u0000b\u001b[31mc", "ab[31mc"], ["a\n\tb", "a b"], ["a\u202eb\u200bc", "abc"], ["x".repeat(60), "x".repeat(40)], [null, ""]]) ok("cleans the name " + JSON.stringify(v), cleanName(v) === want);
  ok("suggests the computer's own name, without its domain", suggestName("work-pc.example.lan") === "work-pc" && suggestName("localhost") === "" && suggestName("") === "");
  { let asked = null, sentBefore = null; const calls = [];
    const post = async (url, body) => { calls.push(body); return API; };
    const user = await signInWithCode(CODE, { post, now: 5, host: "work-pc.lan", askName: async (s) => { asked = s; sentBefore = calls.length; return " My\u0007 desk "; } });
    ok("the suggestion is shown first, and nothing is sent before the answer", asked === "work-pc" && sentBefore === 0);
    ok("the name goes with the code, and is not saved here", JSON.stringify(calls) === JSON.stringify([{ code: CODE, computer: "My desk" }]) && !JSON.stringify(user).includes("desk")); }
  { const r = await run(CODE, API, { host: "work-pc", askName: async () => "" }); ok("a blank name sends no name, not the suggestion", JSON.stringify(r.calls[0].body) === JSON.stringify({ code: CODE })); }
  { const r = await run(CODE, API, { host: "work-pc", askName: async () => null }); ok("cancelling sends nothing", r.calls.length === 0 && /Nothing was sent/.test(r.error)); }
  { const r = await run(CODE, API, { host: "work-pc" }); ok("with nobody to ask, no name is sent", JSON.stringify(r.calls[0].body) === JSON.stringify({ code: CODE })); }
  { let asked = 0; const r = await run("nope", API, { askName: async () => { asked++; return "x"; } }); ok("a wrong code is refused before asking", asked === 0 && r.error); }
  { let f = { provider: "google.com", idToken: "old-id", refreshToken: "old-refresh", uid: "u1" }; const read = () => f, write = (a) => { f = a; };
    ok("an old Firebase sign-in is wiped when it is found", readSignIn(read, write) === null && JSON.stringify(f) === '{"again":true}' && /Sign in again with a new code/.test(signInAgain(read)));
    f = { key: KEY, email: "e" }; ok("a Nexus key is kept", readSignIn(read, write).key === KEY && signInAgain(read) === "");
    f = null; ok("never signed in asks nothing", readSignIn(read, write) === null && f === null && signInAgain(read) === ""); }

  // the real command, against a stand-in Darknode API that refuses the code
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "dn-login-")), seen = [];
  const srv = http.createServer((q, s) => { let b = ""; q.on("data", (d) => (b += d)); q.on("end", () => { seen.push([q.method, q.url, b]); s.writeHead(404, { "content-type": "application/json" }); s.end('{"error":"That code is wrong, already used or older than 5 minutes."}'); }); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const env = { DARKNODE_API: "http://127.0.0.1:" + srv.address().port };
  const [bad, junk, google, who] = await Promise.all([cli(["login", "abcd-efgh-jkmn-2345"], home, env), cli(["login", "nope"], home, env), cli(["login", "google"], home, env), cli(["whoami"], home, env)]);
  srv.close();
  ok("darknode login <code> asks the Darknode API", JSON.stringify(seen) === JSON.stringify([["POST", "/api/account/cli-login", JSON.stringify({ code: CODE })]]));
  ok("and prints its reason", bad.includes("already used or older than 5 minutes"));
  ok("a wrong shape is explained", junk.includes("not a sign-in code"));
  ok("login google is gone and points to the code", google.includes("not a sign-in code") && google.includes("Settings, Nexus CLI"));
  ok("nothing is saved after a refusal", who.includes("not signed in") && !fs.existsSync(path.join(home, ".darknode", "auth.json")));

  // the real command: an old sign-in is removed, then a code signs in and the plan check uses the key
  const file = path.join(home, ".darknode", "auth.json"), hits = []; let gone = false;
  fs.writeFileSync(file, JSON.stringify({ provider: "github.com", email: "test@darknode.ai", uid: "u1", idToken: "old-id", refreshToken: "old-refresh" }));
  const old = await cli(["whoami"], home, env), left = fs.readFileSync(file, "utf8");
  ok("whoami removes old Firebase tokens and asks for a code", /Sign in again with a new code/.test(old) && !/old-/.test(left));
  const srv2 = http.createServer((q, s) => { hits.push([q.method, q.url, q.headers.authorization || ""]); s.writeHead(gone ? 401 : 200, { "content-type": "application/json" }); s.end(JSON.stringify(q.url.endsWith("cli-login") ? API.json : gone ? { error: "x" } : { plan: "pro", name: "Test", email: "test@darknode.ai" })); });
  await new Promise((r) => srv2.listen(0, "127.0.0.1", r));
  const env2 = { DARKNODE_API: "http://127.0.0.1:" + srv2.address().port };
  const inn = await cli(["login", CODE], home, env2), me = await cli(["whoami"], home, env2);
  ok("the code signs in, and the key is never printed", /signed in as Test/.test(inn) && /Test\s+test@darknode\.ai/.test(me) && !(inn + me).includes("dnx_"));
  ok("the key is saved for this user only", JSON.parse(fs.readFileSync(file, "utf8")).key === KEY && (process.platform === "win32" || (fs.statSync(file).mode & 0o777) === 0o600));
  const { resolveAccount } = require("../lib/nexus/darknode-mcp");
  const acct = { readAuth: () => JSON.parse(fs.readFileSync(file, "utf8")), signedOut: () => { gone = "removed"; }, again: () => "sign in again", api: env2.DARKNODE_API, getJson: async (url, headers) => { const r = await fetch(url, { headers }); return { status: r.status, json: await r.json() }; } };
  const plan = await resolveAccount(acct); gone = true; const after = await resolveAccount(acct); srv2.close();
  ok("the plan check sends the key", plan.tier === "pro" && JSON.stringify(hits[1]) === JSON.stringify(["GET", "/api/account/cli-plan", "Bearer " + KEY]));
  ok("a key the server refuses signs this computer out", after.signedIn === false && after.tier === "free" && after.note === "sign in again" && gone === "removed");
  fs.rmSync(home, { recursive: true, force: true });
  console.log("login-code: " + pass + " passed, " + fail + " failed");
  if (fail) process.exit(1);
})();
