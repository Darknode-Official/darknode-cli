"use strict";
// login-code: a one-time code from the Deck becomes a Firebase sign-in on this computer.
const http = require("http"), fs = require("fs"), os = require("os"), path = require("path"), { spawn } = require("child_process");
const { signInWithCode, cleanCode } = require("../lib/nexus/login-code");
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) pass++; else { fail++; console.log("  FAIL " + name); } };
const CODE = "ABCDEFGHJKMN2345";
const API = { status: 200, json: { token: "custom", uid: "u1", email: "test@darknode.ai", name: "Test" } };
const FB = { status: 200, json: { idToken: "id", refreshToken: "re", expiresIn: "3600" } };
const run = async (input, api = API, fb = FB) => {
  const calls = [];
  const post = async (url, body) => { calls.push({ url, body }); const r = url.includes("/cli-login") ? api : fb; if (r instanceof Error) throw r; return r; };
  try { return { user: await signInWithCode(input, { post, apiKey: "k", now: 5 }), calls }; } catch (e) { return { error: e.message, calls }; }
};
const cli = (args, home, env) => new Promise((res) => {
  const p = spawn(process.execPath, [path.join(__dirname, "..", "darknode.js"), ...args], { env: Object.assign({}, process.env, { HOME: home, USERPROFILE: home, NO_COLOR: "1" }, env) });
  let out = ""; p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (out += d)); p.stdin.end(); p.on("close", () => res(out));
});

(async () => {
  for (const v of [CODE, "abcd-efgh-jkmn-2345", " /login ABCD EFGH JKMN 2345 ", "login " + CODE]) ok("accepts " + v, cleanCode(v) === CODE);
  for (const v of ["", null, "google", "ABCD", CODE + "6", "ABCDEFGHJKMN2340", "ABCDEFGHJKMN234/"]) ok("refuses " + v, cleanCode(v) === "");
  { const r = await run("abcd-efgh-jkmn-2345");
    ok("sends the code to Darknode, then the token to Firebase", r.calls.length === 2 && r.calls[0].url.endsWith("/api/account/cli-login") && r.calls[0].body.code === CODE && r.calls[1].url.includes("accounts:signInWithCustomToken") && r.calls[1].body.token === "custom");
    ok("keeps what the plan and usage checks read", JSON.stringify(r.user) === JSON.stringify({ provider: "code", email: "test@darknode.ai", name: "Test", uid: "u1", idToken: "id", refreshToken: "re", ts: 5 })); }
  { const r = await run("some long pasted secret"); ok("anything else is never sent anywhere", r.calls.length === 0 && /Settings, Nexus CLI/.test(r.error)); }
  { const r = await run(CODE, { status: 404, json: { error: "That code is wrong." } }); ok("shows Darknode's reason", r.error === "That code is wrong." && r.calls.length === 1); }
  { const r = await run(CODE, { status: 502, json: null }); ok("a reply without a reason still reads well", /HTTP 502/.test(r.error)); }
  { const r = await run(CODE, new Error("ENOTFOUND")); ok("offline is said plainly", /Could not reach Darknode \(ENOTFOUND\)/.test(r.error)); }
  { const r = await run(CODE, API, { status: 400, json: { error: { message: "INVALID_CUSTOM_TOKEN" } } }); ok("a Firebase refusal says to create a new code", /INVALID_CUSTOM_TOKEN.*new one/.test(r.error)); }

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
  ok("login google without keys points to the code", google.includes("Settings, Nexus CLI") && !google.includes("firebase.json"));
  ok("nothing is saved after a refusal", who.includes("not signed in") && !fs.existsSync(path.join(home, ".darknode", "auth.json")));
  fs.rmSync(home, { recursive: true, force: true });
  console.log("login-code: " + pass + " passed, " + fail + " failed");
  if (fail) process.exit(1);
})();
