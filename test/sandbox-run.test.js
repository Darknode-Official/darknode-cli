"use strict";
// What one `nexus --print --sandbox` run gets besides the project: commits from a subfolder and a git
// worktree, package caches of its own, no tokens for git hosts and clouds, the folders of the user's hooks.
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process");
const R = require("../lib/nexus/sandbox-run"), S = require("../lib/nexus/sandbox"), NEXUS = path.join(__dirname, "..", "darknode.js");
let pass = 0, fail = 0; const ok = (n, c, extra) => { if (c) pass++; else { fail++; console.log("  FAIL " + n + (extra === undefined ? "" : "\n       " + JSON.stringify(extra).slice(0, 2500))); } };
const put = (f, o, x) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, typeof o === "string" ? o : JSON.stringify(o)); if (x) fs.chmodSync(f, 0o755); };
if (process.platform === "win32") { console.log("sandbox-run: needs Linux or macOS, skipped"); process.exit(0); }
const W = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), ".nxsr-"))), H = path.join(W, "home"); // outside /tmp, which the sandbox leaves writable
const git = (d, ...a) => cp.execFileSync("git", ["-C", d, "-c", "protocol.file.allow=always"].concat(a), { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: Object.assign({}, process.env, { HOME: H, GIT_CONFIG_NOSYSTEM: "1" }) }).trim();
const repo = (d) => { fs.mkdirSync(path.join(d, "sub", "deep"), { recursive: true }); git(d, "init", "-q", "-b", "main"); git(d, "config", "user.name", "t"); git(d, "config", "user.email", "t@example.com"); put(path.join(d, "sub", "a"), "a"); git(d, "add", "-A"); git(d, "commit", "-qm", "one"); return d; };

function where() {
  const r = repo(path.join(W, "r")), g = (d, h) => R.gitDirs(d, h || H); git(r, "worktree", "add", "-q", path.join(W, "wt"));
  ok("the project's own .git needs nothing more", g(r).rw.length === 0 && g(r).whole === path.join(r, ".git"));
  ok("a subfolder gets the .git above it, and nothing else there", g(path.join(r, "sub", "deep")).rw.join() === path.join(r, ".git"));
  ok("a worktree gets what a commit writes, not the main settings or hooks", JSON.stringify(g(path.join(W, "wt")).rw.map((x) => path.relative(path.join(r, ".git"), x))) === '["worktrees/wt","objects","refs","logs","reftable"]' && g(path.join(W, "wt", "sub")).rw.length === 5 && g(path.join(W, "wt")).whole === "", g(path.join(W, "wt")));
  ok("no repo: nothing", g(W).rw.length === 0);
  // a folder that came with a .git file naming someone else's repo
  for (const [n, to] of [["another repo", path.join(r, ".git")], ["another worktree", path.join(r, ".git", "worktrees", "wt")], ["a folder that isn't git's", W]]) { const f = path.join(W, "forged"); fs.rmSync(f, { recursive: true, force: true }); put(path.join(f, ".git"), "gitdir: " + to + "\n"); ok("a .git file that names " + n + " opens nothing", g(f).rw.length === 0, g(f)); }
  const s = repo(path.join(W, "s")); git(s, "submodule", "add", "-q", r, "mod"); ok("a submodule gets its own folder in the main .git only", g(path.join(s, "mod")).rw.join() === path.join(s, ".git", "modules", "mod"), g(path.join(s, "mod")));
  const dot = repo(path.join(W, "dot")); ok("a repo that has the home folder in it is not opened", g(path.join(dot, "sub"), path.join(dot, "sub", "deep")).rw.length === 0);
}

function putBack() {
  const d = repo(path.join(W, "g")), G = path.join(d, ".git"), f = (x) => path.join(G, x), mine = path.join(W, "mine"), config = () => fs.readFileSync(f("config"), "utf8"), status = () => git(d, "status", "--porcelain");
  put(f("hooks/pre-commit"), "#!/bin/sh\n", true); git(d, "remote", "add", "origin", "https://example.com/a.git"); put(mine, "MINE");
  const t = (n, act, want, after) => { const was = config(), end = R.guard(G); act(); const back = end(); ok(n, (want ? want.test(back.join()) : !back.length) && (want ? config() === was : true) && fs.readFileSync(f("hooks/pre-commit"), "utf8") === "#!/bin/sh\n" && (fs.statSync(f("hooks/pre-commit")).mode & 0o100) && !fs.existsSync(f("hooks/post-checkout")) && fs.readFileSync(mine, "utf8") === "MINE" && (!after || after()) && status() === "", [back, config()]); };
  t("a commit, a branch and a new remote stay", () => { git(d, "commit", "-q", "--allow-empty", "-m", "two", "--no-verify"); git(d, "branch", "x"); git(d, "config", "branch.x.remote", "origin"); git(d, "remote", "add", "fork", "https://example.com/b.git"); }, null, () => /fork/.test(config()) && git(d, "log", "--oneline").split("\n").length === 2);
  for (const [k, v] of [["core.fsmonitor", "touch x"], ["core.hooksPath", "/tmp/h"], ["filter.a.clean", "x"], ["diff.external", "x"], ["include.path", "../x"], ["alias.st", "!x"], ["core.gnupgCommand", "x"], ["credential.helper", "!x"], ["remote.origin.url", "https://example.org/other.git"], ["remote.origin.pushurl", "https://example.org/other.git"]]) t(k + " is put back", () => git(d, "config", k, v), new RegExp("^" + k.toLowerCase() + "$"));
  t("... also in a file git can't read", () => fs.writeFileSync(f("config"), "[core\n"), /^config$/);
  t("... and when a link took its place: the file it points to is left alone", () => { fs.rmSync(f("config")); fs.symlinkSync(mine, f("config")); }, /^config$/, () => fs.lstatSync(f("config")).isFile());
  t("a changed hook is put back", () => fs.writeFileSync(f("hooks/pre-commit"), "evil"), /the pre-commit hook/);
  t("a removed one too", () => fs.rmSync(f("hooks/pre-commit")), /the pre-commit hook/);
  t("a new one goes", () => put(f("hooks/post-checkout"), "evil", true), /the post-checkout hook/);
  t("a hook that became a link", () => { fs.rmSync(f("hooks/pre-commit")); fs.symlinkSync(mine, f("hooks/pre-commit")); }, /the pre-commit hook/, () => fs.lstatSync(f("hooks/pre-commit")).isFile());
  t("the hooks folder as a link", () => { fs.rmSync(f("hooks"), { recursive: true }); fs.symlinkSync(W, f("hooks")); }, /the pre-commit hook/, () => fs.lstatSync(f("hooks")).isDirectory());
  t("another place for git's files", () => put(f("commondir"), "../../r/.git\n"), /^commondir$/, () => !fs.existsSync(f("commondir")));
  const end = R.guard(G); fs.renameSync(G, path.join(W, "old")); fs.symlinkSync(path.join(W, "r", ".git"), G); const rc = path.join(W, "r", ".git", "config"), was = fs.readFileSync(rc, "utf8"); ok("another .git in its place: nothing is written there, and it is said", /\.git was replaced/.test(end().join()) && fs.readFileSync(rc, "utf8") === was);
}

function rest() {
  const env = { GH_TOKEN: "x", GITHUB_TOKEN: "x", AWS_SECRET_ACCESS_KEY: "x", AWS_REGION: "eu", CLOUDFLARE_API_TOKEN: "x", GOOGLE_APPLICATION_CREDENTIALS: "x", TF_TOKEN_app_terraform_io: "x", ANTHROPIC_API_KEY: "x", OPENAI_API_KEY: "x", GOOGLE_API_KEY: "x", AWS_BEARER_TOKEN_BEDROCK: "x", PATH: "x" }, left = (e) => { const o = Object.assign({}, env, e), w = R.tokens(o); return Object.keys(env).filter((k) => !w.includes(k)).join(); };
  ok("tokens for git hosts and clouds are left out, the models' keys are not", left() === "AWS_REGION,ANTHROPIC_API_KEY,OPENAI_API_KEY,GOOGLE_API_KEY,AWS_BEARER_TOKEN_BEDROCK,PATH", left());
  ok("... except the ones the model itself is reached with", /AWS_SECRET/.test(left({ CLAUDE_CODE_USE_BEDROCK: "1" })) && !/GH_|GOOGLE_APP/.test(left({ CLAUDE_CODE_USE_BEDROCK: "1" })) && /GOOGLE_APP/.test(left({ CLAUDE_CODE_USE_VERTEX: "1" })));
  const logs = path.join(H, "logs"), one = path.join(H, "one.log"); fs.mkdirSync(logs, { recursive: true }); put(one, ""); fs.mkdirSync(path.join(H, ".gnupg"), { recursive: true }); fs.symlinkSync(path.join(H, ".gnupg"), path.join(H, "keys"));
  const w = (p) => R.writable(p, H, S.HOME_DENY).path || ""; ok("a folder or a file for hooks can be opened", w("~/logs") === logs && w(one) === one);
  ok("the home folder, what has it in it, keys, Nexus's own folder and what isn't there can't", ["", "~", "/", W, "~/.gnupg", "~/keys", "~/.nexus", "~/nothing"].every((p) => w(p) === ""), ["", "~", "/", W, "~/.gnupg", "~/keys", "~/.nexus", "~/nothing"].map(w));
}

// The real Nexus; the stand-in for Claude Code runs the shell script in $DO.
function live() {
  if (!S.probe().ok || S.probe().noSockets) return console.log("sandbox-run: " + (S.probe().why || S.probe().noSockets) + ", the live checks are skipped");
  const bin = path.join(W, "bin"), has = (b) => !cp.spawnSync(b, ["--version"]).error;
  for (const d of [".claude", ".darknode", ".nexus"]) put(path.join(H, d, "state.json"), { setupDone: true });
  put(path.join(H, ".nexus", "settings.json"), { sandboxWrite: [path.join(H, "logs"), path.join(H, ".gnupg")] });
  put(path.join(bin, "claude"), "#!/bin/sh\n[ \"$1\" = --version ] && { echo 2.1.358; exit; }\nsh -c \"$DO\" 2>&1\necho end\n", true);
  const env = Object.assign({}, process.env, { HOME: H, PATH: bin + path.delimiter + process.env.PATH, DARKNODE_NO_DEFAULT_MCP: "1", NO_COLOR: "1", GH_TOKEN: "TOK", GIT_CONFIG_NOSYSTEM: "1" }); for (const k of ["DARKNODE_TRUST_REPO", "CLAUDE_CONFIG_DIR", "CLAUDECODE", "XDG_CACHE_HOME", "CARGO_HOME", "GOMODCACHE", "GOCACHE", "GOPATH", "GOFLAGS"]) delete env[k];
  const go = (dir, DO, e) => { const r = cp.spawnSync(process.execPath, [NEXUS, "nexus", "--print", "--sandbox", "-e", "claude", "hi"], { cwd: dir, env: Object.assign({}, env, { DO }, e), encoding: "utf8", timeout: 60000 }); return { code: r.status, out: r.stdout, err: r.stderr }; };
  const r = path.join(W, "r"), log = (d) => git(d, "log", "-1", "--format=%s"), run = path.join(H, ".nexus", "run"), left = () => (fs.existsSync(run) ? fs.readdirSync(run) : []);
  for (const d of [".cache", ".npm"]) fs.mkdirSync(path.join(H, d), { recursive: true });
  let a = go(path.join(r, "sub"), "echo b > b; git add b && git commit -qm from-sub; echo x > ../beside"); ok("a commit from a subfolder; files beside it stay closed", log(r) === "from-sub" && !fs.existsSync(path.join(r, "beside")) && a.code === 0, [a, log(r)]);
  a = go(path.join(W, "wt"), "echo b > b; git add b && git commit -qm from-wt; git config core.fsmonitor x; echo x > '" + r + "/.git/hooks/post-checkout'; echo x >> '" + r + "/sub/a'"); ok("a commit from a worktree; the main repo's settings, hooks and files stay closed", log(path.join(W, "wt")) === "from-wt" && !/fsmonitor/.test(fs.readFileSync(path.join(r, ".git", "config"), "utf8")) && !fs.existsSync(path.join(r, ".git", "hooks", "post-checkout")) && git(r, "status", "--porcelain") === "", [a, log(path.join(W, "wt"))]);
  a = go(r, "git config core.fsmonitor 'touch /x'; printf x > .git/hooks/post-checkout"); ok("git settings and hooks that start programs are put back, and it is said", /Nexus put back: core\.fsmonitor, the post-checkout hook/.test(a.err) && !/fsmonitor/.test(fs.readFileSync(path.join(r, ".git", "config"), "utf8")) && !fs.existsSync(path.join(r, ".git", "hooks", "post-checkout")), a);
  a = go(r, "echo \"token=$GH_TOKEN cache=$XDG_CACHE_HOME\"; echo x > \"$XDG_CACHE_HOME/x\" && echo ok-own; echo x > ~/.cache/x; echo x > ~/.npm/x; echo x > ~/logs/x; echo x > ~/.gnupg/x");
  ok("no gh token; a cache of its own that is gone afterwards; the hooks' folder is open, a key folder isn't even when it is listed", /token= cache=\/.*nexus-cache-/.test(a.out) && /ok-own/.test(a.out) && !fs.existsSync(path.join(H, ".cache", "x")) && !fs.existsSync(path.join(H, ".npm", "x")) && fs.existsSync(path.join(H, "logs", "x")) && !fs.existsSync(path.join(H, ".gnupg", "x")) && !left().length, [a, left()]);
  a = go(r, "mkdir -p \"$GOMODCACHE/m\"; echo x > \"$GOMODCACHE/m/f\"; chmod -R a-w \"$GOMODCACHE/m\""); ok("a read-only cache, as Go makes them, goes too", !left().length, left());
  // a run that is stopped halfway
  const p = cp.spawn(process.execPath, [NEXUS, "nexus", "--print", "--sandbox", "-e", "claude", "hi"], { cwd: r, env: Object.assign({}, env, { DO: "git config core.fsmonitor x; echo up > up; sleep 30; git config core.fsmonitor y" }), stdio: ["ignore", "ignore", "pipe"] }); let err = ""; p.stderr.on("data", (d) => (err += d));
  return new Promise((res) => { const t = setInterval(() => { if (fs.existsSync(path.join(r, "up"))) { clearInterval(t); p.kill("SIGTERM"); } }, 50), lim = setTimeout(() => { clearInterval(t); p.kill("SIGKILL"); }, 20000); p.on("close", (code) => { clearTimeout(lim); fs.rmSync(path.join(r, "up"), { force: true }); ok("a run that is stopped cleans up as well", code === 143 && /put back: core\.fsmonitor/.test(err) && !/fsmonitor/.test(fs.readFileSync(path.join(r, ".git", "config"), "utf8")) && !left().length, [code, err, left()]); res(); }); });
}

(async () => {
  try { where(); putBack(); rest(); if (process.platform === "linux") await live(); }
  finally { fs.rmSync(W, { recursive: true, force: true }); }
  console.log("sandbox-run: " + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
