"use strict";
// ============================================================================
// sandbox-run: what one `nexus --print --sandbox` run gets besides the project.
//
//   git      commits from a subfolder and from a git worktree
//   caches   package caches of its own, gone afterwards. A shared one would carry
//            code into other projects: what is unpacked or built there is used
//            again without looking at it
//   env      no tokens for git hosts and clouds; their files are closed already
//   hooks    the folders the user opened for their own hooks (/sandbox write)
//
// Not complete yet: a first layer, not a guarantee.
// Where the AI can write a whole .git folder, git's settings and hooks are put back
// after the run when they would make git start a program: the user's next `git status`
// would start it outside the sandbox.
// ============================================================================
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process");
const { privateDir, dropDir } = require("./local-port");

const real = (p) => { try { return fs.realpathSync(p); } catch (_) { return ""; } };
const read = (p) => { try { return fs.readFileSync(p); } catch (_) { return null; } };
const inside = (p, d) => p === d || p.startsWith(d.endsWith(path.sep) ? d : d + path.sep);

// ---- git ----
// -> { rw: folders a commit needs beside the project, whole: a .git folder the AI can write all of }
function gitDirs(cwd, home) {
  const none = { rw: [], whole: "" }, at = real(cwd); home = real(home || os.homedir());
  for (let d = at; d; d = path.dirname(d)) {
    const g = path.join(d, ".git"); let st; try { st = fs.lstatSync(g); } catch (_) { if (d === path.dirname(d)) return none; continue; }
    if (st.isDirectory()) return d === at ? { rw: [], whole: g } : inside(home, d) || st.uid !== process.getuid() ? none : { rw: [g], whole: g };
    // A file that names the real folder. The repo could have brought it, so the folder has to name this place too.
    const m = st.isFile() && /^gitdir: (.+)/.exec(String(read(g) || "")), dir = m && real(path.resolve(d, m[1].trim())); if (!dir || inside(home, dir)) return none;
    const text = (f) => { const b = read(path.join(dir, f)); return b ? String(b).trim() : ""; };
    if (text("commondir")) { // a worktree: of the main .git only what a commit writes, never its settings or hooks
      const main = real(path.resolve(dir, text("commondir"))), back = text("gitdir");
      if (!main || path.dirname(dir) !== path.join(main, "worktrees") || !back || real(path.resolve(dir, back)) !== g) return none;
      return { rw: [dir].concat(["objects", "refs", "logs", "reftable"].map((x) => path.join(main, x))), whole: "" };
    }
    const w = /^\s*worktree\s*=\s*"?([^"\n]+)"?\s*$/m.exec(text("config")); // a submodule
    return w && real(path.resolve(dir, w[1])) === d ? { rw: [dir], whole: dir } : none;
  }
  return none;
}

// Settings that start nothing. Any other one that is new or changed counts as one that does.
const HARMLESS = /^(?:branch\..*\.(?:remote|merge|rebase|description|pushremote)|remote\..*\.(?:url|fetch|tagopt)|user\.(?:name|email)|init\.defaultbranch|pull\.(?:rebase|ff)|push\.(?:default|autosetupremote)|core\.(?:filemode|bare|autocrlf|eol|ignorecase|symlinks|logallrefupdates|repositoryformatversion|precomposeunicode)|submodule\..*\.(?:url|active)|gc\.\w+)$/;
function settings(file) { // -> ["key\nvalue"], or null when git can't read them
  const r = cp.spawnSync("git", ["config", "--file", file, "--no-includes", "--list", "-z"], { cwd: "/", encoding: "utf8", timeout: 10000 });
  return r.status === 0 ? r.stdout.split("\0").filter(Boolean) : null;
}
function risky(before, after) { // -> the names of the settings that matter
  const old = new Set(before || []), had = new Set([...old].map((x) => x.split("\n")[0]));
  return [...new Set((after || []).filter((x) => !old.has(x)).map((x) => x.split("\n")[0]).filter((k) => !HARMLESS.test(k) || (/^remote\..*\.url$/.test(k) && had.has(k))))]; // another address for origin: the next push would go there
}

// guard(.git folder) -> a function for after the run: puts back, and returns what it put back
function guard(dir) {
  const FILES = ["config", "config.worktree", "commondir"], at = (f) => path.join(dir, f), id = (p) => { try { const s = fs.lstatSync(p); return s.isDirectory() ? s.dev + ":" + s.ino : ""; } catch (_) { return ""; } };
  const hooks = () => { const o = {}; let l = []; try { if (id(at("hooks"))) l = fs.readdirSync(at("hooks"), { withFileTypes: true }); } catch (_) {} for (const e of l) if (!/\.sample$/.test(e.name)) { const p = at("hooks/" + e.name); o[e.name] = e.isFile() ? { body: read(p), mode: fs.statSync(p).mode & 0o777 } : { link: e.isSymbolicLink() ? fs.readlinkSync(p) : "" }; } return o; };
  const me = id(dir), was = Object.fromEntries(FILES.map((f) => [f, read(at(f))])), set = settings(at("config")), hk = hooks(), hdir = id(at("hooks"));
  const put = (f, body, mode) => { const t = at("nexus-" + process.pid + ".tmp"); fs.rmSync(t, { force: true, recursive: true }); fs.writeFileSync(t, body, { mode, flag: "wx" }); fs.chmodSync(t, mode); fs.rmSync(at(f), { force: true, recursive: true }); fs.renameSync(t, at(f)); }; // never through a link the AI left there
  return () => {
    const back = []; if (!me || id(dir) !== me) return me ? [".git was replaced"] : [];
    for (const f of FILES) {
      let st = null; try { st = fs.lstatSync(at(f)); } catch (_) {}
      const now = st && st.isFile() ? read(at(f)) : null; if (st ? now && was[f] && now.equals(was[f]) : !was[f]) continue;
      let why = [f]; if (f === "config" && now) { const s = settings(at(f)); if (s && !(why = risky(set, s)).length) continue; }
      if (was[f]) put(f, was[f], 0o644); else fs.rmSync(at(f), { force: true, recursive: true });
      back.push(...why);
    }
    const now = hooks(), same = (a, b) => a && b && a.mode === b.mode && a.link === b.link && (a.body ? !!b.body && a.body.equals(b.body) : !b.body);
    if (hdir && id(at("hooks")) !== hdir) { fs.rmSync(at("hooks"), { force: true, recursive: true }); fs.mkdirSync(at("hooks")); } else if (!hdir) { let l = null; try { l = fs.lstatSync(at("hooks")); } catch (_) {} if (l && !l.isDirectory()) fs.rmSync(at("hooks"), { force: true }); }
    for (const n of new Set(Object.keys(hk).concat(Object.keys(now)))) {
      if (same(hk[n], hooks()[n])) continue;
      if (!hk[n]) fs.rmSync(at("hooks/" + n), { force: true, recursive: true }); else if (hk[n].body) put("hooks/" + n, hk[n].body, hk[n].mode); else if (hk[n].link) { fs.rmSync(at("hooks/" + n), { force: true, recursive: true }); fs.symlinkSync(hk[n].link, at("hooks/" + n)); }
      back.push("the " + n + " hook");
    }
    return back;
  };
}

// ---- caches ----
// Every package manager that can be told where its cache is. cargo and go need theirs to build at all:
// the usual places are read-only inside.
function cacheEnv(dir, home, env) {
  const d = (n) => path.join(dir, n), o = {
    XDG_CACHE_HOME: dir, npm_config_cache: d("npm"), npm_config_store_dir: d("pnpm"), pnpm_config_store_dir: d("pnpm"), YARN_CACHE_FOLDER: d("yarn"), YARN_GLOBAL_FOLDER: d("yarn-global"), BUN_INSTALL_CACHE_DIR: d("bun"),
    PIP_CACHE_DIR: d("pip"), UV_CACHE_DIR: d("uv"), CARGO_HOME: d("cargo"), GOCACHE: d("go-build"), GOPATH: d("go"), GOMODCACHE: d("go-mod"), GRADLE_USER_HOME: d("gradle"), MAVEN_ARGS: ((env.MAVEN_ARGS || "") + " -Dmaven.repo.local=" + d("maven")).trim(), NUGET_PACKAGES: d("nuget"), COMPOSER_CACHE_DIR: d("composer"), DENO_DIR: d("deno"),
    // Installing for the whole account stays refused: in here it would look done and be gone afterwards.
    CARGO_INSTALL_ROOT: env.CARGO_INSTALL_ROOT || env.CARGO_HOME || path.join(home, ".cargo"), GOBIN: env.GOBIN || path.join((env.GOPATH || path.join(home, "go")).split(":")[0], "bin"),
    XDG_RUNTIME_DIR: d("runtime"), COREPACK_HOME: d("corepack"), // pnpm has a lock in the first; the second has the versions of pnpm and yarn in use
  };
  fs.mkdirSync(o.XDG_RUNTIME_DIR, { mode: 0o700 }); const old = env.COREPACK_HOME || path.join(env.XDG_CACHE_HOME || path.join(home, ".cache"), "node", "corepack"); if (fs.existsSync(old)) try { fs.cpSync(old, o.COREPACK_HOME, { recursive: true }); } catch (_) {}
  // Browsers that are installed can be used from where they are; nothing is written there.
  for (const [k, n] of [["PLAYWRIGHT_BROWSERS_PATH", "ms-playwright"], ["PUPPETEER_CACHE_DIR", "puppeteer"], ["CYPRESS_CACHE_FOLDER", "Cypress"]]) { const p = path.join(env.XDG_CACHE_HOME || path.join(home, ".cache"), n); if (!env[k] && fs.existsSync(p)) o[k] = p; }
  fs.mkdirSync(o.CARGO_HOME); const ch = env.CARGO_HOME || path.join(home, ".cargo"); for (const f of ["config.toml", "config"]) if (fs.existsSync(path.join(ch, f))) fs.symlinkSync(path.join(ch, f), path.join(o.CARGO_HOME, f));
  return o;
}

// ---- tokens ----
const TOKENS = /^(?:(?:GH|GITHUB)(?:_ENTERPRISE)?_TOKEN|GITHUB_PAT|(?:GITLAB|GL|GLAB|BITBUCKET|GITEA)_(?:ACCESS_)?TOKEN|CI_JOB_TOKEN|AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN|WEB_IDENTITY_TOKEN_FILE|CONTAINER_\w+)|(?:AZURE|ARM)_\w*(?:SECRET|PASSWORD|TOKEN)\w*|GOOGLE_(?:APPLICATION_)?CREDENTIALS|CLOUDSDK_AUTH_\w+|(?:CLOUDFLARE|CF)_API_(?:TOKEN|KEY)|(?:DIGITALOCEAN_ACCESS|HCLOUD|LINODE|FLY_API|FLY_ACCESS|VERCEL|NETLIFY_AUTH|RAILWAY|FIREBASE|VAULT|PULUMI_ACCESS|NPM|NODE_AUTH)_TOKEN|HEROKU_API_KEY|TF_TOKEN_\w+|KUBECONFIG|DOCKER_(?:AUTH_CONFIG|PASSWORD))$/;
const yes = (v) => /^(?:1|true|yes|on)$/i.test(String(v || ""));
function tokens(env) { // -> the names to leave out. A model reached through AWS or Google needs its own.
  const aws = yes(env.CLAUDE_CODE_USE_BEDROCK), google = yes(env.CLAUDE_CODE_USE_VERTEX) || yes(env.GOOGLE_GENAI_USE_VERTEXAI);
  return Object.keys(env).filter((k) => TOKENS.test(k) && !(aws && /^AWS_/.test(k)) && !(google && /^(?:GOOGLE|CLOUDSDK)_/.test(k)));
}

// ---- folders for the user's hooks ----
// -> { path } or { why }
function writable(p, home, deny) {
  home = real(home || os.homedir()); const full = path.resolve(home, String(p || "").trim().replace(/^~(?=$|\/)/, home)), r = real(full);
  if (!String(p || "").trim()) return { why: "name a folder or a file" };
  if (!r) return { why: full + " doesn't exist. Make it first" };
  if (inside(home, r)) return { why: "your home folder is in it. Name the folder your hooks write to" };
  const bad = [".nexus"].concat(deny || []).map((x) => path.join(home, x)).find((x) => inside(r, x) || inside(r, real(x) || x) || inside(x, r) && fs.existsSync(x)); if (bad) return { why: "it has " + bad.replace(home, "~") + " in it, or is part of it, and that stays closed" };
  return { path: r };
}

// start({ cwd, home, env, write, deny }) -> { extraWrite, env, without, end }
// end() -> what was put back in .git; also removes the caches. Safe to call twice.
function start(o) {
  const home = o.home || os.homedir(), dir = privateDir("nexus-cache", home), git = gitDirs(o.cwd, home), check = git.whole ? guard(git.whole) : () => []; let done = false;
  return {
    env: cacheEnv(dir, home, o.env || process.env), without: tokens(o.env || process.env),
    extraWrite: [dir].concat(git.rw, (o.write || []).map((p) => writable(p, home, o.deny).path).filter(Boolean)),
    end() { if (done) return []; done = true; let back = []; try { back = check(); } catch (e) { back = [".git could not be checked (" + e.code + ")"]; } dropDir(dir); return back; },
  };
}

module.exports = { start, gitDirs, guard, risky, cacheEnv, tokens, writable };
