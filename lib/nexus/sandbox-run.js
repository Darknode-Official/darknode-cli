"use strict";
// ============================================================================
// sandbox-run: what one `nexus --print` run in the sandbox gets besides the project.
//
//   git      commits from a subfolder and from a git worktree
//   caches   package caches of its own, gone afterwards. A shared one would carry
//            code into other projects: what is unpacked or built there is used
//            again without looking at it
//   env      no tokens for git hosts and clouds; their files are closed already
//   hooks    the folders the user opened for their own hooks (/sandbox write)
//
// After the run, whatever it left running is ended, and then git's settings are put back where
// they would start a program or send a push elsewhere (git-guard.js).
// ============================================================================
const fs = require("fs"), os = require("os"), path = require("path");
const { privateDir, dropDir } = require("./local-port"), Guard = require("./git-guard"), Engines = require("./engine-files"), Sandbox = require("./sandbox");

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

// guard(.git folder) -> a function for after the run: puts back, and returns what it put back
function guard(dir) { const g = Guard.take({ roots: [path.basename(dir) === ".git" ? path.dirname(dir) : dir] }); return () => g.check(); }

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
  const set = Engines.settings(home, process.env).find((x) => inside(x, r) || inside(real(x) || x, r)); if (set) return { why: "it has " + set.replace(home, "~") + " in it, with the settings of your AI tools. Name the folder your hooks write to" };
  return { path: r };
}

// start({ cwd, home, env, write, deny }) -> { extraWrite, env, without, state, end }, and why when it must not run
// end() -> what was put back in .git; also ends what is left of the run and removes the caches. Safe to call twice.
function start(o) {
  const home = o.home || os.homedir(), git = gitDirs(o.cwd, home), write = (o.write || []).map((p) => writable(p, home, o.deny).path).filter(Boolean);
  const g = Guard.take({ roots: [o.cwd].concat(git.whole || git.rw[0] || []), data: git.whole ? [] : git.rw.slice(1), others: Sandbox.places(home).concat(write), ...Engines.watched(home, o.env || process.env), home, save: true }), dir = privateDir("nexus-cache", home); let done = false;
  return {
    why: g.why, state: g.dir, env: cacheEnv(dir, home, o.env || process.env), without: tokens(o.env || process.env), extraWrite: [dir].concat(git.rw, write),
    end() {
      if (done) return []; done = true; let back = []; const left = !Guard.settle(g.dir);
      if (!g.why) { try { back = g.check(); } catch (e) { back = [".git could not be checked (" + (e.code || e.message) + ")"]; } if (left) back.push("something the AI started could not be ended"); else g.drop(); }
      dropDir(dir); return back;
    },
  };
}

module.exports = { start, gitDirs, guard, risky: Guard.risky, cacheEnv, tokens, writable };
