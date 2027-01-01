"use strict";
// ============================================================================
// git-guard: what an AI in the sandbox changes in git's own folders, looked at afterwards.
//
// The sandbox can't keep .git/config closed while it opens .git for commits. And what is
// in there starts programs: the user's next `git status` runs core.fsmonitor, outside the
// sandbox. So every git folder the AI can write is remembered before the run, and after it
//   - settings and hooks that are new or different are put back, when they start a program
//     or change where push, pull and fetch go
//   - a .git that became a file, a folder or a link gets back what it was
//   - a repo that is new keeps only settings that start nothing. It keeps its remotes when its
//     folder is new as well: there `git push` went nowhere before
// Git folders are found by what git itself looks for, anywhere in the project: nested repos,
// submodules (.git/modules), worktrees, bare repos, the target of a .git file.
//
// What was there before is kept in ~/.nexus/guard, which the sandbox can't write. When Nexus
// is killed, the sandbox's parent (landlock.py) runs this file to put things back; when that
// didn't happen either, recover() does at Nexus's next start, before any git command.
// Nothing is deleted: what is taken away goes to ~/.nexus/put-back.
// ============================================================================
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process"), crypto = require("crypto");
const { clean } = require("./local-port"), Engines = require("./engine-files");

const STATE = ".nexus/guard", KEPT = ".nexus/put-back"; // under $HOME
const MAX = 8 << 20; // a hook or a program larger than this is not kept
const real = (p) => { try { return fs.realpathSync(p); } catch (_) { return ""; } };
const inside = (p, d) => p === d || p.startsWith(d.endsWith(path.sep) ? d : d + path.sep);
const any = (p, l) => l.some((d) => inside(p, d));
const stat = (p) => { try { return fs.lstatSync(p); } catch (_) { return null; } };
const ident = (s) => s.dev + ":" + s.ino + ":" + Math.round(s.birthtimeMs);

// ---- settings ----
// Settings that start nothing and send nothing anywhere. Any other one counts as one that does.
const HARMLESS = /^(?:branch\..*\.(?:rebase|description)|user\.(?:name|email)|init\.defaultbranch|pull\.(?:rebase|ff)|core\.(?:filemode|bare|autocrlf|eol|ignorecase|symlinks|logallrefupdates|repositoryformatversion|precomposeunicode|sparsecheckout|sparsecheckoutcone)|extensions\.(?:objectformat|refstorage|worktreeconfig|noop)|submodule\..*\.active|gc\.auto|lfs\.(?:repositoryformatversion|fetchinclude|fetchexclude))$/;
const REMOTE = /^(?:remote\..*\.(?:url|fetch|tagopt|push|mirror|prune)|branch\..*\.(?:remote|merge|pushremote)|remote\.pushdefault|push\.(?:default|autosetupremote)|submodule\..*\.url)$/;
const nameOf = (x) => x.split("\n")[0], valueOf = (x) => x.slice(nameOf(x).length + 1);
const memo = new Map();
function settings(body) { // the bytes of a config file -> ["key\nvalue"], or null when git can't read them
  if (!body || !body.length) return [];
  const k = crypto.createHash("sha256").update(body).digest("hex"); if (memo.has(k)) return memo.get(k);
  const r = body.length > 1 << 20 ? {} : cp.spawnSync("git", ["config", "--file", "-", "--no-includes", "--list", "-z"], { cwd: "/", input: body, encoding: "utf8", timeout: 10000, maxBuffer: 64 << 20 });
  const v = r.status === 0 ? r.stdout.split("\0").filter(Boolean) : null;
  if (memo.size > 500) memo.clear(); if (!r.error) memo.set(k, v); return v;
}
// -> the names of the settings that matter and are not as they were: new, changed, gone or in another order
function risky(before, after) {
  const a = (before || []).filter((x) => !HARMLESS.test(nameOf(x))), b = (after || []).filter((x) => !HARMLESS.test(nameOf(x)));
  if (a.join("\0") === b.join("\0")) return [];
  const less = (l, m) => { const rest = m.slice(); return l.filter((x) => { const i = rest.indexOf(x); if (i < 0) return true; rest.splice(i, 1); return false; }); };
  const d = less(b, a).concat(less(a, b)); return [...new Set((d.length ? d : b).map(nameOf))];
}
function text(list) { // settings -> a config file
  return list.map((x) => {
    const n = nameOf(x), i = n.indexOf("."), j = n.lastIndexOf("."), q = (s) => s.replace(/[\\"]/g, "\\$&");
    return "[" + n.slice(0, i) + (j > i ? ' "' + q(n.slice(i + 1, j)) + '"' : "") + "]\n\t" + n.slice(j + 1) + (x.includes("\n") ? ' = "' + q(valueOf(x)).replace(/\n/g, "\\n").replace(/\t/g, "\\t") + '"' : "") + "\n";
  }).join("");
}

// ---- files ----
// look(path) -> null (not there), { body, mode }, { link }, { dir } or { odd } (a pipe, too large, unreadable)
function look(p) {
  const s = stat(p); if (!s) return null;
  if (s.isSymbolicLink()) return { link: fs.readlinkSync(p) };
  if (s.isDirectory()) return { dir: true };
  if (!s.isFile() || s.size > MAX) return { odd: s.size + ":" + s.mtimeMs };
  try { return { body: fs.readFileSync(p).toString("base64"), mode: s.mode & 0o777 }; } catch (_) { return { odd: "unreadable" }; }
}
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const bytes = (l) => (l && l.body !== undefined ? Buffer.from(l.body, "base64") : null);
const conf = (l) => (l ? (l.body !== undefined ? settings(bytes(l)) : null) : []);
function tree(dir, max = 1e5) { // a folder and all that is in it -> { "": .., "a": .., "a/b": .. }
  let many = 0; const o = { "": look(dir) }; if (!o[""] || !o[""].dir) return o;
  const go = (rel) => { let l = []; try { l = fs.readdirSync(path.join(dir, rel)).sort(); } catch (_) { o[rel + "/?"] = { odd: "unreadable" }; } for (const n of l) { const r = rel ? rel + "/" + n : n; if (/\.sample$/.test(n)) continue; if (++many > max) return; o[r] = look(path.join(dir, r)); if (o[r] && o[r].dir) go(r); } };
  go(""); return many > max ? { "": { odd: "too many files" } } : o;
}
// Runs f on a folder that is really the one at that path: a link the AI left on the way would lead elsewhere.
function at(dir, f) {
  if (process.platform !== "linux") { if (real(dir) !== dir) throw new Error("not where it was"); return f(dir); }
  const fd = fs.openSync(dir, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW), p = "/proc/self/fd/" + fd;
  try { if (fs.readlinkSync(p) !== dir) throw new Error("not where it was"); const m = fs.fstatSync(fd).mode & 0o7777; if ((m & 0o300) !== 0o300) fs.fchmodSync(fd, m | 0o300); return f(p); } finally { fs.closeSync(fd); }
}

// ---- finding ----
const SKIP = new Set(["objects", "refs", "logs", "lfs", "hooks", "info", "reftable"]);
const OWNED = new Set(["config", "config.worktree", "commondir", "hooks", "remotes", "branches"]); // looked at below
// walk(roots, others) -> what there is. others: writable places that are not the project
//   gits  { folder: id }     slots { path of a .git: what it is }     links { path: folder in others }
//   dirs  folders with something in them     blind  folders that can't be read     modes  how they were
//   inner { link in a git folder: where to }  deep  paths too long to look at      names  { folder whose name isn't text: its git }
function walk(roots, others) {
  const o = { gits: {}, slots: {}, links: {}, dirs: new Set(), blind: [], modes: [], inner: {}, deep: [], names: {} }, todo = roots.map((d) => [d, false]), seen = new Set();
  while (todo.length) {
    const [d, git] = todo.pop(); if (seen.has(d)) continue; seen.add(d); let l; if (Buffer.byteLength(d) > 3500) { o.deep.push(d); continue; } // a file in it may be past what can be named, and git gets there step by step
    try { l = fs.readdirSync(d, { withFileTypes: true }); } catch (e) {
      if (e.code === "ENOENT" || e.code === "ENOTDIR") continue;
      const s = stat(d); try { if (!s.isDirectory()) continue; fs.chmodSync(d, 0o700); o.modes.push([d, s.mode & 0o7777]); l = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { o.blind.push(d); continue; }
    }
    if (l.length) o.dirs.add(d); let odd = false;
    const has = new Set(l.map((e) => e.name)), is = path.basename(d) === ".git" || (has.has("HEAD") && ((has.has("objects") && has.has("refs")) || has.has("commondir")));
    if (is) o.gits[d] = ident(stat(d));
    for (const e of l) {
      const p = path.join(d, e.name);
      if (e.name === ".git") { const s = o.slots[p] = look(p), t = target(p, s); if (t && any(t, others.concat(roots)) && !seen.has(t)) todo.push([t, true]); }
      if (e.isDirectory()) { if (e.name.includes("\ufffd")) odd = true; else if (!((git || is) && SKIP.has(e.name) && (is || has.has("HEAD")))) todo.push([p, git || is]); else if (e.name !== "hooks") inner(p, o.inner, e.name === "objects"); }
      else if (e.isSymbolicLink() && (git || is)) { if (!OWNED.has(e.name)) o.inner[p] = fs.readlinkSync(p); }
      else if (e.isSymbolicLink()) { let s = null; try { s = fs.statSync(p); } catch (_) {} if (s && s.isDirectory()) { const r = real(p); if (any(r, others) && !any(r, roots)) o.links[p] = r; } }
    }
    if (odd) for (const b of fs.readdirSync(d, { encoding: "buffer" })) if (b.toString().includes("\ufffd") && !Buffer.from(b.toString()).equals(b)) { const p = Buffer.concat([Buffer.from(d + path.sep), b]), g = gitIn(p); if (g) o.names[p.toString("hex")] = g; }
    if (is && has.has("commondir")) { const c = common(d); if (c !== d && any(c, others.concat(roots))) todo.push([c, true]); }
  }
  return o;
}
// Links in a folder of git's own. What git writes there goes to where the link leads: a commit adds to logs/HEAD
// the name of the user, which the AI can set, and that in ~/.bashrc is a command.
function inner(d, out, flat) { let l = []; try { l = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; } for (const e of l) { const p = path.join(d, e.name); if (e.isSymbolicLink()) out[p] = fs.readlinkSync(p); else if (e.isDirectory() && (!flat || e.name === "info" || e.name === "pack")) inner(p, out, flat); } }
function gitIn(b) { // what there is of git in a folder whose name isn't text -> "" or a mark that changes with it
  const todo = [b], h = crypto.createHash("sha256"), sub = (d, n) => Buffer.concat([d, Buffer.from(path.sep), n]); let any = false;
  while (todo.length) { const d = todo.pop(); let l; try { const s = fs.lstatSync(d); if (!s.isDirectory()) { if (s.size < MAX && s.isFile()) h.update(fs.readFileSync(d)); continue; } l = fs.readdirSync(d, { encoding: "buffer" }); } catch (e) { any = true; h.update(String(e.code)); continue; }
    const n = l.map(String), git = n.includes("HEAD") && (n.includes("objects") || n.includes("commondir")); if (git || n.includes(".git")) any = true;
    l.forEach((x, i) => { const p = sub(d, x); if (git ? /^(?:config|config\.worktree|hooks|modules|worktrees|commondir)$/.test(n[i]) : n[i] === ".git" || path.basename(String(d)) === "hooks") { h.update(x); todo.push(p); } else if (!git) try { if (fs.lstatSync(p).isDirectory()) todo.push(p); } catch (_) {} }); }
  return any ? h.digest("hex") : "";
}
// A repo on this computer that a remote names -> its folder, or "". A push runs the hooks there
function onDisk(url, from) { const m = /^file:\/\/[^/]*(\/.*)$/i.exec(url); if (!m && (/^[a-z][a-z0-9+.-]*:\/\//i.test(url) || /^[^/]*:/.test(url))) return ""; let p = m ? m[1] : url; if (m) try { p = decodeURIComponent(p); } catch (_) {} p = path.resolve(from, p); return real(p) || real(p + ".git") || p; }
function target(p, s) { const m = s && s.body !== undefined && /^gitdir: (.+?)[\r\n]*$/.exec(bytes(s).toString()); return m ? real(path.resolve(path.dirname(p), m[1])) : ""; } // the folder a .git file names
function common(d) { const c = look(path.join(d, "commondir")); return (c && c.body !== undefined && real(path.resolve(d, bytes(c).toString().trim()))) || d; }
function anyGit(dir) { for (let d = dir; ; d = path.dirname(d)) { if (stat(path.join(d, ".git")) || (stat(path.join(d, "HEAD")) && stat(path.join(d, "refs")))) return true; if (d === path.dirname(d)) break; } const w = walk([dir], []); shut(w); return !!(Object.keys(w.gits).length || Object.keys(w.slots).length || w.blind.length); }
const shut = (w) => { for (const [d, m] of w.modes.reverse()) try { fs.chmodSync(d, m); } catch (_) {} w.modes = []; };

// ---- what git is told to run from the project itself ----
const HOOKS = "applypatch-msg pre-applypatch post-applypatch pre-commit pre-merge-commit prepare-commit-msg commit-msg post-commit pre-rebase post-checkout post-merge pre-push pre-receive update proc-receive post-receive post-update reference-transaction push-to-checkout pre-auto-gc post-rewrite sendemail-validate fsmonitor-watchman post-index-change".split(" ");
function hooksIn(h, out) { for (const n of HOOKS) out.exact.add(path.join(h, n)); try { for (const e of fs.readdirSync(h, { withFileTypes: true }).slice(0, 500)) if (!e.isDirectory()) out.exact.add(path.join(h, e.name)); } catch (_) {} } // what is there as well: a hook can read another file
// A path can go over links, of which each can be made to lead elsewhere -> { links, end: where it ends }
function follow(p) { const links = []; for (let i = 0; i < 20; i++) { let c = "/", hit = ""; const l = p.split("/").filter(Boolean); for (let j = 0; j < l.length && !hit; j++) { const n = path.join(c, l[j]), s = stat(n); if (s && s.isSymbolicLink()) { links.push(n); hit = path.join(path.resolve(c, fs.readlinkSync(n)), ...l.slice(j + 1)); } c = n; } if (!hit) break; p = hit; } return { links, end: p }; }
function named(config, from, tops, home, out, depth) { // config: [settings]; from: the file they are in
  const abs = (v, d) => path.resolve(d, v.replace(/^~(?=\/|$)/, home));
  for (const x of config || []) {
    const k = nameOf(x), v = valueOf(x); if (!v || HARMLESS.test(k) || REMOTE.test(k) || /^alias\./.test(k)) continue;
    if (/^include(?:if\..*)?\.path$/.test(k)) { const f = abs(v, path.dirname(from)); if (!out.conf.has(f) && depth < 10) { out.conf.add(f); named(conf(look(real(f) || f)), f, tops, home, out, depth + 1); } continue; }
    for (const t of tops) {
      if (k === "core.hookspath") { const d = abs(v, t); for (const h of path.basename(d) === "_" ? [d, path.dirname(d)] : [d]) hooksIn(h, out); if (path.basename(d) === "_") for (const n of ["h", "husky.sh"]) out.exact.add(path.join(d, n)); continue; }
      for (const w of v.split(/[\s"'`;&|()<>=!]+/)) if (w && !/^[-%$]/.test(w)) { const f = abs(w, t), s = stat(f); if (s && !s.isDirectory()) out.exact.add(f); }
    }
  }
}
function globals(cwd) { const r = cp.spawnSync("git", ["config", "--global", "--includes", "--show-origin", "--list", "-z"], { cwd, encoding: "utf8", timeout: 10000 }), l = r.status === 0 ? r.stdout.split("\0") : [], o = { list: [], files: new Set() }; for (let i = 0; i + 1 < l.length; i += 2) { o.list.push(l[i + 1]); if (/^file:/.test(l[i])) o.files.add(l[i].slice(5)); } return o; }

// ---- a git folder ----
const CONF = ["config", "config.worktree"], LISTS = ["hooks", "remotes", "branches"], TODO = ["rebase-merge/git-rebase-todo", "rebase-merge/git-rebase-todo.backup", "rebase-merge/strategy", "rebase-apply/strategy", "sequencer/opts"];
const KNOWN = /^(?:ort|recursive|resolve|octopus|ours|subtree)?$/;
function record(d, id, was) { const o = { id, files: {}, lists: {} }; for (const f of CONF.concat("commondir", TODO)) o.files[f] = look(path.join(d, f)); o.head = look(path.join(d, "HEAD")); for (const f of LISTS) o.lists[f] = tree(path.join(d, f), was ? Object.keys(was.lists[f]).length + 1000 : undefined); return o; }

// ============================================================================
// take({ roots, others, home, save }) -> { check, drop, dir }, or { why } when it can't be done
//   roots   the project, and git folders outside it that are open to the AI
//   data    folders of git's data outside it: a commit from a worktree writes them
//   others  the other places it can write: the temp folder, the engines' own folders
//   check() puts back and returns what, as text for the user; .kept: where the rest is
// ============================================================================
function take(o) {
  const home = real(o.home || os.homedir()), roots = [...new Set((o.roots || []).map(real).filter(Boolean))], others = [...new Set((o.others || []).map(real).filter(Boolean))].filter((d) => !any(d, roots));
  const base = path.join(home, STATE);
  if (roots.concat(others).some((d) => inside(base, d))) return { why: "the folder that is open to the AI has Nexus's own folder in it" };
  const pre = (o.gits || []).map(real).filter((p) => p && !any(p, roots)); let w = walk(roots.concat(pre), others); const own0 = topsOf(w), near = new Set();
  for (const d in w.gits) for (const x of conf(look(path.join(d, "config"))) || []) if (/^remote\..*\.(?:push)?url$/.test(nameOf(x))) for (const t of own0[d] || [d]) { const p = onDisk(valueOf(x), t); if (any(p, others) && !any(p, roots)) near.add(p); }
  if (near.size) { shut(w); w = walk(roots.concat(pre, [...near]), others); }
  const data = (o.data || []).map(real).filter(Boolean); for (const d of data) inner(d, w.inner, path.basename(d) === "objects");
  const s = { v: 1, roots, others, home, cwd: roots[0] || "", gits: {}, slots: w.slots, links: w.links, blind: w.blind, deep: w.deep, names: w.names, inner: w.inner, near: pre.concat([...near]), data, mine: ours(roots), conf: {}, exact: {}, tops: {}, dirs: [...w.dirs], logins: {}, modes: o.modes || {} }, out = { conf: new Set(), exact: new Set() }, g = roots.length ? globals(roots[0]) : { list: [], files: new Set() };
  for (const d in w.gits) s.gits[d] = record(d, w.gits[d]);
  for (const f of g.files) out.conf.add(f); for (const d in w.slots) out.conf.add(path.join(path.dirname(d), ".lfsconfig")); // where git-lfs sends files
  const own = topsOf(w); named(g.list, path.join(home, ".gitconfig"), [].concat(...Object.values(own)), home, out, 0);
  for (const d in s.gits) {
    for (const f of CONF) { const p = path.join(d, f), l = s.gits[d].files[f]; if (l && l.link !== undefined) out.conf.add(p); named(conf(look(real(p) || p)), p, own[d] || [d], home, out, 0); }
    const h = s.gits[d].lists.hooks; if (h[""] && h[""].link !== undefined) hooksIn(path.join(d, "hooks"), out); else for (const n in h) if (h[n] && h[n].link !== undefined) out.exact.add(path.join(d, "hooks", n));
  }
  const open = (p) => any(path.join(real(path.dirname(p)) || path.dirname(p), path.basename(p)), roots.concat(others));
  const git = (p) => p.split("/").includes(".git") && s.gits[path.dirname(p)]; // looked at with the repo
  for (const k of ["conf", "exact"]) for (const f of out[k]) { const { links, end } = follow(f); for (const l of links) if (open(l) && !git(l) && !any(l, Object.keys(s.gits).map((d) => path.join(d, "hooks")))) s.exact[l] = look(l); if (open(end) && !s.conf[end]) s[k][end] = look(end); }
  for (const t of others) { s.tops[t] = look(path.join(t, ".git")) || (stat(path.join(t, "HEAD")) ? { bare: true } : null); if (s.tops[t] && s.tops[t].dir) s.gits[path.join(t, ".git")] = record(path.join(t, ".git"), ident(stat(path.join(t, ".git")))); }
  s.template = (() => { const t = g.list.filter((x) => nameOf(x) === "init.templatedir").pop(); return t ? path.resolve(home, valueOf(t).replace(/^~(?=\/|$)/, home)) : ""; })();
  for (const p of o.logins || []) { const l = look(p); if (l && l.body !== undefined) s.logins[p] = l; }
  shut(w);
  if (o.save) {
    // Another Nexus may be at work in the same folder: what its AI has changed by now is not how it was.
    for (const t of states(home)) if (alive(t.owner)) adopt(s, t.state);
    const tmp = path.join(base, "new-" + process.pid + "-" + crypto.randomBytes(4).toString("hex")), dir = tmp.replace("new-", "");
    try {
      fs.mkdirSync(tmp, { recursive: true, mode: 0o700 });
      const fd = fs.openSync(path.join(tmp, "state.json"), "wx", 0o600); fs.writeSync(fd, JSON.stringify(Object.assign({ owner: me() }, s))); fs.fsyncSync(fd); fs.closeSync(fd); fs.renameSync(tmp, dir);
    } catch (e) { fs.rmSync(tmp, { recursive: true, force: true }); return { why: "what there was can't be saved in ~/" + STATE + " (" + e.code + ")" }; }
    let failed = false; return { dir, check: () => { failed = true; const b = check(s); failed = !!b.failed; return b; }, drop() { if (!failed) fs.rmSync(dir, { recursive: true, force: true }); } }; // what could not be put back is tried again at the next start
  }
  return { dir: "", check: () => check(s), drop() {} };
}
// Links in the project's .nexus: Nexus writes the conversation there
const ours = (roots) => { const o = {}; for (const d of roots) { const p = path.join(d, ".nexus"), s = stat(p); if (s && s.isSymbolicLink()) o[p] = fs.readlinkSync(p); else if (s) inner(p, o); } return o; };
function topsOf(w) { const o = {}; for (const p in w.slots) { const g = w.slots[p] && w.slots[p].dir ? p : target(p, w.slots[p]); if (g) for (const d of new Set([g, common(g)])) (o[d] = o[d] || []).push(path.dirname(p)); } return o; }
function adopt(s, t) { // inside t's folders, t knows how it was
  const theirs = (p) => any(p, t.roots);
  for (const k of ["gits", "slots", "links", "conf", "exact", "inner", "mine"]) { for (const p in s[k]) if (theirs(p)) { if (t[k][p] !== undefined) s[k][p] = t[k][p]; else if (k === "conf" || k === "exact") s[k][p] = null; else delete s[k][p]; } for (const p in t[k]) if (any(p, s.roots)) s[k][p] = t[k][p]; }
  const had = new Set(t.dirs); s.dirs = s.dirs.filter((d) => !theirs(d) || had.has(d));
  for (const p in t.tops) if (p in s.tops) s.tops[p] = t.tops[p];
  for (const p in t.logins) if (s.logins[p]) s.logins[p] = t.logins[p];
  for (const p in t.modes) if (s.modes[p] && s.modes[p][0] === t.modes[p][0]) s.modes[p] = t.modes[p];
}

function check(s) {
  const back = [], keep = { dir: "", n: 0 }; let w;
  const add = (x) => { x = clean(String(x), 200); if (!back.includes(x)) back.push(x); };
  const roots = s.roots.concat(s.near, Object.keys(s.slots).map((p) => target(p, s.slots[p])).filter((t) => t && any(t, s.others))); let bad = [], did = true;
  for (let i = 0; did && i < 100; i++) { bad = []; const n = back.length; w = walk(roots, s.others); for (const d of s.data) inner(d, w.inner, path.basename(d) === "objects"); try { did = pass(s, w, add, keep, (x) => bad.push(x)) || back.length !== n; } finally { shut(w); } if (bad.length && i > 9) break; }
  if (did && !bad.length) bad.push(".git keeps changing"); if (bad.length) back.failed = true; for (const x of bad) add(x);
  for (const d of w.blind) if (!s.blind.includes(d)) add(where(s, d) + " could not be looked at");
  if (keep.dir) back.kept = keep.dir; return back;
}
const where = (s, p) => { const r = s.cwd && inside(p, s.cwd) ? path.relative(s.cwd, p) || "." : p.replace(s.home, "~"); return r; };

// One look at everything. -> true when something was changed, and it has to be looked at again
function pass(s, w, add, keep, failed) {
  let did = false; const had = new Set(s.dirs), gone = (e) => add(e);
  const holder = (d) => (path.basename(d) === ".git" ? path.dirname(d) : d), of = (d) => { const h = holder(d); return h === s.cwd || d === s.roots[0] ? "" : " in " + where(s, h); };
  const away = (p) => { // to the folder for what was put back. Never follows a link
    const was = stat(p); if (!was) return; did = true;
    if (!keep.dir) try { const k = path.join(s.home, KEPT); fs.mkdirSync(k, { recursive: true, mode: 0o700 }); old(k); keep.dir = fs.mkdtempSync(path.join(k, new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-") + "-")); } catch (_) {}
    if (!keep.dir) return at(path.dirname(p), (d) => fs.rmSync(path.join(d, path.basename(p)), { recursive: true, force: true })); // no room to keep it (a full disk): better gone than left
    const to = path.join(keep.dir, ++keep.n + "-" + path.basename(p)); try { fs.appendFileSync(path.join(keep.dir, "list.txt"), path.basename(to) + "  was  " + JSON.stringify(p) + "\n"); } catch (_) {}
    if (was.isDirectory()) try { fs.chmodSync(p, 0o700); } catch (_) {} // a folder that is read-only can't be moved
    at(path.dirname(p), (d) => { const f = path.join(d, path.basename(p)); try { fs.renameSync(f, to); } catch (e) { if (e.code !== "EXDEV" && e.code !== "EACCES" && e.code !== "EPERM") throw e; try { fs.cpSync(f, to, { recursive: true, verbatimSymlinks: true, errorOnExist: false }); } catch (_) {} fs.rmSync(f, { recursive: true, force: true }); } });
    if (!was.isDirectory() && !was.isSymbolicLink()) try { fs.chmodSync(to, 0o600); } catch (_) {} // a hook that is kept can't be run by accident
  };
  const put = (p, l) => { // a folder on the way that is a link now goes first
    if (l && !(s.gits[path.dirname(p)] || s.slots[p])) { const top = s.roots.concat(s.others).filter((d) => inside(p, d)).sort((a, b) => b.length - a.length)[0]; if (top) { let c = top; for (const n of path.relative(top, path.dirname(p)).split(path.sep)) { c = path.join(c, n); const x = stat(c); if (x && !x.isDirectory() && !s.exact[c]) away(c); if (!stat(c)) fs.mkdirSync(c); } } }
    away(p); did = true; if (!l) return; if (l.odd !== undefined) return gone(where(s, p) + " could not be put back");
    at(path.dirname(p), (d) => { const f = path.join(d, path.basename(p)); if (l.dir) fs.mkdirSync(f); else if (l.link !== undefined) fs.symlinkSync(l.link, f); else { fs.writeFileSync(f, bytes(l), { flag: "wx", mode: l.mode }); fs.chmodSync(f, l.mode); } }); };
  const tryit = (p, f) => { try { f(); } catch (e) { failed(where(s, p) + " could not be put back (" + (e.code || e.message) + ")"); } };

  // 0. what can't be looked at, when it wasn't there: all of it goes
  for (const d of w.deep) if (!s.deep.includes(d)) { let t = d; while (!s.roots.includes(path.dirname(t)) && !had.has(path.dirname(t)) && path.dirname(t) !== t) t = path.dirname(t); tryit(t, () => { away(t); add(where(s, t).slice(0, 60) + ", a folder with too long a path"); }); }
  for (const k in w.names) if (s.names[k] !== w.names[k]) { const b = Buffer.from(k, "hex"), p = b.toString(); if (s.names[k]) { add(where(s, p) + ", a repo with an odd name, was changed and could not be looked at"); s.names[k] = w.names[k]; continue; } tryit(p, () => { const x = path.join(path.dirname(p), ".nexus-odd-" + crypto.randomBytes(4).toString("hex")); fs.renameSync(b, x); away(x); add(where(s, p) + ", a repo with an odd name"); }); }
  if (did) return true;
  // 1. what is at .git: a file, a folder or a link
  const byId = {}; for (const d in w.gits) byId[w.gits[d]] = d;
  for (const p of new Set(Object.keys(s.slots).concat(Object.keys(w.slots)))) tryit(p, () => {
    const a = s.slots[p], b = w.slots[p], name = where(s, p) + " was "; if (a && a.dir ? b && b.dir : same(a || null, b || null)) { const o = a && a.dir && s.gits[p], m = o && w.gits[p] !== undefined && ident(stat(p)) !== o.id && byId[o.id]; if (m) { away(p); at(path.dirname(p), () => fs.renameSync(m, p)); } else if (!o || ident(stat(p)) === o.id || o.said) return; o.said = true; return add(name + "replaced"); }
    if (!a) { // new
      if (b.dir) return; const t = target(p, b); if (t && w.gits[t] !== undefined && any(t, s.roots)) return;
      away(p); return add(name + "added and leads out of the project");
    }
    if (a.dir) { const m = s.gits[p] && byId[s.gits[p].id]; if (b) { away(p); if (m) at(path.dirname(p), () => fs.renameSync(m, p)); did = true; add(name + "replaced"); } else if (!m && stat(path.dirname(p))) { if (!s.gits[p] || !s.gits[p].said) { if (s.gits[p]) s.gits[p].said = true; add(name + "removed"); } } return; }
    if (!stat(path.dirname(p))) return; // the whole folder is gone
    put(p, a); add(name + (b ? "replaced" : "removed"));
  });
  // 2. links to a repo in a place outside the project that the AI can write
  for (const p in w.links) if (s.links[p] !== w.links[p]) tryit(p, () => { if (!anyGit(w.links[p])) return; away(p); add("the link " + where(s, p) + " to a repo outside the project"); });
  // ... and links in git's own folders and in .nexus, where git and Nexus would write through them
  const mine = ours(s.roots); for (const [a, b] of [[s.inner, w.inner], [s.mine, mine]]) for (const p in b) if (a[p] !== b[p]) tryit(p, () => {
    const n = path.basename(p); if (n === "HEAD" && /^refs\/[\w./-]+$/.test(b[p]) && !b[p].includes("..") && w.gits[path.dirname(p)] !== undefined) return; // git's own old form
    let was = a[p] !== undefined ? { link: a[p] } : null; const g = s.gits[path.dirname(p)]; if (!was && n === "HEAD" && g) was = g.head; if (!was && n === "index") try { const x = fs.statSync(p).isFile() ? fs.readFileSync(p) : Buffer.alloc(0); // no pipe that waits for ever
      if (x.toString("latin1", 0, 4) === "DIRC") was = { body: x.toString("base64"), mode: 0o644 }; } catch (_) {}
    put(p, was); add("the link " + where(s, p));
  });
  if (did) return true; // the folders are not what they were: look again first

  // 3. the git folders
  const ids = {}; for (const d in s.gits) ids[s.gits[d].id] = s.gits[d]; const tops = topsOf(w);
  for (const d in w.gits) {
    const was = s.gits[d] || ids[w.gits[d]], now = record(d, w.gits[d], was || { lists: { hooks: {}, remotes: {}, branches: {} } }), file = (f) => path.join(d, f);
    if (was) {
      for (const f of CONF) tryit(file(f), () => { if (same(was.files[f], now.files[f])) return; const a = conf(was.files[f]), b = conf(now.files[f]), l = b && a ? risky(a, b) : [f]; if (!l.length) return; put(file(f), was.files[f]); for (const k of l) add(k + of(d)); });
      if (!same(was.files.commondir, now.files.commondir)) tryit(file("commondir"), () => { put(file("commondir"), was.files.commondir); add("commondir" + of(d)); });
      for (const k of LISTS) tryit(file(k), () => {
        const a = was.lists[k], b = now.lists[k]; if (same(a, b)) return;
        if (!same(a[""], b[""])) { if (k !== "hooks" && !a[""] && b[""].dir && Object.keys(b).length === 1) return; if (b[""] && !b[""].dir) { put(file(k), a[""]); add(k + of(d)); } else if (a[""] && !b[""]) { if (Object.keys(a).length === 1) return; put(file(k), a[""]); } for (const n in b) if (b[""] && !b[""].dir) delete b[n]; }
        for (const n of Object.keys(b).sort().reverse()) if (n && !a[n] && stat(path.join(file(k), n))) { put(path.join(file(k), n), null); add(item(k, n) + of(d)); }
        for (const n of Object.keys(a).sort()) if (n && !same(a[n], b[n])) { put(path.join(file(k), n), a[n]); add(item(k, n) + of(d)); }
      });
    } else tryit(d, () => { try { fresh(d, now, tops[d] || [], file); } catch (_) { away(d); add("a repo that could not be looked at" + of(d)); } });
    for (const f of TODO) tryit(file(f), () => { // a rebase that is under way can have commands in it
      const b = now.files[f], a = was && was.files[f]; if (!b || same(a || null, b)) return; const t = b.body !== undefined ? bytes(b).toString() : null, x = /^\s*(?:x|exec)\s/, old = a && a.body !== undefined ? bytes(a).toString().split("\n") : [];
      if (t !== null && (/todo/.test(f) ? t.split("\n").every((l) => !x.test(l) || old.includes(l)) : /opts$/.test(f) ? (settings(bytes(b)) || ["?"]).every((v) => !/strategy$/.test(nameOf(v)) || KNOWN.test(valueOf(v))) && settings(bytes(b)) : KNOWN.test(t.trim()))) return;
      const rest = t !== null && /todo/.test(f) ? { body: Buffer.from(t.split("\n").filter((l) => !x.test(l) || old.includes(l)).join("\n")).toString("base64"), mode: b.mode } : a && a.body !== undefined ? a : null; put(file(f), rest); add((/todo/.test(f) ? "commands in a rebase" : f) + of(d));
    });
  }
  // A repo that wasn't there. Its folder may have been, and then `git push` in it went elsewhere.
  function fresh(d, now, at, file) {
    const wt = path.basename(path.dirname(d)) === "worktrees" && w.gits[path.dirname(path.dirname(d))] !== undefined, cd = now.files.commondir;
    const held = (at.length ? at : [holder(d)]).some((h) => had.has(h)), bare = !at.length && path.basename(d) !== ".git" && !wt;
    if (cd && !(wt && cd.body !== undefined && bytes(cd).toString().trim() === "../..")) { away(file("commondir")); add("commondir" + of(d)); }
    for (const f of CONF) {
      const b = now.files[f]; if (!b) continue; const l = conf(b), ok = (x) => { const k = nameOf(x), v = valueOf(x); if (HARMLESS.test(k)) return true; if (k === "core.worktree") { const t = real(path.resolve(d, v)); return at.includes(t); } return !held && REMOTE.test(k) && !/::|^\s*-/.test(v) && !(/^remote\..*\.url$/.test(k) && (at.length ? at : [d]).some((t) => { const p = onDisk(v, t); return p && any(p, s.others) && !any(p, s.roots); })); };
      if (l && l.every(ok)) continue;
      if (bare && held) { away(file("HEAD")); add("a repo made of files" + of(d)); return; } // its "config" may be a file of the project
      const good = (l || []).filter(ok); put(file(f), l ? { body: Buffer.from(text(good)).toString("base64"), mode: 0o644 } : null); for (const k of l ? new Set(l.filter((x) => !ok(x)).map(nameOf)) : [f]) add(k + of(d));
    }
    const given = s.template ? tree(path.join(s.template, "hooks")) : {};
    for (const k of LISTS) { const b = now.lists[k]; if (b[""] && !b[""].dir) { away(file(k)); add(k + of(d)); continue; } for (const n of Object.keys(b).sort().reverse()) if (n && !(k === "hooks" && given[n] && (b[n].dir || same(Object.assign({}, given[n], { mode: 0 }), Object.assign({}, b[n], { mode: 0 })))) && stat(path.join(file(k), n))) { away(path.join(file(k), n)); add(item(k, n) + of(d)); } }
  }
  // 4. files of the project that git reads settings from, or runs
  for (const p in s.conf) tryit(p, () => { const b = look(p); if (same(s.conf[p], b)) return; const a = conf(s.conf[p]), c = conf(b), l = a && c ? risky(a, c) : [path.basename(p)]; if (!l.length || (!b && !stat(path.dirname(p)))) return; put(p, s.conf[p]); for (const k of l) add(k + " in " + where(s, p)); });
  for (const p in s.exact) tryit(p, () => { const b = look(p); if (same(s.exact[p], b) || !stat(path.dirname(p))) return; put(p, s.exact[p]); add(where(s, p) + ", which git runs"); });
  // 5. a repo in the temp folder itself, or in one of the engines': git in every folder below would use it
  for (const t in s.tops) tryit(t, () => {
    const p = path.join(t, ".git"), a = s.tops[t], b = look(p);
    if (b && !(a && !a.bare && same(a, b))) { if (a && !a.bare) put(p, a.dir ? null : a); else away(p); add(where(s, p)); }
    if (!a && ["HEAD", "objects", "refs"].every((n) => stat(path.join(t, n)))) { away(path.join(t, "HEAD")); add("a repo made of files in " + where(s, t)); }
    else if (a && a.dir && b && b.dir && !w.gits[p]) { const was = s.gits[p], now = record(p, was.id, was); for (const f of CONF) { const l = risky(conf(was.files[f]), conf(now.files[f]) || ["?\n"]); if (l.length) { put(path.join(p, f), was.files[f]); for (const k of l) add(k + " in " + where(s, t)); } } for (const k of LISTS) for (const n in now.lists[k]) if (n && !same(was.lists[k][n], now.lists[k][n])) { put(path.join(p, k, n), was.lists[k][n]); add(item(k, n) + " in " + where(s, t)); } }
  });
  // 6. the engines' settings, which can't be written but chmod can still make unreadable, and opencode's login file (engine-files.js)
  const m = []; for (const p in s.modes || {}) { const a = s.modes[p], b = stat(p); if (b && b.ino === a[0] && (a[1] & 0o700 & ~b.mode || b.mode & 0o077 & ~a[1])) tryit(p, () => { fs.chmodSync(p, a[1]); m.push(where(s, p)); }); } if (m.length) add("the permissions of " + m[0] + (m.length > 1 ? " and " + (m.length - 1) + " more" : ""));
  for (const p in s.logins || {}) tryit(p, () => { const b = look(p); if (!b || same(s.logins[p], b)) return; const to = Engines.wrongLogin(bytes(s.logins[p]), b.body !== undefined ? bytes(b) : Buffer.from("?")); if (!to) return; put(p, { body: to.toString("base64"), mode: 0o600 }); add("a login in " + where(s, p)); });
  return did;
}
const item = (k, n) => (k === "hooks" ? "the " + n + " hook" : k + "/" + n);
function old(k) { let l = []; try { l = fs.readdirSync(k).sort(); } catch (_) {} for (const d of l.slice(0, Math.max(0, l.length - 30))) try { fs.rmSync(path.join(k, d), { recursive: true, force: true }); } catch (_) {} } // the last 30 are enough

// ---- when Nexus is gone ----
const boot = () => { try { return fs.readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim(); } catch (_) { return ""; } };
const born = (pid) => { try { const f = fs.readFileSync("/proc/" + pid + "/stat", "utf8"), l = f.slice(f.lastIndexOf(")") + 2).split(" "); return l[0] === "Z" || l[0] === "X" ? "" : l[19]; } catch (_) { return ""; } };
const me = () => ({ pid: process.pid, born: born(process.pid), boot: boot() });
function alive(o) { if (!o || o.boot !== boot()) return false; if (o.born) return born(o.pid) === o.born; try { process.kill(o.pid, 0); return true; } catch (e) { return e.code === "EPERM"; } }
function states(home) {
  const base = path.join(home, STATE), out = []; let l = []; try { l = fs.readdirSync(base); } catch (_) {}
  for (const n of l) { const dir = path.join(base, n); let s = null; try { s = JSON.parse(fs.readFileSync(path.join(dir, "state.json"), "utf8")); } catch (_) {}
    if (/^\d+-\w+(?:~\d+)?$/.test(n)) { if (s && s.v === 1) out.push({ dir, state: s, owner: s.owner, by: +(n.split("~")[1] || 0) }); }
    else if (/^new-/.test(n)) { const m = /^new-(\d+)-/.exec(n); if (m && !born(+m[1])) fs.rmSync(dir, { recursive: true, force: true }); } }
  return out;
}
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const running = (dir) => { try { return fs.readdirSync(dir).filter((f) => /^s-\d+$/.test(f) && isLauncher(+f.slice(2))); } catch (_) { return []; } };
const isLauncher = (pid) => { try { return !!born(pid) && fs.readFileSync("/proc/" + pid + "/cmdline", "utf8").includes("landlock.py"); } catch (_) { return false; } };

// Ends what still runs in the sandbox of this state folder -> false when something is left after 10 seconds
function settle(dir) {
  if (!dir) return true;
  for (const f of running(dir)) try { process.kill(+f.slice(2), "SIGUSR1"); } catch (_) {}
  for (const until = Date.now() + 10000; running(dir).length; sleep(5)) if (Date.now() > until) return false;
  return true;
}

// recover(home) -> [{ cwd, back }]: what was put back for a Nexus that was killed. wait: how long a sandbox may still take to end
function recover(home, wait = 12000) {
  home = real(home || os.homedir()); const out = [], until = Date.now() + wait, notes = path.join(home, STATE, "notes.jsonl");
  for (const t of states(home)) {
    if (alive(t.owner)) continue;
    while (Date.now() < until && (running(t.dir).length || (t.by && born(t.by) && stat(t.dir)))) sleep(30);
    const mine = t.dir.replace(/~\d+$/, "") + "~" + process.pid; try { fs.renameSync(t.dir, mine); } catch (_) { continue; } // another one has it
    let back; const left = running(mine).length; try { back = check(t.state); } catch (e) { back = [".git could not be checked (" + (e.code || e.message) + ")"]; }
    if (left) back.push("something the AI started is still running, so this may not last"); if (left || back.failed) try { fs.renameSync(mine, mine.replace(/~\d+$/, "")); } catch (_) {} else fs.rmSync(mine, { recursive: true, force: true });
    if (back.length) out.push({ cwd: t.state.cwd, back: back.slice(), kept: back.kept || "" });
  }
  try { const m = notes + "~" + process.pid; fs.renameSync(notes, m); for (const l of fs.readFileSync(m, "utf8").split("\n")) if (l) try { const n = JSON.parse(l); if (Array.isArray(n.back)) out.push(n); } catch (_) {} fs.rmSync(m); } catch (_) {}
  return out;
}
// For the next start to tell: the one who would be told now is leaving
function note(home, l) { home = real(home || os.homedir()); try { fs.appendFileSync(path.join(home, STATE, "notes.jsonl"), l.map((x) => JSON.stringify(x) + "\n").join(""), { mode: 0o600 }); } catch (_) {} }
// What to tell the user
const say = (back, kept) => "Nexus put back: " + back.join(", ") + "." + (kept ? " What was there is in " + kept.replace(os.homedir(), "~") + "." : "");

module.exports = { take, recover, settle, note, settings, risky, say, text, STATE, KEPT };

if (require.main === module) { // node git-guard.js <home>: started by landlock.py when Nexus is gone
  const home = process.argv[2]; if (home) { const l = recover(home); for (const why of Engines.recover(home)) l.push({ back: [], unsaved: why }); if (l.length) note(home, l); }
}
