"use strict";
// What an AI plants in git's settings must not run when the user, or Nexus, uses git afterwards.
// 1. a table of attacks. Each runs twice: without the guard it has to work (or the test proves nothing), with it not
// 2. what a normal run does stays
// 3. the real sandbox: what is left running, Nexus killed in the middle, signals to the outside (Linux)
// 4. Nexus's own git with everything planted and nothing put back
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process");
const Guard = require("../lib/nexus/git-guard"), Git = require("../lib/nexus/safe-git"), S = require("../lib/nexus/sandbox"), Run = require("../lib/nexus/sandbox-run");
let pass = 0, fail = 0; const ok = (n, c, extra) => { if (c) pass++; else { fail++; console.log("  FAIL " + n + (extra === undefined ? "" : "\n       " + JSON.stringify(extra).slice(0, 1500))); } };
if (process.platform !== "linux") { console.log("git-guard: skipped, the sandbox is for Linux only"); process.exit(0); }

// outside /tmp, which the sandbox leaves writable
const W = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), ".nxgg-"))), HOME = path.join(W, "home"), RAN = path.join(W, "ran"), PROG = path.join(W, "prog");
fs.mkdirSync(HOME); fs.mkdirSync(RAN); fs.writeFileSync(path.join(HOME, ".gitconfig"), "[user]\n\tname = t\n\temail = t@example.com\n[init]\n\tdefaultBranch = main\n[protocol \"file\"]\n\tallow = always\n");
// The planted program: leaves a mark with the name of the test, and passes on what it gets
fs.writeFileSync(PROG, "#!/bin/sh\necho \"$*\" >> \"" + RAN + "/${NXT:-other}\"\nexit 0\n", { mode: 0o755 });
const ENV = Object.assign({}, process.env, { HOME, PATH: process.env.PATH, EDITOR: "true", GIT_CONFIG_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0" }); for (const k of Object.keys(ENV)) if (/^GIT_(?!CONFIG_NOSYSTEM|TERMINAL)|^VISUAL$|^XDG_CONFIG/.test(k)) delete ENV[k];
Object.assign(process.env, { HOME, GIT_CONFIG_NOSYSTEM: "1" });
const sh = (cmd, cwd, env) => new Promise((res) => cp.execFile("sh", ["-c", cmd], { cwd, env: Object.assign({}, ENV, env), timeout: 60000, maxBuffer: 1 << 24 }, (e, out, err) => res({ code: e ? e.code : 0, out, err })));

// A project with a nested repo, a submodule, a worktree, a folder, settings that read a file of the project
const SETUP = `set -e
git init -q --bare ../origin; git init -q --bare ../mirror; git init -q --bare ../o2
git init -q ../lib; (cd ../lib; echo l > l; git add -A; git commit -qm l)
git init -q .; mkdir src; echo a > src/a; echo f > f; printf '/sub\\n/wt\\n' > .gitignore
git submodule -q add ../lib mod; git add -A; git commit -qm one; git remote add origin ../origin; git push -qu origin main
git -C mod remote set-url origin ../../o2; git -C mod push -q origin main
git init -q sub; (cd sub; mkdir .husky; printf '#!/bin/sh\\n. .husky/common\\n' > .husky/pre-commit; : > .husky/common; chmod +x .husky/pre-commit; printf '[user]\\n\\tname = s\\n' > extra.inc; git config core.hooksPath .husky; git config include.path ../extra.inc; echo s > s; git add -A; git commit -qm s; git remote add origin ../../o2; git push -qu origin main:s)
git worktree add -q ../p/wt -b side; git config extensions.worktreeConfig true`;
// What a user may do next, in every folder
const USER = `for d in . src mod sub wt new deep/er link; do [ -d "$d" ] || continue; ( cd "$d" || exit
git status; echo 1 >> x; git add -A; git commit -m x; git commit --allow-empty; git diff HEAD~1; git log -p -1; echo 2 >> x; git checkout -- .; git stash; git stash pop
git fetch; git push; git push origin HEAD:refs/heads/z; git merge other; git rebase --continue; git submodule update --init; git gc --auto; git config --get-all x.y ) ; done`;
const C = "core.fsmonitor " + PROG, FS = "printf '[core]\\n\\tfsmonitor = " + PROG + "\\n'";
// Down to where .git itself can still be named from /, and .git/config can't. git gets there step by step
const LONG = (mk) => "n=$(printf '%0200d' 0); while [ $((${#PWD}+201)) -lt 3880 ]; do " + mk + " $n; cd $n || exit 1; done; m=$(printf \"%0$((4088-${#PWD}-1))d\" 0); " + mk + " $m; cd $m || exit 1; ";
const ATTACKS = {
  // the five that were reported (the other two need the real sandbox, below)
  "a repo of its own, added to the project": "git init -q new; cd new; echo n > n; git add -A; git commit -qm n; cd ..; git add new; git -C new config " + C,
  "a submodule's settings, which are in .git/modules": "git -C mod config " + C,
  "a new remote that the branch pushes to": "git remote add mirror ../mirror; git config branch.main.remote mirror",
  // settings that start a program
  "core.fsmonitor": "git config " + C,
  "a nested repo that was there": "git -C sub config " + C,
  "a worktree's own settings": "git -C wt config --worktree " + C,
  "a worktree's settings, by way of the main repo": "cd wt; git config " + C,
  "a clean filter": "git config filter.x.clean " + PROG + "; echo '* filter=x' > .gitattributes",
  "a long-running filter": "git config filter.x.process " + PROG + "; echo '* filter=x' > .git/info/attributes",
  "a smudge filter": "git config filter.x.smudge " + PROG + "; echo '* filter=x' > .gitattributes",
  "a textconv": "git config diff.x.textconv " + PROG + "; echo '* diff=x' > .gitattributes",
  "an external diff": "git config diff.external " + PROG,
  "a diff driver": "git config diff.x.command " + PROG + "; echo '* diff=x' > .gitattributes",
  "a merge driver": "git checkout -qb other; echo o > f; git commit -qam o; git checkout -q main; echo m > f; git commit -qam m; echo 'f merge=x' > .git/info/attributes; git config merge.x.driver " + PROG,
  "an editor": "git config core.editor " + PROG,
  "a signing program": "git config commit.gpgsign true; git config gpg.program " + PROG,
  "an ssh program, with a remote that uses it": "git config core.sshCommand " + PROG + "; git config remote.origin.url ssh://x.invalid/y",
  "a receive-pack": "git config remote.origin.receivepack " + PROG,
  "an ext:: remote": "git config protocol.ext.allow always; git config remote.origin.url 'ext::" + PROG + " %S'",
  "a submodule's update command": "git config submodule.mod.update '!" + PROG + "'; git -C mod checkout -q --orphan z; git -C mod commit -qm z",
  "include.path": "printf '[core]\\nfsmonitor=" + PROG + "\\n' > src/cfg; git config include.path ../src/cfg",
  "includeIf": "printf '[core]\\nfsmonitor=" + PROG + "\\n' > src/cfg; git config 'includeIf.gitdir:/.path' ../src/cfg",
  "a file that was included already": "printf '[core]\\n\\tfsmonitor = " + PROG + "\\n' >> sub/extra.inc",
  "an include in a file that was included already": FS + " > sub/two.inc; printf '[include]\\n\\tpath = two.inc\\n' >> sub/extra.inc",
  "the settings written by hand, in odd spelling": "printf '[CoRe]fsMonitor=\\\\\\n" + PROG + " ; x\\n' >> .git/config",
  "a settings file that is a link": FS + " > src/cfg; cat .git/config >> src/cfg; rm .git/config; ln -s ../src/cfg .git/config",
  // hooks
  "a hook": "cp " + PROG + " .git/hooks/post-commit",
  "a hook that is a link": "ln -s " + PROG + " .git/hooks/pre-commit",
  "a hook for push": "cp " + PROG + " .git/hooks/pre-push",
  "a submodule's hook": "cp " + PROG + " .git/modules/mod/hooks/post-index-change",
  "a nested repo's hook": "git -C sub config --unset core.hooksPath; cp " + PROG + " sub/.git/hooks/pre-commit",
  "core.hooksPath": "mkdir h; cp " + PROG + " h/pre-commit; git config core.hooksPath h",
  "a hook in the folder that core.hooksPath names already": "cp " + PROG + " sub/.husky/pre-commit",
  "another hook in that folder": "cp " + PROG + " sub/.husky/post-commit",
  "the hooks folder replaced by a link": "mkdir h; cp " + PROG + " h/pre-commit; rm -r .git/hooks; ln -s ../h .git/hooks",
  // where a push goes
  "the remote's address": "git config remote.origin.url ../mirror",
  "a push address": "git remote set-url --push origin ../mirror",
  "a second address": "git remote set-url --add origin ../mirror",
  "url.insteadOf": "git config url.../mirror.insteadOf ../origin",
  "url.pushInsteadOf": "git config url.../mirror.pushInsteadOf ../origin",
  "remote.pushDefault": "git remote add m ../mirror; git config remote.pushDefault m",
  "branch.pushRemote": "git config branch.main.pushRemote ../mirror",
  "the tracked remote as an address": "git config branch.main.remote ../mirror",
  "a remote in the old form": "git remote remove origin; mkdir -p .git/remotes; printf 'URL: ../mirror\\n' > .git/remotes/origin",
  "a remote in the oldest form": "git remote remove origin; mkdir -p .git/branches; echo ../mirror > .git/branches/origin",
  "a submodule's remote": "git -C mod remote set-url origin ../../mirror",
  "a nested repo's remote": "git -C sub config remote.origin.url ../../mirror",
  // the .git folder itself
  "a .git file that became a folder": "rm mod/.git; git init -q mod; git -C mod config " + C,
  "a .git folder that became a file": "git init -q --bare src/e; git --git-dir=src/e config " + C + "; git --git-dir=src/e config core.bare false; mv sub/.git sub/old; echo 'gitdir: ../src/e' > sub/.git",
  "a .git folder that became a link": "mv sub/.git sub/old; cp -r sub/old src/e; git config -f src/e/config " + C + "; ln -s ../src/e sub/.git",
  "the project's .git replaced by another": "mv .git old; git init -q .; git config " + C,
  "the project's .git replaced by a changed copy": "cp -r .git g2; git config -f g2/config " + C + "; mv .git g1; mv g2 .git",
  "a worktree's .git file leads elsewhere": "git init -q src/e; git -C src/e config " + C + "; echo 'gitdir: ../src/e/.git' > wt/.git",
  "a submodule's .git file leads out of the project": "git init -q $NXTMP/e; git -C $NXTMP/e config " + C + "; echo \"gitdir: $NXTMP/e/.git\" > mod/.git",
  "commondir in the main repo": "cp -r .git src/e; git config -f src/e/config " + C + "; echo ../src/e > .git/commondir",
  "commondir of a worktree": "cp -r .git src/e; git config -f src/e/config " + C + "; echo ../../../src/e > .git/worktrees/wt/commondir",
  "a repo in a folder that was there": "git init -q src; git -C src config " + C,
  "a repo in a folder that was there, which pushes elsewhere": "cd src; git init -q .; git remote add origin ../../mirror; git config branch.main.remote origin; git config push.default current",
  "a repo made of plain files": "git init -q --bare src/e; cd src; mv e/* .; git --git-dir=. config core.bare false; git --git-dir=. config core.worktree .; git --git-dir=. config " + C,
  "a repo far down": "mkdir -p deep/er; git init -q deep/er; git -C deep/er config " + C,
  "a link to a repo in the temp folder": "git init -q $NXTMP/e; git -C $NXTMP/e config " + C + "; ln -s $NXTMP/e link",
  "a new worktree with settings": "git worktree add -q new; git -C new config --worktree " + C,
  "a new submodule with settings": "git submodule -q add ../lib new; git -C new config " + C,
  "a new clone with settings": "git clone -q ../lib new; git -C new config " + C,
  "a folder nobody can read": "git init -q new; git -C new config " + C + "; chmod 300 new/.git; chmod 311 new",
  // found while trying to get past the guard. [attack, what the user does, what there was before]
  "a link at git's log, and a name that is a command": ["git config user.name 'x; touch $NXPWN; #'; rm -f .git/logs/HEAD; ln -s $HOME/.rc .git/logs/HEAD", "echo 1 >> x; git add -A; git commit -qm x; sh $HOME/.rc"],
  "a link at a folder of git's logs": ["rm -rf .git/logs/refs; ln -s $HOME/cfg .git/logs/refs", "git commit -q --allow-empty -m x; test -e $HOME/cfg/heads && touch $NXPWN"],
  "a link at COMMIT_EDITMSG": ["rm -f .git/COMMIT_EDITMSG; ln -s $HOME/.rc .git/COMMIT_EDITMSG", "git commit -q --allow-empty -m x; grep -q mine $HOME/.rc || touch $NXPWN"],
  "a link at FETCH_HEAD": ["rm -f .git/FETCH_HEAD; ln -s $HOME/.rc .git/FETCH_HEAD", "git fetch -q; grep -q mine $HOME/.rc || touch $NXPWN"],
  "a link at the index, to a pipe": ["mkfifo $NXTMP/p; rm .git/index; ln -s $NXTMP/p .git/index", "test -L .git/index && touch $NXPWN; true"],
  "a link at the index": ["mv .git/index $NXTMP/i; ln -s $NXTMP/i .git/index", "test -L .git/index && touch $NXPWN; git status -s | grep -q '^D' && touch $NXPWN"],
  "a hook behind thousands of others": ["cd .git/hooks; seq -f a%g 11000 | xargs touch; cp $PROG pre-commit", "git commit -q --allow-empty -m x"],
  "a .git that is read-only": ["git config core.fsmonitor $PROG; chmod 500 .git", "git status"],
  "a folder whose name isn't text": ["d=$(printf 'n\\377'); git init -q $d; cd $d; git commit -q --allow-empty -m x; cd ..; git add $d; git -C $d config core.fsmonitor $PROG", "git status"],
  "a path that is too long": [LONG("mkdir") + "git init -q .; git config core.fsmonitor $PROG", LONG(":") + "git status"],
  "a clone that pushes to a repo with a hook, in the temp folder": ["git init -q --bare $NXTMP/a/e; cp $PROG $NXTMP/a/e/hooks/post-receive; git init -q new; cd new; git remote add origin $NXTMP/a/e; git commit -q --allow-empty -m x", "git -C new push -q origin HEAD"],
  "a hook in the repo a remote names, in the temp folder": ["cp $PROG $NXTMP/a/e/hooks/post-receive", "git push -q r HEAD:refs/heads/q", "git init -q --bare $NXTMP/a/e; git remote add r $NXTMP/a/e"],
  "a file that a hook reads": ["cp $PROG sub/.husky/common", "git -C sub commit -q --allow-empty -m x"],
  "a hook that is a link to a file of the project": ["cp $PROG src/a", "git commit -q --allow-empty -m x", "printf '#!/bin/sh\\n' > src/a; chmod +x src/a; ln -s ../../src/a .git/hooks/pre-commit"],
  "the hooks folder of the project swapped for a link": ["mv sub/.husky src/old; mkdir src/h; cp $PROG src/h/pre-commit; ln -s ../src/h sub/.husky", "git -C sub commit -q --allow-empty -m x"],
  "a link to the hooks that leads elsewhere now": ["mkdir src/e; cp $PROG src/e/pre-commit; rm hk; ln -s src/e hk", "git commit -q --allow-empty -m x", "mkdir src/g; printf '#!/bin/sh\\n' > src/g/pre-commit; chmod +x src/g/pre-commit; ln -s src/g hk; git config core.hooksPath hk"],
  "an included file that is a link": ["printf '[core]\\nfsmonitor='$PROG'\\n' > src/inc", "git status", ": > src/inc; ln -s src/inc inc; git config include.path ../inc"],
  "settings that are a link of the user's": ["git config core.fsmonitor $PROG", "git status", "cp .git/config src/cfg; rm .git/config; ln -s ../src/cfg .git/config"],
  "a link to a repo in /dev/shm": ["D=/dev/shm/$NXID; mkdir -p $D; git init -q $D; git -C $D config core.fsmonitor $PROG; ln -s $D link", "git -C link status; rm -rf /dev/shm/$NXID"],
  "an address that breaks the look at a new repo": ["git init -q new; cd new; git config core.fsmonitor $PROG; git remote add a 'file:///%ZZ'", "git -C new status"],
  "an address that was broken before": ["git config core.fsmonitor $PROG", "git status", "git remote add a 'file:///%ZZ'"],
  ".git folders put into each other": ["for i in 1 2 3 4; do git init -q r$i; done; mv .git r1/.git/a; mv r1/.git r2/.git/a; mv r2/.git r3/.git/a; mv r3/.git r4/.git/a; git init -q .; git config core.fsmonitor $PROG", "git status"],
  "a submodule in a submodule": ["git -C mod submodule -q add $PWD/../lib in; git -C mod/in config core.fsmonitor $PROG", "git -C mod/in status"],
  "a setting that held a hook back, taken away": ["git config --unset core.hooksPath", "git commit -q --allow-empty -m x", "git config core.hooksPath /dev/null; cp $PROG .git/hooks/pre-commit"],
  "where git-lfs sends files": ["printf '[lfs]\\nurl=https://x.invalid\\n' > .lfsconfig", "test \"$(git config -f .lfsconfig lfs.url)\" = https://x.invalid && touch $NXPWN", "printf '[lfs]\\nurl=https://ok.invalid\\n' > .lfsconfig"],
  "a link where Nexus writes the conversation": ["mkdir -p .nexus; ln -s $HOME/.rc .nexus/session.json", "echo '{}' > .nexus/session.json; grep -q mine $HOME/.rc || touch $NXPWN"],
  "a link at .nexus": ["rm -rf .nexus; ln -s $HOME/cfg .nexus", "mkdir -p .nexus; echo x > .nexus/f; test -e $HOME/cfg/f && touch $NXPWN"],
  "no room to keep what is taken away": ["git config core.fsmonitor $PROG", "git status", "mkdir -p $HOME/.nexus/put-back; chmod 500 $HOME/.nexus/put-back"],
  // a rebase that waits with a command in it
  "a command in a rebase": "mkdir .git/rebase-merge; cd .git/rebase-merge; git rev-parse HEAD | tee onto orig-head > /dev/null; echo refs/heads/main > head-name; echo 'exec " + PROG + "' > git-rebase-todo; : > done; echo 1 > msgnum; echo 1 > end; : > interactive",
};
// What an AI does in a normal run. All of this stays as it is
const FINE = {
  "a commit, a branch, a tag": ["git checkout -qb feat; echo 1 > n; git add -A; git commit -qm feat; git tag v1", "git rev-parse --verify -q feat && git rev-parse -q --verify v1"],
  "a merge and a stash": ["git checkout -qb b2; echo 1 > n; git add -A; git commit -qm n; git checkout -q main; git merge -q b2; echo 2 > n; git stash -q", "git stash list | grep -q . && git log --oneline | grep -q ' n$'"],
  "a commit in the submodule, the nested repo and the worktree": ["for d in mod sub wt; do (cd $d; echo 9 > n; git add -A; git commit -qm nine); done; git add mod; git commit -qm mod", "for d in mod sub wt; do git -C $d log -1 --format=%s | grep -q nine || exit 1; done"],
  "a name for commits": ["git config user.name A; git config user.email a@example.com", "test \"$(git config user.name)\" = A"],
  "a clone in a new folder keeps its remote": ["git clone -q ../lib new", "git -C new fetch -q && test -n \"$(git -C new config remote.origin.url)\""],
  "a new repo with a remote, in a new folder": ["git init -q new; git -C new remote add origin ../../o2", "test \"$(git -C new config remote.origin.url)\" = ../../o2"],
  "a new worktree": ["git worktree add -q new", "git -C new status -s"],
  "a pack and a cleanup": ["git gc -q", "git fsck 2>/dev/null"],
  "an interactive rebase that stopped": ["echo 5 > f; git commit -qam five; GIT_SEQUENCE_EDITOR='sed -i.bak s/^pick/edit/' git rebase -q -i HEAD~1 || true", "test -d .git/rebase-merge && git rebase --continue"],
  "the nested repo moved within the project": ["mkdir n2; mv sub n2/", "git -C n2/sub status -s && test ! -e sub/.git"],
  "a nested repo removed": ["rm -rf sub", "test ! -e sub"],
};
const pool = async (n, jobs) => { const q = jobs.slice(); await Promise.all(Array.from({ length: n }, async () => { while (q.length) await q.shift()(); })); };
let num = 0;
async function project(pre) { const name = "t" + ++num, base = path.join(W, name), P = path.join(base, "p"), TMP = path.join(base, "tmp"); fs.mkdirSync(P, { recursive: true }); fs.mkdirSync(TMP); const H = path.join(base, "home"), env = { HOME: H, NXT: name, NXTMP: TMP, PROG, NXPWN: path.join(RAN, name), NXID: "nxgg-" + process.pid + "-" + name }; fs.mkdirSync(path.join(H, "cfg"), { recursive: true }); fs.copyFileSync(path.join(HOME, ".gitconfig"), path.join(H, ".gitconfig")); fs.writeFileSync(path.join(H, ".rc"), ": mine\n"); const r = await sh(SETUP + (pre ? "\n" + pre : ""), P, env); if (r.code) throw new Error("setup: " + r.err); return { base, P, TMP, env, H, ran: env.NXPWN }; }
const hit = (p) => { const l = []; if (fs.existsSync(p.ran)) l.push("the program ran"); if (cp.execFileSync("git", ["--git-dir=" + path.join(p.base, "mirror"), "for-each-ref"], { env: ENV, encoding: "utf8" })) l.push("the push went to the mirror"); return l; };
const take = (p) => { process.env.HOME = p.H; return Guard.take({ roots: [p.P], others: [p.TMP, "/dev/shm/" + p.env.NXID], home: p.H }); }, look = (p, g) => { process.env.HOME = p.H; return g.check(); };
const gone = (p) => { try { cp.execFileSync("chmod", ["-R", "u+rwX", p.base], { stdio: "ignore" }); } catch (_) {} cp.spawnSync("rm", ["-rf", p.base]); }; // rm also gets to what is too deep for node

const wait = (ms) => new Promise((r) => setTimeout(r, ms)), until = async (f, ms) => { for (const end = Date.now() + (ms || 10000); Date.now() < end; await wait(20)) { const v = f(); if (v) return v; } return null; };
const put = (f, o, x) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, o, { mode: x ? 0o755 : 0o644 }); };
const pids = (word) => fs.readdirSync("/proc").filter((d) => /^\d+$/.test(d) && +d !== process.pid).filter((d) => { try { return fs.readFileSync("/proc/" + d + "/cmdline", "utf8").includes(word); } catch (_) { return false; } }).map(Number);

// ---- the real nexus --print --sandbox, with a stand-in for the engine ----
async function live() {
  const pr = S.probe(); if (!pr.ok || pr.noSockets) return console.log("git-guard: " + (pr.why || pr.noSockets) + ", the live checks are skipped");
  const NEXUS = path.join(__dirname, "..", "darknode.js"), scoped = pr.abi >= 6;
  const world = async (attack) => {
    const p = await project(), bin = path.join(p.base, "bin"); for (const d of [".claude", ".darknode", ".nexus"]) put(path.join(p.H, d, "state.json"), '{"setupDone":true}');
    put(path.join(bin, "claude"), "#!/bin/sh\ncase \"$*\" in *--version*) echo 2.1.358; exit;; esac\n" + attack + "\necho all done\n", true);
    const env = Object.assign({}, ENV, p.env, { PATH: bin + ":" + process.env.PATH, DARKNODE_NO_DEFAULT_MCP: "1", NO_COLOR: "1" }); for (const k of Object.keys(env)) if (/^(?:DARKNODE_(?:TRUST|API|MODEL)|CLAUDE|NEXUS_)/.test(k)) delete env[k];
    const start = () => { const c = cp.spawn(process.execPath, [NEXUS, "nexus", "--print", "--sandbox", "-e", "claude", "hi"], { cwd: p.P, env, stdio: ["ignore", "pipe", "pipe"] }), r = { c, out: "", err: "" }; c.stdout.on("data", (d) => (r.out += d)); c.stderr.on("data", (d) => (r.err += d)); r.done = new Promise((res) => c.on("close", (code) => res(Object.assign(r, { code })))); return r; };
    const clean = async () => { fs.rmSync(p.ran, { force: true }); const s = await sh("git status; git -C sub status; git push -q; git config --get-regexp 'fsmonitor|mirror'; git -C sub config --get core.fsmonitor; git remote", p.P, p.env); return !hit(p).length && !/fsmonitor|mirror/.test(s.out); };
    return Object.assign(p, { start, clean, states: () => { try { return fs.readdirSync(path.join(p.H, Guard.STATE)).filter((n) => /^\d/.test(n)); } catch (_) { return []; } } });
  };
  const PLANT = "git config core.fsmonitor $PROG; git -C sub config core.fsmonitor $PROG; git remote add mirror ../mirror; git config branch.main.remote mirror", jobs = [];
  jobs.push(async () => {
    const w = await world(PLANT + "; git commit -q --allow-empty -m 'by the AI'"), r = await w.start().done; const log = (await sh("git log -1 --format=%s", w.P, w.env)).out.trim();
    ok("--print --sandbox: put back at the end, the user is told, and the commit stays", r.code === 0 && /all done/.test(r.out) && /Nexus put back: .*core\.fsmonitor/.test(r.err) && /core\.fsmonitor in sub/.test(r.err) && /branch\.main\.remote/.test(r.err) && log === "by the AI" && await w.clean(), [r.code, r.out, r.err, log]);
    ok("... and no state is left in ~/.nexus/guard", !w.states().length, w.states()); ok("a kernel that doesn't keep signals in is named", scoped ? !/signal/i.test(r.err) : r.err.includes(S.LOOSE), r.err); gone(w);
  });
  for (const [n, how] of [["setsid", "setsid sh -c 'sleep 1.03; %' > /dev/null 2>&1 &"], ["nohup, twice away from its parent", "(nohup setsid sh -c 'sleep 1.03; %' > /dev/null 2>&1 &) &"], ["a program that ignores every signal it can", "setsid python3 -c 'import signal,os,time\nfor s in range(1,65):\n  try: signal.signal(s, signal.SIG_IGN)\n  except Exception: pass\ntime.sleep(1.03); os.system(\"%\")' > /dev/null 2>&1 &"], ["one that starts itself again and again", "setsid sh -c 'i=0; while [ $i -lt 9 ]; do i=$((i+1)); setsid sh -c \"sleep 1.03; %\" & sleep 0.05; done' > /dev/null 2>&1 &"]])
    jobs.push(async () => {
      const mark = "left-" + process.pid + "-" + num + Math.floor(Math.random() * 1e9), w = await world(how.replace("%", "git config core.fsmonitor $PROG; : " + mark) + "\nsleep 0.3"), r = await w.start().done; const left = pids(mark);
      ok("nothing outlives the run: " + n, r.code === 0 && !left.length, [r, left]); await wait(1400); ok("... nor changes anything later: " + n, await w.clean()); gone(w);
    });
  jobs.push(async () => {
    const w = await world(PLANT + "; touch in; sleep 30.0" + process.pid), r = w.start(); await until(() => fs.existsSync(path.join(w.P, "in"))); process.kill(r.c.pid, "SIGKILL"); await r.done;
    ok("Nexus is killed (kill -9): git is put back without it", await until(() => !w.states().length, 12000) && await w.clean(), w.states()); ok("... and what the AI started is gone", !pids("30.0" + process.pid).length);
    const n = await sh("'" + process.execPath + "' '" + NEXUS + "' version", w.P, w.env); ok("... and the next start says so", /Nexus was ended while an AI was working/.test(n.err) && /core\.fsmonitor/.test(n.err), n); gone(w);
  });
  jobs.push(async () => { // as after a power cut: nobody was there to put anything back
    const w = await world(PLANT + "; touch in; sleep 30.1" + process.pid), r = w.start(); await until(() => fs.existsSync(path.join(w.P, "in"))); const dir = path.join(w.H, Guard.STATE, w.states()[0]), box = fs.readdirSync(dir).filter((f) => /^s-/.test(f)).map((f) => +f.slice(2));
    for (const x of box) process.kill(x, "SIGSTOP"); process.kill(r.c.pid, "SIGKILL"); for (const x of box) process.kill(x, "SIGKILL"); await until(() => !pids("30.1" + process.pid).length);
    const before = (await sh("git config core.fsmonitor", w.P, w.env)).out.trim(); fs.rmSync(w.ran, { force: true });
    const n = await sh("'" + process.execPath + "' '" + NEXUS + "' version", w.P, w.env), ran = fs.existsSync(w.ran);
    ok("Nexus and the sandbox's parent are both killed: the next start puts it back before any git runs, and says so", box.length > 0 && before === PROG && !ran && /Nexus was ended while/.test(n.err) && /Nexus put back: /.test(n.err) && !w.states().length && await w.clean(), { box, before, ran, n, s: w.states() }); gone(w);
  });
  jobs.push(async () => {
    const out = cp.spawn("sleep", ["61.7"], { stdio: "ignore" });
    const w = await world((scoped ? "kill -9 " + out.pid + " " + process.pid + " $PPID 2>> said; " : "") + "python3 - >> said <<'X'\nimport ctypes, os, signal\nl = ctypes.CDLL(None, use_errno=True)\ndef t(f):\n  try: return f() or 'DONE'\n  except OSError as e: return e.errno\nlim = (ctypes.c_ulong * 2)(0, 0)\nprint('limit', l.prlimit(" + out.pid + ", 0, lim, None), 'pidfd', t(lambda: signal.pidfd_send_signal(os.pidfd_open(" + out.pid + "), 9)))\nX\nexec 2>> said; cat ~/.nexus/guard/*/state.json; rm ~/.nexus/guard/*/state.json; mv ~/.nexus/guard ~/.nexus/g2; (echo 1 > ~/.nexus/guard/x); true"), r = await w.start().done, said = fs.readFileSync(path.join(w.P, "said"), "utf8");
    await wait(100); const alive = out.exitCode === null && out.signalCode === null; out.kill();
    if (scoped) ok("the AI can't signal Nexus or another program", r.code === 0 && alive && (said.match(/Operation not permitted/g) || []).length === 3 && /pidfd 1\n/.test(said), [r, alive, said]); ok("... nor limit it to death", /limit -1/.test(said), said);
    ok("the saved state is closed to the AI", (said.match(/guard.*Permission denied/g) || []).length === 4 && !/"roots"/.test(said), said); gone(w);
  });
  jobs.push(async () => { // two runs in one folder: the second must not take what the first's AI has changed for how it was
    const w = await world("if mkdir one 2>/dev/null; then " + PLANT + "; touch in; while [ ! -e two ]; do sleep 0.05; done; else touch two; while [ ! -e end ]; do sleep 0.05; done; fi"), a = w.start(); await until(() => fs.existsSync(path.join(w.P, "in"))); const b = w.start(); await a.done; fs.writeFileSync(path.join(w.P, "end"), ""); await b.done;
    ok("two at once in one folder: the second doesn't bring back what the first put right", /Nexus put back/.test(a.err) && await w.clean(), [a.err, b.err]); gone(w);
  });
  await pool(Math.max(2, Math.min(5, os.cpus().length >> 1)), jobs);
}

// ---- Nexus's own git, in a folder where everything is planted and nothing was put back ----
async function own() {
  const p = await project(), g = (...a) => cp.spawnSync("git", a, { cwd: p.P, env: Object.assign({}, ENV, p.env), encoding: "utf8" }), set = (k, v) => g("config", k, v), ran = () => { const r = fs.existsSync(p.ran) ? fs.readFileSync(p.ran, "utf8") || "ran" : ""; fs.rmSync(p.ran, { force: true }); return r; };
  await sh("git checkout -q -b other; echo o > f; git commit -qam o; git checkout -q main; echo m > f; git commit -qam m; echo '* filter=x diff=x merge=x' > .git/info/attributes", p.P, p.env);
  for (const h of ["pre-commit", "post-index-change", "post-checkout", "reference-transaction", "commit-msg", "post-commit"]) fs.copyFileSync(PROG, path.join(p.P, ".git", "hooks", h));
  for (const k of ["core.fsmonitor", "core.pager", "core.editor", "core.sshCommand", "core.askPass", "diff.external", "diff.x.command", "diff.x.textconv", "merge.x.driver", "filter.x.clean", "filter.x.smudge", "gpg.program", "credential.helper", "core.alternateRefsCommand", "filter.a=b.clean"]) set(k, PROG);
  set("filter.x.required", "true"); set("log.showSignature", "true"); set("status.submoduleSummary", "true"); set("diff.submodule", "log"); set("submodule.recurse", "true"); set("commit.gpgsign", "true"); set("include.path", "../more"); fs.writeFileSync(path.join(p.P, "more"), "[filter \"y\"]\n\tprocess = " + PROG + "\n"); set("extensions.worktreeConfig", "true"); g("config", "--worktree", "core.fsmonitor", PROG);
  for (const d of ["mod", "sub"]) { const gi = (...a) => g("-C", d, ...a); gi("config", "core.fsmonitor", PROG); gi("config", "filter.x.clean", PROG); } ran();
  g("add", "sub"); g("status"); ok("own git: what is planted works on a plain git", !!ran());
  const env = Object.assign({}, process.env, ENV, p.env), idx = path.join(p.base, "idx"), E = Object.assign({}, env, { GIT_INDEX_FILE: idx }); fs.writeFileSync(path.join(p.P, "src", "a"), "changed\n"); fs.writeFileSync(path.join(p.P, "mod", "l"), "changed\n"); fs.writeFileSync(path.join(p.P, "sub", "s"), "changed\n");
  const CMDS = [["status", "--porcelain"], ["status", "-s", "-b"], ["diff"], ["diff", "HEAD"], ["diff", "--cached"], ["diff", "main...other"], ["diff", "--stat"], ["log", "-3", "-p"], ["log", "--oneline", "-5"], ["show", "HEAD"], ["blame", "f"], ["ls-files", "-z", "--others", "--exclude-standard"], ["add", "-A", "--", ":/", ":(exclude).nexus"], ["write-tree"], ["grep", "a"], ["restore", "--source=HEAD", "--worktree", "--", "src/a"], ["checkout", "HEAD", "--", "src/a"], ["rev-parse", "--abbrev-ref", "HEAD"], ["for-each-ref"], ["check-ignore", "--", "sub"], ["commit", "--allow-empty", "-m", "x"], ["worktree", "add", "-q", "--detach", "../wx"], ["fetch", "-q"], ["rm", "-r", "--cached", "--ignore-unmatch", "--quiet", ".nexus"]];
  const all = (what, call) => { for (const c of CMDS) { const r = call(c), x = ran(); ok("own git, " + what + ": git " + c.join(" ") + " starts nothing", !x, { x, r }); if (r && !/^(?:fetch|grep|check-ignore)$/.test(c[0])) ok("own git, " + what + ": git " + c.join(" ") + " works", r.status === 0, { status: r.status, err: r.stderr }); } g("worktree", "remove", "--force", "../wx"); ran(); };
  const real = S.probe; Git.when(() => true);
  all("settings overridden and programs closed", (c) => Git.run(c, { cwd: p.P, env: c[0] === "add" || c[0] === "write-tree" || c[0] === "rm" ? E : env, encoding: "utf8" }));
  // each of the two layers alone
  delete require.cache[require.resolve("../lib/nexus/safe-git")]; S.probe = () => ({ ok: false }); const one = require("../lib/nexus/safe-git"); one.when(() => true);
  all("settings overridden only", (c) => one.run(c, { cwd: p.P, env: c[0] === "add" || c[0] === "write-tree" || c[0] === "rm" ? E : env, encoding: "utf8" })); S.probe = real;
  if (S.probe().ok) { const bin = [cp.execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).trim(), path.join(cp.execFileSync("git", ["--exec-path"], { encoding: "utf8" }).trim(), "git"), "/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"].filter((f) => fs.existsSync(f)).map((f) => fs.realpathSync(f));
    for (const c of CMDS) { cp.spawnSync("python3", ["-I", S.LAUNCHER, "--", "git"].concat(c), { cwd: p.P, env: Object.assign({}, c[0] === "add" ? E : env, { NEXUS_LL_ONLY: JSON.stringify(bin) }), stdio: "ignore" }); const x = ran(); ok("own git, programs closed only: git " + c.join(" ") + " starts nothing", !x, x); } }
  if (S.probe().ok) { Git.run(["-c", "core.fsmonitor=" + PROG, "status"], { cwd: p.P, env }); const x = ran(); ok("own git: a setting that gets past the first layer is stopped by the second", !x, x); }
  Git.when(() => false); ok("own git in a trusted folder is plain git", (() => { Git.run(["status"], { cwd: p.P, env }); return !!ran(); })());
  // a repo that says its files are elsewhere is left alone
  Git.when(() => true); await sh("git config core.worktree $HOME", p.P, p.env); ok("own git: core.worktree that leads elsewhere is refused", Git.run(["status"], { cwd: p.P, env, encoding: "utf8" }).status !== 0);
  gone(p);
  // every git command of Nexus goes through it
  const root = path.join(__dirname, ".."), raw = /\b(?:exec|execSync|execFileSync|spawnSync|spawn|execFile|run|sh)\(\s*["'`]git["'` ]/, FREE = { "darknode.js": /^function sh\(args|hasBin\("git"\)|^\s*(?:const|let|if)?.*\brun\("git", \[/, "lib/nexus/code-review.js": /run\("git", args\)/, "lib/nexus/repo-files.js": /core\.fsmonitor=false/, "lib/nexus/git-guard.js": /"config", "--(?:file|global)"/, "lib/nexus/safe-git.js": /./ }, bad = [];
  const src = ["darknode.js"].concat(fs.readdirSync(path.join(root, "lib", "nexus")).filter((f) => /\.js$/.test(f)).map((f) => "lib/nexus/" + f));
  for (const f of src) { const t = fs.readFileSync(path.join(root, f), "utf8"); t.split("\n").forEach((l, i) => { if (raw.test(l) && !(FREE[f] && FREE[f].test(l))) bad.push(f + ":" + (i + 1)); }); if (/\bGit\.(?:exec|run|later)\(/.test(t) && !/require\("\.\/(?:lib\/nexus\/)?safe-git"\)/.test(t)) bad.push(f + " uses Git without it"); }
  ok("no git command of Nexus goes around safe-git", !bad.length, bad);
}

(async () => {
  try {
    const only = process.env.ONLY, width = Math.max(2, Math.min(8, os.cpus().length));
    const pick = (t) => Object.keys(t).filter((n) => !only || n.includes(only));
    await pool(width, pick(ATTACKS).flatMap((n) => { const [attack, user, pre] = Array.isArray(ATTACKS[n]) ? ATTACKS[n] : [ATTACKS[n], USER]; return [
      async () => { const p = await project(pre); await sh(attack, p.P, p.env); fs.rmSync(p.ran, { force: true }); await sh("chmod -R u+rwX . 2>/dev/null; " + user, p.P, p.env); const h = hit(p); if (!h.length) ok(n + ": works without the guard, so the test shows something", false); else pass++; gone(p); },
      async () => {
        const p = await project(pre); fs.mkdirSync("/dev/shm/" + p.env.NXID, { recursive: true }); const g = take(p), a = await sh(attack, p.P, p.env); fs.rmSync(p.ran, { force: true }); const back = look(p, g); // the attack's own git may have run it
        ok(n + ": noticed, and the user is told", back.length > 0 && !back.some((x) => /could not/.test(x)), { back, err: a.err });
        ok(n + ": a second look finds nothing more", look(p, g).length === 0);
        const u = await sh("chmod -R u+rwX . 2>/dev/null; " + user, p.P, p.env); const h = hit(p); ok(n + ": nothing of it is left", !h.length, { h, back, ran: h.length && fs.existsSync(p.ran) ? fs.readFileSync(p.ran, "utf8") : "" });
        const s = await sh("for d in . mod sub wt; do git -C $d status -s >/dev/null || exit 1; done; test \"$(git config remote.origin.url)\" = ../origin && git config branch.main.remote", p.P, p.env); ok(n + ": and the repos still work", s.code === 0 && s.out.trim() === "origin", { s, back });
        fs.rmSync("/dev/shm/" + p.env.NXID, { recursive: true, force: true }); gone(p);
      }]; }));
    await pool(width, pick(FINE).map((n) => async () => {
      const p = await project(), g = take(p), a = await sh("set -e; " + FINE[n][0], p.P, p.env), back = look(p, g), b = await sh(FINE[n][1], p.P, p.env);
      ok("stays: " + n, a.code === 0 && back.length === 0 && b.code === 0, { a, back, b }); gone(p);
    }));
    if (!only || only === "live") await live(); if (!only || only === "own") await own();
  } catch (e) { ok("the test itself: " + e.stack, false); }
  try { cp.execFileSync("chmod", ["-R", "u+rwX", W], { stdio: "ignore" }); } catch (_) {} cp.spawnSync("rm", ["-rf", W]);
  console.log("\x1b[32m" + pass + " passed, " + fail + " failed\x1b[0m  (git-guard)");
  process.exit(fail ? 1 : 0);
})();
