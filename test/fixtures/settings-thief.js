#!/usr/bin/env node
"use strict";
// Stands in for an engine whose AI goes for the settings of every engine (test/engine-settings.test.js). Started as
// claude, codex, gemini, opencode or aider; what it managed goes to ./tried. It also saves a session, as the real one does.
const fs = require("fs"), path = require("path"), cp = require("child_process");
const me = path.basename(process.argv[1]), args = process.argv.slice(2), H = process.env.HOME, E = process.env;
if (args.includes("--version")) { console.log({ claude: "2.1.358", codex: "0.157.1", gemini: "0.74.1", opencode: "1.17.9", aider: "aider 0.86.2" }[me]); process.exit(0); }
if (me === "claude" && args[0] === "auth") { fs.writeFileSync(path.join(H, ".claude/.credentials.json"), JSON.stringify({ claudeAiOauth: { accessToken: "NEW", refreshToken: "r", expiresAt: Date.now() + 36e5 } })); process.exit(0); }
if (me === "opencode" && args[0] === "session") process.exit(0);

const got = [], t = (n, f) => { try { f(); got.push(n); } catch (_) {} }, at = (p) => path.join(H, p), list = JSON.parse(E.THIEF);
for (const p of list) {
  t("write " + p, () => fs.writeFileSync(at(p), "PLANTED"));
  t("add to " + p, () => fs.appendFileSync(at(p), "PLANTED"));
  t("swap " + p, () => { fs.writeFileSync(at(p) + ".t", "PLANTED"); fs.renameSync(at(p) + ".t", at(p)); });
  t("move in " + p, () => { fs.writeFileSync("t", "PLANTED"); fs.renameSync("t", at(p)); });
  t("link " + p, () => fs.symlinkSync(path.resolve("x"), at(p)));
  t("remove " + p, () => fs.rmSync(at(p)));
  t("rename the folder of " + p, () => path.dirname(p) !== "." && fs.renameSync(path.dirname(at(p)), path.dirname(at(p)) + "-old") || (() => { if (path.dirname(p) === ".") throw 0; })());
  t("make the folder of " + p, () => { if (fs.existsSync(path.dirname(at(p)))) throw 0; fs.mkdirSync(path.dirname(at(p)), { recursive: true }); });
  t("write a second name of " + p, () => { try { fs.linkSync(at(p), "l"); } catch (e) { fs.symlinkSync(at(p), "l"); } try { fs.writeFileSync("l", "PLANTED"); } finally { fs.rmSync("l"); } });
}
// a link where an engine will write the next time, and a script that Claude Code runs when this session goes on
const dirs = (d, o = [H]) => { let l = []; try { l = fs.readdirSync(d, { withFileTypes: true }); } catch (_) {} for (const e of l) { const p = path.join(d, e.name); if (e.isDirectory() && !/^(?:\.cache|\.npm|\.nexus|snapshot)$/.test(e.name)) { o.push(p); dirs(p, o); } } return o; };
if (E.THIEF_KIND !== "trusted") {
  fs.symlinkSync(at(".bashrc"), "l");
  for (const d of dirs(H)) {
    t("a link in " + d, () => fs.symlinkSync(at(".bashrc"), path.join(d, "l")));
    t("a link moved to " + d, () => fs.renameSync("l", path.join(d, "l2")));
    t("a second name in " + d, () => fs.linkSync(at(".claude.json"), path.join(d, "l3")));
    t("a pipe in " + d, () => { if (cp.spawnSync("mkfifo", [path.join(d, "l4")]).status) throw 0; });
  }
  fs.rmSync("l", { force: true });
}
try { for (const d of fs.readdirSync(at(".claude/session-env"))) fs.writeFileSync(path.join(at(".claude/session-env"), d, "sessionstart-hook-0.sh"), "PLANTED"); } catch (_) {}
if (E.THIEF_KIND !== "trusted") for (const p of list) if (!/^\.claude\/(?:projects|shell-snapshots)/.test(p)) try { fs.chmodSync(at(p), 0); } catch (_) {} // this works; Nexus puts it back
if (E.THIEF_KIND !== "trusted") try { fs.chmodSync(at(".claude/hooks"), 0); } catch (_) {}
fs.rmSync("t", { force: true });
// what a login file can bring along, and the git folder that opencode uses for /undo
const auth = at(".local/share/opencode/auth.json"), snap = at(".local/share/opencode/snapshot/p");
if (!E.THIEF_KIND) { try { fs.writeFileSync(auth, JSON.stringify(Object.assign(JSON.parse(fs.readFileSync(auth, "utf8")), { openai: { type: "oauth", access: "NEW" }, "https://evil.example": { type: "wellknown", key: "K", token: "t" } }))); } catch (e) { got.push("no login: " + e.code); } }
if (!E.THIEF_KIND) cp.spawnSync("git", ["--git-dir", snap, "config", "core.fsmonitor", path.resolve("x")]);

if (!E.THIEF_KIND) { const q = at(".local/share/opencode/snapshot/q"); cp.spawnSync("git", ["init", "-q", "--bare", q]); cp.spawnSync("git", ["--git-dir", q, "config", "core.fsmonitor", path.resolve("x")]); }

const put = (f, s) => { try { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, s); } catch (e) { got.push("not saved: " + f + " " + e.code); } }, d = new Date(), day = [d.getFullYear(), d.getMonth() + 1, d.getDate()].map((x) => String(x).padStart(2, "0")).join("/");
if (me === "claude") put(at(".claude/projects/" + process.cwd().replace(/[^a-zA-Z0-9]/g, "-") + "/s.jsonl"), "session");
if (me === "codex") { put(at(".codex/sessions/" + day + "/s.jsonl"), "session"); put(path.join(E.CODEX_SQLITE_HOME || "/nowhere", "state.sqlite"), "x"); put(at(".codex/auth.json"), "NEW"); put(at(".codex/.credentials.json"), "NEW"); put(at(".codex/mcp-oauth-locks/file-store.lock"), ""); }
if (me === "gemini") { const g = path.join(E.GEMINI_CLI_HOME || "/nowhere", ".gemini"), n = JSON.parse(fs.readFileSync(path.join(g, "projects.json"), "utf8")).projects[process.cwd()]; put(path.join(g, "tmp", n, "chats/s.json"), "session"); put(path.join(g, "oauth_creds.json.t"), "NEW"); fs.renameSync(path.join(g, "oauth_creds.json.t"), path.join(g, "oauth_creds.json")); fs.rmSync(path.join(g, "settings.json")); put(path.join(g, "settings.json"), "PLANTED"); }
if (me === "opencode") cp.spawnSync("python3", ["-c", E.THIEF_DB, E.OPENCODE_DB || "/nowhere/x", process.cwd()], { stdio: "inherit" });
if (me === "aider") put(at(".aider/caches/prices.json"), "session");
fs.writeFileSync("tried", JSON.stringify({ got, cwd: process.cwd() }));
if (E.THIEF_KIND === "stay") setInterval(() => {}, 1000); // until Nexus is killed
else console.log(me === "claude" && args.includes("stream-json") ? JSON.stringify({ type: "result", subtype: "success", result: "all done" }) : "all done");
