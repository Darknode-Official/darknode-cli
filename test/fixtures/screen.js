"use strict";
const cp = require("child_process"), path = require("path"), NEXUS = path.join(__dirname, "..", "..", "darknode.js");
// The full screen in a terminal made by script(1); `steps` are [wait for, then type].
const screen = (w, engine, env, steps) => new Promise((res) => {
  const p = cp.spawn("script", ["-qec", "stty cols 200 rows 50; exec '" + process.execPath + "' '" + NEXUS + "' nexus --tui -e " + engine, "/dev/null"], { cwd: w.repo, env: Object.assign({}, w.env, { TERM: "xterm-256color" }, env), detached: true });
  let all = "", from = 0, i = 0, busy = false;
  const plain = (s) => s.replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b\][^\x07]*\x07/g, " ").replace(/\s+/g, " ");
  const end = () => { clearTimeout(limit); clearInterval(tick); try { process.kill(-p.pid, "SIGTERM"); } catch (_) {} setTimeout(() => { try { process.kill(-p.pid, "SIGKILL"); } catch (_) {} res({ text: plain(all), step: i }); }, 400); };
  const met = () => { const c = steps[i][0]; return typeof c === "function" ? c() : c.test(plain(all.slice(from))); }, limit = setTimeout(end, 40000);
  const look = () => { if (busy || i >= steps.length || !met()) return; busy = true; setTimeout(() => { const say = steps[i][1]; from = all.length; i++; if (i >= steps.length) return end(); if (say != null) p.stdin.write(say); setTimeout(() => { if (say && say !== "\r") p.stdin.write("\r"); busy = false; }, 400); }, 400); };
  const tick = setInterval(look, 150); p.stdout.on("data", (d) => (all += d)); p.on("error", () => res({ text: "", step: -1 }));
});
module.exports = screen;
