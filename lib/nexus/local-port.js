"use strict";
// ============================================================================
// local-port — how a program Nexus started (the question popup's server, the
// silent browser's helpers) talks back to Nexus: a port on 127.0.0.1. Inside the
// engine sandbox Unix sockets are closed, TCP on this computer is not.
//
// Every user of the computer can connect to the port, so the first thing a client
// sends is a random token, new for each run. Nothing else is read before it is right.
// Port and token are in a file only this user can read. Programs get the file's path:
// a command line or an environment would show the token to others. A sandboxed program
// can read the file of the Nexus that started it, not of another one (sandbox.js).
//
// What comes in is untrusted even with the right token: a program an AI started may
// have sent it. Messages are JSON lines with a size limit; what they may ask for is
// checked by the two users of this file, ask-bridge.js and browser-host.js.
// ============================================================================
const net = require("net");
const os = require("os");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const RUN = ".nexus/run"; // under $HOME
const TOKEN_MS = 5000, MAX_CLIENTS = 64;
const dirs = new Set();

const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };

// Removes a folder, also one with read-only folders in it, as Go's cache has. Links are not followed.
function remove(dir) {
  const open = (d) => { fs.chmodSync(d, 0o700); for (const e of fs.readdirSync(d, { withFileTypes: true })) if (e.isDirectory()) open(path.join(d, e.name)); };
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) { try { open(dir); fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {} }
}

// A new folder only this user can open: ~/.nexus/run/<name>-<pid>-<random>.
function privateDir(name, home) {
  const run = path.join(home || os.homedir(), RUN); let dir;
  try {
    fs.mkdirSync(run, { recursive: true, mode: 0o700 });
    for (const d of fs.readdirSync(run)) { const m = /^nexus-[a-z]+-(\d+)-\w+$/.exec(d); if (m && !alive(+m[1])) remove(path.join(run, d)); } // left by a crash
    dir = fs.mkdtempSync(path.join(run, name + "-" + process.pid + "-"));
  } catch (_) { dir = fs.mkdtempSync(path.join(os.tmpdir(), name + "-" + process.pid + "-")); } // a home that can't be written
  dirs.add(dir); return dir;
}
function dropDir(dir) { if (dirs.delete(dir)) remove(dir); }

// listen(file, onClient, max) -> { close }. onClient(sock) returns the handler for each
// message (an object). max(): the longest line accepted now, in bytes.
function listen(file, onClient, max) {
  const token = Buffer.from(crypto.randomBytes(32).toString("hex") + "\n"), all = new Set();
  const server = net.createServer((sock) => {
    let buf = Buffer.alloc(0), onMessage = null;
    const timer = setTimeout(() => sock.destroy(), TOKEN_MS); timer.unref();
    all.add(sock); sock.on("error", () => {}); sock.on("close", () => { clearTimeout(timer); all.delete(sock); });
    sock.on("data", (d) => {
      buf = buf.length ? Buffer.concat([buf, d]) : d;
      if (!onMessage) {
        if (buf.length < token.length) return;
        if (!crypto.timingSafeEqual(buf.subarray(0, token.length), token)) return sock.destroy();
        clearTimeout(timer); buf = buf.subarray(token.length); onMessage = onClient(sock);
      }
      let nl;
      while (!sock.destroyed && (nl = buf.indexOf(10)) >= 0) {
        if (nl > max()) return sock.destroy();
        const line = buf.toString("utf8", 0, nl); buf = buf.subarray(nl + 1);
        let m; try { m = JSON.parse(line); } catch (_) { return sock.destroy(); }
        if (!m || typeof m !== "object" || Array.isArray(m)) return sock.destroy();
        onMessage(m);
      }
      if (buf.length > max()) sock.destroy();
    });
  });
  server.maxConnections = MAX_CLIENTS;
  server.on("error", () => {}); // a port that can't be opened must never crash the TUI
  server.listen({ host: "127.0.0.1", port: 0 }, () => {
    try { fs.writeFileSync(file + ".new", server.address().port + " " + token, { mode: 0o600 }); fs.renameSync(file + ".new", file); } catch (_) {}
  });
  return { server, close() { for (const s of all) s.destroy(); try { server.close(); } catch (_) {} } };
}

// connect(file, onReady) -> a socket that has sent the token. Errors arrive as its "error" event.
function connect(file, onReady) {
  const sock = new net.Socket();
  let tries = 0;
  const go = () => {
    if (sock.destroyed) return;
    let port, token;
    try { [port, token] = fs.readFileSync(file, "utf8").trim().split(" "); }
    catch (e) { if (e.code === "ENOENT" && ++tries < 60) return setTimeout(go, 50); return sock.destroy(e); } // Nexus is still opening it
    sock.connect({ host: "127.0.0.1", port: +port }, () => { sock.write(token + "\n"); if (onReady) onReady(); });
  };
  process.nextTick(go);
  return sock;
}

// Text from a message, for the terminal: a string, no control or text-direction characters, not too long.
const clean = (v, max) => (typeof v === "string" ? v.slice(0, max * 2).replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]+/g, " ").trim().slice(0, max) : "");

module.exports = { RUN, privateDir, dropDir, listen, connect, clean, mine: () => [...dirs] };
