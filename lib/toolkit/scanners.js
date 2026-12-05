"use strict";
// The built-in active scanners: the TCP connect port scan (darknode scan, the menu scanner, the
// nmap fallback), the quick port check (Nexus /scan) and the content fuzzer (darknode fuzz, the
// menu fuzzer). Each one checks proof of ownership itself (ownership.js: this machine, or a
// domain proven with `darknode verify`) BEFORE it opens a connection, so every caller is
// covered, not only the CLI command path. A refusal returns an empty result carrying
// .refused = { reason, howTo } and opens no socket.
//
// opts.ownership: a checker from ownership.createOwnership (tests inject one); default = the
// ~/.darknode/ownership.json store. Output goes through callbacks, so the module prints nothing.
// opts.entry: where the scan came from (menu, cli, /scan...). Every decision, allowed or
// refused, is written to the scan log (scan-log.js) before any connection.
const net = require("net");
const http = require("http");
const https = require("https");

async function ownership(target, opts, kind) {
  const own = (opts && opts.ownership) || require("../governance/default-guard").defaultOwnership();
  const r = await own.check(target);
  require("../governance/scan-log").record({ kind, target, decision: r.allow ? "allowed" : "refused", scope: r.scope, domain: r.domain, reason: r.reason, entry: opts && opts.entry });
  return r.allow ? null : { reason: r.reason, howTo: r.howTo };
}
const refusedList = (refused) => Object.assign([], { refused });

// TCP connect scan. opts: { timeout=900, conc=250, onOpen(port, banner), onProgress(done, total, open) }
// -> Promise<number[]> open ports (in the order found)
async function tcpScan(host, ports, opts) {
  const o = opts || {}, refused = await ownership(host, o, "scan");
  if (refused) return refusedList(refused);
  const timeout = o.timeout || 900, conc = o.conc || 250, list = ports || [], open = [];
  let idx = 0, done = 0;
  const probe = (port) => new Promise((r) => {
    const s = new net.Socket(); let fin = false, banner = "";
    const end = (isOpen) => { if (fin) return; fin = true; try { s.destroy(); } catch (_) {} if (isOpen) { open.push(port); if (o.onOpen) o.onOpen(port, banner); } r(); };
    s.setTimeout(timeout);
    s.once("connect", () => { s.once("data", (d) => { banner = d.toString("utf8").replace(/[^\x20-\x7e]/g, " ").trim(); end(true); }); setTimeout(() => end(true), 150); });
    s.once("timeout", () => end(false));
    s.once("error", () => end(false));
    try { s.connect(port, host); } catch (_) { end(false); }
  });
  const worker = async () => { while (true) { const i = idx++; if (i >= list.length) return; await probe(list[i]); done++; if (o.onProgress) o.onProgress(done, list.length, open.length); } };
  await Promise.all(Array.from({ length: Math.min(conc, list.length) }, worker));
  return open;
}

// Quick connect check of a few ports at once (1.2 s each). -> Promise<number[]> sorted, with
// .unresolved when the name did not resolve.
async function quickScan(host, ports, opts) {
  const refused = await ownership(host, opts, "quickscan");
  if (refused) return refusedList(refused);
  return new Promise((resolve) => {
    const open = []; let done = 0;
    if (!ports || !ports.length) return resolve([]);
    ports.forEach((port) => {
      const sk = new net.Socket(); sk.setTimeout(1200);
      sk.once("connect", () => { open.push(port); sk.destroy(); }).once("timeout", () => sk.destroy())
        .once("error", (e) => { if (e && (e.code === "ENOTFOUND" || e.code === "EAI_AGAIN")) open.unresolved = true; })
        .once("close", () => { if (++done === ports.length) resolve(open.sort((x, y) => x - y)); });
      try { sk.connect(port, host); } catch (_) { if (++done === ports.length) resolve(open); }
    });
  });
}

// One GET, headers only. -> Promise<{ status, len, loc } | null>
function headReq(url, to) {
  return new Promise((res) => {
    let u; try { u = new URL(url); } catch (_) { return res(null); }
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request(u, { method: "GET", timeout: to || 8000, rejectUnauthorized: false, headers: { "User-Agent": "Darknode" } }, (r) => { const o = { status: r.statusCode, len: r.headers["content-length"] || "", loc: r.headers["location"] || "" }; r.destroy(); res(o); });
    req.on("timeout", () => { req.destroy(); res(null); });
    req.on("error", () => res(null));
    req.end();
  });
}

// Content fuzzer: GET base/<word> for every word, 25 at a time. opts: { onHit({ status, path, len, loc }) }
// -> Promise<{ base, found: [...] , refused? }>
async function fuzzPaths(baseUrl, words, opts) {
  const o = opts || {};
  let b = String(baseUrl || "");
  if (!/^https?:\/\//i.test(b)) b = "http://" + b;
  b = b.replace(/\/+$/, "");
  const refused = await ownership(b, o, "fuzz");
  if (refused) return { base: b, found: [], refused };
  const list = words || [], found = [];
  let idx = 0;
  const probe = async (w) => {
    const p = w.replace(/^\//, ""), r = await headReq(b + "/" + p, 8000);
    if (r && r.status && r.status !== 404) { const hit = { status: r.status, path: "/" + p, len: r.len, loc: r.loc }; found.push(hit); if (o.onHit) o.onHit(hit); }
  };
  const worker = async () => { while (true) { const i = idx++; if (i >= list.length) return; await probe(list[i]); } };
  await Promise.all(Array.from({ length: Math.min(25, list.length) }, worker));
  return { base: b, found };
}

module.exports = { tcpScan, quickScan, fuzzPaths, headReq };
