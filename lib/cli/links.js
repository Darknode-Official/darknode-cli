"use strict";
// Clickable links in the Nexus transcript (NTUI-061).
//   /mouse on   Nexus gets the clicks itself and opens what findLinks reports.
//   /mouse off  (default) the terminal finds links on its own, one row at a time,
//               so a URL wrapped over two rows would open cut short. wrappedLinks
//               finds those and hyperlinkRow tags each part with the whole URL
//               (OSC 8) as the last step before a frame is painted.
//
//   findLinks(rows, width) -> [{ row, c0, c1, url, kind }]
//     rows   visible body rows, ANSI already stripped
//     width  the row width the transcript was wrapped to; a URL that reaches a
//            full row's edge continues on the next row and both parts open the
//            whole URL
//     c0/c1  0-based display columns, inclusive (wide glyphs count as 2)
//
//   openLink(url, { platform, spawn }) -> boolean
//     http(s) only; launches a fixed binary with an argv array (no shell), so a
//     model-written URL can never become a command.
const { charWidth, CUT, JOIN } = require("./tui-format");

const URL_RE = /https?:\/\/[^\s<>"'`\]\[{}|\\^]+/g;
const ID_RES = [
  { kind: "cve", re: /\bCVE-\d{4}-\d{4,7}\b/g, url: (m) => "https://nvd.nist.gov/vuln/detail/" + m },
  { kind: "ghsa", re: /\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b/g, url: (m) => "https://github.com/advisories/" + m },
  { kind: "cwe", re: /\bCWE-(\d{1,4})\b/g, url: (m, n) => "https://cwe.mitre.org/data/definitions/" + n + ".html" },
];
const URL_CH = /[^\s<>"'`\]\[{}|\\^]/;

// Trim what prose wraps around a URL: trailing punctuation, and a closing
// bracket that has no opener inside the URL ("(see https://x.io/a)").
function trimUrl(u) {
  for (;;) {
    const last = u[u.length - 1];
    if (/[.,;:!?*_~]/.test(last)) { u = u.slice(0, -1); continue; }
    if (last === ")" && (u.match(/\(/g) || []).length < (u.match(/\)/g) || []).length) { u = u.slice(0, -1); continue; }
    return u;
  }
}

// display column of each code-unit index in s (cols[i] = column where s[i] starts)
function columns(s) {
  const cols = new Array(s.length + 1); let c = 0, i = 0;
  for (const ch of s) { for (let k = 0; k < ch.length; k++) cols[i + k] = c; i += ch.length; c += charWidth(ch); }
  cols[s.length] = c;
  return cols;
}

// Leading decoration a wrapped continuation row starts with: indent, the
// answer bullet, a code gutter, a quote bar.
const LEAD_RE = /^[ ●│▎]*/;

function findLinks(rows, width) {
  const out = [];
  const W = Math.max(1, width | 0);
  const from = new Map(); // row -> code-unit index already consumed by a URL continued from above
  for (let r = 0; r < rows.length; r++) {
    const s = String(rows[r] || "");
    const cols = columns(s);
    const start = from.get(r) || 0;
    const taken = start ? [[0, start]] : [];
    let m; URL_RE.lastIndex = start;
    while ((m = URL_RE.exec(s))) {
      let url = trimUrl(m[0]);
      const a = m.index, b = a + url.length; // [a, b)
      if (url.length < 10) continue;
      taken.push([a, b]);
      const parts = [{ row: r, c0: cols[a], c1: cols[b] - 1 }];
      // a URL that runs to the edge of a full row was wrapped: follow it down
      let rr = r, edge = url === m[0] && b === s.trimEnd().length && cols[s.length] >= W - 1;
      while (edge && rr + 1 < rows.length) {
        const nx = String(rows[rr + 1] || "");
        const lead = (nx.match(LEAD_RE) || [""])[0].length;
        let k = lead; while (k < nx.length && URL_CH.test(nx[k])) k++;
        if (k === lead) break;
        const raw = nx.slice(lead, k), piece = trimUrl(raw), nc = columns(nx);
        url += piece; rr++;
        parts.push({ row: rr, c0: nc[lead], c1: nc[lead + piece.length] - 1 });
        from.set(rr, lead + piece.length);
        edge = piece === raw && k === nx.trimEnd().length && nc[nx.length] >= W - 1;
      }
      for (const p of parts) out.push(Object.assign(p, { url, kind: "url" }));
      if (rr > r) break; // the rest of this row is the URL; the next row resumes after it
    }
    for (const { kind, re, url } of ID_RES) {
      re.lastIndex = 0;
      while ((m = re.exec(s))) {
        const a = m.index, b = a + m[0].length;
        if (taken.some(([x, y]) => a < y && b > x)) continue; // inside a URL
        out.push({ row: r, c0: cols[a], c1: cols[b] - 1, url: url(m[0], m[1]), kind });
      }
    }
  }
  return out;
}

// URLs that ansiWrap cut over several rows, found from the marks it leaves.
//   rows  body rows with their ANSI (and marks) still in
//   ->    [{ row, c0, c1, url, kind }] one entry per part, each with the whole URL
// A URL whose other part is not in `rows` is left out: half a URL is never linked.
function wrappedLinks(rows) {
  const out = [];
  if (!rows.some((r) => r && String(r).includes(CUT))) return out;
  const parsed = rows.map((raw) => {
    let s = ""; const cuts = [], joins = [];
    for (const p of String(raw || "").split(/(\x1b\[[0-9;]*m)/)) {
      if (p === CUT) cuts.push(s.length); else if (p === JOIN) joins.push(s.length); else if (p[0] !== "\x1b") s += p;
    }
    return { s, cuts, joins, cols: columns(s) };
  });
  const used = new Set(); // "row:cut" already followed as the middle of a longer URL
  for (let r = 0; r < parsed.length; r++) for (const cut0 of parsed[r].cuts) {
    if (used.has(r + ":" + cut0)) continue;
    let p = parsed[r], rr = r, cut = cut0, a = cut;
    while (a > 0 && URL_CH.test(p.s[a - 1]) && !p.joins.includes(a)) a--;
    const pieces = [{ row: r, a, b: cut }];
    let whole = false;
    while (rr + 1 < parsed.length) {
      const edge = p.cols[cut], n = parsed[rr + 1];
      // the rest starts at the JOIN in the same table cell: the last one left of the cut
      const from = n.joins.filter((j) => n.cols[j] <= edge).pop();
      if (from == null) break;
      let k = from; while (k < n.s.length && URL_CH.test(n.s[k]) && !(k > from && n.cuts.includes(k))) k++;
      p = n; rr++; pieces.push({ row: rr, a: from, b: k });
      if (!(k > from && n.cuts.includes(k))) { whole = true; break; }
      cut = k; used.add(rr + ":" + k);
    }
    if (!whole) continue;
    const text = pieces.map((q) => parsed[q.row].s.slice(q.a, q.b)).join("");
    let m; URL_RE.lastIndex = 0;
    while ((m = URL_RE.exec(text))) {
      const url = trimUrl(m[0]), x = m.index, y = x + url.length, parts = [];
      let at = 0;
      for (const q of pieces) {
        const lo = Math.max(x, at), hi = Math.min(y, at + q.b - q.a), c = parsed[q.row].cols;
        if (hi > lo) parts.push({ row: q.row, c0: c[q.a + lo - at], c1: c[q.a + hi - at] - 1, url, kind: "url" });
        at += q.b - q.a;
      }
      if (url.length >= 10 && parts.length > 1) out.push(...parts);
    }
  }
  return out;
}

// Wrap display columns c0..c1 of a finished row in an OSC 8 hyperlink per zone. The id
// is derived from the URL, so the terminal treats all parts as one link and an unchanged
// row stays byte-identical between frames.
const MAX_LINK = 2000; // terminals drop longer targets (VTE: 2083)
function linkTarget(url) {
  try { url = url.replace(/[^\x00-\x7f]+/g, encodeURIComponent); } catch (_) { return ""; } // OSC 8 is ASCII only
  return /^https?:\/\/[\x21-\x7e]+$/i.test(url) && url.length <= MAX_LINK ? url : "";
}
function hyperlinkRow(row, zones) {
  const zs = zones.map((z) => ({ c0: z.c0, c1: z.c1, url: linkTarget(z.url) })).filter((z) => z.url).sort((a, b) => a.c0 - b.c0);
  if (!zs.length) return row;
  let o = "", c = 0, open = null;
  const close = () => { if (open) { o += "\x1b]8;;\x1b\\"; open = null; } };
  for (const p of String(row).split(/(\x1b\[[0-9;]*m)/)) {
    if (p[0] === "\x1b") { o += p; continue; }
    for (const ch of p) {
      const w = charWidth(ch);
      if (!open && w && zs.length && c >= zs[0].c0) {
        open = zs.shift(); let h = 5381;
        for (let i = 0; i < open.url.length; i++) h = (h * 33 ^ open.url.charCodeAt(i)) >>> 0;
        o += "\x1b]8;id=nx" + h.toString(36) + ";" + open.url + "\x1b\\";
      }
      o += ch; c += w;
      if (open && c > open.c1) close();
    }
  }
  close();
  return o;
}
// Terminals without OSC 8 ignore it; the bare Linux console and dumb terminals are
// skipped. FORCE_HYPERLINK=0 is the usual opt-out.
function hyperlinksOk(env) { return !/^(linux|dumb)$/.test(env.TERM || "") && env.FORCE_HYPERLINK !== "0"; }

function openLink(url, opts) {
  const o = opts || {};
  const u = String(url || "");
  if (!/^https?:\/\/[^\s]+$/i.test(u) || /[\x00-\x1f\x7f"]/.test(u)) return false;
  const platform = o.platform || process.platform;
  const spawn = o.spawn || require("child_process").spawn;
  const [cmd, args] = platform === "darwin" ? ["open", [u]]
    : platform === "win32" ? ["rundll32", ["url.dll,FileProtocolHandler", u]] // no cmd.exe: & | ^ in a URL stay literal
    : ["xdg-open", [u]];
  try { const ch = spawn(cmd, args, { stdio: "ignore", detached: true }); if (ch && ch.on) ch.on("error", () => {}); if (ch && ch.unref) ch.unref(); return true; } catch (_) { return false; }
}

module.exports = { findLinks, wrappedLinks, hyperlinkRow, hyperlinksOk, openLink, trimUrl };
