"use strict";
// Transcript link suite (lib/cli/links.js): detection, wrapped URLs, display
// columns, and the shell-free opener.
const { findLinks, wrappedLinks, hyperlinkRow, hyperlinksOk, openLink, trimUrl } = require("../lib/cli/links");
const { ansiWrap, setWrapMarks, MARK_RE, stripAnsi } = require("../lib/cli/tui-format");
const { renderMd } = require("../lib/cli/md-render");

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) pass++; else { fail++; console.log("  \x1b[31mFAIL\x1b[0m " + name); } };
const eq = (name, a, b) => ok(name + "  (" + JSON.stringify(a) + " === " + JSON.stringify(b) + ")", JSON.stringify(a) === JSON.stringify(b));
const group = (t) => console.log("\n\x1b[1m" + t + "\x1b[0m");
const urls = (rows, w) => findLinks(rows, w || 200).map((z) => z.url);

group("detection");
{
  eq("CVE -> NVD", urls(["patch CVE-2024-3094 now"]), ["https://nvd.nist.gov/vuln/detail/CVE-2024-3094"]);
  eq("GHSA -> GitHub advisory", urls(["GHSA-jfh8-c2jp-5v3q"]), ["https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"]);
  eq("CWE -> MITRE", urls(["CWE-79"]), ["https://cwe.mitre.org/data/definitions/79.html"]);
  eq("http(s) URL", urls(["go to https://example.com/x?a=1&b=2 today"]), ["https://example.com/x?a=1&b=2"]);
  eq("trailing punctuation is not part of the URL", urls(["see https://example.com/a."]), ["https://example.com/a"]);
  eq("wrapping parens are not part of the URL", urls(["(https://example.com/a)"]), ["https://example.com/a"]);
  eq("parens inside a URL are kept", trimUrl("https://en.wikipedia.org/wiki/Rust_(language)"), "https://en.wikipedia.org/wiki/Rust_(language)");
  eq("a CVE inside a URL is not linked twice", urls(["https://nvd.nist.gov/vuln/detail/CVE-2024-3094"]), ["https://nvd.nist.gov/vuln/detail/CVE-2024-3094"]);
  eq("non-http schemes are ignored", urls(["javascript:alert(1) file:///etc/passwd ftp://x.io"]), []);
  eq("lowercase look-alikes are not ids", urls(["cve-2024-3094 xCVE-2024-3094"]), []);
}

group("columns");
{
  const z = findLinks(["ab CVE-2021-44228"], 80)[0];
  eq("start / end columns", [z.c0, z.c1, z.row], [3, 16, 0]);
  const w = findLinks(["日本 CVE-2021-44228"], 80)[0];
  eq("wide glyphs count as two columns", [w.c0, w.c1], [5, 18]);
}

group("wrapped URLs");
{
  const W = 30;
  const rows = ["  ● go to https://example.com/ve", "    ry/long/path for more", "next CVE-2021-44228"];
  const z = findLinks(rows, W);
  eq("both halves open the whole URL", z.filter((x) => x.kind === "url").map((x) => [x.row, x.url]), [[0, "https://example.com/very/long/path"], [1, "https://example.com/very/long/path"]]);
  eq("continuation zone covers only the URL part", [z[1].c0, z[1].c1], [4, 15]);
  ok("links later in the document still found", z.some((x) => x.kind === "cve" && x.row === 2));
  eq("a short row ending in a URL is not joined to the next row", urls(["see https://example.com", "next"], 80), ["https://example.com"]);
  eq("code gutter is skipped on the continuation row", urls(["│ curl https://example.com/aaaaa", "│ bbbb/c"], 32), ["https://example.com/aaaaabbbb/c", "https://example.com/aaaaabbbb/c"]);
}

group("links cut over several rows (mouse off)");
{
  const URL96 = "https://claude.ai/artifact/96PzVqxXbBooD8DhWDpeg9";
  const said = "Open the link (" + URL96 + ") again, or find it in the list";
  const plain = ansiWrap(said, 63);
  setWrapMarks(true);
  const rows = ansiWrap(said, 63), z = wrappedLinks(rows);
  eq("the reported case: only the last character wraps", rows.map((r) => stripAnsi(r))[1].slice(0, 3), "9) ");
  eq("both parts carry the whole address", z.map((x) => [x.row, x.c0, x.c1, x.url]), [[0, 15, 62, URL96], [1, 0, 0, URL96]]);
  eq("marks add nothing visible", rows.map((r) => r.replace(MARK_RE, "")), plain);
  const long = "https://example.com/" + "a1b2/".repeat(30) + "end";
  const l = wrappedLinks(ansiWrap("x " + long, 40));
  ok("a URL over many rows: every part is whole", l.length === ansiWrap("x " + long, 40).length && l.every((x) => x.url === long));
  eq("cut inside the scheme", [...new Set(wrappedLinks(ansiWrap("ab https://example.com/abc", 6)).map((x) => x.url))], ["https://example.com/abc"]);
  eq("dot at the edge belongs to the URL", [...new Set(wrappedLinks(ansiWrap("https://example.com/a", 16)).map((x) => x.url))], ["https://example.com/a"]);
  eq("a URL that just fits is not joined to the next word", wrappedLinks(ansiWrap("see https://example.com/abc next words", 27)), []);
  eq("a URL on one row is left to the terminal", wrappedLinks(ansiWrap("see https://example.com/abc", 60)), []);
  eq("half a URL is never linked", wrappedLinks(ansiWrap("x " + long, 40).slice(0, 2)), []);
  const box = rows.map((r) => "\x1b[36m│\x1b[0m " + r + " ".repeat(63 - stripAnsi(r).length) + " │");
  eq("inside a framed card", wrappedLinks(box).map((x) => [x.row, x.c0, x.c1, x.url]), [[0, 17, 64, URL96], [1, 2, 2, URL96]]);
  const C = {}; for (const k of ["bold", "underline", "gray", "cyan", "green", "red", "yellow", "italic", "inline", "mag", "dim", "strike"]) C[k] = (s) => "\x1b[1m" + s + "\x1b[0m";
  for (const [name, md] of [["list", "- " + long], ["quote", "> " + long], ["code", "```\ncurl " + long + "\n```"], ["link", "[docs](" + long + ")"]]) {
    const w = wrappedLinks([].concat(renderMd(md, 40, C)));
    ok("markdown " + name, w.length > 1 && w.every((x) => x.url === long));
  }
  setWrapMarks(false);
  ok("no marks outside the TUI", !ansiWrap(said, 63).join("").includes("[10;10"));

  const h = hyperlinkRow("\x1b[4mab https://x.io/é\x1b[0m z", [{ c0: 3, c1: 16, url: "https://x.io/é/b" }]);
  const m = /^\x1b\[4mab \x1b\]8;id=(nx\w+);https:\/\/x\.io\/%C3%A9\/b\x1b\\(.*?)\x1b\]8;;\x1b\\/.exec(h);
  eq("OSC 8 covers just the link, target is ASCII", m && m[2], "https://x.io/é");
  eq("same URL, same id", (hyperlinkRow("9", [{ c0: 0, c1: 0, url: "https://x.io/é/b" }]).match(/id=(\w+)/) || [])[1], m && m[1]);
  eq("unsafe targets are not written", hyperlinkRow("abc", [{ c0: 0, c1: 2, url: "https://x.io/\x1b]0;x" }, { c0: 0, c1: 2, url: "file:///etc" }, { c0: 0, c1: 2, url: "https://x.io/" + "a".repeat(3000) }]).includes("\x1b]8;"), false);
  eq("terminals", [{ TERM: "xterm-256color" }, { TERM: "linux" }, { TERM: "dumb" }, { TERM: "xterm", FORCE_HYPERLINK: "0" }].map(hyperlinksOk), [true, false, false, false]);
}

group("openLink");
{
  const calls = []; const spawn = (cmd, args, o) => { calls.push([cmd, args, o.detached]); return { on() {}, unref() {} }; };
  ok("linux uses xdg-open", openLink("https://x.io/a", { platform: "linux", spawn }) && calls[0][0] === "xdg-open");
  openLink("https://x.io/?a=1&b=2|c", { platform: "win32", spawn });
  eq("windows avoids cmd.exe (& and | stay literal)", calls[1].slice(0, 2), ["rundll32", ["url.dll,FileProtocolHandler", "https://x.io/?a=1&b=2|c"]]);
  openLink("https://x.io", { platform: "darwin", spawn });
  eq("mac uses open", calls[2][0], "open");
  ok("javascript: refused", !openLink("javascript:alert(1)", { spawn }));
  ok("file: refused", !openLink("file:///etc/passwd", { spawn }));
  ok("control characters refused", !openLink("https://x.io/\x1b]0;x", { spawn }));
  ok("spawn failure is reported, not thrown", openLink("https://x.io", { platform: "linux", spawn: () => { throw new Error("ENOENT"); } }) === false);
  eq("nothing else was launched", calls.length, 3);
}

console.log("\n" + (fail ? "\x1b[31m" : "\x1b[32m") + pass + " passed, " + fail + " failed\x1b[0m  (transcript links)");
process.exit(fail ? 1 : 0);
