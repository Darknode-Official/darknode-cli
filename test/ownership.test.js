"use strict";
// Unit tests for ownership.js. Plain node:assert, no network: DNS, HTTP, clock and
// interfaces are injected. Run: node ownership.test.js
const assert = require("assert");
const O = require(process.env.OWNERSHIP_MODULE || "../lib/governance/ownership.js");

const IFS = {
  lo: [{ address: "127.0.0.1", netmask: "255.0.0.0", family: "IPv4" }],
  wlan0: [{ address: "192.168.1.20", netmask: "255.255.255.0", family: "IPv4" }],
  docker0: [{ address: "172.17.0.1", netmask: "255.255.0.0", family: "IPv4" }],
  vboxnet0: [{ address: "192.168.56.1", netmask: "255.255.255.0", family: "IPv4" }],
};
let clock = 1_000_000_000_000;
function make(dns = {}, files = {}, ifs = IFS) {
  return O.createOwnership({
    interfaces: ifs, now: () => clock, random: () => "a1b2c3",
    resolveTxt: async (n) => { if (!dns[n]) throw Object.assign(new Error("ENODATA"), { code: "ENODATA" }); return dns[n]; },
    fetchText: async (u) => files[u] || { status: 404, body: "" },
  });
}
const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test("hostOf strips scheme, port, path, userinfo and brackets", () => {
  assert.strictEqual(O.hostOf("https://user@Shop.Example.com:8443/a?b#c"), "shop.example.com");
  assert.strictEqual(O.hostOf("[::1]:22"), "::1");
  assert.strictEqual(O.hostOf("http://evil.com\\@127.0.0.1"), "evil.com");
  assert.strictEqual(O.hostOf("example.com."), "example.com");
});

test("this machine, its VMs and containers need no proof", async () => {
  const own = make();
  for (const t of ["localhost", "127.0.0.1", "127.9.9.9", "::1", "[::1]:8080", "http://localhost:3000/x", "192.168.1.20", "172.17.0.5", "192.168.56.101", "::ffff:127.0.0.1", "::ffff:7f00:1", "app.localhost"])
    assert.strictEqual((await own.check(t)).allow, true, t);
  assert.strictEqual((await own.check("127.0.0.0/8")).allow, true);
  assert.strictEqual((await own.check("172.17.0.0/24")).allow, true);
});

test("another LAN device, a public IP and a wide range are refused", async () => {
  const own = make();
  for (const t of ["192.168.1.1", "10.0.0.5", "8.8.8.8", "192.168.1.0/24", "0.0.0.0/0", "172.16.0.0/12", "2001:db8::1", "::ffff:8.8.8.8"])
    assert.strictEqual((await own.check(t)).allow, false, t);
});

test("a leading-zero octet is not read as this machine (inet_aton treats it as octal)", async () => {
  const own = make();
  for (const t of ["0127.0.0.1", "0177.0.0.1", "127.000.0.1", "192.168.056.101", "010.0.0.0/8"])
    assert.strictEqual((await own.check(t)).allow, false, t);
});

test("an IPv6 range is refused even when its base address is this machine", async () => {
  const own = make();
  for (const t of ["::1/0", "[::1]/64", "::1/128", "::ffff:127.0.0.1/96", "2001:db8::1/64"])
    assert.strictEqual((await own.check(t)).allow, false, t);
  assert.strictEqual((await own.check("[::1]:8080")).allow, true);
});

test("an unverified domain is refused with the steps to prove it", async () => {
  const r = await make().check("https://shop.example.com/login");
  assert.strictEqual(r.allow, false);
  assert.strictEqual(r.howTo.dns.name, "_darknode-verify.shop.example.com");
  assert.strictEqual(r.howTo.dns.value, "darknode-verify=a1b2c3");
  assert.strictEqual(r.howTo.file.url, "https://shop.example.com/.well-known/darknode-verify.txt");
  assert.ok(O.instructions(r.howTo).includes("_darknode-verify.shop.example.com"));
});

test("a non-domain name cannot be proven", async () => {
  for (const t of ["intranet", "printer.local-", "my_host.example.com"]) assert.strictEqual((await make().check(t)).allow, false, t);
  assert.strictEqual(make().tokenFor("not a domain").ok, false);
});

test("DNS proof on the domain covers it and its subdomains", async () => {
  const own = make({ "_darknode-verify.example.com": [["darknode-verify=", "a1b2c3"]] });
  assert.strictEqual((await own.verify("example.com")).method, "dns");
  for (const t of ["example.com", "www.example.com", "a.b.example.com:443"]) assert.strictEqual((await own.check(t)).allow, true, t);
  assert.strictEqual((await own.check("example.org")).allow, false);
  assert.strictEqual((await own.check("notexample.com")).allow, false);
});

test("a TXT record on the domain itself also counts; a wrong token does not", async () => {
  assert.strictEqual((await make({ "example.com": [["v=spf1 -all"], ["darknode-verify=a1b2c3"]] }).verify("example.com")).ok, true);
  assert.strictEqual((await make({ "_darknode-verify.example.com": [["darknode-verify=zzz"]] }).verify("example.com")).ok, false);
  assert.strictEqual((await make({ "_darknode-verify.example.com": [["xdarknode-verify=a1b2c3"]] }).verify("example.com")).ok, false);
});

test("file proof covers that exact host only", async () => {
  const url = "https://shop.example.com/.well-known/darknode-verify.txt";
  const own = make({}, { [url]: { status: 200, body: "darknode-verify=a1b2c3\n" } });
  assert.strictEqual((await own.verify("shop.example.com")).method, "file");
  assert.strictEqual((await own.check("shop.example.com")).allow, true);
  assert.strictEqual((await own.check("api.shop.example.com")).allow, false);
  assert.strictEqual((await own.check("example.com")).allow, false);
});

test("a file without the exact token line, or not 200, is not proof", async () => {
  const url = "https://example.com/.well-known/darknode-verify.txt";
  assert.strictEqual((await make({}, { [url]: { status: 200, body: "<html>darknode-verify=a1b2c3-not</html>" } }).verify("example.com")).ok, false);
  assert.strictEqual((await make({}, { [url]: { status: 302, body: "darknode-verify=a1b2c3" } }).verify("example.com")).ok, false);
});

test("an IP address is refused even when a verified domain points at it", async () => {
  let lookups = 0;
  const own = O.createOwnership({ interfaces: IFS, now: () => clock, random: () => "a1b2c3",
    resolveTxt: async (n) => { if (n === "_darknode-verify.example.com") return [["darknode-verify=a1b2c3"]]; throw new Error("ENODATA"); },
    resolveAddrs: async () => { lookups++; return ["203.0.113.7", "2001:db8::7"]; }, // ignored: addresses are never looked up
    fetchText: async () => ({ status: 404, body: "" }) });
  assert.strictEqual((await own.verify("example.com")).ok, true);
  assert.strictEqual((await own.check("example.com")).allow, true);
  for (const t of ["203.0.113.7", "[2001:db8::7]:443", "http://203.0.113.7/", "::ffff:203.0.113.7"]) {
    const r = await own.check(t);
    assert.strictEqual(r.allow, false, t);
    assert.match(r.reason, /does not prove you own the address/, t);
  }
  assert.strictEqual(lookups, 0);
});

test("anything ending in /<bits> is a range: refused unless all of it is on this machine", async () => {
  const own = make({ "_darknode-verify.example.com": [["darknode-verify=a1b2c3"]] });
  await own.verify("example.com");
  for (const t of ["example.com/24", "www.example.com/30", "localhost/24", "example.com:443/24", "203.0.113.0/24", "2001:db8::/64", "::1/128", "127.0.0.1/0", "0.0.0.0/0"]) {
    const r = await own.check(t);
    assert.strictEqual(r.allow, false, t);
    assert.match(r.reason, /range/, t);
  }
  for (const t of ["127.0.0.0/8", "127.0.0.1/32", "172.17.0.0/24", "192.168.56.0/24"]) assert.strictEqual((await own.check(t)).allow, true, t);
  assert.strictEqual((await own.check("https://www.example.com/24")).allow, true); // a URL path, not a range
});

test("a virtual interface unlocks its network only when that network is private", async () => {
  const pub = {
    lo: IFS.lo,
    docker0: [{ address: "203.0.113.1", netmask: "255.255.255.0", family: "IPv4" }], // public address on a bridge
    virbr0: [{ address: "10.0.0.1", netmask: "240.0.0.0", family: "IPv4" }],         // 0.0.0.0/4: wider than 10/8
    vboxnet0: [{ address: "100.64.5.1", netmask: "255.255.255.0", family: "IPv4" }], // CGNAT range counts
  };
  const own = make({}, {}, pub);
  assert.strictEqual((await own.check("203.0.113.1")).allow, true, "the interface's own address is this machine");
  for (const t of ["203.0.113.7", "203.0.113.0/24", "10.0.0.9", "8.8.8.8", "0.0.0.0/4"]) assert.strictEqual((await own.check(t)).allow, false, t);
  assert.strictEqual((await own.check("100.64.5.20")).allow, true);
  assert.strictEqual((await own.check("100.64.5.0/24")).allow, true);
  assert.strictEqual(O.isThisMachine("203.0.113.7", pub), false);
  assert.strictEqual(O.rangeOnThisMachine("203.0.113.0/25", pub), false);
});

test("a proof older than 30 days is checked again before it counts", async () => {
  const dns = { "_darknode-verify.example.com": [["darknode-verify=a1b2c3"]] };
  const own = make(dns);
  await own.verify("example.com");
  clock += 31 * 86400000;
  assert.strictEqual((await own.check("example.com")).allow, true); // still published: renewed
  delete dns["_darknode-verify.example.com"];
  clock += 31 * 86400000;
  assert.strictEqual((await own.check("example.com")).allow, false); // record gone: refused
  assert.strictEqual(own.list()[0].current, false);
});

test("a current DNS proof on the parent covers a host whose own file proof expired", async () => {
  const url = "https://shop.example.com/.well-known/darknode-verify.txt";
  const dns = {}, files = { [url]: { status: 200, body: "darknode-verify=a1b2c3" } };
  const own = make(dns, files);
  assert.strictEqual((await own.verify("shop.example.com")).method, "file");
  clock += 31 * 86400000;
  delete files[url];
  dns["_darknode-verify.example.com"] = [["darknode-verify=a1b2c3"]];
  assert.strictEqual((await own.verify("example.com")).method, "dns");
  const r = await own.check("shop.example.com");
  assert.strictEqual(r.allow, true);
  assert.strictEqual(r.domain, "example.com");
});

test("a proof written into the store by hand is not trusted: it is checked live", async () => {
  const store = O.memoryStore({ tokens: { "example.com": "a1b2c3" }, verified: { "example.com": { method: "dns", at: clock } } });
  const dns = {};
  const own = O.createOwnership({ store, interfaces: IFS, now: () => clock, random: () => "a1b2c3",
    resolveTxt: async (n) => { if (!dns[n]) throw new Error("ENODATA"); return dns[n]; }, fetchText: async () => ({ status: 404, body: "" }) });
  assert.strictEqual((await own.check("example.com")).allow, false);
  assert.strictEqual((await own.check("shop.example.com")).allow, false);
  dns["_darknode-verify.example.com"] = [["darknode-verify=a1b2c3"]];
  assert.strictEqual((await own.check("shop.example.com")).allow, true);
});

test("a removed record stops scans once the live answer expires, not after 30 days", async () => {
  const dns = { "_darknode-verify.example.com": [["darknode-verify=a1b2c3"]] };
  const own = make(dns);
  await own.verify("example.com");
  assert.strictEqual((await own.check("example.com")).allow, true);
  delete dns["_darknode-verify.example.com"];
  clock += O.LIVE_MS + 1;
  assert.strictEqual((await own.check("example.com")).allow, false);
});

test("one live answer is reused for a while, so a command with many targets looks once", async () => {
  let lookups = 0;
  const own = O.createOwnership({ interfaces: IFS, now: () => clock, random: () => "a1b2c3",
    resolveTxt: async (n) => { lookups++; if (n === "_darknode-verify.example.com") return [["darknode-verify=a1b2c3"]]; throw new Error("ENODATA"); },
    fetchText: async () => ({ status: 404, body: "" }) });
  await own.verify("example.com");
  lookups = 0;
  for (const h of ["a.example.com", "b.example.com", "example.com"]) assert.strictEqual((await own.check(h)).allow, true);
  assert.strictEqual(lookups, 1);
});

test("a file proof on a parent does not cover its subdomains, even live", async () => {
  const url = "https://example.com/.well-known/darknode-verify.txt";
  const own = make({}, { [url]: { status: 200, body: "darknode-verify=a1b2c3" } });
  assert.strictEqual((await own.verify("example.com")).method, "file");
  assert.strictEqual((await own.check("example.com")).allow, true);
  assert.strictEqual((await own.check("shop.example.com")).allow, false);
});

test("tokens are stable per domain and removable", async () => {
  const own = make();
  assert.strictEqual(own.tokenFor("Example.com").token, own.tokenFor("example.com").token);
  assert.strictEqual(own.remove("example.com").ok, true);
  assert.strictEqual(own.list().length, 0);
});

test("the file store writes a private file", () => {
  const fs = require("fs"), os = require("os"), path = require("path");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "own-")), file = path.join(dir, "sub", "ownership.json");
  const own = O.createOwnership({ file, interfaces: IFS, random: () => "t0k" });
  own.tokenFor("example.com");
  assert.strictEqual(JSON.parse(fs.readFileSync(file, "utf8")).tokens["example.com"], "t0k");
  if (process.platform !== "win32") assert.strictEqual(fs.statSync(file).mode & 0o077, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("a refused bare word, IP or range writes no token; a refused real domain does", async () => {
  let saves = 0, data = { tokens: {}, verified: {} };
  const store = { load: () => JSON.parse(JSON.stringify(data)), save: (d) => { saves++; data = JSON.parse(JSON.stringify(d)); } };
  const own = O.createOwnership({ store, interfaces: IFS, random: () => "t0k", resolveTxt: async () => { throw new Error("ENODATA"); }, fetchText: async () => ({ status: 404, body: "" }) });
  for (const t of ["somehost", "80", "8.8.8.8", "203.0.113.0/24", "2001:db8::/64", "192.168.0,1.1", "-x", ""]) {
    const r = await own.check(t);
    assert.strictEqual(r.allow, false, t);
    assert.strictEqual(r.howTo, undefined, t);
  }
  assert.strictEqual(saves, 0);
  assert.deepStrictEqual(data.tokens, {});
  const r = await own.check("shop.example.com");
  assert.strictEqual(r.allow, false);
  assert.strictEqual(r.howTo.domain, "shop.example.com");
  assert.deepStrictEqual(Object.keys(data.tokens), ["shop.example.com"]);
});

(async () => {
  let fail = 0;
  for (const [name, fn] of tests) {
    try { await fn(); console.log("  ok   " + name); } catch (e) { fail++; console.log("  FAIL " + name + "\n       " + (e && e.message)); }
  }
  console.log("\n" + (tests.length - fail) + " passed, " + fail + " failed");
  process.exit(fail ? 1 : 0);
})();
