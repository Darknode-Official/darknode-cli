"use strict";
// Proof of ownership for scanners started from a shell: the AI's run_command (and every other
// tool that reaches a shell) and the Nexus "!" escape. A scanner program (nmap, masscan,
// nuclei, ffuf, gobuster, nikto, zmap, rustscan, active amass, dnsrecon brute force...) runs
// only when every target on its command line passes the same check as `darknode scan`
// (ownership.js: this machine, or a domain proven with `darknode verify`).
//
// The command line is parsed the way default-guard.js parses argv: every bare argument and
// every flag value that names a host is a target, an unknown flag is a switch (so the word
// after it is checked too), and target lists, stdin and discovery modes are refused. When the
// targets cannot be determined (a shell variable, $(...), backticks, a heredoc, a pipe into
// the scanner, or a scanner started through another program such as xargs or docker) the
// command is refused. Ordinary commands that mention no scanner are not touched.
const DG = require("./default-guard");

// ---- scanner grammars ------------------------------------------------------------------
// spec: "t:" flags whose value is a host, "list:" flags that read targets from a file, stdin,
// a search engine or a whole network, "v:" flags whose value is not a host. Anything else is
// a switch. positional: "targets" (every bare argument), ["value", ...] fixed leading slots
// (a mode word or a port), then the rest are targets.
function G(positional, spec, extra) {
  const flags = {};
  for (const part of String(spec || "").trim().split(/\s+/).filter(Boolean)) {
    const k = part.indexOf(":"), kind = part.slice(0, k), names = part.slice(k + 1).split(",");
    for (const n of names) flags[n] = kind === "t" ? "t" : kind === "list" ? "list" : 1;
  }
  return Object.assign({ positional, flags }, extra || {});
}
const WEB = "v:-H,--header,--headers,-o,--output,-t,--threads,-w,--wordlist,-x,--extensions,-s,--status-codes,-b,--cookie,--cookies,-a,--user-agent,--useragent,--timeout,--delay,-m,--method,-X,-d,--data";
const SCANNERS = {
  nmap: Object.assign({}, DG.GRAMMAR.nmap, { family: "nmap" }),
  nuclei: { positional: "targets", flags: DG.NUCLEI_FLAGS },
  masscan: G("targets", "t:--range list:-iL,--includefile,-c,--conf v:-p,--ports,--rate,--max-rate,-oX,-oG,-oJ,-oL,-oB,-oD,--excludefile,--exclude,-e,--adapter,--adapter-ip,--adapter-port,--adapter-mac,--router-mac,--source-ip,--source-port,--ttl,--wait,--retries,--shards,--seed"),
  zmap: G("targets", "list:-w,--allowlist-file,--whitelist-file,-I,--list-of-ips-file,-C,--config v:-p,--target-port,--target-ports,-o,--output-file,-b,--blocklist-file,--blacklist-file,-r,--rate,-B,--bandwidth,-n,--max-targets,-N,--max-results,-t,--max-runtime,-c,--cooldown-time,-i,--interface,-S,--source-ip,-s,--source-port,-G,--gateway-mac,-M,--probe-module,-O,--output-module,-f,--output-fields,-P,--probes,-T,--sender-threads,--seed"),
  rustscan: G("targets", "t:-a,--addresses list:--config-path v:-p,--ports,-r,--range,-b,--batch-size,-t,--timeout,-u,--ulimit,--scan-order,--tries,-e,--exclude-ports,--resolver"),
  naabu: G("targets", "t:-host,-proxy list:-l,-list,-config,-uncover,-uq,-uncover-query,-ue,-uncover-engine v:-p,-port,-top-ports,-tp,-o,-output,-rate,-c,-timeout,-retries,-s,-scan-type,-eh,-exclude-hosts,-ef,-exclude-file,-ep,-exclude-ports,-nmap-cli,-r,-i,-interface,-source-ip,-sa"),
  httpx: G("targets", "t:-u,-target,-proxy,-http-proxy list:-l,-list,-config,-request,-rr v:-p,-ports,-o,-output,-path,-H,-x,-t,-threads,-rl,-rate-limit,-timeout,-retries,-mc,-fc,-ms,-fs,-r,-resolvers,-er,-ep,-sr,-srd"),
  ffuf: G("targets", "t:-u,-x,-replay-proxy list:-request,-input-cmd,-config v:-w,-H,-X,-d,-data,-b,-cookie,-o,-of,-od,-t,-rate,-p,-timeout,-maxtime,-maxtime-job,-recursion-depth,-e,-mc,-ml,-mr,-ms,-mw,-mt,-mmode,-fc,-fl,-fr,-fs,-fw,-ft,-fmode,-request-proto,-input-num,-input-shell,-mode,-acc,-acs,-sni,-cc,-ck,-scraperfile,-scrapers,-search,-debug-log"),
  gobuster: G(["value"], "t:-u,--url,-d,--domain,--proxy " + WEB + ",-U,--username,-P,--password,-p,--pattern,--exclude-length,--wildcard-length"),
  nikto: G("targets", "t:-h,-host,-url,-useproxy list:-config v:-p,-port,-o,-output,-Format,-F,-Tuning,-T,-C,-Cgidirs,-id,-Plugins,-root,-vhost,-timeout,-maxtime,-Display,-D,-evasion,-e,-mutate,-useragent,-ask,-404code,-404string"),
  dirb: G("targets", "t:-p v:-a,-c,-H,-o,-P,-u,-X,-x,-z", { firstOnly: true }), // dirb <url> [wordlist ...]
  dirsearch: G("targets", "t:-u,--url,--cidr,-p,--proxy list:-l,--urls-file,--stdin,--raw,--config,--proxy-list,--session " + WEB + ",-e,-i,--include-status,--exclude-status,-R,--max-recursion-depth,--subdirs,--format,--http-method,--wordlists"),
  feroxbuster: G("targets", "t:-u,--url,-p,--proxy,-P,--replay-proxy list:--stdin,--resume-from,--request-file " + WEB + ",-C,--filter-status,-S,--filter-size,-W,-N,-L,--scan-limit,--rate-limit,-T,--time-limit,--methods,-R,--replay-codes,--parallel,--depth"),
  wfuzz: G("targets", "t:-u,-p list:--recipe v:-w,-z,-e,-t,-s,-R,-X,-b,-d,-H,-f,-o,--hc,--hl,--hw,--hh,--sc,--sl,--sw,--sh,--ss,--hs,--filter,-m,--dump-recipe,--req-delay,--conn-delay,-V,-D,--field"),
  whatweb: G("targets", "t:--proxy list:-i,--input-file v:-a,--aggression,-U,--user-agent,-H,--header,--proxy-user,--log-verbose,--log-brief,--log-json,--log-xml,-p,--plugins,-t,--max-threads,--open-timeout,--read-timeout,--wait,--url-prefix,--url-suffix,--url-pattern,--color"),
  wpscan: G("targets", "t:--url,--proxy v:-e,--enumerate,-o,--output,-f,--format,--api-token,-U,--usernames,-P,--passwords,-t,--max-threads,--throttle,--request-timeout,--connect-timeout,--ua,--user-agent,--http-auth,--cookie-string,--cookie-jar,--detection-mode,--plugins-detection,--wp-content-dir,--wp-plugins-dir,--password-attack,--login-uri,--exclude-content-based"),
  katana: G("targets", "t:-u,-proxy list:-list,-l,-config v:-d,-depth,-o,-output,-H,-c,-p,-rl,-timeout,-f,-field,-ef,-em,-sf,-cs,-cos,-fs"),
  dalfox: G(["value"], "t:-u,--url,--proxy list:-b,--blind,--remote-payloads,--custom-payload v:-o,--output,-H,--header,-w,--worker,--delay,--timeout,-p,--param,--data,-X,--method,--cookie,--user-agent,--format"),
  sqlmap: G("targets", "t:-u,--url,-d,--proxy list:-r,-m,-l,-g,-c,--crawl v:-p,--data,--cookie,-A,--user-agent,-H,--headers,--level,--risk,--technique,--dbms,--os,--tamper,--threads,--batch-answers,-D,-T,-C,--prefix,--suffix,--time-sec,--union-cols,--output-dir,-o"),
  hydra: G("targets", "list:-M,-C v:-l,-L,-p,-P,-s,-t,-T,-w,-W,-o,-b,-m,-x,-e"),
  medusa: G("targets", "t:-h list:-H,-C v:-u,-U,-p,-P,-M,-m,-n,-t,-T,-O,-e,-r,-R,-w,-L,-f,-F,-b,-g,-v"),
  ncrack: G("targets", "list:-iL,-iX,-iN v:-U,-P,-p,-u,-oN,-oX,-oA,-T,-g,--user,--pass,--resume,--save,--connection-limit"),
  crackmapexec: G(["value"], "list:-H,--hash,--id v:-u,-p,-d,-k,-t,--threads,--timeout,--jitter,-x,-X,-M,-o,--port,--log"),
  netexec: null, nxc: null, // filled below
  enum4linux: G("targets", "v:-u,-p,-w,-s,-k,-K"), "enum4linux-ng": null,
  smbmap: G("targets", "t:-H,--host-file list:--host-file v:-u,-p,-d,-s,-P,-x,-r,-R,-A,--download,--upload,--delete"),
  dnsenum: G("targets", "t:--dnsserver v:-f,--file,-o,--output,--threads,-d,--delay,-p,--pages,-s,--scrap,-u,--update,-e,--exclude,--subfile,--timeout,-t"),
  fierce: G("targets", "t:--domain,--dns-servers,--range v:--subdomain-file,--subdomains,--traverse,--search,--delay"),
  dnsrecon: G("targets", "t:-d,--domain,-n,--name_server list:-r,--range v:-D,--dictionary,-t,--type,--threads,--lifetime,--db,-x,--xml,-c,--csv,-j,--json"),
  amass: G(["value"], "t:-d,-cidr,-addr list:-df,-asn,-config,-nf,-if v:-w,-wm,-o,-dir,-r,-rf,-tr,-trf,-max-dns-queries,-dns-qps,-timeout,-p,-bl,-blf,-ef,-include,-exclude,-log,-json,-min-for-recursive,-max-depth,-aw,-awm"),
  puredns: G(["value"], "list:-d,--domains v:-r,--resolvers,--resolvers-trusted,-w,--write,--write-wildcards,--write-massdns,-l,--rate-limit,-n,--wildcard-tests,-t,--threads"),
  dnsx: G("targets", "t:-d,-domain list:-l,-list v:-w,-wordlist,-r,-resolver,-o,-output,-t,-threads,-rl,-rate-limit,-retry,-a,-aaaa,-cname,-ns,-txt,-mx,-ptr,-soa"),
  hping3: G("targets", "t:-a,--spoof list:--rand-dest v:-p,--destport,-s,--baseport,-c,--count,-i,--interval,-t,--ttl,-d,--data,-E,--file,-w,--win,-I,--interface,-o,--tos,-N,--id,-M,--setseq,-L,--setack,-g,--fragoff,-m,--mtu,--scan"),
  "arp-scan": G("targets", "list:-l,--localnet,-f,--file v:-I,--interface,-t,--timeout,-r,--retry,-i,--interval,-B,--bandwidth,-b,--backoff,-S,--srcaddr,-T,--destaddr,-o,--ouifile,-O,--iabfile,-m,--macfile,-p,--snap,-P,--padding,-W,--pcapsavefile"),
  netdiscover: G("targets", "t:-r list:-l v:-i,-s,-c,-n,-F,-m"),
  nbtscan: G("targets", "list:-f v:-t,-b,-m,-s,-q"),
  unicornscan: G("targets", "list:-I v:-B,-c,-D,-e,-E,-F,-G,-h,-H,-i,-j,-l,-L,-m,-M,-o,-p,-P,-q,-r,-R,-s,-S,-t,-T,-u,-U,-w,-W"),
  zgrab: G([], "list:-f,--input-file v:-o,--output-file,-p,--port,-s,--senders,--timeout"), zgrab2: null,
  sslscan: G("targets", "list:--targets v:--sni-name,--xml,--certs,--pk,--pkpass,--timeout,--sleep,--connect-timeout"),
  sslyze: G("targets", "t:--https_tunnel list:--targets_in v:--json_out,--starttls,--xmpp_to,--sni,--cert,--key,--pass,--keyform,--mozilla_config"),
  testssl: G("targets", "t:--mx,--ip,--proxy list:--file,-iL v:-t,--starttls,--logfile,--jsonfile,--csvfile,--htmlfile,--outfile,-oL,-oJ,-oC,-oH,-oA,--add-ca,--openssl,--connect-timeout,--openssl-timeout,--severity,--sneaky"), "testssl.sh": null,
  nc: G("targets", "t:-s,-x list:-F v:-w,-p,-X,-i,-q,-I,-O,-T,-V,-M,-m", { firstOnly: true, when: "nc" }), ncat: null, netcat: null,
};
SCANNERS.netexec = SCANNERS.nxc = SCANNERS.crackmapexec;
SCANNERS["enum4linux-ng"] = SCANNERS.enum4linux;
SCANNERS.zgrab2 = SCANNERS.zgrab;
SCANNERS["testssl.sh"] = SCANNERS.testssl;
SCANNERS.ncat = SCANNERS.netcat = SCANNERS.nc;
const NAMES = Object.keys(SCANNERS);

// Programs that never run their arguments: a scanner's name in them is only text.
const BENIGN = new Set(("which whereis type man info tldr apropos whatis echo printf grep egrep fgrep rg ag ack cat bat less more head tail wc ls " +
  "file stat du cd pwd mkdir touch rm mv cp ln chmod chown diff sort uniq cut tr jq yq base64 md5sum sha1sum sha256sum " +
  "apt apt-get apt-cache dpkg rpm yum dnf pacman zypper apk brew snap flatpak pip pip3 pipx go cargo gem git curl wget hash").split(" "));
// Programs that start the program named after them (with their own options first).
const WRAPPERS = {
  sudo: "-u,-g,-C,-D,-h,-p,-r,-t,-U,-R,-T", doas: "-u,-C", env: "-u,-C,-S,--unset,--chdir,--split-string", nice: "-n,--adjustment",
  ionice: "-c,-n,-p,-t", nohup: "", time: "-f,-o", timeout: "-s,--signal,-k,--kill-after", stdbuf: "-i,-o,-e", command: "", exec: "-a",
  builtin: "", setsid: "", unbuffer: "", proxychains: "-f", proxychains4: "-f", torsocks: "-u,-p,-a,-P", tsocks: "", caffeinate: "-t,-w",
  chrt: "", taskset: "", sg: "", runuser: "-u,-g,-G", firejail: "",
};
const NEEDS_FIRST_ARG = new Set(["timeout", "taskset", "chrt", "sg"]); // timeout 30 nmap ..., taskset 0x1 nmap ...
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "busybox"]);
// with no target these read targets from standard input
const READS_STDIN = new Set(["nuclei", "httpx", "naabu", "katana", "dnsx", "zgrab", "zgrab2", "dalfox", "puredns", "feroxbuster", "zmap"]);
const INFO_ONLY = /^(--?(version|help|h|V|v|update|up|ut|update-templates|tl|tgl|list-templates|list-modules|list-scripts))$/;

const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// A script or Windows build of a scanner (a .py script, nmap.exe) is the same scanner.
const SCRIPT_EXT = "(?:\\.(?:py|pl|rb|sh|exe|bat|cmd|ps1|jar))?";
const MENTION = new RegExp("(^|[^\\w.-])(" + NAMES.slice().sort((a, b) => b.length - a.length).map(escRe).join("|") + ")" + SCRIPT_EXT + "(?=$|[^\\w.-]|:)", "i");
const mention = (s) => { const m = MENTION.exec(String(s || "")); return m ? m[2].toLowerCase() : ""; };
const base = (w) => {
  const b = String(w).replace(/\\/g, "/").split("/").pop().replace(/:[\w.-]*$/, "").toLowerCase();
  const s = b.replace(/\.(?:py|pl|rb|sh|exe|bat|cmd|ps1|jar)$/, "");
  return Object.prototype.hasOwnProperty.call(SCANNERS, b) ? b : s;
};
// Interpreters: "python3 <scanner>.py ..." runs the scanner; "python3 -c ..." runs code written inline.
const INTERPRETERS = new Set(["python", "python2", "python3", "perl", "ruby", "node", "php", "pwsh", "powershell"]);
const INLINE_CODE = /^(-[a-zA-Z]*[ce]|-E|--eval|--exec|-Command|-EncodedCommand|-r)$/i;
// Programs that copy, link or rewrite a file: given a scanner's binary they make a renamed copy.
const COPIERS = new Set(["cp", "mv", "ln", "install", "rsync", "cat", "dd", "tee", "base64", "xxd", "gzip", "gunzip", "zcat", "tar", "zip", "unzip"]);
// Programs that turn encoded text back into a script (base64 -d | sh).
const DECODERS = /^(base64|base32|basenc|xxd|uudecode|openssl|rev|gunzip|zcat|gzip|bzip2|bunzip2|xz|unxz|zstd|tr)$/;

// ---- a small POSIX shell lexer ------------------------------------------------------------
// -> { segments: [{ words: [{ text, dyn }], piped }], opaque }. opaque: parts of the command
// are produced at run time ($(...), backticks, <(...), heredocs), so its words are not final.
function lex(src) {
  const s = String(src || ""), segs = [];
  let seg = { words: [], piped: false }, word = null, opaque = false, skipNext = false;
  const endWord = () => { if (word) { if (skipNext) skipNext = false; else seg.words.push(word); word = null; } };
  const endSeg = (piped) => { endWord(); if (seg.words.length || seg.piped) segs.push(seg); seg = { words: [], piped: !!piped }; };
  const w = () => (word || (word = { text: "", dyn: false }));
  for (let i = 0; i < s.length; i++) {
    const c = s[i], n = s[i + 1];
    if (c === "\\") { if (n === "\n") { i++; continue; } w().text += n == null ? "" : n; i++; continue; }
    if (c === "'") { const j = s.indexOf("'", i + 1); w().text += s.slice(i + 1, j < 0 ? s.length : j); i = j < 0 ? s.length : j; continue; }
    if (c === '"') {
      w(); let j = i + 1;
      for (; j < s.length && s[j] !== '"'; j++) {
        if (s[j] === "\\" && j + 1 < s.length) { word.text += s[++j]; continue; }
        if (s[j] === "`" || (s[j] === "$" && s[j + 1] === "(")) opaque = true;
        if (s[j] === "$" || s[j] === "`") word.dyn = true;
        word.text += s[j];
      }
      i = j; continue;
    }
    if (c === "`" || (c === "$" && n === "(")) { opaque = true; w().dyn = true; w().text += c; continue; }
    if (c === "$") { w().dyn = true; w().text += c; continue; }
    if (c === "#" && !word) { const j = s.indexOf("\n", i); i = j < 0 ? s.length : j - 1; continue; }
    if (c === " " || c === "\t") { endWord(); continue; }
    if (c === "\n" || c === ";") { endSeg(false); continue; }
    if (c === "|") { if (n === "|") { endSeg(false); i++; continue; } if (n === "&") i++; endSeg(true); continue; }
    if (c === "&") { if (n === "&") { endSeg(false); i++; continue; } if (n === ">") { endWord(); i++; if (s[i + 1] === ">") i++; skipNext = true; continue; } endSeg(false); continue; }
    if (c === "(" || c === ")") { endSeg(false); continue; }
    if (c === "<" || c === ">") {
      if (n === "(") { opaque = true; endSeg(false); i++; continue; }        // <(...) / >(...)
      if (word && /^\d+$/.test(word.text) && !word.dyn) word = null;         // 2> : the fd number is not a word
      else endWord();
      if (c === "<") {
        seg.piped = true;                                                    // input redirect: stdin is a file
        if (n === "<") { opaque = true; i++; if (s[i + 1] === "<") i++; if (s[i + 1] === "-") i++; }  // heredoc / here-string
        if (s[i + 1] === ">") i++;
      } else { if (n === ">" || n === "|") i++; }
      if (s[i + 1] === "&") { i++; let j = i + 1; while (j < s.length && /[\d-]/.test(s[j])) j++; if (j > i + 1) { i = j - 1; continue; } }
      skipNext = true; continue;
    }
    w().text += c;
  }
  endSeg(false);
  return { segments: segs, opaque };
}

// ---- the check -----------------------------------------------------------------------------
const NMAPDIR_SET = /\bNMAPDIR["']?\s*=/i;
const refuse = (prog, reason, howTo) => ({ allow: false, program: prog, howTo,
  reason: (prog ? prog + " only runs against this machine or a target you have proven you own (darknode verify <domain>). " : "") + reason });

function skipWrapper(words, i) {
  const name = base(words[i].text), vflags = new Set(WRAPPERS[name].split(",").filter(Boolean));
  i++;
  if (name === "command" && words[i] && /^-[vV]/.test(words[i].text)) return -1; // command -v nmap: a lookup
  while (i < words.length) {
    const t = words[i].text;
    if (name === "env" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) { i++; continue; }
    if (t === "--") { i++; break; }
    if (t[0] === "-" && t.length > 1) { i += vflags.has(t) ? 2 : 1; continue; }
    break;
  }
  if (NEEDS_FIRST_ARG.has(name) && i < words.length) i++;
  return i;
}

async function checkTargets(prog, targets, own) {
  if (!targets.length) return refuse(prog, "This command names no target, so it would take its targets from somewhere else (standard input, a file, a whole network or the internet).");
  const checked = [];
  for (const t of targets) {
    if (!t) return refuse(prog, "An empty target cannot be checked.");
    const r = await own.check(t);
    if (!r.allow) return Object.assign(refuse(prog, r.reason, r.howTo), { target: t });
    checked.push({ target: t, scope: r.scope, domain: r.domain });
  }
  return { allow: true, program: prog, targets, checked };
}

// Only the first bare argument is a host; the rest are values (a wordlist, ports).
function firstOnly(prog, argv, flags) {
  const targets = []; let bare = 0;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a[0] !== "-" || a === "-") { if (a === "-") return { targets, refuse: prog + " - reads from standard input, so its targets cannot be checked." }; if (bare++ === 0) targets.push(a); continue; }
    const eq = a.indexOf("="), name = eq > 0 ? a.slice(0, eq) : a, kind = flags[name];
    if (kind === "list") return { targets, refuse: "'" + prog + " " + name + "' takes its targets from a file, so their ownership cannot be checked." };
    if (kind === undefined) continue;
    const val = eq > 0 ? a.slice(eq + 1) : argv[++i];
    if (kind === "t" && val != null) targets.push(val);
  }
  return { targets };
}

async function checkScanner(prog, args, seg, own) {
  const g = SCANNERS[prog];
  if (args.some((a) => a.dyn)) return refuse(prog, "It uses a shell variable or substitution, so its targets cannot be checked. Write the targets out.");
  const argv = args.map((a) => a.text);
  if (seg.piped) return refuse(prog, "Its standard input comes from a pipe or a file, which can carry targets, so they cannot be checked. Name each target on the command line.");
  if (argv.length && argv.every((a) => INFO_ONLY.test(a))) return { allow: true, program: prog, info: true };   // --version, --help
  if (!argv.length && !READS_STDIN.has(prog)) return { allow: true, program: prog, info: true };                 // bare: prints its usage
  if (g.when === "nc" && !argv.some((a) => /^-[A-Za-z]*z/.test(a)) && !argv.some((a, k) => k > 0 && a[0] !== "-" && /^\d+[-,]\d/.test(a))) return { allow: true, program: prog, client: true }; // a client connection, not a port scan
  if (prog === "amass") {
    const sub = argv.find((a) => a[0] !== "-") || "";
    if (!/^(enum|intel)$/.test(sub) || !argv.some((a) => /^--?(active|brute)$/.test(a))) return { allow: true, program: prog, passive: true };
  }
  if (prog === "dnsrecon") {
    const k = argv.findIndex((a) => a === "-t" || a === "--type"), types = k >= 0 ? String(argv[k + 1] || "") : (argv.find((a) => /^--type=/.test(a)) || "").slice(7);
    if (!/(brt|axfr|zonewalk|snoop|tld)/i.test(types) && !argv.some((a) => /^-(a|z)$/.test(a) || a === "-D" || a === "--dictionary")) return { allow: true, program: prog, passive: true };
  }
  if (prog === "gobuster") { const mode = (argv[0] || "").toLowerCase(); if (/^(s3|gcs)$/.test(mode)) return refuse(prog, "Its " + mode + " mode guesses other people's storage bucket names, which no proof can cover."); }
  let main = argv, tail = null;
  if (prog === "rustscan" && argv.includes("--")) { const k = argv.indexOf("--"); main = argv.slice(0, k); tail = argv.slice(k + 1); } // the part after -- goes to nmap
  let p;
  if (g.firstOnly) p = firstOnly(prog, main, g.flags || {}); // dirb <url> [wordlist], nc [opts] <host> <ports>
  else p = DG.parseTargets(prog, main, g);
  if (p.refuse) return refuse(prog, p.refuse);
  let targets = p.targets;
  if (tail) { const q = DG.parseTargets("nmap", tail); if (q.refuse) return refuse(prog, q.refuse); targets = targets.concat(q.targets); }
  return checkTargets(prog, targets, own);
}

async function checkSegment(seg, own, depth, named) {
  const words = seg.words;
  let i = 0;
  while (i < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i].text)) i++; // FOO=bar nmap ...
  while (i < words.length && Object.prototype.hasOwnProperty.call(WRAPPERS, base(words[i].text)) && !words[i].dyn) { i = skipWrapper(words, i); if (i < 0) return { allow: true }; }
  if (i >= words.length) { const m = words.map((x) => mention(x.text)).find(Boolean); return m ? refuse(m, "It is named in a variable or a wrapper, so its targets cannot be checked.") : { allow: true }; }
  const first = words[i], prog = base(first.text), rest = words.slice(i + 1);
  if (first.dyn) {
    // "$HOME/bin/tool" names its program after the last "/"; "$X" or "${N}ap" does not, so the
    // program could be any scanner.
    const tail = /\/([^/$`(){}]+)$/.exec(first.text);
    if (!tail) return refuse(named || "", "The program to run comes from a variable or a substitution, so Darknode cannot tell whether it is a scanner. Write the program name out.");
    if (Object.prototype.hasOwnProperty.call(SCANNERS, base(tail[1]))) return refuse(base(tail[1]), "Its path comes from a variable, so its targets cannot be checked. Run it by name with each target written out.");
  }
  if (SHELLS.has(prog) || prog === "eval") {
    const k = prog === "eval" ? -1 : rest.findIndex((x) => /^-[a-z]*c[a-z]*$/.test(x.text));
    const script = prog === "eval" ? rest.map((x) => x.text).join(" ") : k >= 0 && rest[k + 1] ? rest[k + 1].text : null;
    if (script != null) return depth > 4 ? refuse(mention(script), "The command nests too many shells to check.") : checkCommand(script, { ownership: own, _depth: depth + 1 });
  }
  // A shell reading a script from a pipe or a file, in a command that names a scanner: the
  // script is the text this command wrote or piped (printf 'nmap ...' | sh), so it is not checked.
  if ((SHELLS.has(prog) || prog === "source" || prog === ".") && named) return refuse(named, "It runs a script that this command writes or pipes in, so its targets cannot be checked. Run " + named + " directly with each target written out.");
  if (INTERPRETERS.has(prog)) {
    let j = 0;
    while (j < rest.length && rest[j].text[0] === "-" && !INLINE_CODE.test(rest[j].text)) j++;
    const script = rest[j];
    if (script && !INLINE_CODE.test(script.text) && Object.prototype.hasOwnProperty.call(SCANNERS, base(script.text))) return checkScanner(base(script.text), rest.slice(j + 1), seg, own);
    if (named) return refuse(named, "It is run through " + prog + ", so its targets cannot be checked. Run " + named + " directly with each target written out.");
  }
  if (COPIERS.has(prog) && rest.some((x) => Object.prototype.hasOwnProperty.call(SCANNERS, base(x.text)))) {
    const m = base(rest.find((x) => Object.prototype.hasOwnProperty.call(SCANNERS, base(x.text))).text);
    return refuse(m, "It copies or renames the " + m + " program, and a renamed scanner cannot be checked.");
  }
  if (Object.prototype.hasOwnProperty.call(SCANNERS, prog)) return checkScanner(prog, rest, seg, own);
  // A text-only program is fine, unless the scanner is handed to it as a setting it can run
  // (git -c alias.x='!nmap ...', apt-get -o ...=nmap).
  if (BENIGN.has(prog)) {
    const set = rest.find((x) => /[=!]/.test(x.text) && mention(x.text));
    return set ? refuse(mention(set.text), "It is passed to " + prog + " as a setting that can run it, so its targets cannot be checked.") : { allow: true };
  }
  if (prog === "find" && !rest.some((x) => /^-(exec|execdir|ok|okdir)$/.test(x.text))) return { allow: true };
  const m = rest.map((x) => mention(x.text)).find(Boolean);
  if (m) return refuse(m, "It is started through " + prog + ", so its targets cannot be checked. Run " + m + " directly with each target written out.");
  return { allow: true };
}

async function evaluate(command, opts) {
  const o = opts || {}, src = String(command == null ? "" : command);
  const lx = lex(src);
  // A scanner named in the raw text, or once quotes and escapes are removed (n'm'ap, n\\map).
  const named = mention(src) || lx.segments.map((sg) => sg.words.map((w) => mention(w.text)).find(Boolean)).find(Boolean) || "";
  // Checks that need no scanner name: the program comes from a variable, or decoded text runs as a script.
  let decoded = false;
  for (const seg of lx.segments) {
    if (!seg.piped) decoded = false;
    const w = seg.words.filter((x) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(x.text)), prog = w[0] ? base(w[0].text) : "";
    if (seg.piped && decoded && (SHELLS.has(prog) || INTERPRETERS.has(prog) || prog === "eval" || prog === "source"))
      return refuse(named, "It decodes text and runs it as a script, so what it runs cannot be checked.");
    if (DECODERS.test(prog) && (prog !== "openssl" || w.some((x) => /^(-d|-base64|base64|enc)$/.test(x.text)))) decoded = true;
  }
  // NMAPDIR points nmap at scripts and data files of the caller's choosing. Darknode removes it from
  // its own environment, so setting it again (FOO=, env, export, set, $env:) is refused, scanner or not.
  if (NMAPDIR_SET.test(src) || lx.segments.some((sg) => sg.words.some((x) => NMAPDIR_SET.test(x.text))))
    return refuse(named, "It sets NMAPDIR, which makes nmap load scripts and data files from a folder you choose, so what nmap runs cannot be checked.");
  if (!named && !lx.segments.some((sg) => sg.words.some((x) => x.dyn)))
    return { allow: true };                                  // no scanner named and no hidden program: not this guard's business
  const own = o.ownership || DG.defaultOwnership();
  if (lx.opaque && named) return refuse(named, "Part of the command is built when it runs ($(...), backticks, a process substitution or a heredoc), so its targets cannot be checked.");
  const scans = [];
  for (const seg of lx.segments) {
    const r = await checkSegment(seg, own, o._depth || 0, named);
    if (!r.allow) return r;
    if (r.scans) scans.push(...r.scans);                    // a nested sh -c / eval
    else if (r.checked) scans.push({ program: r.program, checked: r.checked });
  }
  return scans.length ? { allow: true, scans } : { allow: true };
}

// Every scanner the command would run, or the refusal, goes to the scan log (scan-log.js):
// the program, each target and its proof, never the command line itself.
function logDecision(r, entry) {
  const SL = require("./scan-log"), e = entry || "shell";
  if (!r.allow) return SL.record({ kind: "shell" + (r.program ? ":" + r.program : ""), target: r.target || "", decision: "refused", reason: r.reason, entry: e });
  for (const s of r.scans || []) for (const c of s.checked) SL.record({ kind: "shell:" + s.program, target: c.target, decision: "allowed", scope: c.scope, domain: c.domain, entry: e });
}

// -> Promise<{ allow, reason?, howTo?, program?, target?, scans? }>. opts.ownership: a checker
// (tests inject one). opts.entry: where the command came from (run_command, !, /watch, acp...).
async function checkCommand(command, opts) {
  const o = opts || {}, r = await evaluate(command, o);
  if (!o._depth && (!r.allow || r.scans)) try { logDecision(r, o.entry); } catch (_) {} // logging never changes the decision
  return r;
}

// The refusal as one line for a tool result or the transcript, with the proof steps when there are some.
function describe(r) {
  if (!r || r.allow) return "";
  const steps = r.howTo ? require("./ownership").instructions(r.howTo) : "";
  return "REFUSED: " + r.reason + (steps ? "\n" + steps + "\nthen run: darknode verify " + r.howTo.domain : "");
}

module.exports = { checkCommand, describe, lex, mention, SCANNERS };
