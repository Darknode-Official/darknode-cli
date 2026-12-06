# Responsible use

Darknode is for defending systems you own or are authorized to protect. It packages
defensive security tooling — port scanning of your own hosts, recon utilities,
auditing and detection helpers — into one console.

## The one hard rule

**Only use Darknode against systems you own.** Active scans enforce it: they run
only against this machine (loopback, its own addresses, its own VMs and containers)
or a domain you have proven you own with `darknode verify <domain>` (a DNS TXT
record, which covers subdomains, or a `/.well-known/darknode-verify.txt` file, which
covers that host). Scan verified domains by name: an IP address that is not this machine
is refused, even one the domain points at, and a range only runs when all of it is on this
machine.
Unauthorized scanning or access is illegal in most places and can cause real harm.

## What Darknode enforces, and what it cannot

Darknode refuses to point its own scanners (`scan`, `fuzz`, `/scan`, and nmap, nuclei and
other scanners it starts from `run_command`, agent tools, `!` and `/watch`) at targets you
have not proven you own, and records every scan it runs or refuses in
`~/.darknode/scan-log.jsonl` (read it with `darknode scanlog`). It cannot stop you running
other programs, scripts, aliases or AI agents on your own computer, and you remain
responsible for those. Single header requests (`headers`) and certificate checks (`cert`)
are ordinary web traffic and are not gated.

### Known limits of the scanner guard

The guard reads command lines. It is not a sandbox, and it misses four things:

- **Scanners it does not know.** It holds only the programs it has a grammar for: nmap, nuclei, masscan, ffuf, gobuster, nikto and the rest listed in `lib/governance/shell-scan-guard.js`. It does not hold:
  - a renamed or self-built scanner;
  - a scan written inline, such as a Python or shell loop that opens connections.
- **Scanners it cannot see.** It does not see a scanner started from a script file, an alias or a shell function. When it sees a scanner but cannot read its targets, it refuses the command. That covers targets in a variable, in `$(...)`, piped in, or passed through xargs or docker.
- **Where a verified name points.** Proof covers a domain name, not the addresses it resolves to. If you point a verified name at an address you do not own, a scan of that name reaches that address.
- **What a tool does on its own.** Some tools load extra code that can send requests to hosts the command line does not name:
  - nmap script files, script-argument files and data directories are refused, and `NMAPDIR` is cleared. nmap still looks up a script or category name in `~/.nmap/scripts` before its installed scripts. If it finds the name nowhere else, it also looks in a `scripts` folder in the current directory.
  - nuclei templates (`-t`) and similar plugins can also send requests to hosts the command line does not name.

## Ground rules

- **Ownership first.** Prove you own a target before any active testing.
- **Stay in scope.** Check only the hosts, ports, and applications you own or are
  authorized to protect.
- **Minimize impact.** Prefer non-destructive techniques. No denial-of-service, no
  data destruction.
- **Protect what you find.** Handle credentials, PII, and findings securely; report
  and delete responsibly.
- **Know the law.** You are responsible for complying with the laws that apply to
  you and your target.

## Nothing of your own to check yet?

Run a local practice target on this machine (`darknode lab`) instead of touching a live
system. The [OWASP](https://owasp.org/) guides explain what each check looks for.

## Reporting a problem

Found a security issue in Darknode itself? Contact the maintainer privately rather
than filing a public issue with exploit details.

---

*This is an independent project, provided as-is with no warranty. The author is not responsible for misuse. Use it to
defend systems you own or are authorized to protect.*
