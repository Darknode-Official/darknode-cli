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
