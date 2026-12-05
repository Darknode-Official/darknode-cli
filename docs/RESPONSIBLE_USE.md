# Responsible use

Darknode packages defensive security tooling — port scanning of your own hosts,
recon utilities, auditing and detection helpers — into one console. That is
powerful, and it comes with responsibility.

## The one hard rule

**Only use Darknode against systems you own.** Active scans enforce it: they run
only against this machine (loopback, its own addresses, its own VMs and containers)
or a domain you have proven you own with `darknode verify <domain>` (a DNS TXT
record, which covers subdomains, or a `/.well-known/darknode-verify.txt` file, which
covers that host). Scan verified domains by name: an IP address that is not this machine
is refused, even one the domain points at, and a range only runs when all of it is on this
machine.
Unauthorized scanning or access is illegal in most places and can cause real harm.

## Ground rules

- **Ownership first.** Prove you own a target before any active testing.
- **Stay in scope.** Touch only the hosts, ports, and applications you were
  authorized to test.
- **Minimize impact.** Prefer non-destructive techniques. No denial-of-service, no
  data destruction.
- **Protect what you find.** Handle credentials, PII, and findings securely; report
  and delete responsibly.
- **Know the law.** You are responsible for complying with the laws that apply to
  you and your target.

## No target? Practice legally

Use purpose-built labs instead of live systems:
[TryHackMe](https://tryhackme.com/) · [Hack The Box](https://www.hackthebox.com/) ·
[PortSwigger Web Security Academy](https://portswigger.net/web-security) ·
[OWASP](https://owasp.org/)

## Reporting a problem

Found a security issue in Darknode itself? Contact the maintainer privately rather
than filing a public issue with exploit details.

---

*This is an independent project, provided as-is with no warranty. The author is not responsible for misuse. Use it to
learn, to defend, and to test only what you are allowed to test.*
