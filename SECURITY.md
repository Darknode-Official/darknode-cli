# Security Policy

## Reporting a vulnerability

Please report security issues privately rather than opening a public issue.
Use GitHub's **Report a vulnerability** (Security tab -> Advisories) so the report
stays confidential until a fix is available. Include steps to reproduce and the
affected version. We aim to acknowledge reports promptly and coordinate disclosure.

## Responsible use

Darknode is for defending systems you own or are authorized to protect. Its active scans
run only against this machine or targets you have proven you own (`darknode verify <domain>`),
and every scan it runs or refuses is recorded in `~/.darknode/scan-log.jsonl`
(`darknode scanlog`). It cannot stop you running other programs, scripts, aliases or AI
agents on your own computer; you remain responsible for those. Single header requests and
certificate checks are ordinary web traffic and are not gated. The full ground rules are in
[docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md).

## Scope

Reports about the tool itself are in scope: for example, the
Nexus agent bypassing its own guardrails, the audit chain failing to detect
tampering, secret redaction missing a credential class, or a command-injection
path in the CLI.

## Built-in safeguards

- **Guardrails** — the agent enforces `.nexus/policy.json` (protected paths, denied
  commands, per-turn write limits, secret-write blocking) before any file or command
  action, plus an org-level floor that a local config can only tighten.
- **Sandbox** — on Linux, `/sandbox` (Landlock) keeps engines away from SSH keys, tokens
  and browser profiles and limits writes to the project. The default covers plan mode and
  repos you have not trusted.
- **Destructive-command preflight** — shell commands are classified and blocked or
  flagged (`classifyDanger`).
- **Secret handling** — files are scanned for credentials before writing; with `/redact`
  on (off by default), secrets are masked before text is sent to a cloud engine.
- **Tamper-evident audit** — enforced actions are appended to a hash-chained
  `.nexus/audit.jsonl`; run `darknode audit verify` to check its integrity.

Verify your setup at any time with `darknode doctor`.
