# Nexus Runtime — Architecture

> Checked against the tree on 2026-12-26 (v2.46.3). Claims are anchored to a file and a
> function name, because line numbers in `darknode.js` move with every change. If the tree
> and this document disagree, the tree is right and this document is the bug (see NX-001).
> The commands behind the counts are in §9.

Nexus is the agent runtime behind the DarkNode product line. It ships as the
`darknode` CLI (the binary is also installed as `nexus`). It is a dependency-free
Node program: a single-file **host** plus **extracted pure libraries**.

- **Product name:** Nexus. **Package:** `darknode-cli` (v2.46.3). **Bins:**
  `darknode` and `nexus`, both → `darknode.js` (`package.json` `bin`).
- **Active entry point:** `darknode.js` (`package.json` `main`), ~7300 lines.
- **Legacy:** the pre-extraction console `darknode-legacy.js` was removed (it was
  ungated and shipped the attack commands); `darknode.js` is the only entry.

## 1. Entry point & dispatch

Process entry is at the bottom of `darknode.js` (the `entry` section):

- `-v`/`--version` and `-h`/`--help` are answered directly.
- The binary name is detected via `path.basename(process.argv[1])`. Invoked as `nexus`,
  every command is scoped to the agent (`nexus run …` = `darknode nexus run …`) and a
  bare `nexus` goes straight to the TUI: `cli(["nexus","--tui"])`.
- A bare `darknode` opens the interactive menu; in engagement mode the menu is refused.
- Otherwise `cli(args)`.

Dispatch is two-stage:

1. `cli(args)` — handles `authz`, `verify` and `scanlog` early, applies the ownership guard
   to active scans (§4d), then checks `DARKNODE_ENGAGEMENT`: when set, **every** command is
   routed through the fail-closed engagement gate's allow-list; otherwise it falls through
   to `cliRun(args)`.
2. `cliRun(args, gate)` — the real command table. It tries the data-driven registry first
   (`CMD_MAP`, `lib/cli/registry.js`), then a long `else if (cmd === …)` chain. An unknown
   command gets the nearest real one suggested.

Top-level commands in `cliRun`: `scan`, `dns`, `whois`, `headers`, `cert`, `subs`, `nmap`,
`nuclei`, `subrecon`, `cve`, `fuzz`, `git`, `totp`, `hash`, `lab`, `update`, `genpass`,
`myip`, `ipinfo`, `hashfile`, `api`, `serve`, `tools`, `setup`, `init`, `docs`/`doc`,
`login`, `logout`, `whoami`, `policy`, `audit`, `report`, `savings`, `changelog`, `env`,
`deps`, `stats`/`loc`, `guard`, `capindex`/`capmap`/`caps`, `todo`/`todos`, `compliance`,
`marketplace`, `cron`, `doctor`, `mcp`, and the agent itself `nexus`/`code`/`ai`.

The **agent** is the `nexus` branch: subcommands `init`, `docs`, `setup`, `login`,
`run`/`supervise`/`loop` → `nexusRun()`, `overnight`, `agents`/`parallel` →
`nexusAgents()`, `bg`/`ls`/`attach`/`sessions`/`hub` → the background-session hub
(`lib/nexus/hub/`), `invariants`/`attest`/`bisect`/`whatbroke`/`shrink` → the self-check
tools, `serve` → `nexusServe()`, default → `aiCoder()`, which opens the TUI
(`nexusTui()`) or runs one task.

## 2. The agent loop

The local loops share one pattern: the model emits one JSON action per step
`{thought, action:"tool"|"final", tool, args}`; a tool runs; its **real** result
is appended as the next observation. Observations are never assumed. Claude Code, Gemini,
Codex, OpenCode and Aider run their own loop; Nexus starts them and reads their output (§3).

- **A — interactive TUI turn (primary).** In `nexusTui()`. No step limit by default; `stepCap`
  caps a turn at 20 steps and `lean` at 12. Stops on `action:"final"`, an interrupt, a
  repeated-call loop (`lib/nexus/loopguard.js`), a lean per-turn 8K-token budget, or the
  step ceiling. `run_command` observations are the real `{code, output}` from `coderShell`
  (`lib/nexus/shell-run.js`); `verify` runs the project's own tests. A request that is
  clearly about the files is sent back once if the model answers without looking.
- **B — compact sub-agent `ollamaExec`.** 15-step cap; used by `spawn_agents`,
  `nexus run`, `/plan run`, `/loop`, `/team`; same policy and danger gates.
- **C — headless one-shot in `aiCoder`.** 25-step cap (12 lean).
- **D — provider-agnostic native tool loop.** `lib/nexus/native-tools.js`
  `runNativeToolLoop`, `maxSteps` default 20; dependency-injected (`chat`, `dispatch`,
  `shouldStop`); returns `{finalText, calls, steps, messages, stopped, hitLimit}`;
  stops when the model returns no tool calls.
- **E — multi-level plan→execute→verify `nexusRun`.** `planGoal()` decomposes; a loop
  picks the next undone task, executes, then **verifies** with `verifyTask()`; `maxTries`
  1 (3 with `--overnight`); a `--until` wall-clock deadline is a time budget; state
  persisted to `.nexus/run.json`.
- **F — pure goal controller.** `lib/nexus/loop.js`: `loopDecision` stops on a
  trailing `GOAL-DONE` token or `round >= maxRounds`; `clampRounds` → 1..20,
  default 6.

**Stop conditions in one place:** model-signalled completion, step ceilings
(12/15/20/25), a lean per-turn token budget, an optional session cost cap
(`costCap`, `/budget`), and a run-level `--until` wall-clock budget.

## 3. Engine abstraction

One registry, one entry per backend: `lib/nexus/engines.js`, `ENGINES`.
Each entry declares `label, bin, install, kind, paid, ctx, model, models, caps,
args(prompt,opts), tips`, and optionally `acp`. `args(prompt,opts)` is the **only** place an engine's
CLI flags are built — this is the engine-isolation invariant (§7).

`kind` selects the driver: `"stream"` (Claude Code NDJSON), `"cli"` (spawn + read
stdout), `"local"` (in-process Ollama / OpenAI-compatible / native Anthropic loop).

Six engines (`ENGINE_ORDER`): `claude` (stream, paid), `gemini` (cli),
`codex` (cli), `opencode` (cli), `aider` (cli), `ollama` (local, free). Adding an
engine = adding one entry. `engineAvail` (`darknode.js`) treats `local` as
always available, else checks `hasBin`.

`opencode` and `gemini` also speak the Agent Client Protocol (`lib/nexus/acp-client.js`,
`/acp auto|off`): streamed text and tool calls, and the engine asks Nexus before it acts.
If the handshake fails, the turn falls back to the one-shot CLI run.

The `local` engine (`lib/nexus/ollama.js`, `ollamaChat`) fans out three ways:
- **Local Ollama** at `127.0.0.1:11434` (POST `/api/chat`; overridable via `OLLAMA_HOST`/`OLLAMA_PORT`).
- **Any OpenAI-compatible endpoint** when `DARKNODE_API_BASE`/`OPENAI_BASE_URL` set
  (`openaiCompatChat`).
- **Native Anthropic Messages API** for `claude-*` ids when `ANTHROPIC_API_KEY`
  present (`anthropicChat`) — an API-key path distinct from the `claude`
  CLI engine.

Model selection: `pickCoderModel` / `ensureCoderModel` auto-pulls
`qwen2.5-coder` (`DEFAULT_CODER`); `ensureDarknodeModel` builds a
persona from `lib/nexus/darknode.Modelfile` on top of `qwen2.5:7b-instruct`
(Qwen2.5-7B-Instruct, Apache-2.0; Ollama pulls the weights).

## 4. Governance & safety

There are **two parallel governance stacks**.

### 4a. Per-project policy + audit (always on in the coding loop)
`lib/governance/policy.js`. `POLICY_DEFAULTS`: `protectedPaths`
(`.env`, `*.pem`, `*.key`, `**/.ssh/**`, `**/secrets/**`, `**/.git/**`, …),
`deniedCommands`, `requireApprovalPaths`, `maxFilesPerTurn`, `blockSecrets:true`,
`allowNetwork`, `audit:true`. `policyCheck(policy, action)` is a **pure
verdict** `{allow, reason?, approval?}` — it does not throw. **The live TUI loop
makes it blocking**: on `!allow` the tool result becomes `"BLOCKED by policy"` and
the action never executes; `blockSecrets` is enforced on
writes and `maxFilesPerTurn` per turn.

**Audit chain** (`auditLog`, `auditVerify`): append-only,
`seq` + `prevHash` + per-record `sha256`, written to `.nexus/audit.jsonl`.
`auditVerify` detects edit/removal/reorder. A second HMAC-keyed implementation is
in `lib/governance/audit-log.js`.

### 4b. Signed-authorization engagement gate (opt-in; the S0 subsystem)
Activated by `DARKNODE_ENGAGEMENT=<id>` (checked in `cli()`).

- `lib/governance/authorization.js` — the authorization **envelope**
  `{record, signature}`. `record` carries client, agreement reference,
  in/out-of-scope assets, permitted action classes, testing window, emergency
  contact. **Attesting party:** `signature` is **Ed25519 over
  canonical(record)** by a trusted-authorizer key; the gate only verifies, never
  signs. Action classes: `["recon","scan","vuln-scan"]`. Targets:
  `parseTarget`/`parseScopeEntry` canonicalise IPv4 obfuscation and IDN via the
  WHATWG URL parser; `MIN_CIDR_BITS=16` rejects over-broad ranges. Everything **fails closed**.
- `lib/governance/engagement-gate.js` — `authorize(req)`; on any
  exception → `{allow:false, code:"GATE_ERROR"}`. Every decision is
  appended to the engagement audit file; **if the audit write fails,
  it refuses to run** (`AUDIT_FAILURE`). `guard(id,tool,argv,fn)`
  throws `GateDenied` on deny. `filterInScope` drops out-of-scope
  discovered hosts. `OFFLINE_COMMANDS` run ungated. Operator surface:
  `lib/governance/authz-cli.js` (`darknode authz …`).

### 4c. Unified gate (available, not yet the live path)
`lib/nexus/guardrails.js` `evaluateAction` composes `policyCheck` +
`classifyDanger` + `scanSecrets` into one `{decision: allow|ask|deny, risk,
reasons}` (escalation = strongest). It is **pure; the caller enforces**. It is
wired only to the `darknode guard` preview command. The live
TUI loop re-implements the same composition inline (§5) rather than calling it —
a consolidation opportunity tracked under NX-002.

### 4d. Default-posture guard (always on at the CLI verb layer)
`lib/governance/default-guard.js` + `ownership.js`. Active verbs (`scan`, `nmap`,
`nuclei`, `fuzz`, `subrecon`) run only when **every** target is this machine
(loopback, its own addresses, its own VM/container networks) or covered by a proof
of ownership from `darknode verify <domain>` (DNS TXT, covering subdomains, or a
`/.well-known/darknode-verify.txt` file, covering that host; stored in
`~/.darknode/ownership.json`, which is not trusted as proof: the record or file is
looked up again live before each scan, reused for 10 minutes). An IP address that is not
this machine is refused, even one a verified domain points at, and anything ending in
`/<bits>` is a range that runs only when all of it is on this machine. Every bare argument and every flag value that names a
host (`nmap -D/-S/-sI/--proxies`, `nuclei -u/-proxy`) is a target; an unknown flag is
taken as a switch, so the word after it is checked too. Target lists, stdin and
discovery (`nmap -iL/-iR/--resume`, broadcast/target scripts, `nuclei -l/-uncover`, a
piped stdin or no target for nuclei) are refused. There is no flag that skips it. Passive recon (`dns`, `whois`, `cert`,
`headers`, `subs`) is never blocked here. Wired at the top of `cli()` in
`darknode.js`, before engagement mode, so it fails the command with exit 2 before
any network touch; engagement mode's signed gate (§4b) is an extra layer on top, and
in engagement mode each ownership refusal is written to the engagement audit log.
**Scan log** (`lib/governance/scan-log.js`): every scan Darknode runs or refuses is one
JSON line in `~/.darknode/scan-log.jsonl` (`$DARKNODE_HOME`; mode 600; capped at about
1 MB, newest lines kept): `{ time, kind, target, decision, scope?/domain? | reason?, entry }`.
Written by `scanners.js` (scan, quickscan, fuzz), `shell-scan-guard.js` (`shell:<program>`
from run_command, agent tools, ACP, `!`, `/watch`) and `cli()` (nmap, nuclei, subrecon).
Only targets are logged, never the command line; a failed write never changes the decision.
`darknode scanlog [n]` reads it. Limit: the gate keeps Darknode from being the attack tool;
it cannot stop programs, scripts, aliases or AI agents the user runs outside Darknode.
`headers` and `cert` stay ungated because each is a single request (`headers` never follows
a redirect); `test/scan-log.test.js` holds both to one request per call.
`isLocalTarget()` stays in the same file for SSRF protection in the fetch tools.

## 5. Tool surface & the pre-exec gate

Canonical schemas: `lib/nexus/native-tools.js` (`TOOL_SCHEMAS`).
- **Files:** `read_file`, `write_file`, `edit_file`, `multi_edit`, `apply_patch`,
  `replace_in_files`, `undo_edit`, `notebook_edit`, `list_dir`, `make_dir`, `move`, `copy`,
  `delete`.
- **Shell/process:** `run_command`, `run_background`, `check_background`, `write_stdin`,
  `wait_for`, `stop_background`, `list_processes`, `sysinfo`, `git_tool`, `lint_format`.
- **Search/nav:** `search` (grep), `find` (glob), `code_search`, `repo_map`, `outline`,
  `find_symbol`, `find_references`, `module_graph`, `read_symbol`, `json_query`, `batch`.
- **Network/browser:** `http_fetch`, `web_search`, `view_image`, `browser_*` (the user's
  own open browser).
- **Agentic/meta:** `verify`, `remember`, `discover`, `todo_write`, `sessions`,
  `spawn_agents`; the TUI loop adds `ask_user`, `invariants`, `attest`, `bisect`,
  `explain_break` and `shrink`.
- **MCP tools** (`mcp__*`) merged dynamically.

Execution is inline in the TUI loop. **Before** any tool runs, the inline composite gate
fires: plan-mode block, permission rules (`permDecision`), destructive-command
`classifyDanger`, the scanner ownership guard (`lib/governance/shell-scan-guard.js`),
`policyCheck`, `blockSecrets` scan on writes, PreToolUse hook, and the approval prompt
(normal mode: file changes and commands; accept edits: commands). Only `!blocked` runs the
tool. Post-exec: PostToolUse hook and `auditLog`.

## 6. State

- **Per-turn history:** in-memory `oMsgs` (provider-shaped).
- **Session:** `.nexus/session.json` plus the `session.log` increments, via `saveSession()`,
  chmod-secured by `secureNexus`; restored at launch and by `/resume`.
- **Durable memory:** `.nexus/NEXUS.md` loaded into every system prompt
  (with AGENTS.md, CLAUDE.md, GEMINI.md or .cursorrules when present,
  `lib/nexus/instructions.js`); appended by the `remember` tool and `/dream`.
- **Run state:** `.nexus/run.json` (plan + task status/tries), `.nexus/report.md`.
- **Undo/redo:** git-tree checkpoints (`/undo`, `/redo`, `/rewind`).
- **Usage ledger:** `.nexus/usage.jsonl` → `/report`, `/savings`.
- **Audit:** `.nexus/audit.jsonl` hash chain (§4a). **Export:** `/export` markdown.
- **Machine state:** `~/.darknode/` (login tokens, Firebase config, setup marker,
  ownership proofs, scan log) via `readGlobal`/`writeGlobal` chmod 0600; `~/.nexus/`
  (`settings.json`, prompt history, `hub/` for background sessions).
- **Config:** `.nexus/config.json`, `mcp.json`, `hooks.json`, `commands/*.md`,
  `plan.json`, `index.json`, `snippets.json`, `permissions.json`, `team.json`, `cron.json`,
  `invariants.json`.

## 7. Design invariants (test-enforced)
- **Engine isolation** — a flag for one AI never reaches another; `args()` is the
  single source. `test/run.js` asserts no Claude-only flag appears in another
  engine's argv.
- **Least privilege** — file/command tools are `policyCheck`-gated before
  execution; an org floor at `~/.darknode/policy.json` can only be tightened.
- **Provenance** — every enforced action is appended to the hash chain; any edit,
  deletion, or reorder is detected by `auditVerify`.

## 8. Security capabilities — real vs. reference
**Real (live network/host actions):** port scan (real TCP + banner, `lib/toolkit/scanners.js`), DNS/whois/headers/cert/subs/subrecon, HTTP fuzzing,
external `nmap`/`nuclei` orchestration (in engagement mode through the
gate's `runExternal`), `vuln-scanner.js` (real https/tls/dns), `scanSecrets`
secret detection, `deps.js`/`envaudit.js`/`git-security.js` over real repo files,
and `report-generator.js` /
`compliance.js` verifiable artifacts (hash + optional HMAC).

**Reference/knowledge (data + guidance, no live action):** `threat-model.js` (STRIDE), and the offline catalogs
(`threat-intel-data`, `cve-lookup`,
`cloud-security`, `incident-response`, `forensics`, `compliance-data`).

**Isolation:** on Linux, `/sandbox` (`lib/nexus/sandbox.js`, `landlock.py`) runs engine turns
and the local agent's `run_command` under Landlock: no access to SSH keys, tokens or browser
profiles, writes limited to the project, the temp folder and engine state. The default
(`auto`) covers plan mode and untrusted repos only, the network stays open, and other
platforms have no sandbox beyond the destructive-command classifier. The `lab` Docker
helper binds containers to `127.0.0.1`.

## 9. Module inventory & measured counts
Measured 2026-12-26. The main modules, by area:
- `lib/nexus/` — **95** modules plus **7** in `hub/`. Engine/model: `engines.js`, `ollama.js`,
  `acp-client.js`, `engine-mcp.js`, `native-tools.js`, `parsers.js`, `codex-local.js`,
  `pricing.js`, `costsave.js`, `cheap.js`, `darknode.Modelfile`. Loop/orchestration:
  `loop.js`, `loopguard.js`, `local-loop.js`, `bgjobs.js`, `bg-cutoff.js`, `tools.js`,
  `edit.js`, `verify.js`, `repo-map.js`, `memory.js`, `todos.js`, `update.js`,
  `mcp-catalog.js`, `pipelines.js`, `project-bootstrap.js`, `dashboard.js`, `dash-view.js`,
  `changelog.js`, `ask-bridge.js`, `ask-defer.js`, `ask-mcp.js`, `darknode-mcp.js`, `hub/`
  (background sessions). Safety: `guardrails.js`, `jail.js`, `sandbox.js`, `landlock.py`,
  `url-guard.js`, `redact.js`, `tool-gates.js`. Code-intel: `capindex.js`, `code-radar.js`,
  `code-review.js`, `code-review-auto.js`, `code-diff-explain.js`, `code-search.js`,
  `review.js`, `smart-test.js`, `codestats.js`, `deps.js`, `envaudit.js`, `invariants.js`,
  `attest.js`, `bisect.js`, `explainbreak.js`, `shrink.js`. Security: `vuln-scanner.js`,
  `nmap-parser.js`, `git-security.js`, `report-generator.js`, `threat-model.js`,
  `incident-response.js`, `threat-intel-data.js`. (`methodologies.js`, `security-kb.js` and
  `ctf-helper.js` were removed when Darknode became defence-only in December 2026.)
- `lib/governance/` — `policy.js`, `security.js`, `authorization.js`, `engagement-gate.js`,
  `authz-cli.js`, `default-guard.js`, `ownership.js`, `verify-cli.js`, `scan-log.js`,
  `shell-scan-guard.js`, `audit-log.js`, `compliance.js`, `compliance-data.js`, `rbac.js`,
  `reporting.js`, `identity.js`, `usage.js`.
- `lib/toolkit/`, `lib/cli/` — security primitives and the CLI framework
  (dispatch registry, help reference, settings, styles, diff, validate, API server, data blobs).
- Totals: **180** `lib/**/*.js`. The separate, older repo `nexus` is not needed to run the CLI;
  a sibling checkout only adds the optional rows `/doctor` lists as Security RAG and Learning.

Reproduce:
```
find lib -name '*.js' | wc -l            # 180
ls lib/nexus/*.js | wc -l                # 95
grep -cE 'ok\(|eq\(' test/run.js         # 2110 lines with assertions
```

## 10. Testing & CI
```
npm test                                 # framework-free suite: test/run.js + test/*.test.js
node --check darknode.js lib/*/*.js test/*.js
```
`.github/workflows/ci.yml` runs `node --check` + `npm test` + a CLI smoke test on
Node 18/20/22; `.github/workflows/build-mac-cli.yml` builds the macOS binary.

`eval/` is the NX-008 evaluation harness (`node eval/harness.js --dry`): a
deterministic scorer, a provenance-gated task schema, per-seed cost/latency/token
metrics with mean+variance, and a reserved held-out set. It measures the agent
loop and security capabilities; no baseline is produced yet (needs real engine
runs). See `eval/README.md`.

`lib/nexus/finding-validate.js` is the NX-005 C3 finding-validation capability: it
re-confirms every reported finding against the cited evidence, normalises kinds,
deduplicates, and drops non-reproducing findings — the deterministic false-positive
gate the security-capability category depends on. Its measured FP-rate still
requires real engine runs on the harness above and is not yet produced.
