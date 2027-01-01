# Changelog

All notable changes to Darknode / Nexus. Format loosely follows
[Keep a Changelog](https://keepachangelog.com).

## [Unreleased] — since 2.46.3

### 2026-12-31
- **Changed:** `nexus --print` now runs in the sandbox by itself in a folder you haven't
  trusted (Linux). Scripts that push, use Docker, `gh` or an SSH key, or write outside the
  project there will stop working. To allow it, run `/trust` in Nexus in that folder once, or
  add `--no-sandbox` to the run. Nexus names what was blocked. Trusted folders, macOS and
  Windows are as before. This also counts for `nexus serve`, and `NEXUS_SANDBOX=off` doesn't
  turn it off.
- **Changed:** in the sandbox, on screen and with `--print`, the AI can no longer change the
  settings of your AI tools: hooks, MCP servers, plugins, skills, commands, permissions and
  instructions in `~/.claude`, `~/.claude.json`, `~/.codex`, `~/.gemini`, `~/.config/opencode`,
  `~/.aider` and the files beside them. They count in every project, also outside the sandbox.
  Sessions, history and logins work as before. `docs/NEXUS.md` lists what stays open and what
  doesn't work inside.
- The engines start in the sandbox when their folders were moved with `CLAUDE_CONFIG_DIR`,
  `CODEX_HOME` or the `XDG_` variables.
- In the sandbox, on screen and with `--print`, git settings that start a program, hooks and
  where git pushes to and pulls from are put back after every turn or run. This covers
  repos inside the project, submodules and worktrees. Nexus says what it put back, and
  keeps the replaced files in `~/.nexus/put-back`.
- Programs the AI started in the sandbox end with the run, and can't signal Nexus or your
  other programs (needs Linux 6.12; on an older one Nexus says that it isn't complete).
- If Nexus is killed during a run, git's settings are still put back, at the latest before
  the next start runs any git command.
- Nexus's own git commands no longer run programs named in the settings of a repo you
  haven't trusted, or of one the AI works on in the sandbox.
- The screen no longer draws a scrollbar down the right edge, so it isn't copied along with
  the text you select.
- `nexus --print --sandbox`: the AI can commit from a subfolder and from a git worktree.
- Each of those runs has its own package caches, deleted at the end, so nothing in them
  reaches your other projects. `cargo` and `go` can now fetch new packages inside.
- They no longer get tokens for git hosts and clouds from your environment.
- `/sandbox write <path>` opens a folder in the sandbox for your own hooks, on screen and
  with `--print`. When a hook is stopped for that reason, Nexus says so.
- `/sandbox` on screen now also closes Unix sockets and `io_uring`, in plan mode, in
  repos you haven't trusted and with `/sandbox always`. Before, an AI in the sandbox could
  still use `ssh-agent`, Docker, `gpg-agent`, systemd and D-Bus. Nexus says once what was
  blocked and what allows it. `docs/NEXUS.md` lists what stops working for each engine.
- Commands and background jobs of a local model run in the sandbox too. Its `sessions` and
  browser tools are off there.
- The question popup and the silent browser use a port on `127.0.0.1` with a random token
  for each run. The AI can ask you something there, and nothing else.
- The question popup now works with Gemini, and with Claude Code in plan mode.
- Fixed: with opencode or Gemini, a command that had `ask_user` in its text ran without
  approval, also in plan mode and past your deny rules.
- The first run of opencode or Aider in the sandbox no longer fails on missing folders.
- `nexus --print --sandbox "task"` fences the AI in for one run: it can write only the
  project, caches and its session, can't read your keys and tokens, and can't reach
  `ssh-agent`, Docker or `systemctl --user`. If the sandbox can't hold the run, nothing
  starts. Linux only.
- `nexus --print` never asks before it acts. In a folder you haven't trusted it now says
  so in one line on stderr.
- `nexus --print` exits with an error when one of your hooks blocks the prompt, and says
  why. Before, it exited with 0, as if the work was done.
- Trust now covers `node_modules` too: inside a trusted plugin or hook folder, and the
  committed ones next to it. A repo that has them asks for `/trust` once more.
- A repo you haven't `/trust`ed can no longer run commands through the engine you use.
  Its hooks, plugins, MCP servers, key helpers and commands for Claude Code, Codex,
  opencode and Gemini are left out, on screen, with `--print`, in `/agents`, in resumed
  sessions and in `nexus bg -- <engine>`. Your own setup keeps working. If those files
  change after `/trust`, they are held again.
- An engine version that can't leave a repo's setup out isn't started in such a repo:
  opencode 1.17.10 and newer, Aider, and old versions of the others. Nexus says why.
- The repo's `CLAUDE.md` or `AGENTS.md` still reaches the engine, as text marked untrusted.
- Repos you trusted before that have such files ask for `/trust` again once.
- Claude Code no longer starts the MCP servers in a repo's `.mcp.json` until you
  `/trust` that repo, on screen and with `--print`. Before, a cloned repo could run
  any command that way. Nexus names the servers it held back. Servers you added to
  Claude Code yourself keep working, even if the repo uses the same name.
- Trust now also covers `.mcp.json` files in the folders above, because Claude Code
  reads those too. If there is one, Nexus asks you to `/trust` again once.
- An MCP server that quits right after it starts no longer closes Nexus.

### 2026-12-30
- Silent browser. An AI no longer opens a window or takes focus while you work.
  `/browser silent` is the default, with `ask` and `visible` as the other choices.
  Browser MCP servers run headless with their own temporary profile, for every
  engine, and your config files are not changed. If the AI needs your real
  browser, Nexus asks first.
- Links an AI tries to open are shown in Nexus instead: press `o` to open one.
- `/browser show`, `/browser stop` and `/browser log`.
- MCP catalog: `chrome-devtools` added, with its usage statistics off. `playwright`
  is pinned to a tested version. `puppeteer` is removed because it is archived.
- Local models can use MCP servers that check their input strictly. Nexus was
  sending them a field of its own, and they refused the call.
- `darknode mcp` checks every engine file it downloads against a SHA-256 list that
  ships with the CLI, when it downloads the file and again before it runs. If a
  file does not match, it is not saved and not run. It used to run whatever
  darknode.ai sent.
- New engine versions now arrive with a CLI update, not every 12 hours. If the
  site has moved on, the listed version is fetched from GitHub.
- `darknode nexus setup` no longer runs Ollama's install script, which does not
  check what it downloads. It shows where to get Ollama, then downloads the local
  models once Ollama is installed.
- `/login` works again. It takes a one-time code from the Deck (Settings, Nexus
  CLI). The service that used to accept codes was never running, and the hints
  pointed at Google and GitHub sign-in, which need your own keys.
- The sign-in is now a Nexus key that can only check your plan and send the
  usage ping. An older saved sign-in is removed, and Nexus asks for a new code.
- `/login` asks what to call this computer, so you can tell it apart in the Deck
  when you sign one out. It suggests the computer's name. Change it, or leave it
  blank. Nothing is sent before you press Enter, and the name is not saved here,
  shown to a model or logged.
- `/logout` says how to remove the computer from your account too.
- Removed: `/login google`, `/login github` and `darknode login config`.
- Ctrl+X and Ctrl+S stop the running prompt every time. When that prompt came
  from the queue, further presses were refused until it finished.
- Pressing them again no longer brings the stopped prompt back in a loop.
- Extra Esc presses within a second of stopping a turn no longer undo its file
  changes. Esc Esc after that still rewinds.
- Local and API models no longer send a failed edit twice. Nexus keeps the edit
  that failed, and the model sends only the part that was wrong (`retry: true`).
  In a `multi_edit`, one bad edit no longer means sending all of them again.
- A corrected find that covers different lines from the failed one is refused, so
  the kept replacement cannot delete or double a line. Extra lines added around
  the same find are kept.
- Tested with a local model (qwen2.5-coder 7B): one failed `edit_file` and one
  failed `multi_edit`, each corrected with `retry`, and the file ended up right.
  The prompt told it which correction to send. Without that, small local models
  mostly sent the whole edit again, so expect a smaller saving from them.
- An edit with no replacement text is refused. It used to delete the matched text.
- The loop guard also catches failures that differ by a few words: it warns on the
  third and stops the turn on the sixth.
- Rewriting a whole file to change a few lines gets a note to use an edit next time.
- Every engine is told to fix only the part that failed (`/tight`, on by default).
- `/cheap status` shows the tokens saved by corrected edits.

### 2026-12-27
- `/marketplace list` shows installed packages, and install and remove refuse
  names that are not one plain folder name (#49).
- `/mode reset` turns the repo map off, which is its default.
- `/doctor` no longer warns about optional modules a normal install never has.
- The model is told that `ask_user` returns at once, so it ends its turn.
- `DARKNODE_WORKSPACE_KEY` holds the Deck workspace key for `darknode mcp`. A
  `dk_` key in `DARKNODE_API_KEY` still works there, a model key is never sent to
  the Deck, and a `dk_` key is never sent to a model provider.
- `/lean` says which of its limits apply only to local and API models.

### 2026-12-24 to 2026-12-25
- Long replies no longer slow the tab: finished steps keep their drawn rows
  (#46).
- With `/cheap` on, a new tab is named after its folder, so no model call is
  spent on the name (#47).

### 2026-12-22
- Model catalog: Opus 5.6 and Sonnet 5.6 replace the 5.5 versions; Opus 5.6 is
  the default for the Claude Code engine (#44).
- A link that wraps over several rows opens whole (#45).

### 2026-12-11 to 2026-12-13
- A message that starts with `#167` or similar is sent as a prompt, not saved as
  a note (#42). README describes the business use (#43).

### 2026-12-04 to 2026-12-05
- Active scans need proof that you own the target: `darknode verify`. Every scan
  is written to a log: `darknode scanlog`. Offensive tools removed, and scanners
  started through the shell go through the same gate. `nmap` script files are
  refused (#40). Known limits of the gate are documented (#41).
- CI actions updated (#4); a test guards TLS verification (#39).

### 2026-11-22 to 2026-11-26
- Agent Client Protocol transport for OpenCode and Gemini (`/acp`) and a Linux
  Landlock sandbox for engines and commands (`/sandbox`) (#35).
- An API endpoint set by a repo needs your trust first, and plan mode is
  read-only on every engine (#34).
- The local engine asks before it runs a command, unknown flags exit with code 2,
  and `--continue` / `-c` work (#36).
- Narrow windows wrap correctly (#37). Costs no longer double-count across
  restarts, and no dollar figure is shown on a subscription (#38).

### 2026-11-10 to 2026-11-15
- Fable 5.2 in the model catalog (#23).
- `/cheap` savers work on the Claude Code engine too, including the unused-skill
  trim and keep-warm (#24, #25, #28, #31).
- `/open` shows a full live view: conversation, terminal, files, agents, jobs,
  cost and session (#32).
- Fixes: `/btw` crash, condenser bar characters, a missed window resize, and
  Ctrl+X with a queued message (#26, #27, #29, #33).

### 2026-11-01 to 2026-11-07
- Background sessions: `nexus bg`, `nexus ls` and `nexus attach` (#18).
- A question from the agent no longer expires; the answer is sent as the next
  prompt (#22).
- When you are signed in, Nexus reports its version and OS at most every 6 hours;
  `/shareusage off`, `NEXUS_SHARE_USAGE=0` or `DO_NOT_TRACK=1` stops it (#19).
- A reply cut off with background agents still running is resumed (#20).
- Nexus has its own mark, header and activity line (#17). Narrow windows no
  longer clip text (#21).
- Audit fixes: a `darknode serve` crash, sign-in request forgery, command
  injection in system info, and updating on Windows (#16).

### 2026-10-22 to 2026-10-31
- `/open` dashboard, `/chat-clear`, `/codereview`, recaps, lossless `/cheap`, and
  Ctrl+X to send a queued message now.
- `/help <command>` prints a usage card. The saving tips moved from `/cheaper` to
  `/costtips`.
- The other engines can ask you questions through the same popup.
- Checkpoints and session saves are incremental, so sending a message is faster.
- About 100 fixes from two audit passes.

## [2.46.3] — 2026-10-21
- `ask_user`, `/btw`, `/mode` with a bypass mode, `/autocompact`, `/god-prompt`,
  `/vim`, `/terminal-setup`, an `/effort` slider and AI-named tabs.
- `find_references`, `module_graph` and `outline` tools; output redaction; a deny
  floor for destructive commands.
- Workflow that builds Linux and Windows binaries.

## [2.46.2] — 2026-10-19
- The policy gate also covers sub-agents, move and copy check the source path,
  and file tools stay inside the project.
- Suggestions for mistyped commands; `FORCE_COLOR` is honoured.

## [2.46.1] — 2026-10-17
- Exact list prices per model. Limits are off by default, and settings persist.
- Composer history, search, kill ring and undo.

## [2.46.0] — 2026-10-10
- `git_tool`, `lint_format`, `notebook_edit`, `view_image`, `browser` and `batch`
  tools; loop guard, stale-write guard and failure diagnosis.
- `/invariants`, `/attest`, `/bisect`, `/whatbroke` and `/shrink`, also as
  headless commands.
- Signed authorization files for scans, guardrails, an evaluation harness, a
  generated command reference and auto-update.

## [2.42.0 to 2.45.0] — August to September 2026

### Added — multi-AI
- Engine registry driving **six backends**: Claude Code, Gemini CLI, Codex CLI,
  OpenCode, Aider, Ollama. Per-engine `args()` is the single place each backend's
  flags are built, so a flag can never leak across engines.
- Gemini/Codex run in JSON output modes; real token counts parsed from their output.
- `/engine` picker, `/model` catalog picker, per-model pricing, estimated cost for
  the paid CLIs, and a `/team` multi-model workspace (architect -> builder ->
  independent reviewer, looping until the reviewer returns PASS).

### Added — enterprise
- Guardrails policy (`.nexus/policy.json`): protected paths, denied commands,
  per-turn write limit, secret-write blocking; enforced on the local agent and
  injected into Claude's instructions.
- Two-tier policy: an org floor at `~/.darknode/policy.json` a local policy can only
  make stricter, never weaker.
- Tamper-evident, hash-chained audit trail; `darknode audit verify` / `/audit verify`
  detect any edit, deletion, or reordering (non-zero exit for CI gates).
- `darknode policy` / `darknode audit` usable outside the TUI for CI and compliance.

### Added
- Output styles (`/style`), including custom `.nexus/styles/*.md`.
- Agent `remember` tool (durable NEXUS.md notes with dedup) and `discover` tool
  (keyword search over the agent's own toolset).
- Background bash: `run_background` / `check_background` tools, a `/jobs` list, and
  a status-bar indicator; jobs are guard/policy-checked and killed on exit.
- A neatly categorized `/settings` panel (aliases `/options`, `/config`).

### Added — quality
- Sign-in via a pairing code from the website (`/login`), first-run Ollama setup.
- Faster startup (memoized PATH-based tool detection), skippable boot, fuzzy command
  palette, word-level intra-line diffs, a richer theme system.

### Changed — architecture
- Extracted pure subsystems into `lib/` modules (engines, pricing, parsers, policy,
  security, styles, memory, tools, bgjobs, settings, ollama).
- Added a framework-free unit suite: `npm test`.
- CI workflow (`.github/workflows/ci.yml`) running check + tests + smoke on Node
  18/20/22.
