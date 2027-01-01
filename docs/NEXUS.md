# Nexus — Complete Guide

Nexus is the AI coding agent inside Darknode CLI. It drives multiple AI engines
from one terminal interface: Claude, Gemini, Codex, OpenCode, Aider, and local
models via Ollama. This document explains the main features and how they work together.

> Every command and key, generated from the live command tables: [NEXUS-COMMANDS.md](NEXUS-COMMANDS.md) (`npm run docs` regenerates it). Inside Nexus, `/docs <words>` searches it, and the AI reads it automatically when you ask about Nexus itself.

---

## Starting Nexus

```bash
darknode nexus              # interactive TUI (full-screen terminal UI)
darknode nexus "fix the bug in auth.js"   # one-shot: do the task, print result, exit
darknode nexus -m opus      # start with a specific model
darknode nexus -y "add tests"   # one-shot with every file write and command approved
darknode nexus --new        # start blank (by default the last chat in this folder comes back)
```

Aliases: `darknode code`, `darknode ai` — all launch Nexus.

---

## Engines

An engine is a backend AI that does the actual work. Switch anytime with `/engine`.

| Engine | Command | What it is | Cost |
|--------|---------|------------|------|
| **claude** | `/engine claude` | Claude Code CLI (rich streaming, tools, sub-agents) | Subscription or API |
| **gemini** | `/engine gemini` | Google Gemini CLI (1M context window) | API |
| **codex** | `/engine codex` | OpenAI Codex CLI (gpt-5-codex, gpt-5, o4-mini) | API |
| **opencode** | `/engine opencode` | OpenCode — drives any provider you configure | API |
| **aider** | `/engine aider` | Aider — edit-focused, shows diffs | API |
| **ollama** | `/engine ollama` | Local models via Ollama — fully offline, free | Free |

Each engine has its own binary, install command, and supported models. Nexus
wraps them all behind the same interface: same slash commands, same TUI, same
cost tracking.

### Models

```
/model              show current model
/model opus         switch to Claude Opus
/model haiku        switch to Claude Haiku
/models             list all available models per engine (cloud tiers + local)
```

Cloud engines (Claude) support: `opus`, `sonnet`, `haiku`, `fable` (or full
names like `claude-opus-5-6`). Local engines list whatever you have pulled
(`ollama list`).

### /acp — Engines That Ask First

`/acp auto` (the default) runs OpenCode and Gemini over the Agent Client Protocol when
the installed version speaks it: live text and tool cards, real token counts, and the
engine asks Nexus before it acts, so plan mode, `/guard`, `/permissions` and the project
boundary apply. `/acp off` goes back to the classic one-shot run, which is also the
fallback if the handshake fails.

---

## The Agent Loop

When you give Nexus a task, the local agent loop works like this:

```
You: "add input validation to login.js"
  |
  v
System prompt (compressed, ~80 tokens) tells the model:
  - what tools are available
  - reply format: JSON with {thought, action, tool, args}
  - efficiency rules (minimize calls, chain commands)
  |
  v
Step 1: Model thinks, calls read_file{path: "login.js"}
  → File content returned (capped at 16K chars, 8K in lean mode)
  |
Step 2: Model thinks, calls edit_file{path, find, replace}
  → "ok" returned (not the whole file — saves tokens)
  |
Step 3: Model returns action:"final" with a summary
  → Done.
```

Key behaviors:
- **One action per step** — model calls one tool, reads the result, then decides next
- **Step limit** — a one-shot run stops after 25 steps (12 in lean mode). In the TUI there is no step limit by default: `/settings stepCap on` caps a turn at 20, lean mode at 12, and a loop guard stops a turn that repeats itself
- **Thought stripping** — the model's reasoning is displayed to you but stripped from context history (saves ~50-200 tokens per step)
- **Compact results** — tool results are plain strings, not JSON objects (`"ok"` not `{"ok":true}`)
- **Ambiguity check** — `edit_file` errors if the find string matches multiple locations (prevents silent corruption)

### Tools Available

**One-shot runs** on the local engine (`nexus -e ollama "task"`):
`read_file`, `write_file`, `edit_file`, `list_dir`, `run_command`

**Local agent in the TUI** (extended tool set). All of the above plus, among others:
- Editing: `multi_edit`, `apply_patch`, `notebook_edit`, `make_dir`, `move`, `copy`, `delete`
- Finding code: `search`, `find`, `code_search`, `repo_map`, `find_symbol`, `find_references`, `module_graph`, `outline`, `batch`
- Running: `run_background`, `check_background`, `stop_background`, `verify`, `lint_format`, `git_tool`, `sysinfo`, `list_processes`
- Checking its own work: `invariants`, `attest`, `bisect`, `explain_break`, `shrink`
- Web and images: `http_fetch`, `web_search`, `view_image`
- Session: `todo_write`, `remember`, `discover`, `ask_user`, `sessions`, `spawn_agents`

**Other engines** use their own native tools. Claude Code, Gemini, Codex and OpenCode also
get Nexus's `ask_user` and `sessions` tools through an MCP bridge.

---

## Modes

Toggle with **Shift+Tab** in the TUI.

| Mode | What it does |
|------|-------------|
| **Normal** | Asks before every file change and command (allow once, allow for this session, deny) |
| **Accept edits** (default) | File changes run without asking; commands still ask |
| **Plan** | Read-only: the model outlines the work, and file and system changes are blocked |
| **Bypass** | Never asks, and also waives the destructive-command guard. Not remembered between launches |

The approval prompt covers the local engine; engines on ACP ask for actions the guard
flags or that leave the project. Claude Code, Codex, Aider and engines on the classic
one-shot run do not stop to ask outside plan mode, so use plan mode, `/sandbox` or your
own permission rules there. `nexus --print` never asks for approval, with any engine. In a
folder you haven't trusted it runs in the sandbox (see [nexus --print](#nexus---print-never-asks)).

---

## Cost Saving

Nexus has a layered cost-saving system. Each feature is independent — stack them.

### /cowork — Two-Model Splitting

The biggest cost saver. Assigns a **strong** model (expensive, does real coding)
and a **weak** model (cheap or free, handles grunt work).

```
/cowork opus haiku                  Opus codes, Haiku does cheap tasks
/cowork opus ollama:qwen2.5-coder  Opus codes, local model does cheap tasks (FREE)
/cowork off                         single-model mode
```

**How it routes tasks:**

Every task hits a classifier (`isMechanical`):
- **Mechanical** → weak model: `run`, `test`, `lint`, `build`, `compile`,
  `commit`, `grep`, `find`, `read`, `diff`, `format`, `typecheck`, `install`
- **Not mechanical** → strong model: `implement`, `refactor`, `design`, `debug`,
  `fix`, `write`, `create`, `optimize`, `rewrite`

If the weak model is local (ollama:), mechanical tasks always go there — it's free.
If the weak model is a cheaper Claude tier, Nexus checks whether the token savings
outweigh the overhead of delegation before routing.

**Where cowork applies:**
- Main prompt → Claude Code runs on the strong model and uses the weak one for its small background calls
- Sub-agents (`/agents`) → each sub-task individually classified
- Task plans (`/plan`) → planning uses weak, tasks routed by type
- Auxiliary calls → commit messages, PR text and `/dream` use weak

### /lean — Minimal Output

```
/lean       toggle on/off
```

When on:
- Minimal output (no preamble, no recap), on every engine

Local and API models also get:
- Agent steps capped at 12 per turn
- Tool output truncated to 8K chars
- `read_file` capped at 8K chars (vs 16K)
- `@file` inline capped at 3K chars (vs 6K)
- Per-turn output budget: 8K tokens (auto-stops)
- `/compact` keeps the last 4 messages (vs 6)

### /cheap — Lossless Savings

```
/cheap          turn the lossless savers on (and the lossy limits off)
/cheap status   what is on, and your measured tokens and list-price cost
/cheap off      put your earlier settings back
```

Turns on only savings that cannot change answer quality: repeat cache, surgical edits,
tab titles and recaps made locally, name-only listing of skills you have not used for 30
days, a prompt prefix shared across folders, a hold on model switches that would throw
away a warm cache, and a keep-warm ping for a 1-hour prompt cache (up to 6 hours away).
It turns `lean`, `minimizeCalls`, `stepCap`, `trimOutput` and `autoCompact` **off**, and
leaves `/effort` as you set it. While it is on, tabs on the Claude engine are named after
the project folder.

For a further saving, add a local coworker:
```
/cowork opus ollama:qwen2.5-coder
```

### /effort — Thinking Level

```
/effort low       less thinking (mechanical work)
/effort medium    balanced
/effort high      deep reasoning (complex bugs)
/effort           slider: low, medium, high, xhigh, max, ultracode
```

Only applies to Claude engine (controls Claude's extended thinking).

### /budget — Hard Cost Cap

**Off by default (unlimited).** When off, no `--max-budget-usd` is sent to the
engine. Turn it on to cap spend; `/budget off` turns it back off.

```
/budget 5         cap session at $5 (saved)
/budget 0.50      cap at 50 cents
/budget off       remove the cap (unlimited — the default)
```

Enforced mid-turn — Claude stops if the budget would be exceeded. Your choice
is saved to `~/.nexus/settings.json` and restored next launch.

### Off-by-default limits & persistent settings

Every default that would *limit* your work ships **off**; turn on only what you
want. All toggles persist to `~/.nexus/settings.json` (atomic write) and reload
at launch. Precedence: an env var / CLI flag for this launch > the saved file >
the default.

| Setting | Default | Turn on | What it does when on |
| --- | --- | --- | --- |
| `budgetCap` | off | `/budget <n>` | hard spend cap (mid-turn) |
| `autoCompact` | off\* | `/settings autoCompact on` | aggressive compaction to save spend (cloud engines at 300K tokens, local at 60%); `/autocompact 40k` sets your own point |
| `minimizeCalls` | off | `/settings minimizeCalls on` | adds the "2–5 tool calls" nudge to the system prompt |
| `stepCap` | off | `/settings stepCap on` | caps the native loop at 20 steps/turn |
| `trimOutput` | off | `/settings trimOutput on` | trims tool output / elides tool history outside lean mode |
| `cache` | off | `/cache on` | serves an exact-repeat read-only answer for free |
| `map` | off | `/map on` | auto-injects a repo map to orient the agent |

\* `autoCompact` off still performs the **minimal safe** compaction needed to
keep a request from failing when the real context window is nearly full (local
engines and cloud engines alike at ~90% of the window) — that is
correctness, not a limit. The legacy `DARKNODE_COMPACT_AT` env still opts into
aggressive compaction at that token count (cloud engines). Protective safety features
(stale-write guard, `/guard`, `/sandbox` auto, permission modes, loop guard) stay
**on** — they protect you, they don't limit you. `/redact` is off until you turn it on.
Surgical edits (`/tight`) are also on by default.

`/settings` lists every setting with its live value and whether it came from the
default, the saved file, or an env var.

### /estimate — Pre-Send Cost Check

```
/estimate refactor the auth module to use JWT
```

Shows rough token count and cost before you send the prompt.

### /fallback — Rate-Limit Recovery

```
/fallback haiku
```

If the primary model hits a rate limit, the Claude engine auto-retries on the fallback model.

### /savings — What You Saved

```
/savings                     savings across recorded sessions, with a 30-day projection
/savings since 2026-12-01    only from that date
```

Reads `.nexus/usage.jsonl`. `/impact` is the same command. `/cost` and `/turns` cover the
current session.

---

## Multi-Engine Features

### /race — Run on Several Engines

```
/race explain the auth flow
```

Sends the same prompt to the current engine and other installed ones (up to three, 60
seconds each) at the same time. Shows every answer, fastest first.

### /ensemble — Best-of-All

```
/ensemble explain the auth flow
```

Like `/race`, but after collecting all answers, a synthesizer model combines
them into the single best answer.

### /bench — Speed Comparison

```
/bench explain the auth flow
```

Runs on the current engine, Claude (if installed) and the local engine, and reports a
speed/tokens/cost comparison table.

---

## Code Features

### /agents — Parallel Sub-Agents

```
/agents fix auth ;; add tests ;; update docs
```

Splits work into parallel sub-agents, each in its own git worktree. With `/cowork`,
mechanical tasks (tests, builds) go to the weak model automatically.

### /plan — Task Checklist

```
/plan refactor the database layer
/plan add write the migration      append a task
/plan done 2                       check task 2 off
/plan run                          work through the unfinished tasks
```

The AI breaks the goal into concrete tasks and shows you an editable checklist. Nothing
runs until `/plan run`, which executes the tasks one after another. With `/cowork`,
planning uses the weak model.

### /review — Second Opinion

```
/review              a different engine critiques the last answer
/review ollama       pick which engine
```

### /codereview, /ultrareview, /review-fast — Review Code

```
/codereview                  parallel reviewers on your changes; each finding is verified
/codereview high main        level: low, medium, high, xhigh, max · target: file, branch or PR number
/codereview --fix            apply the fixes (--comment posts them on the PR)
/ultrareview                 one rigorous, severity-ranked pass over the working diff
/review-fast                 rule-based check of changed code (no AI)
```

### /test and /verify — Tests

```
/test src/util.js    generate and run unit tests for a file
/verify              detect and run the project's own tests or build
/watch npm test      run a command; fix the code and re-run until it passes (5 tries)
```

### /commit — AI Commit Message

```
/commit              stage everything (git add -A) + commit with an AI-generated message
/pr                  write a PR title and body from the branch diff and open it with gh
```

### /diff — Show Changes

```
/diff                changes vs HEAD, coloured word by word
/diff file.js        diff a specific file
/diff --staged       staged changes only
```

### /undo / /redo — File Changes

```
/undo                revert the last turn's file changes
/redo                re-apply them
/checkpoints         list saved states
/rewind 2            restore checkpoint 2 (no number: the latest)
```

Nexus takes a git checkpoint before every turn that changes files, so this needs a git
repo. Only files Nexus changed are restored; your other edits stay.

### /explain — Code Explanation

```
/explain auth.js     explain how auth.js works
/explain             explain your uncommitted changes
```

### /blame — Git Blame

```
/blame file.js       who last changed the file's lines
```

---

## Context Management

### /compact — Compress History

```
/compact             summarize conversation, free context space
```

Summarizes the conversation and carries on from the summary plus the last few messages.
Automatic compaction is off by default, apart from the safety compaction near the real
window limit; `/autocompact auto|off|40k` changes that.

### /context — Show Usage

```
/context             show context window % used
```

Nexus warns once when usage passes 50%.

### /clear — Full Reset

```
/clear               clear all messages, start fresh
```

### @file — Inline File Content

```
@auth.js fix the validation bug
```

Tab-completes file paths. Inlines the file content into your prompt (capped at
6K chars, 3K in lean mode).

### /pin — Persistent File Context

```
/pin auth.js         keep auth.js in context every turn
/unpin auth.js       remove it
/pins                list pinned files
```

### /index — Local RAG

```
/index                             build a local search index of the project
/index where is login handled      find the code a question is about
```

Lets the local model auto-pull only relevant files instead of reading everything.

### /btw, /find, /pager — Look Without Interrupting

```
/btw what did we decide?   side question, answered from the conversation, never saved to it
/find retry                search the whole conversation, tool output included
/pager                     the last reply in full (/pager 1 = the newest tool output)
```

---

## Input Shortcuts

| Shortcut | What it does |
|----------|-------------|
| `@file` | Inline file content (Tab-completes) |
| `!cmd` | Run a shell command directly |
| `#note` | Save a note to memory |
| `\` at end of line | Continue on next line (multi-line input) |
| `Shift+Tab` | Cycle through modes (normal → accept edits → plan → bypass) |
| `Ctrl+O` | Expand/collapse output |
| `Alt+Enter` / `Shift+Enter` / `Ctrl+J` | Insert a newline (so does `\` then Enter) |
| `Up/Down` | Move between lines, then step through history (typed draft preserved) |
| `Ctrl+R` | Reverse-i-search history (Ctrl+R again = older · Enter accept · Esc cancel) |
| `Home`/`End`, `Ctrl+A`/`Ctrl+E` | Start / end of the current line |
| `Ctrl+←/→`, `Alt+B`/`Alt+F` | Jump a word · `Alt+Backspace` deletes a word back |
| `Ctrl+W`/`Ctrl+U`/`Ctrl+K` | Kill word back / to start / to end (fills the kill-ring) |
| `Ctrl+Y` | Yank the last kill · `Ctrl+_` undo |
| `Ctrl+G` | Edit the message in `$EDITOR` · `Ctrl+L` redraw |
| `Esc` | Interrupt a running turn · `Esc Esc` (idle) clears the buffer, or on an empty one undoes the last turn and brings its prompt back |
| `Ctrl+X` / `Ctrl+S` | Send a typed or queued prompt now, interrupting the turn (`Enter` queues it) |
| `Ctrl+C` | Interrupt / clear / again-to-exit · `Ctrl+D` exit on an empty line |
| `?` (empty buffer) | Show the keyboard help |
| `Wheel/PgUp/PgDn` | Scroll output |
| Paste | Multi-line kept; a large paste shows as `[Pasted text #N +X lines]`, expanded on send |
| `/` | Open command menu |

---

## Security & Policy

### /guard — Danger Classification

```
/guard                      show the setting
/guard enforce|warn|off     enforce is the default
```

Nexus classifies every `run_command` call:
- **Safe**: `ls`, `cat`, `grep`, `git status` — runs normally
- **Warn**: `rm -r`, `git push`, `sudo` — flagged in the approval prompt
- **Block**: `rm -rf /`, `fork bombs`, `:(){ :|:& };:` — blocked entirely

### /redact — Secret Masking

```
/redact              toggle — masks secrets before anything is sent to a cloud engine
```

### /sandbox — Fence Engines In

```
/sandbox auto        plan mode and repos you have not trusted (default)
/sandbox always      every turn
/sandbox off
/sandbox write <path>    open a folder or file for your own hooks (again: closes it)
```

This is for the screen. For a script, see `nexus --print` below.

Linux only (needs Landlock and `python3`). Where Landlock is missing, turns run without it.
Inside it, the engine and everything it starts:

- write only the project (not in plan mode), the temp folder, caches and what their session needs,
  not [the settings of your AI tools](#the-settings-of-your-ai-tools)
- can't read `~/.ssh`, `~/.gnupg`, cloud and CLI tokens, browser profiles or shell history
- can't use Unix sockets or `io_uring`, so no Docker, `ssh-agent`, `gpg-agent`, systemd, D-Bus or tmux

The network stays open, also to programs that listen on `127.0.0.1`. When something is
blocked, Nexus says once what it was and what allows it: `/trust` in a repo you trust, or
leaving plan mode. On a processor without a socket filter the rest of the sandbox stays on,
and Nexus warns that it is not complete.

What stops working inside it:

| | |
|---|---|
| Every engine | Docker, pushing with `ssh-agent`, signing with GPG, `systemctl`, desktop notifications, a local database reached by its socket, the AI's browser. Also `tsx` (use `node --import tsx`), `pm2` and Python's `multiprocessing.Manager` |
| Claude Code | nothing more |
| Codex | runs no commands in plan mode: its own sandbox can't start inside this one |
| opencode | nothing more |
| Gemini | nothing more. It shows no question popup in plan mode or in a folder it doesn't trust, and none with `/acp off` |
| Aider | nothing more. It has no question popup |
| A local model | the `sessions` and browser tools, because they work outside the sandbox |

What you type yourself (`!`, `/verify`, `/bisect`) is not sandboxed.

Git settings are put back after every turn, see [below](#what-the-ai-changes-in-git). A
background command the AI started in the sandbox ends with the turn.

**The question popup.** An engine asks you through a port on `127.0.0.1` with a new random
token for each run. Nexus checks the token before it reads anything else. A message can only
ask a question or show a link: it can't approve anything, run a command or open a page.

### nexus --print Never Asks

```
nexus --print "task"                the AI acts without asking: in the sandbox, or as you
                                    in a folder you trusted with /trust
nexus --print --no-sandbox "task"   as you, in any folder
nexus --print --sandbox "task"      in the sandbox in any folder, or not at all
```

`--print` is for scripts, so there is nobody to ask. The AI can change files and run any
command your account can. Only the local engine keeps back pushes, `sudo`, `rm -r` and
global git config, unless you add `-y`.

**In a folder you haven't trusted**, the run is in the sandbox by itself, and one line on
stderr says so. When something is blocked, Nexus names it. There are two ways out:

- run `/trust` in Nexus in that folder, once. If the repo's own setup for an engine changes
  later, it has to be trusted again
- add `--no-sandbox` to the run

`/sandbox off` and `NEXUS_SANDBOX=off` are for the screen and don't change this. It also counts
for `nexus serve`, which starts `nexus --print` in the folder you started it in. `nexus -y "task"`
without `--print` isn't changed.

The sandbox needs Linux with Landlock and `python3`. On macOS, on Windows, on a Linux without
them, and when your home folder is inside the folder you run it in, the run isn't limited, and
one line on stderr says that and why.

**With `--sandbox`** the run is in the sandbox in every folder, also in a trusted one and without
`--print`. If the sandbox can't hold the run, nothing starts and Nexus exits with 2.

Inside it, the AI and everything it starts:

- write only the project, the temp folder and what their session needs, not
  [the settings of your AI tools](#the-settings-of-your-ai-tools)
- can't read `~/.ssh`, `~/.gnupg`, cloud and CLI tokens, browser profiles or shell history
- don't get tokens for git hosts and clouds from your environment, such as `GH_TOKEN` or
  `AWS_SECRET_ACCESS_KEY`. Keys for the model stay, also AWS or Google ones when Claude Code
  or Gemini is set to use Bedrock or Vertex
- can't use Unix sockets, so no `ssh-agent`, Docker, `systemctl --user`, D-Bus or tmux

**Commits** work, also from a subfolder and from a git worktree. Pushing needs a login, so do
it yourself afterwards.

**Git settings** are put back after the run, see [below](#what-the-ai-changes-in-git). Commits,
branches and tags stay.

**Package caches.** Each run has its own, which is deleted at the end. A shared cache would
carry code into your other projects. Packages are downloaded again in every run.

**Your own hooks** are held too. If one writes outside the project, open that folder:
`/sandbox write ~/hook-logs`. It is saved, and the AI can write there as well. Your home
folder, `~/.nexus` and folders with keys can't be opened.

What stops working:

- pushing, `gh`, signing with GPG, Docker, a browser, a local database reached by its socket
- `tsx` (use `node --import tsx`), `pm2` and Python's `multiprocessing.Manager`
- Yarn 1 when you have a `~/.npmrc`, and private packages that need its token
- installing for your whole account (`npm -g`, `cargo install`, `go install`, `pip --user`)
- MCP servers that take a token such as `GITHUB_TOKEN` from your environment

What it doesn't stop:

- the network, including programs that listen on this computer
- reading your other files, and other secrets in environment variables
- changes to this project's saved sessions, to Claude Code's memory of it, and to the temp folder
- changes to the project. A script it writes there runs outside the sandbox when you run it
- on Linux before 6.12: signals to your other programs, and to Nexus itself (see below)

If one of your own hooks blocks the prompt, `nexus --print` exits with 1 and says so on
stderr, with the hook's reason. Claude Code, Codex and Gemini exit with 0 by themselves.

### What the AI Changes in Git

Git can start programs that a repo's settings name, and it does so outside the sandbox when
you use git yourself. So in the sandbox Nexus notes how git is set up before the AI starts,
and puts it back when the AI is done: after the run with `--print --sandbox`, and after every
turn on screen. It says what it put back. That covers:

- settings that start a program, all hooks, and every setting for where push, pull and fetch go
- files that the settings include, and the folder that `core.hooksPath` names
- the project, repos inside it, submodules, worktrees, and a `.git` that was swapped

Commits, branches, tags and harmless settings stay. What was replaced is kept in
`~/.nexus/put-back`. Some things to know:

- **Your own changes count too.** A remote you add in another window while the AI works is put
  back. Add it again afterwards.
- **A remote or upstream that the AI sets is put back**, also when you asked for it. Set it
  yourself. A repo it clones into a new folder keeps its remote.
- **While the AI works**, a changed setting is there until the turn ends. Don't use git in that
  folder in another window, and close editors that run git by themselves.
- **Nothing outlives the run.** Programs that the AI started are ended before Nexus looks.
- **If Nexus is killed**, the sandbox's own parent puts the settings back. If that was killed
  as well, the next start does it before any git command. Both times Nexus tells you.
- **Linux before 6.12** can't stop the AI from ending Nexus. Nexus says so, and looks again at
  the next start.
- **Files of the project** are not put back. Look at what changed before you run a script, or
  before a hook of yours runs one.

Nexus's own git commands ignore programs named in the settings of a repo you haven't trusted,
and of one the AI works on in the sandbox. Where a commit needs your hooks, filters or
signing there, `/commit` and `/pr` stop and say so.

### The Settings of Your AI Tools

What is in `~/.claude`, `~/.codex`, `~/.gemini`, `~/.config/opencode` and `~/.aider` counts in
every project: hooks, MCP servers, plugins, skills, commands, agents, permissions, trusted
folders, and instructions such as `~/.claude/CLAUDE.md` or `~/.codex/AGENTS.md`. In the sandbox
the AI can read those files, but not change them, for any engine and not only the one that
runs. It also counts for `~/.claude.json` and `~/.aider.conf.yml`, and for folders you moved
with `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME` or the `XDG_` variables.

Sessions, history and logins work as before, and you can go on with a session outside the
sandbox. What stays open for that:

| | |
|---|---|
| Claude Code | the sessions and memory of this project, and plans in plan mode. Nexus renews its login from outside |
| Codex | the sessions of today, and its logins |
| Gemini | the chats of this project, and its logins |
| opencode | logs, its `/undo` data and its logins. Its sessions are added to your list after the turn, without permissions they were given |
| Aider | its caches |

- **Two things are put back** after every turn or run, as with git: permissions of the settings
  files that the AI changed, and a login for opencode that brings settings of its own along.
  Nexus says so, and a replaced login file is kept in `~/.nexus/put-back`.
- **If Nexus is killed**, a session that isn't in its place yet is saved by the sandbox's own
  parent, or by the next start.
- **Change settings yourself**, outside the sandbox. "Remember this in my CLAUDE.md" doesn't work
  inside for the one in your home folder. The project's own one can be changed.

What doesn't work inside: your shell's aliases and functions in Claude Code's commands, data that
Claude Code's plugins save in its folder, and Gemini's `/restore` for what was done there.

### /browser — The AI's Browser Stays Out of Your Way

```
/browser silent      the AI's browser is invisible (default)
/browser ask         ask before any browser starts
/browser visible     browsers open as they are configured
/browser show        the latest picture of the page the AI is on
/browser stop        close the AI's browsers
/browser log         the sites it visited, without query strings
```

The setting is saved. `NEXUS_BROWSER` sets it for one launch.

**Browser MCP servers.** `chrome-devtools-mcp` and `@playwright/mcp` run headless, each
agent with its own temporary profile. If you set a profile folder, it is kept. Nexus knows
these servers by their package, not by the name you gave them, and finds them in your Claude,
Codex, Gemini and opencode settings as well as in Nexus's own. It changes the options for
that run only and never writes to those files.

**Your real browser.** A server set up with `--autoConnect`, `--browserUrl`, `--wsEndpoint`
or `--extension` uses your own Chrome. Nexus asks once per session first, then has new pages
open in the background. With `nexus --print` there is nobody to ask, so it is refused.

**Commands that open a browser.** When an AI runs `xdg-open`, `open`, `sensible-browser`,
`start` and the like, nothing opens. The address appears in Nexus: press `o` to open it.
Sign-in commands such as `gh auth login` ask you first. Links you click, `/open`,
`/dashboard` and commands you type with `!` open as usual.

While a browser is in use the status bar shows `Silent browser: <site>`. Every browser Nexus
started closes when you stop the turn or leave Nexus. The log of visited sites is
`~/.nexus/browser-sites.log`. It stays on this computer.

Limits:

- Some sites block invisible browsers or show them a check they can't pass.
- An invisible browser has none of your logins. The AI is told to ask you instead of retrying.
- Claude in Chrome always uses your real browser. Nexus asks before it is first used.
- Some programs can still open a tab directly: one that starts Chrome itself, a script that
  runs an opener by its full path, or Codex running an opener by its full path (Codex has no
  way to check a command first without skipping its own approval of hooks).
- A browser server reached over HTTP, or one set by your organisation, can't be changed.
  Nexus says so instead of staying silent.
- Gemini starts no MCP servers in a folder it does not trust.
- Chrome can't start inside the engine sandbox (`/sandbox`), which is on by default in plan
  mode and in repos you have not trusted.
- An engine started on its own with `nexus bg -- claude` runs without these checks.

### /secrets — Scan for Leaks

```
/secrets             scan the project for exposed secrets
```

### /policy — Security Policy

```
/policy              show the active policy
```

Reads from `.nexus/policy.json`:
- `protectedPaths` — files the AI can never write/delete
- `deniedCommands` — blocked shell commands
- `maxFilesPerTurn` — limit on files changed per turn
- `blockSecrets` — prevent writing secrets to files
- `allowNetwork` — enable/disable network access
- `audit` — log all tool calls to `.nexus/audit.jsonl` (hash-chained)

Org-level policies (`~/.darknode/policy.json`) set a floor that local config
can only make stricter. A repo you have not `/trust`ed can tighten
`blockSecrets` and `audit` but not turn them off. The agent can never write
`.nexus/policy.json`, `permissions.json` or `hooks.json`, by file tool or shell.
Trust is tied to the contents of `.nexus/mcp.json`, `.mcp.json`, `hooks.json`,
`permissions.json` and `policy.json`: if any of them changes after `/trust` (a
pull, or an agent adding an MCP server), the repo is untrusted again until you
review the change and run `/trust` once more.

Claude Code, Codex, opencode, Gemini and Aider each read setup files from the repo
they run in, and those files can run commands: hooks, plugins, MCP servers, key
helpers, slash commands with a shell line. Until you `/trust` the repo, Nexus leaves
that setup out of every run: `--print`, the screen, `/agents`, resumed sessions and
`nexus bg -- <engine>`. It says once what it held back. Your own servers, hooks and
settings keep working, and no config file of yours is changed. In a script,
`DARKNODE_TRUST_REPO=1` trusts the repo for that run.

Trust covers those files too, in the repo and in the folders above it. If one is
added or changed later, that engine's setup is held again until you run `/trust`.
The same goes for a `node_modules` inside those folders, such as `.claude/hooks`, and for
committed files in a `node_modules` next to them: at the top of the repo or in `.claude`,
`.codex`, `.opencode`, `.gemini` or `.nexus`.

| Engine | How it is left out | Versions | What else that turns off |
|--------|--------------------|----------|--------------------------|
| Claude Code | `--setting-sources user` | 2.0.14 and newer | the repo's skills, commands, agents, rules and output styles; `CLAUDE.md` as Claude's own instructions |
| Codex | the repo's folders marked untrusted with `-c projects=…` | 0.47.0 and newer | the repo's model, agents and command rules; on newer versions `AGENTS.md` |
| opencode | `OPENCODE_DISABLE_PROJECT_CONFIG=1` | 1.1.50 to 1.17.9 | the repo's model, instructions, agents, commands, formatters and language servers |
| Gemini | `GEMINI_CLI_TRUST_WORKSPACE=false` | 0.60.0 and newer | your own MCP servers and auto-approve (Gemini's rule); it won't answer `--print` while its folder trust is on |
| Aider | it has no way | none | it isn't started in a repo with an `.aider.conf.yml` or `.env` |

If the installed version isn't in that range, Nexus doesn't start the engine in a repo
that has something to hold, and says why. opencode 1.17.10 and newer load a repo's
plugins even with their switch on, and opencode updates itself.

The repo's notes (`CLAUDE.md`, `AGENTS.md`) are still sent, as text marked as coming
from an untrusted repo: up to 6,000 characters a file and 12,000 in all, without
`@imports` or links that lead outside the repo. `nexus bg` sends them to Claude Code only.

Limits:

- `nexus bg` recognises an engine by its name. One started by a shell line or `npx` is not covered.
- Trust covers the setup files, not every script a hook in them calls.
- Packages that are installed but not committed, such as the ones opencode adds to `.opencode`
  by itself, are not covered. Neither is a `node_modules` elsewhere in the repo.
- Past 32 MB or 20,000 files, a file's size and date are compared instead of its content.
- A conversation from before this protection still has the repo's text in its history.

### /audit — Tool Call Log

```
/audit               show recent tool calls (timestamped, status, path/command)
/audit verify        verify the hash chain integrity
```

---

## Project Configuration

### .nexus/ Directory

```
.nexus/
  NEXUS.md          project instructions loaded every session (all engines)
  config.json       { engine, model }; apiBase / apiKey only after /trust
  mcp.json          MCP servers: { mcpServers: { name: { command, args } } }
  hooks.json        shell hooks: UserPromptSubmit, PreToolUse, PostToolUse, Stop
  commands/*.md     custom /commands (body = prompt, $ARGUMENTS substituted)
  styles/*.md       custom output styles (used by /style)
  snippets.json     saved snippets (/snippet)
  plan.json         current plan state
  policy.json       security policy
  permissions.json  allow / deny tool rules (/allow, /deny)
  invariants.json   rules /invariants checks your diff against
  team.json         models for /team
  cron.json         /cron jobs (they run only while Nexus is open)
  audit.jsonl       tool call audit trail (on unless policy.json turns it off)
  usage.jsonl       per-turn usage, read by /report and /savings
  index.json        local RAG index (if /index used)
  branches/         saved conversation branches (/branch)
  session.json      session state (auto-managed)
```

### Custom Commands

Create `.nexus/commands/check.md`:
```markdown
Review the code in $ARGUMENTS for bugs, security issues, and style problems.
Focus on correctness first, then performance.
```

Then use it: `/check auth.js`

### Custom Styles

Create `.nexus/styles/minimal.md`:
```
Reply in 1-3 sentences. No code blocks unless asked. No bullet points.
```

Then: `/style minimal`

### Hooks

`.nexus/hooks.json`:
```json
{
  "UserPromptSubmit": [{ "command": "echo \"Prompt: $NEXUS_PROMPT\"" }],
  "PreToolUse": [{ "matcher": "write_file|edit_file", "command": "echo \"Tool: $TOOL_NAME\"" }],
  "PostToolUse": [],
  "Stop": []
}
```

Hooks run shell commands on events. If a hook exits non-zero, the action is blocked.
`matcher` is a regex on the tool name; `timeout` is in seconds (default 15).

Variables: `NEXUS_ENGINE`, `NEXUS_PROMPT` (UserPromptSubmit), `TOOL_NAME`, `TOOL_ARGS`
(JSON), `TOOL_RESULT` (PostToolUse). Each variable is capped at 100,000 characters; the
complete event is also written to the hook's stdin as one JSON object
(`hook_event_name` plus the same keys), so a hook that inspects large file writes
should read stdin. A hook that cannot be started at all blocks the action.

---

## Styles

```
/style concise       minimal responses
/style explanatory   detailed explanations
/style review        code review mode
/style tdd           test-driven development
/style secure        security-focused
/style teacher       educational, explains reasoning
/style default       reset
```

Styles inject a directive into the system prompt that shapes how the AI responds.
They apply to every engine. Add custom styles as `.nexus/styles/<name>.md`.

---

## Session Management

```
/status              engine, model, mode, cost, context %, active settings
/cost                current session cost breakdown
/export              export conversation to a file
/copy                copy last response to clipboard
/resume              reload the saved session (also restored at launch; --new starts blank)
/branch new spike    fork the conversation; /branch main switches back
/title [text|on|off] name the terminal tab
/doctor              diagnose connection/config issues
/update              check for Darknode CLI updates
```

### /open — Live Browser View

```
/open                open the view: what is running now, the latest answer, every tool call
/open files          land on a tab: live, conversation, terminal, files, agents, jobs, cost, session
/dashboard stop      stop the local server
```

Read-only, served on 127.0.0.1 only, and updated about once a second.

### Background sessions

Run agents in the background so they keep working after you close the terminal or lose an SSH connection. A small per-user hub (started on first use) owns each session under a real terminal. Linux and macOS.

```
nexus bg                       start Nexus here in the background
nexus bg --name api -- claude  any agent or command after --
nexus bg --prompt "add tests"  type a first prompt once it is ready
nexus ls                       every session: working, blocked (needs you), idle, done
nexus sessions                 live list: Enter attaches, n new, x stop, r restore
nexus attach api               take it over in this terminal; Ctrl+] detaches
nexus hub send api "run the tests"
nexus hub wait api --until blocked|idle|done|stopped [--timeout 600]
nexus hub peek api [--lines 40 | --screen]
nexus hub kill api
nexus hub restore              after a reboot: relaunch saved sessions (Nexus resumes its conversation)
nexus hub stop | status
```

`send`, `wait`, `peek` and `kill` also work without `hub` when the next word is a session name (`nexus wait api`).

- **States.** Nexus reports its own state exactly. Other agents are read from their screen: recent output (or a shell running a foreground command) means working, and a permission menu or a y/n question on the last line means blocked.
- **Notifications.** When a session nobody is attached to becomes blocked or finishes, you get a desktop notification.
- **Agents driving agents.** The `sessions` tool (list, spawn, send, wait, peek, kill) gives the agent the same control. It is available in Nexus's own loop and to Claude Code, Codex and other engines through the `nexus` MCP bridge. It goes through the same danger gate and policy as `run_command`, is blocked in plan mode, and only spawns inside the project folder.
- **Where things live.** `~/.nexus/hub/` (mode 700): the socket and `sessions.json`. `NEXUS_HUB_DIR` points it elsewhere.
- **Limits.** Processes do not survive a reboot or `nexus hub stop`; `hub restore` starts them again. Two Nexus sessions in one folder share that folder's saved conversation. Windows is not supported yet.

---

## Misc Commands

```
/changelog           release notes from git history, grouped by type
/dream               consolidate the session into NEXUS.md memory
/gaps                list TODO/FIXME markers (/gaps plan turns them into a task plan)
/stats               project code statistics (languages, lines, largest files)
/deps                unused and undeclared package imports
/env                 env-var audit: used in code but missing from .env.example
/todo                find TODO/FIXME/HACK markers across the codebase
/tree                project directory tree
/git                 branch, status and recent commits
/recent              recently modified files
/keys                keyboard shortcuts
/theme               change TUI color theme
/offline             toggle offline mode (local models only)
/notify              toggle desktop notifications on task completion
/scan <host>         quick TCP port scan of this machine or a domain you proved you own
/mcp                 MCP servers (/mcp list shows the catalog, /mcp add <name> adds one)
/login               sign in to Darknode (/shareusage off stops the version + OS ping)
```

---

## Token Efficiency

Nexus is designed to minimize token usage without reducing capability:

1. **Compressed system prompts** — same instructions, ~40% fewer words
2. **Thought stripping** — model reasoning displayed but not kept in message history
3. **Plain string results** — `"ok"` not `{"ok":true}`, raw content not `{"content":"..."}`
4. **Surgical edits** — the agent changes only what differs instead of rewriting whole files (`/tight`)
5. **Safe auto-compaction** — off by default; still compacts at ~90% of the window to prevent an overflow. Opt into aggressive compaction with `/settings autoCompact on` (cloud engines 300K, local 60%)
6. **Repeat reads** — an unchanged file already in context is not sent again
7. **Failed edits** — with local and API models, Nexus keeps an edit that failed and the model sends only the correction. Failures that differ by a few words are caught by the loop guard: a warning on the third, a stop on the sixth. Other engines run their own tools, so there Nexus can only ask for this (`/tight`)

These are on by default. `/cheap` adds lossless savers; `/lean` adds output and step caps.

---

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `DARKNODE_API_BASE` | OpenAI-compatible API endpoint (any provider) |
| `DARKNODE_API_KEY` | API key for the above |
| `DARKNODE_WORKSPACE_KEY`, `DARKNODE_WORKSPACE` | Deck workspace key and id, so `darknode mcp` can send findings to your Deck |
| `DARKNODE_MODEL` | Override default local model |
| `ANTHROPIC_API_KEY` | Direct Claude API key: `claude-*` models on the `ollama` engine go to the API instead of the Claude Code CLI |
| `DARKNODE_ANTHROPIC_KEY` | Used when `ANTHROPIC_API_KEY` is not set |
| `OLLAMA_HOST` | Ollama host, `host:port` or URL (default: 127.0.0.1) |
| `OLLAMA_PORT` | Ollama port (default: 11434) |
| `OLLAMA_TIMEOUT` | Model timeout in ms (default: 300000) |
| `OLLAMA_NUM_CTX` | Local model context window in tokens (default: 16384; larger uses more memory) |
| `DARKNODE_COMPACT_AT` | Compact cloud engines at this many tokens |
| `DARKNODE_TRUST_REPO` | `1` trusts this repo's hooks, MCP servers, API settings and its setup for each engine |
| `DARKNODE_NO_DEFAULT_MCP` | Skip the bundled MCP servers |
| `DARKNODE_NO_AUTOINSTALL` | Never pull a local model automatically |
| `DARKNODE_OPERATOR` / `DARKNODE_TEAM` | Names recorded in the usage and audit logs |
| `NEXUS_BUDGET`, `NEXUS_EFFORT`, `NEXUS_AUTOCOMPACT`, `NEXUS_MINIMIZE_CALLS`, `NEXUS_STEP_CAP`, `NEXUS_TRIM_OUTPUT`, `NEXUS_CACHE`, `NEXUS_MAP`, `NEXUS_LEAN`, `NEXUS_SYNTAX_GATE`, `NEXUS_ACP`, `NEXUS_SANDBOX`, `NEXUS_BROWSER` | Override the matching `/settings` value for one launch |
| `NEXUS_SHARE_USAGE` | `0` turns off the version + OS ping (as does `DO_NOT_TRACK=1`) |

Legacy `SENTINEL_*` variants are checked as fallbacks.
