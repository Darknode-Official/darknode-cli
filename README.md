# Darknode CLI

The terminal edition of Darknode. Run Darknode's defensive checks on systems you own
from your shell, and use **Nexus**, the coding agent that drives Claude Code, the
Gemini CLI, Codex, OpenCode, Aider or local Ollama models from one interface. It also
includes `darknode mcp` for MCP clients, practice labs and governance controls.

## Architecture

```
   You (a command)
        |
        v
   darknode.js  (dispatch + first-run setup)
        |
        +--> nexus ------> Nexus engine (lib/nexus) ---> Ollama (local) | Claude / API (cloud)
        |                    plan -> act -> observe, cost meter, /undo
        |
        +--> toolkit ----> external tools: nmap · nuclei · ffuf · gobuster ...
        |
        +--> governance -> identity · usage ledger · compliance bundle
        |
        +--> lab --------> docker practice targets (spin up / tear down)
        v
   Results in your terminal
```

Most subcommands run through the toolkit or governance layers; `nexus` (aliases
`code`, `ai`) hands the turn to the AI engine, which edits files and runs commands
against your workspace with a live token/cost readout.

## Project Structure

```
darknode-cli/
├── darknode.js            # entry point + command dispatch
├── lib/
│   ├── cli/              # command implementations & shared CLI helpers
│   ├── nexus/            # the Nexus AI-coder engine
│   ├── governance/       # identity, usage ledger, compliance/policy
│   └── toolkit/          # external-tool drivers (recon / web / passwords / ...)
├── scripts/              # build & release helpers
├── test/                 # test suite (npm test)
├── bench/                # coding-agent benchmark
├── eval/                 # evaluation harness
├── docs/                 # command reference & guides
│   └── NEXUS.md          # Nexus guide; NEXUS-COMMANDS.md lists every command
├── package.json
└── README.md
```

## Installation

Requires Node 18 or newer.

```bash
git clone https://github.com/Darknode-Official/darknode-cli
cd darknode-cli && npm install
node darknode.js

# optional: put the `darknode` and `nexus` commands on your PATH
npm install -g .
```

Free to download and use (see [LICENSE](LICENSE)).

## Usage

```bash
darknode nexus              # the AI coding agent (interactive TUI)
darknode nexus "fix auth"   # one-shot task
darknode nexus --engine ollama   # local, private models
darknode <tool> ...         # drive the security toolkit
darknode mcp                # MCP server: the Darknode Deck's tools for any AI
```

## Use Darknode from any AI (MCP)

`darknode mcp` is an MCP server (stdio) that gives any MCP client the Darknode
Deck's analysis tools: Infrastructure as Code, Kubernetes, firewall configs,
cloud audit logs, sign-ins, scanner imports and the rest. The engines are the
Deck's own, downloaded from darknode.ai and run on your machine, so the files
an AI hands them stay local. Each file must match a SHA-256 list that ships with
the CLI, or it is not run; new engine versions arrive with a CLI update. Which tools are listed follows your Darknode plan
(sign in with `darknode login` and a code from the Deck: Settings, Nexus CLI. It
asks for a computer name, which you can leave blank).

```bash
claude mcp add darknode -- node /path/to/darknode-cli/darknode.js mcp      # Claude Code
codex mcp add darknode -- node /path/to/darknode-cli/darknode.js mcp       # Codex CLI
gemini mcp add darknode node /path/to/darknode-cli/darknode.js mcp         # Gemini CLI
```

Claude Desktop, Cursor and other clients take the same command in their
`mcpServers` config: `{"command": "node", "args": ["/path/to/darknode-cli/darknode.js", "mcp"]}`.
To send results to your Deck, set `DARKNODE_WORKSPACE_KEY` (a workspace key with the
`ingest:write` scope, from Deck > API & Ingest) and `DARKNODE_WORKSPACE`.

## Documentation

See [docs/NEXUS.md](docs/NEXUS.md) for the Nexus guide: features, settings and project
configuration. [docs/NEXUS-COMMANDS.md](docs/NEXUS-COMMANDS.md) lists every command and key,
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the code, and [CHANGELOG.md](CHANGELOG.md)
records what changed.

## Running Tests

```bash
npm test
```

## Engines

| Engine | Models | Cost |
|--------|--------|------|
| Claude | opus, sonnet, haiku, fable | Subscription or API |
| Gemini | gemini-2.5-pro, gemini-2.5-flash | API |
| Codex | gpt-5-codex, gpt-5, o4-mini | API |
| OpenCode | any configured provider | API |
| Aider | any configured model | API |
| Ollama | any local model | Free |

## Key Features

- **6 AI engines** behind one interface
- **Cost saving**: `/cowork`, `/lean`, `/cheap`, `/budget`, `/estimate`
- **Multi-engine**: `/race`, `/ensemble`, `/bench`
- **Code tools**: `/agents`, `/plan`, `/review`, `/commit`, `/undo`
- **Background sessions**: `nexus bg`, `nexus ls`, `nexus attach` keep agents running after the terminal closes (Linux and macOS)
- **Silent browser**: the AI's browser is invisible, and `/browser` controls it
- **Live browser view**: `/open` shows the session read-only on this machine
- **Security**: `/guard`, `/sandbox` (Linux), `/redact`, `/secrets`, `/policy`, `/audit`
- **Customizable**: `.nexus/NEXUS.md`, custom commands, styles, hooks, MCP servers

## Security

The CLI can run external tools and, via Nexus, edit files and run commands. Active
scans (`scan`, `nmap`, `nuclei`, `fuzz`, `subrecon`) run only against this machine or
a target you have proven you own: `darknode verify <domain>` shows a DNS TXT record or
a `/.well-known/darknode-verify.txt` file to publish, then checks for it. Prefer the
local `ollama` engine for sensitive code. Credentials are never stored in source.

Darknode is for defending systems you own or are authorized to protect. It refuses to
point its own scanners at targets you have not proven you own, and records every scan it
runs or refuses in `~/.darknode/scan-log.jsonl` (`darknode scanlog`). It cannot stop you
running other programs, scripts, aliases or AI agents on your own computer, and you remain
responsible for those. Single header requests and certificate checks are ordinary web
traffic and are not gated. See [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md).

You bring your own AI: an engine's own sign-in, an API key, or a local model. The CLI does
not send prompts to Darknode. When you are signed in it reports its version and operating
system at most every 6 hours; `/shareusage off` stops that.

## License

See `LICENSE`.
