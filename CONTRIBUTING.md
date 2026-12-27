# Contributing

Thanks for helping improve Darknode / Nexus. The [LICENSE](LICENSE) lets you fork and change the
code to prepare a contribution, and says what you grant when you submit one.

## Setup

No dependencies to install — it runs on Node 18+.

```
git clone https://github.com/Darknode-Official/darknode-cli
cd darknode-cli
npm test
```

## Before you open a PR

1. `npm test` is green (add assertions in `test/run.js`, or a `test/*.test.js` file listed in the
   `package.json` test script, for new pure logic).
2. `node --check darknode.js lib/*/*.js test/*.js` passes.
3. The CLI still boots: `node darknode.js --version`.

CI runs all three across Node 18/20/22.

## Where things go

- New AI backend -> one entry in `lib/nexus/engines.js` (define `args()` for its flags).
  Never build another engine's flags anywhere else.
- New cost/pricing rule -> `lib/nexus/pricing.js` (keep specific regexes before broad).
- Guardrail / audit logic -> `lib/governance/policy.js`; secret/danger detection ->
  `lib/governance/security.js`.
- New or changed slash command -> its entry in `CMDS` (`darknode.js`) and its usage card in
  `lib/cli/command-help.js`, then `npm run docs` to regenerate `docs/NEXUS-COMMANDS.md`.
- Put pure, side-effect-free logic in `lib/` with a test; UI/session-coupled code
  stays in `darknode.js`.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the module map and design invariants.

## Conventions

- Dependency-free: standard library only, so the single-file build keeps working.
- No emojis in code or user-facing output.
- Match the terse, high-density style of the surrounding code.
