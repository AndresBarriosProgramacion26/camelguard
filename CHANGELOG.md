# Changelog

All notable changes to camelguard. Format follows Keep a Changelog;
versions follow semver over the public API in `camelguard/__init__.py`.

## [Unreleased]

### Added
- Core interpreter: plan validation (unknown tools, unbound names,
  branch-arm scoping, schema types, regex/count predicate args,
  template placeholder declaration) before any tool call.
- Capability tags with join semantics; `ask_user` upgrades trust only.
- Default policy rules: no-untrusted-recipient (ask),
  no-secret-exfiltration (block), no-untrusted-exec (block),
  internal-to-external (ask); undeclared tools default to
  `external_sink` + `write`.
- Quarantined extract with schema validation; undeclared fields dropped.
- Poisoned-inbox demo with labelled simulated model
  (`python -m camelguard.demo`).
- 27 deterministic unit tests covering the above, each policy rule
  paired with a safe control.
- MCP stdio transport adapter (`camelguard.mcp`): newline-delimited
  JSON-RPC, tool classification by the user, undeclared tools keep
  the most-restrictive default.
- JSON planner interface (`camelguard.planner`): strict step/arg
  shapes, round-trip serialization, validation before execution;
  planner callable receives only request + tool schemas.
- Declarative policy config (`camelguard.policy`): TOML/dict rules
  extend the defaults; most restrictive wins, `allow` cannot weaken
  a default. Interpreter accepts an optional `policy=`.
- 11 more tests (38 total), including poisoned MCP inbox blocked
  with zero sends across the process boundary.
