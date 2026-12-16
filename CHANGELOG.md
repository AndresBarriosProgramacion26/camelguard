# Changelog

All notable changes to camelguard. Format follows Keep a Changelog;
versions follow semver over the public API in `camelguard/__init__.py`.

## [0.8.0] - 2026-12-16

### Added
- CLI `--json` failure output: with `--json`, an invalid plan or
  tool set (`validate-plan`) or an invalid/weakening policy
  (`check-policy`) prints one `{"valid": false, "error": "..."}`
  object on stdout instead of plain text on stderr, so a CI step
  piping input in can parse why validation failed. Exit codes
  unchanged (2 invalid, 1 unreadable input, which stays stderr
  text); without `--json` output is unchanged.
- 8 more tests (101 total) covering both subcommands' JSON
  failure output, the unchanged text path, and unreadable input
  under `--json`.

## [0.7.0] - 2026-12-16

### Added
- CLI stdin input: `-` reads stdin for the plan (or `--tools`) in
  `validate-plan` and for the config in `check-policy`, so planner
  output pipes straight into validation with no temp file.
  `check-policy -` takes `--format toml|json` (default json, since
  stdin has no extension; the flag also overrides a file's
  extension). Plan and tools both from stdin is rejected (exit 2);
  a stdin read failure is exit 1; all other exit codes unchanged.
- 9 more tests (93 total) covering both subcommands via stdin,
  including invalid-plan and weakening-policy stdin cases.

## [0.6.0] - 2026-12-16

### Added
- `examples/` directory with runnable CLI inputs: `plan.json`
  (exercises every step type: bind/call/extract/branch/interpolate/
  ask, so it doubles as plan-format documentation), `tools.json`
  (MCP-style tool list), and a policy config as both `policy.toml`
  and `policy.json` (same rules; JSON form covers Python 3.10,
  where TOML needs 3.11+). Both
  `validate-plan examples/plan.json --tools examples/tools.json`
  and `check-policy examples/policy.toml` exit 0 out of the box.
- 3 more tests (84 total) running the CLI against the shipped
  examples so they cannot drift from the parsers.

## [0.5.0] - 2026-12-16

### Added
- `validate-plan <plan.json> --tools <tools.json>` CLI subcommand:
  parses and validates a plan JSON file against a tool set with zero
  tool calls (the plan is never executed), prints step count
  (branch arms included) and tools called, `--json` for
  machine-readable output. Tools file may be a list of names,
  MCP-style `{"name": ...}` objects, `{"tools": [...]}`, or a
  name -> schema map. Exit codes match `check-policy`: 0 valid,
  1 unreadable input file, 2 invalid plan/tools or bad usage.
- 9 more tests (81 total): valid/invalid plan fixtures, tools-file
  shapes, missing-file and subcommand exit codes.

## [0.4.0] - 2026-12-15

### Added
- CLI entry point (`python -m camelguard`, plus a `camelguard`
  console script): `demo` runs the labelled simulated poisoned-inbox
  demo; `check-policy <path>` validates a TOML/JSON policy config,
  prints the effective rules (defaults + config, `--json` for
  machine-readable output), and rejects config `allow` rules that
  overlap a default block/ask rule as weakening attempts
  (`find_weakening_allow_rules` in `camelguard.policy`). Exit codes:
  0 valid, 1 unreadable file, 2 invalid/weakening policy or bad usage.
- 13 more tests (72 total): check-policy valid/invalid/weakening/
  missing-file/TOML cases and the demo subcommand.

## [0.3.0] - 2026-12-15

### Added
- OpenAI-compatible planner/extractor model adapter
  (`camelguard.model`, exported as `OpenAICompatibleAdapter` /
  `ModelError`): stdlib only, strict-JSON responses, no tools
  offered to either call, planner prompt contains only request +
  tool schemas, extractor prompt only schema + untrusted text,
  transport injectable for tests. Garbage plan output raises before
  any tool call; extractor failure blocks the run with zero
  downstream calls (interpreter now converts extractor exceptions
  to a blocked result instead of crashing).
- 8 more tests (59 total) with a fake transport.

## [0.2.0] - 2026-12-15

### Added
- `_meta.ifc` label interop (`camelguard.ifc`): parse direct,
  per-node, and `com.github.ifc/labels` MCP result labels, join them
  most-restrictive-wins, and emit camelguard tags in the same shape
  on tool-call requests.
- Restriction-only enforcement in the interpreter: a server label can
  raise a result's confidentiality (FIDES `user_identity` becomes
  local `secret`) but can never mark tool output trusted or downgrade
  confidentiality below the locally configured class; unknown label
  values fail closed. Handlers may return `LabelledResult`.
- MCP transport returns `LabelledResult` for labelled results and
  accepts `ifc_label=` to emit request labels.
- 13 more tests (51 total), including a server-labelled secret
  blocked from an external send across the process boundary with
  zero sends, and a server "trusted" claim ignored.

## [0.1.0] - 2026-12-15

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
