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
