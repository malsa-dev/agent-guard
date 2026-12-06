# Changelog

All notable changes to `@malsa-dev/agent-guard` are documented in this file.

## [0.1.0] - 2026-12-06

### Added
- Multi-harness `PreToolUse` hook engine supporting Claude Code, Codex (including Windows JSON deny handling), and Antigravity (`agy`).
- Built-in rule set: `git-worktree`, `git-force-push`, `destructive-rm`, `secret-print`, `secret-read`, `ps-encoding`, `ps-redirect`, and configurable `protected-process`.
- JSON configuration loader (`agent-guard.config.json`) with custom command/read rules, `disabledRules`, `extraSecretPatterns`, and `allowReadPatterns`.
- Cross-platform instruction-file linter (`agent-guard docs-check`) for `AGENTS.md`, `CLAUDE.md`, and `GEMINI.md`.
- CLI commands: `hook`, `check`, `docs-check`, `rules`, `init`.
- Pre-registered instruction ablation study write-up (`docs/ablation-study.md`).
- Unit, hook, docs-check, and CLI test suites with Ubuntu & Windows CI matrix.
