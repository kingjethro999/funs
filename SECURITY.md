# Security Policy

## Reporting a vulnerability

Please report privately via GitHub Security Advisories on this repository
(**Security → Report a vulnerability**) rather than a public issue. Include
reproduction steps and the affected command (`funs` version from `funs doctor`).

## Scope and design guarantees

F.U.N.S. is designed so that:

- API keys come from environment variables only and are never printed,
  logged, written to disk, or committed by the tool itself.
- Tool output shown to a model (or terminal) is passed through best-effort
  secret redaction. This is **not** a substitute for a secrets manager.
- Agent file access is jailed to the current workspace; writes and commits
  require confirmation unless `--yes` is passed.
- `funs commit` refuses likely-secret paths (`.env*` except `.env.example`,
  `*.pem`, `*.key`, `id_rsa`, …) unless `--allow-secrets` is given.
- No subprocess is ever run through a shell.
- `funs web` binds `127.0.0.1` only.

## Out of scope

- Safety of the LLM endpoint you configure (data you send to it is governed
  by that provider).
- Redaction of exotic secret formats not covered by the built-in patterns.
- Operating-system-level sandboxing: F.U.N.S. is a convenience harness with
  confirmations and path checks, not a security boundary against a hostile
  local user or a malicious model-plus-user combination.
