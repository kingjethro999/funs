# F.U.N.S.

[![CI](https://github.com/kingjethro999/funs/actions/workflows/ci.yml/badge.svg)](https://github.com/kingjethro999/funs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/kingjethro999/funs?style=social)](https://github.com/kingjethro999/funs/stargazers)

**Fast · Universal · Native · Secure.** One stdlib-only Python file that is a
small agentic harness, an environment doctor, an atomic-commit helper, a
terminal Snake game, and a localhost web toy — with zero install barrier on
any OS.

```sh
python3 funs.py            # interactive menu
python3 funs.py doctor     # index this machine (secrets never printed)
python3 funs.py game       # terminal Snake
python3 funs.py fps        # raycast FPS: 3 levels, enemies, minimap, shooting
python3 funs.py web --open # Pocket Universe in your browser (127.0.0.1 only)
```

> **Stdlib only** means F.U.N.S. imports nothing outside Python's own standard
> library (`argparse`, `subprocess`, `urllib`, `http.server`, …). There is
> nothing to `pip install`, no virtualenv to wrestle, no download to trust.
> If Python 3.10+ exists on the machine, F.U.N.S. runs. Copy one file, run it.

> ⚠️ **Honest scope:** F.U.N.S. is a deliberately tiny harness, not a rival to
> Codex, OpenCode or Hermes. Those agents are far more capable. F.U.N.S.
> trades capability for auditability: the whole agent logic fits in one file
> you can read in minutes, every write/commit waits for your yes, and the
> non-agent commands (doctor, commit, game, web) need **no API key and no
> network at all**.

## Why this exists — and how it differs from `variants/core`

`~/Desktop/variants/core` holds the heavyweight reference agents this project
learned from: Codex, Hermes Agent (+ its self-evolution research), OpenCode,
and Hex (voice dictation). Their checkouts here are 149–393 MB of Rust,
TypeScript and Python with full build toolchains. F.U.N.S. is the opposite
trade:

| | F.U.N.S. | Codex / OpenCode / Hermes |
|---|---|---|
| Size | one ~40 KB Python file | compiled Rust/TS ecosystems, Bazel/npm/pnpm, large installs |
| Install | copy file, `python3 funs.py` | platform installer or package manager, toolchain builds |
| Needs | Python 3.10+ only | Rust/Node/build tooling depending on the agent |
| Network | none, except an LLM endpoint **you** configure | model providers, gateways, telemetry surfaces vary |
| Agent style | minimal loop, **confirm every write/commit**, workspace-jail, secret redaction | autonomous coding agents with deep tool ecosystems, memory, subagents, gateways |
| Extras | env doctor, atomic-commit helper, Snake, web toy | built to be full-time coding/assistant agents |
| Best at | instant, trustworthy, hackable starting point | serious day-to-day agent work |

Use the big agents for real work. Use F.U.N.S. when you want something you
fully understand, can run offline (except your chosen model), and can bend in
an afternoon.

## Install

No install needed — run it from the checkout:

```sh
git clone https://github.com/kingjethro999/funs.git
cd funs
python3 funs.py doctor
```

Or install the `funs` command (still zero runtime dependencies):

```sh
./install.sh         # Linux/macOS: puts a `funs` shim in ~/.local/bin
                     # (Windows PowerShell: .\install.ps1; undo: --uninstall / -Uninstall)
pip install -e .     # alternative, from a checkout, or:
pip install git+https://github.com/kingjethro999/funs.git
funs doctor
```

Requires Python 3.10+. Windows, macOS and Linux all work; there is no build
step and no compiled binary — the only OS-specific code is terminal key
reading (`termios` on Unix, `msvcrt` on Windows).

## Quickstart

```sh
funs                        # interactive menu
funs doctor                 # platform, toolchains, env-var *names*, repo state
funs doctor --json          # same, machine-readable
funs agent "summarise this repo and list the riskiest file"
funs commit README.md -m "docs(readme): explain the thing"   # asks first
funs commit funs.py -m "feat(cli): one atomic change" -y     # no prompt
funs game                   # terminal Snake (WASD/arrows, q quits)
funs fps                    # raycaster FPS (WASD move, arrows/E turn, SPACE fire)
funs web --open             # Pocket Universe gravity toy, localhost only
```

### `doctor` — index the machine, safely

Reports OS/Python, which toolchains exist (`git`, `gh`, `rustc`, `node`,
`java`, `dotnet`, …) with versions, whether LLM env keys are configured
(**names and booleans only — values are never printed**), which `*_API_KEY`
names are present, and git repo state when run inside one.

### `agent` — bring your own endpoint

A small OpenAI-compatible tool loop. Configuration comes only from env vars:

| Variable | Meaning |
|---|---|
| `FUN_API_KEY` or `OPENAI_API_KEY` | API key (defaults base URL to `https://api.openai.com/v1`) |
| `CODEX_GATEWAY_API_KEY` / `FREE_LLM_API_KEY` | gateway keys; also set `FUN_BASE_URL` + `FUN_MODEL` |
| `FUN_BASE_URL` | any OpenAI-compatible base, e.g. `https://your-gateway/v1` |
| `FUN_MODEL` | a model your endpoint serves (required with a custom base URL) |
| *(nothing set)* | keyless local default: Ollama at `http://127.0.0.1:11434/v1`, model `llama3.1` |

Tools the model may call: `list_dir`, `read_file` (safe, no confirmation),
`write_file`, read-only `git` (`status`/`log`/`diff`/`show`), and
`atomic_commit`. Writes and commits ask you first unless you pass `--yes`.
Everything is jailed to the current workspace and secret-looking text is
redacted before the model sees tool output. `--max-steps` bounds the loop.

### `commit` — atomic commits, enforced

```sh
funs commit path/to/file.py -m "fix(cli): handle empty input"          # prompts
funs commit path/to/file.py -m "fix(cli): handle empty input" --dry-run
```

Stages **only** the named paths and commits just those. It refuses when the
index already holds staged changes (one logical change at a time), refuses
likely-secret paths (`.env*`, `*.pem`, keys — override with
`--allow-secrets`), and leaves everything else untouched. This repository was
built with it, one atomic commit per logical change.

### `game` and `web` — the fun part

`funs game` is terminal Snake with pure, tested logic (`SnakeGame`) behind a
thin terminal shell. `funs fps` is a Wolfenstein-style raycaster (DDA `cast_ray`,
3 maze levels, wandering enemies you shoot with SPACE, orbs that unlock the exit,
live minimap) — the engine core is pure functions, so it is unit-tested without a
terminal. `funs web` serves the Pocket Universe gravity toy
(`index.html`, also openable directly as a file) bound to `127.0.0.1` only:
drag empty space to fling a planet, drag a planet to throw it, or hit
**Big Bang**. Keys: `B` big bang, `S` solar system, `C` clear, `Space` pause.

## Security model

- **Stdlib only** — near-zero supply-chain surface; audit one file.
- **Secrets:** env values are never printed, logged or committed. Tool output
  is redacted (`sk-…`, `ghp_…`, `Bearer …`, `*_KEY=…` assignments). The commit
  helper refuses `.env`/key files by default. This is best-effort redaction,
  not a vault — keep real secrets in a manager (see `renv`) and out of repos.
- **Workspace jail:** agent reads/writes resolve inside the workspace or fail.
- **No shell:** every subprocess is an argv list; no `shell=True` anywhere.
  The agent's `git` tool accepts only read-only subcommands.
- **Confirmation by default:** writes, commits and agent actions wait for
  `y`; EOF/non-interactive input means No. `--yes` opts out — use carefully.
- **Localhost web:** the game server binds `127.0.0.1`, never `0.0.0.0`.

## Development

```sh
python3 -m unittest discover -s tests -v   # 26 tests, stdlib unittest
python3 funs.py doctor
```

Commit style is conventional and atomic: one logical change per commit,
scoped (`feat(agent): …`, `fix(cli): …`, `docs(readme): …`, `test(cli): …`),
committed with `funs commit` itself. CI runs the test suite on Ubuntu,
macOS and Windows across Python 3.10–3.13.

## Layout

```
funs.py          the whole tool (doctor, agent, commit, game, web, menu)
index.html       Pocket Universe web toy (served by `funs web`)
tests/test_funs.py
pyproject.toml   packaging (setuptools, single module, zero dependencies)
```

## License

MIT — see [LICENSE](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).
