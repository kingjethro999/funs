#!/usr/bin/env python3
"""F.U.N.S. — Fast, Universal, Native, Secure.

A tiny agentic harness, atomic-commit helper, env doctor, terminal game
and localhost web toy in a single stdlib-only Python file.

No dependencies, no install barrier: copy this file anywhere and run

    python3 funs.py            # interactive menu
    python3 funs.py doctor     # index this machine (secrets never printed)
    python3 funs.py commit . -m "feat(x): one atomic change"
    python3 funs.py web        # Pocket Universe on 127.0.0.1:8765

Works on Linux, macOS and Windows with Python 3.10+.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import time
import platform
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

__version__ = "0.1.0"

TOOLCHAINS = [
    "git", "gh", "python3", "python", "rustc", "cargo", "go", "node",
    "deno", "bun", "java", "javac", "dotnet", "gcc", "g++", "clang",
    "codex", "claude", "opencode",
]

# Env var *names* we know how to use. Values are never printed anywhere.
LLM_ENV_KEYS = [
    "FUN_API_KEY", "OPENAI_API_KEY", "CODEX_GATEWAY_API_KEY",
    "FREE_LLM_API_KEY", "ANTHROPIC_API_KEY",
]


# ---------------------------------------------------------------------------
# Safety helpers (shared by every command)
# ---------------------------------------------------------------------------

_SECRET_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9_\-]{8,}"), "sk-***"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{8,}"), "gh***"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA***"),
    (re.compile(r"(?i)\bBearer\s+\S+"), "Bearer ***"),
    (re.compile(r"(?im)^([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*\s*[:=]\s*)\S+"), r"\1***"),
]


def redact(text: str) -> str:
    """Strip anything that looks like a secret from text before showing it."""
    if not text:
        return text
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def safe_path(workspace: Path, raw: str) -> Path:
    """Resolve `raw` inside `workspace`; refuse anything escaping it."""
    root = workspace.resolve()
    target = Path(raw)
    target = target.resolve() if target.is_absolute() else (root / target).resolve()
    if target != root and root not in target.parents:
        raise ValueError(f"path escapes the workspace: {raw!r}")
    return target


def run_cmd(argv: list[str], cwd: Path | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv, cwd=str(cwd) if cwd else None,
        capture_output=True, text=True, timeout=timeout, check=False,
    )


def ask(prompt: str) -> bool:
    """Yes/no prompt. Defaults to No (also on EOF, so scripts stay safe)."""
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except EOFError:
        return False


# ---------------------------------------------------------------------------
# doctor — index this machine: platform, toolchains, env names, repo state
# ---------------------------------------------------------------------------

def _version_of(name: str, path: str) -> str:
    try:
        p = run_cmd([name, "--version"], timeout=5)
        out = (p.stdout or p.stderr or "").strip().splitlines()
        return redact(out[0])[:120] if out else ""
    except Exception:
        return ""


def doctor_data() -> dict:
    toolchains = {}
    for name in TOOLCHAINS:
        path = shutil.which(name)
        toolchains[name] = {
            "found": bool(path),
            "path": path or "",
            "version": _version_of(name, path) if path else "",
        }

    repo = None
    top = run_cmd(["git", "rev-parse", "--show-toplevel"], timeout=10)
    if top.returncode == 0:
        root = top.stdout.strip()
        branch = run_cmd(["git", "branch", "--show-current"], cwd=Path(root))
        status = run_cmd(["git", "status", "--porcelain"], cwd=Path(root))
        last = run_cmd(["git", "log", "-1", "--oneline"], cwd=Path(root))
        dirty = [ln for ln in status.stdout.splitlines() if ln.strip()]
        repo = {
            "root": root,
            "branch": branch.stdout.strip(),
            "dirty_files": len(dirty),
            "last_commit": redact(last.stdout.strip()),
        }

    return {
        "funs": __version__,
        "platform": {
            "os": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "executable": sys.executable,
        },
        "toolchains": toolchains,
        "llm_env": {name: bool(os.environ.get(name)) for name in LLM_ENV_KEYS},
        "api_key_env_names": sorted(
            n for n in os.environ if n.endswith("_API_KEY") and os.environ.get(n)
        ),
        "repo": repo,
    }


def cmd_doctor(as_json: bool) -> int:
    data = doctor_data()
    if as_json:
        print(json.dumps(data, indent=2))
        return 0
    p = data["platform"]
    print(f"F.U.N.S. doctor  (funs {__version__})")
    print(f"  platform : {p['os']} {p['release']} ({p['machine']})")
    print(f"  python   : {p['python']}  {p['executable']}")
    print("  toolchains:")
    for name, t in data["toolchains"].items():
        mark = "ok " if t["found"] else "-- "
        ver = f"  {t['version']}" if t["version"] else ""
        print(f"    [{mark}] {name:<10} {t['path']}{ver}")
    configured = [n for n, v in data["llm_env"].items() if v]
    print(f"  llm env keys configured (values hidden): {', '.join(configured) or 'none'}")
    print(f"  *_API_KEY env names present: {', '.join(data['api_key_env_names']) or 'none'}")
    r = data["repo"]
    if r:
        print(f"  repo     : {r['root']}  branch={r['branch']}  dirty={r['dirty_files']}")
        print(f"  last     : {r['last_commit']}")
    else:
        print("  repo     : not inside a git repository")
    return 0


# ---------------------------------------------------------------------------
# atomic commit — stage exactly what you name, commit exactly that, nothing else
# ---------------------------------------------------------------------------

def is_secret_path(raw: str) -> bool:
    name = Path(raw).name
    if name == ".env.example" or name.endswith(".example"):
        return False
    if name == ".env" or name.startswith(".env."):
        return True
    if name.endswith((".pem", ".key", ".p12")):
        return True
    return name in ("id_rsa", "id_ed25519", "credentials", ".credentials")


def atomic_commit(paths, message, workspace: Path, *, yes=False, dry_run=False,
                  allow_secrets=False, confirm=None) -> dict:
    """Commit only `paths` as one atomic change. Returns a summary dict."""
    if not message or not message.strip():
        raise ValueError("commit message is empty")
    if not paths:
        raise ValueError("no paths given")
    if confirm is None:
        confirm = ask

    secrets = [p for p in paths if is_secret_path(p)]
    if secrets and not allow_secrets:
        raise ValueError(
            "refusing to commit likely-secret file(s): " + ", ".join(secrets)
            + "  (pass --allow-secrets if you really mean this)"
        )
    for p in paths:
        safe_path(workspace, p)  # raises if a path escapes the workspace

    inside = run_cmd(["git", "rev-parse", "--is-inside-work-tree"], cwd=workspace)
    if inside.returncode != 0:
        raise ValueError("not inside a git repository")

    already = run_cmd(["git", "diff", "--cached", "--name-only"], cwd=workspace)
    if already.stdout.strip():
        raise ValueError(
            "the index already has staged changes. Commit or unstage them first — "
            "atomic means one change at a time."
        )

    run_cmd(["git", "add", "--", *paths], cwd=workspace)
    staged = run_cmd(["git", "diff", "--cached", "--name-only"], cwd=workspace)
    files = [ln for ln in staged.stdout.splitlines() if ln.strip()]
    if not files:
        raise ValueError("nothing changed in those paths")

    stat = run_cmd(["git", "diff", "--cached", "--stat"], cwd=workspace)

    def unstage():
        run_cmd(["git", "reset", "-q", "--", *[f for f in files]], cwd=workspace)

    if dry_run:
        unstage()
        return {"committed": False, "dry_run": True, "files": files,
                "message": message, "stat": redact(stat.stdout.strip())}

    print(redact(stat.stdout.rstrip()))
    if not yes and not confirm(f"Commit {len(files)} file(s) as: {message!r}? [y/N] "):
        unstage()
        return {"committed": False, "aborted": True, "files": files, "message": message}

    p = run_cmd(["git", "commit", "-q", "-m", message], cwd=workspace)
    if p.returncode != 0:
        raise RuntimeError(redact((p.stderr or p.stdout).strip()))
    head = run_cmd(["git", "log", "-1", "--oneline"], cwd=workspace)
    return {"committed": True, "files": files, "message": message,
            "commit": redact(head.stdout.strip())}


def cmd_commit(args) -> int:
    workspace = Path.cwd()
    try:
        result = atomic_commit(
            args.paths, args.message, workspace,
            yes=args.yes, dry_run=args.dry_run, allow_secrets=args.allow_secrets,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"commit: {exc}", file=sys.stderr)
        return 2
    if result["committed"]:
        print(f"committed {result['commit']}")
    elif result.get("dry_run"):
        print("dry run — would commit:")
        for f in result["files"]:
            print(f"  {f}")
        print(result.get("stat", ""))
    else:
        print("aborted (nothing committed)")
    return 0


# ---------------------------------------------------------------------------
# web — Pocket Universe on localhost only
# ---------------------------------------------------------------------------

FALLBACK_HTML = """<!DOCTYPE html><meta charset="utf-8">
<title>F.U.N.S.</title><body style="font-family:system-ui;background:#05060f;color:#fff;padding:2rem">
<h1>F.U.N.S.</h1><p>Run <code>python3 funs.py web</code> from the funs checkout
to serve the Pocket Universe game.</p></body>"""


def cmd_web(port: int, open_browser: bool) -> int:
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

    root = Path(__file__).resolve().parent
    has_game = (root / "index.html").exists()

    class Handler(SimpleHTTPRequestHandler):
        def do_GET(self):
            if self.path in ("/", "") and not has_game:
                body = FALLBACK_HTML.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            super().do_GET()

        def log_message(self, *a):  # quiet
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/"
    print(f"F.U.N.S. web serving {root} at {url}  (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


# ---------------------------------------------------------------------------
# agent — a small confirmed tool loop over any OpenAI-compatible endpoint.
# Deliberately NOT a rival to Codex/OpenCode/Hermes (see variants/core):
# capability is traded for a harness you can read in minutes — read tools are
# free, every write/exec/commit waits for your yes, everything is jailed to
# the workspace, and secrets are redacted from anything the model sees.
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = (
    "You are the F.U.N.S. agent, a careful coding assistant inside a local workspace. "
    "Rules: only use the provided tools; paths stay inside the workspace; "
    "make exactly one logical change at a time and commit it atomically with "
    "the atomic_commit tool and a conventional message like 'feat(scope): ...'; "
    "never commit .env or key files; prefer reading before writing; "
    "keep the final answer to a short summary of what changed."
)

TOOLS = [
    {"type": "function", "function": {
        "name": "list_dir",
        "description": "List files in a directory inside the workspace.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string", "description": "Directory, default '.'"}},
            "required": []}}},
    {"type": "function", "function": {
        "name": "read_file",
        "description": "Read a text file inside the workspace (max 32KB shown).",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string"}}, "required": ["path"]}}},
    {"type": "function", "function": {
        "name": "write_file",
        "description": "Write a text file inside the workspace. Asks the user first.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"]}}},
    {"type": "function", "function": {
        "name": "git",
        "description": "Read-only git: status, log, diff or show. Args like ['status','--short'].",
        "parameters": {"type": "object", "properties": {
            "args": {"type": "array", "items": {"type": "string"}}},
            "required": ["args"]}}},
    {"type": "function", "function": {
        "name": "atomic_commit",
        "description": "Commit only these paths as one atomic change. Asks the user first.",
        "parameters": {"type": "object", "properties": {
            "paths": {"type": "array", "items": {"type": "string"}},
            "message": {"type": "string"}},
            "required": ["paths", "message"]}}},
]

GIT_READONLY = {"status", "log", "diff", "show"}


def llm_config() -> dict:
    """Resolve endpoint/key/model from env. Keys are picked by name only."""
    base = os.environ.get("FUN_BASE_URL", "").rstrip("/")
    model = os.environ.get("FUN_MODEL", "")
    key = ""
    for name in ("FUN_API_KEY", "OPENAI_API_KEY", "CODEX_GATEWAY_API_KEY", "FREE_LLM_API_KEY"):
        if os.environ.get(name):
            key = os.environ[name]
            break
    if not base and not key:
        # Keyless local default: Ollama's OpenAI-compatible API.
        return {"base": "http://127.0.0.1:11434/v1", "key": "",
                "model": model or "llama3.1"}
    if key and not base:
        if os.environ.get("OPENAI_API_KEY") or os.environ.get("FUN_API_KEY"):
            base = "https://api.openai.com/v1"
        else:
            raise ValueError(
                "a gateway API key is set but FUN_BASE_URL is not. "
                "Set FUN_BASE_URL to your endpoint (e.g. https://gateway.example/v1) "
                "and FUN_MODEL to a model it serves."
            )
    if base and not model:
        raise ValueError("FUN_MODEL is not set. Set it to a model your endpoint serves.")
    return {"base": base, "key": key, "model": model}


def dispatch_tool(name, args, workspace: Path, *, yes=False, confirm=None) -> str:
    """Run one agent tool. Write/commit tools need confirmation unless yes."""
    if confirm is None:
        confirm = ask
    args = args if isinstance(args, dict) else {}
    try:
        if name == "list_dir":
            target = safe_path(workspace, str(args.get("path") or "."))
            if not target.is_dir():
                return f"error: not a directory: {args.get('path')}"
            names = sorted(p.name + ("/" if p.is_dir() else "")
                           for p in target.iterdir() if p.name != ".git")
            return redact("\n".join(names[:200]) or "(empty)")
        if name == "read_file":
            target = safe_path(workspace, str(args.get("path") or ""))
            if not target.is_file():
                return f"error: no such file: {args.get('path')}"
            raw = target.read_bytes()[:32768]
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                return "[binary file — contents not shown]"
            return redact(text)
        if name == "write_file":
            rel = str(args.get("path") or "")
            content = str(args.get("content") or "")
            target = safe_path(workspace, rel)
            if not yes and not confirm(f"agent wants to WRITE {rel} ({len(content)} chars). Allow? [y/N] "):
                return "DENIED by the user. Do not retry this write."
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            return f"wrote {rel} ({len(content.encode('utf-8'))} bytes)"
        if name == "git":
            argv = [str(a) for a in (args.get("args") or [])]
            if not argv or argv[0] not in GIT_READONLY:
                return "error: only read-only git is allowed: status, log, diff, show"
            p = run_cmd(["git", *argv], cwd=workspace)
            return redact((p.stdout + p.stderr).strip()[:8000] or "(no output)")
        if name == "atomic_commit":
            paths = [str(x) for x in (args.get("paths") or [])]
            message = str(args.get("message") or "")
            if not yes and not confirm(f"agent wants to COMMIT {paths} as {message!r}. Allow? [y/N] "):
                return "DENIED by the user. Do not retry this commit."
            result = atomic_commit(paths, message, workspace, yes=True)
            return f"committed: {result['commit']} files={result['files']}"
        return f"error: unknown tool {name!r}"
    except Exception as exc:  # tool errors go back to the model, redacted
        return redact(f"error: {exc}")[:2000]


def make_transport(config: dict):
    """Real transport: POST {base}/chat/completions via stdlib urllib."""
    def transport(messages):
        payload = {"model": config["model"], "messages": messages,
                   "tools": TOOLS, "tool_choice": "auto"}
        headers = {"Content-Type": "application/json"}
        if config["key"]:
            headers["Authorization"] = f"Bearer {config['key']}"
        req = urllib.request.Request(
            config["base"] + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST",
        )
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.load(resp)
        return data["choices"][0]["message"]
    return transport


def run_agent(task, transport, workspace: Path, *, yes=False, confirm=None,
              max_steps=8, verbose=True) -> str:
    if confirm is None:
        confirm = ask
    messages = [{"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": task}]
    for _ in range(max_steps):
        msg = transport(messages)
        content = msg.get("content") or ""
        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            return content.strip() or "(model returned nothing)"
        if content.strip() and verbose:
            print(content.strip())
        messages.append({"role": "assistant", "content": content, "tool_calls": tool_calls})
        for call in tool_calls:
            fn = call.get("function") or {}
            name = fn.get("name") or ""
            try:
                targs = json.loads(fn.get("arguments") or "{}")
            except (ValueError, TypeError):
                targs = {}
                result = "error: tool arguments were not valid JSON"
                messages.append({"role": "tool", "tool_call_id": call.get("id", ""),
                                   "content": result})
                continue
            if verbose:
                print(f"  -> {name}({redact(json.dumps(targs))[:300]})")
            result = dispatch_tool(name, targs, workspace, yes=yes, confirm=confirm)
            if verbose:
                print("     " + redact(result[:400]).replace("\n", "\n     "))
            messages.append({"role": "tool", "tool_call_id": call.get("id", ""),
                               "content": result})
    return "(stopped: max steps reached — ask again to continue)"


def cmd_agent(args) -> int:
    workspace = Path.cwd()
    try:
        config = llm_config()
    except ValueError as exc:
        print(f"agent: {exc}", file=sys.stderr)
        return 2
    task = args.task
    if not task:
        try:
            task = input("task for the agent: ").strip()
        except EOFError:
            return 2
    if not task:
        print("agent: empty task", file=sys.stderr)
        return 2
    print(f"agent -> {config['base']}  model={config['model']}  "
          f"key={'set (hidden)' if config['key'] else 'none (local)'}")
    try:
        final = run_agent(task, make_transport(config), workspace,
                          yes=args.yes, max_steps=args.max_steps)
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError,
            ValueError, TimeoutError) as exc:
        detail = ""
        if isinstance(exc, urllib.error.HTTPError):
            try:
                detail = redact(exc.read().decode("utf-8", "replace")[:500])
            except Exception:
                pass
        print(f"agent: model call failed: {redact(str(exc))} {detail}".strip(), file=sys.stderr)
        return 2
    print(final)
    return 0


# ---------------------------------------------------------------------------
# game — terminal Snake. Pure logic (SnakeGame) + thin terminal shells,
# so the game itself is testable on any OS, tty or not.
# ---------------------------------------------------------------------------

class SnakeGame:
    def __init__(self, width=36, height=18, seed=None):
        self.width = width
        self.height = height
        self.rng = random.Random(seed)
        cx, cy = width // 2, height // 2
        self.snake = [(cx, cy), (cx - 1, cy), (cx - 2, cy)]
        self.direction = (1, 0)
        self.pending = None
        self.score = 0
        self.alive = True
        self.won = False
        self.food = None
        self.place_food()

    def place_food(self):
        body = set(self.snake)
        empty = [(x, y) for x in range(self.width) for y in range(self.height)
                 if (x, y) not in body]
        if not empty:
            self.food = None
            self.won = True
            return
        self.food = self.rng.choice(empty)

    def set_direction(self, dx, dy):
        # ignore reversing into yourself
        if (dx, dy) != (-self.direction[0], -self.direction[1]):
            self.pending = (dx, dy)

    def step(self):
        if not self.alive or self.won:
            return
        if self.pending is not None:
            self.direction = self.pending
            self.pending = None
        dx, dy = self.direction
        hx, hy = self.snake[0]
        nx, ny = hx + dx, hy + dy
        if not (0 <= nx < self.width and 0 <= ny < self.height):
            self.alive = False
            return
        eating = (nx, ny) == self.food
        body = self.snake if eating else self.snake[1:]  # tail moves away
        if (nx, ny) in body:
            self.alive = False
            return
        self.snake.insert(0, (nx, ny))
        if eating:
            self.score += 10
            self.place_food()
        else:
            self.snake.pop()


def render_frame(game: SnakeGame) -> str:
    grid = [[" "] * game.width for _ in range(game.height)]
    if game.food is not None:
        grid[game.food[1]][game.food[0]] = "*"
    for i, (x, y) in enumerate(game.snake):
        grid[y][x] = "@" if i == 0 else "o"
    border = "+" + "-" * game.width + "+"
    lines = [f" SNAKE  score={game.score}  WASD/arrows to steer, q to quit", border]
    lines += ["|" + "".join(row) + "|" for row in grid]
    lines.append(border)
    if not game.alive:
        lines.append(f" GAME OVER — final score {game.score}")
    elif game.won:
        lines.append(" YOU FILLED THE BOARD — legend!")
    return "\r\n".join(lines)


_KEYS = {
    "w": (0, -1), "s": (0, 1), "a": (-1, 0), "d": (1, 0),
    "up": (0, -1), "down": (0, 1), "left": (-1, 0), "right": (1, 0),
}


def _game_unix(game: SnakeGame) -> int:
    import select
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    out = sys.stdout
    try:
        tty.setcbreak(fd)
        out.write("\x1b[?25l\x1b[2J")  # hide cursor, clear
        out.flush()
        while game.alive and not game.won:
            delay = max(0.05, 0.14 - game.score * 0.001)
            ready, _, _ = select.select([sys.stdin], [], [], delay)
            if ready:
                data = os.read(fd, 32).decode("utf-8", "ignore")
                if "q" in data:
                    break
                if "\x1b[A" in data: game.set_direction(*_KEYS["up"])
                elif "\x1b[B" in data: game.set_direction(*_KEYS["down"])
                elif "\x1b[C" in data: game.set_direction(*_KEYS["right"])
                elif "\x1b[D" in data: game.set_direction(*_KEYS["left"])
                else:
                    for ch in data.lower():
                        if ch in _KEYS:
                            game.set_direction(*_KEYS[ch])
            game.step()
            out.write("\x1b[H" + render_frame(game))
            out.flush()
        out.write("\x1b[H" + render_frame(game) + "\r\n")
        out.flush()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        out.write("\x1b[?25h")  # show cursor again
        out.flush()
    return 0


def _game_windows(game: SnakeGame) -> int:
    import msvcrt

    while game.alive and not game.won:
        delay = max(0.05, 0.14 - game.score * 0.001)
        deadline = time.monotonic() + delay
        while time.monotonic() < deadline:
            if msvcrt.kbhit():
                ch = msvcrt.getwch().lower()
                if ch == "q":
                    return 0
                if ch in ("w", "s", "a", "d"):
                    game.set_direction(*_KEYS[ch])
                break
            time.sleep(0.01)
        game.step()
        print("\x1b[2J\x1b[H" + render_frame(game).replace("\r\n", "\n"), end="", flush=True)
    print()
    return 0


def cmd_game(args) -> int:
    if not sys.stdin.isatty():
        print("game needs a real terminal — run it interactively (not piped).")
        return 2
    game = SnakeGame(width=args.width, height=args.height)
    if sys.platform.startswith("win"):
        return _game_windows(game)
    return _game_unix(game)


# ---------------------------------------------------------------------------
# Interactive menu + entry point
# ---------------------------------------------------------------------------

def interactive_menu() -> int:
    while True:
        print("\nF.U.N.S. — Fast · Universal · Native · Secure")
        print("  1  doctor   index this machine")
        print("  2  agent    confirmed tool loop (bring your own endpoint)")
        print("  3  commit   one atomic git commit")
        print("  4  game     terminal Snake")
        print("  5  web      Pocket Universe game (localhost)")
        print("  0  quit")
        try:
            choice = input("choose: ").strip()
        except EOFError:
            return 0
        if choice in ("0", "q", ""):
            return 0
        elif choice == "1":
            cmd_doctor(False)
        elif choice == "2":
            task = input("task for the agent: ").strip()
            if task:
                class _A:  # minimal stand-in for argparse namespace
                    pass
                a = _A(); a.task = task; a.yes = False; a.max_steps = 8
                cmd_agent(a)
        elif choice == "3":
            raw = input("paths (comma separated): ").strip()
            paths = [p.strip() for p in raw.split(",") if p.strip()]
            msg = input("commit message: ").strip()
            if paths and msg:
                atomic_commit(paths, msg, Path.cwd())
        elif choice == "4":
            class _G:
                width = 36
                height = 18
            cmd_game(_G())
        elif choice == "5":
            cmd_web(8765, True)
        else:
            print("unknown choice")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="funs",
        description="F.U.N.S. — a tiny universal agentic harness + games (stdlib only).",
    )
    sub = parser.add_subparsers(dest="command")

    p_doc = sub.add_parser("doctor", help="index platform, toolchains, env names, repo")
    p_doc.add_argument("--json", action="store_true", help="machine-readable output")

    p_agt = sub.add_parser("agent", help="confirmed, workspace-jailed agent loop (own endpoint)")
    p_agt.add_argument("task", nargs="?", help="what to ask the agent to do")
    p_agt.add_argument("-y", "--yes", action="store_true",
                       help="auto-approve writes/commits (default: ask every time)")
    p_agt.add_argument("--max-steps", type=int, default=8)

    p_com = sub.add_parser("commit", help="stage only the named paths and commit just those")
    p_com.add_argument("paths", nargs="+", help="one logical change: files to commit")
    p_com.add_argument("-m", "--message", required=True, help="conventional commit message")
    p_com.add_argument("-y", "--yes", action="store_true", help="skip the confirmation prompt")
    p_com.add_argument("--dry-run", action="store_true", help="show what would be committed")
    p_com.add_argument("--allow-secrets", action="store_true",
                       help="allow .env/key files (otherwise refused)")

    p_game = sub.add_parser("game", help="play terminal Snake")
    p_game.add_argument("--width", type=int, default=36)
    p_game.add_argument("--height", type=int, default=18)

    p_web = sub.add_parser("web", help="serve the Pocket Universe game on localhost")
    p_web.add_argument("--port", type=int, default=8765)
    p_web.add_argument("--open", action="store_true", help="open the browser")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "doctor":
        return cmd_doctor(args.json)
    if args.command == "agent":
        return cmd_agent(args)
    if args.command == "commit":
        return cmd_commit(args)
    if args.command == "game":
        return cmd_game(args)
    if args.command == "web":
        return cmd_web(args.port, args.open)
    return interactive_menu()


if __name__ == "__main__":
    sys.exit(main())
