"""Tests for funs. Stdlib unittest only:  python3 -m unittest discover -s tests -v"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import funs  # noqa: E402

LLM_KEYS = ["FUN_API_KEY", "OPENAI_API_KEY", "CODEX_GATEWAY_API_KEY",
            "FREE_LLM_API_KEY", "FUN_BASE_URL", "FUN_MODEL"]


def cleared_llm_env():
    """Context helper: temporarily remove all LLM-related env vars."""
    class Ctx:
        def __enter__(self):
            self.saved = {k: os.environ.pop(k, None) for k in LLM_KEYS}
            return self

        def __exit__(self, *a):
            for k, v in self.saved.items():
                if v is not None:
                    os.environ[k] = v
            return False

    return Ctx()


class RedactTests(unittest.TestCase):
    def test_hides_common_secrets(self):
        out = funs.redact("key sk-abcdefgh12345678 and ghp_abcdefgh123 token=abc123")
        self.assertNotIn("sk-abcdefgh12345678", out)
        self.assertNotIn("ghp_abcdefgh123", out)

    def test_hides_assignment_values(self):
        out = funs.redact("MY_API_KEY=hunter2\nOTHER=keepme\n")
        self.assertNotIn("hunter2", out)
        self.assertIn("keepme", out)


class SafetyTests(unittest.TestCase):
    def test_workspace_jail(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            self.assertEqual(funs.safe_path(ws, "a/b.txt"), ws.resolve() / "a" / "b.txt")
            with self.assertRaises(ValueError):
                funs.safe_path(ws, "../escape.txt")

    def test_secret_paths(self):
        self.assertTrue(funs.is_secret_path(".env"))
        self.assertTrue(funs.is_secret_path("config/prod.pem"))
        self.assertFalse(funs.is_secret_path(".env.example"))


class DoctorTests(unittest.TestCase):
    def test_doctor_never_prints_secret_values(self):
        with cleared_llm_env():
            os.environ["FUN_API_KEY"] = "sekrit-do-not-print"
            data = funs.doctor_data()
            self.assertNotIn("sekrit-do-not-print", json.dumps(data))
            self.assertTrue(data["llm_env"]["FUN_API_KEY"])
            self.assertIn("FUN_API_KEY", data["api_key_env_names"])


class SnakeTests(unittest.TestCase):
    def test_grows_on_food(self):
        g = funs.SnakeGame(10, 10, seed=1)
        hx, hy = g.snake[0]
        g.food = (hx + 1, hy)
        g.step()
        self.assertEqual(g.score, 10)
        self.assertEqual(len(g.snake), 4)

    def test_reverse_is_ignored(self):
        g = funs.SnakeGame(10, 10, seed=1)
        g.set_direction(-1, 0)
        g.step()
        self.assertEqual(g.direction, (1, 0))

    def test_wall_death(self):
        g = funs.SnakeGame(5, 5, seed=1)
        for _ in range(20):
            g.step()
        self.assertFalse(g.alive)

    def test_render_shows_score(self):
        g = funs.SnakeGame(10, 10, seed=1)
        self.assertIn("score=0", funs.render_frame(g))


def git(*args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True)


@unittest.skipUnless(funs.shutil.which("git"), "git required for commit tests")
class AtomicCommitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name)
        git("init", "-q", "-b", "main", cwd=self.ws)
        git("config", "user.email", "t@t.t", cwd=self.ws)
        git("config", "user.name", "T", cwd=self.ws)
        (self.ws / "a.txt").write_text("hello\n")
        (self.ws / "other.txt").write_text("untouched\n")
        (self.ws / ".env").write_text("FUN_API_KEY=sekrit\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_refuses_secrets(self):
        with self.assertRaises(ValueError):
            funs.atomic_commit([".env"], "x: bad", self.ws, yes=True)

    def test_dry_run_stages_nothing(self):
        res = funs.atomic_commit(["a.txt"], "feat(x): add a", self.ws, dry_run=True)
        self.assertTrue(res["dry_run"])
        self.assertEqual(res["files"], ["a.txt"])
        staged = git("diff", "--cached", "--name-only", cwd=self.ws).stdout.strip()
        self.assertEqual(staged, "")

    def test_commits_only_named_paths(self):
        res = funs.atomic_commit(["a.txt"], "feat(x): add a", self.ws, yes=True)
        self.assertTrue(res["committed"])
        status = git("status", "--porcelain", cwd=self.ws).stdout
        self.assertIn("other.txt", status)
        self.assertNotIn("a.txt", status)

    def test_refuses_when_index_already_staged(self):
        git("add", "a.txt", cwd=self.ws)
        (self.ws / "b.txt").write_text("b\n")
        with self.assertRaises(ValueError):
            funs.atomic_commit(["b.txt"], "feat(x): add b", self.ws, yes=True)


class AgentTests(unittest.TestCase):
    def test_write_denied_without_confirmation(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            out = funs.dispatch_tool("write_file", {"path": "b.txt", "content": "x"},
                                     ws, confirm=lambda p: False)
            self.assertIn("DENIED", out)
            self.assertFalse((ws / "b.txt").exists())

    def test_write_allowed_with_yes_and_read_redacts(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            funs.dispatch_tool("write_file",
                               {"path": "a.txt", "content": "sk-abcdefgh12345678"},
                               ws, yes=True)
            out = funs.dispatch_tool("read_file", {"path": "a.txt"}, ws,
                                     confirm=lambda p: False)
            self.assertNotIn("sk-abcdefgh12345678", out)

    def test_git_tool_is_read_only(self):
        with tempfile.TemporaryDirectory() as td:
            out = funs.dispatch_tool("git", {"args": ["commit", "-m", "x"]},
                                     Path(td), yes=True)
            self.assertIn("only read-only", out)

    def test_fake_model_loop(self):
        calls = []

        def fake(messages):
            calls.append(messages)
            if len(calls) == 1:
                return {"content": "", "tool_calls": [{"id": "1", "function": {
                    "name": "read_file",
                    "arguments": json.dumps({"path": "a.txt"})}}]}
            tool_msgs = [m for m in messages if m.get("role") == "tool"]
            self.assertTrue(any("hello" in m["content"] for m in tool_msgs))
            return {"content": "done reading", "tool_calls": []}

        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "a.txt").write_text("hello\n")
            final = funs.run_agent("read a.txt", fake, ws,
                                    confirm=lambda p: False, verbose=False)
            self.assertEqual(final, "done reading")


class RaycastTests(unittest.TestCase):
    def test_cast_ray_known_distance(self):
        grid = ["###", "# #", "###"]
        perp, side, cx, cy = funs.cast_ray(grid, 1.5, 1.5, 1, 0, 1, 0)
        self.assertAlmostEqual(perp, 0.5)
        self.assertEqual((cx, cy), (2, 1))
        perp, side, cx, cy = funs.cast_ray(grid, 1.5, 1.5, 0, -1, 0, -1)
        self.assertAlmostEqual(perp, 0.5)
        self.assertEqual((cx, cy), (1, 0))

    def test_all_levels_parse(self):
        for lines in funs.FPS_MAPS:
            grid, start, exit_pos, orbs, enemies = funs.parse_level(lines)
            self.assertIsNotNone(exit_pos)
            self.assertTrue(orbs)
            self.assertTrue(enemies)
            self.assertTrue(all(c in "#D" for c in grid[0]))
            self.assertTrue(all(c in "#D" for c in grid[-1]))

    def test_movement_blocked_by_wall(self):
        g = funs.RaycastGame()
        g.px, g.py = 1.5, 1.5
        for _ in range(50):
            g.step(0.055, forward=-1)  # backwards into the west wall
        self.assertGreaterEqual(g.px, 1.2)

    def test_orb_scoring_and_exit_advance(self):
        g = funs.RaycastGame()
        g.orbs = [(g.px, g.py)]
        before = g.score
        g.step(0.01)
        self.assertEqual(g.score, before + 25)
        g.orbs = []
        g.px, g.py = g.exit_pos[0] + 0.5, g.exit_pos[1] + 0.5
        g.step(0.01)
        self.assertEqual(g.level, 1)

    def test_fire_kills_enemy_in_front(self):
        g = funs.RaycastGame()
        g.enemies = [{"x": g.px + 2, "y": g.py, "hp": 1, "cool": 0.0}]
        self.assertIsNotNone(g.fire())
        self.assertEqual(g.enemies, [])
        self.assertGreaterEqual(g.score, 50)

    def test_enemy_damages_adjacent_player(self):
        g = funs.RaycastGame()
        g.enemies = [{"x": g.px + 0.5, "y": g.py, "hp": 2, "cool": 0.0}]
        g.step(0.01)
        self.assertLess(g.hp, 100)

    def test_render_contains_hud_and_minimap(self):
        frame = funs.render_fps_frame(funs.RaycastGame(), 80, 24)
        self.assertIn("RAYCASTER", frame)
        self.assertIn("level=1/3", frame)
        self.assertIn("P", frame)


class LlmConfigTests(unittest.TestCase):
    def test_keyless_local_default(self):
        with cleared_llm_env():
            c = funs.llm_config()
            self.assertTrue(c["base"].endswith("11434/v1"))
            self.assertEqual(c["key"], "")

    def test_gateway_key_without_base_is_instructive(self):
        with cleared_llm_env():
            os.environ["CODEX_GATEWAY_API_KEY"] = "sekrit"
            with self.assertRaises(ValueError) as ctx:
                funs.llm_config()
            self.assertIn("FUN_BASE_URL", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
