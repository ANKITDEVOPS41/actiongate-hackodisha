"""Exercise the browser controller's action/decision state transitions."""
import shutil
import subprocess
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("node"), "Node.js is needed for the UI controller check")
class UiState(unittest.TestCase):
    def test_decisions_follow_the_visible_action(self):
        result = subprocess.run(
            ["node", str(PROJECT / "tests" / "ui_state_check.cjs")],
            cwd=PROJECT, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
