"""The suite never touches the user's real state (see isolate_state.py)."""

import isolate_state  # noqa: F401  (first: tests never touch the real audit log)
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent.parent.parent
sys.path.insert(0, str(TESTS.parent))

from hpctether import audit, manifest  # noqa: E402


class TestIsolation(unittest.TestCase):
    def test_every_test_module_isolates(self):
        """A module run alone, under any runner, must set up the isolation
        itself: a pytest-only fixture left `python -m unittest` writing to
        the real log."""
        files = sorted(TESTS.glob("test_*.py")) + sorted((ROOT / "hooks").glob("test_*.py"))
        self.assertGreater(len(files), 30)
        missing = [f.name for f in files if "import isolate_state" not in f.read_text()]
        self.assertEqual(missing, [])

    def test_state_is_temporary(self):
        state = Path(os.environ[isolate_state.MARK])
        for path in (audit.audit_path(), manifest.manifest_path()):
            self.assertTrue(path.is_relative_to(state), path)

    def test_a_dropped_override_still_stays_out(self):
        """A test that restores the override to 'unset' must not send the
        tests after it to the real log."""
        state = Path(os.environ[isolate_state.MARK])
        with mock.patch.dict(os.environ):
            os.environ.pop("HPC_TETHER_AUDIT", None)
            os.environ.pop("HPC_TETHER_MANIFEST", None)
            for path in (audit.audit_path(), manifest.manifest_path()):
                self.assertTrue(path.is_relative_to(state), path)
            self.assertNotIn(str(Path.home() / ".local"), str(audit.audit_dir()))


if __name__ == "__main__":
    unittest.main()
