"""Keep the hook tests out of the user's real state: the same module as
skills/hpc-tether/tests/isolate_state.py, which says why."""

import runpy
from pathlib import Path

runpy.run_path(str(Path(__file__).resolve().parent.parent
                   / "skills" / "hpc-tether" / "tests" / "isolate_state.py"))
