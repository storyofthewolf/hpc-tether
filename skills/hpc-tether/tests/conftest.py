"""Keep the suite out of the user's real state: see isolate_state.py, which
every test module also imports, so the isolation holds under any runner.

The first run of the audit-logging transport wrote three test refusals into
the real ~/.local/state/hpc-tether/audit.jsonl; a record that says "agent
refused rm -f /x/tmp" with a real timestamp is exactly the kind of
misleading line the log exists to prevent.
"""

import sys

import isolate_state  # noqa: F401

sys.dont_write_bytecode = True  # no __pycache__ in the installed skill
