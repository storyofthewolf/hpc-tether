"""Keep every test out of the user's real state, under any runner.

The audit log is the record of real use the toolkit is tuned from; a test
refusal in it reads as an agent's. Everything the toolkit keeps lives under
the ``HPC_TETHER_AUDIT`` directory (the monthly logs, receipts, the status
cache, unattended switches) or at ``HPC_TETHER_MANIFEST``. Importing this
module points both at a temporary directory, once per process, before any
test runs; subprocesses inherit it.

Every test module imports it (``test_isolation`` checks), so it holds for
``pytest``, ``python -m unittest`` and a single file run directly alike. A
pytest-only fixture did not: under ``unittest`` a test that restored the
variable to "unset" sent the tests after it to the real log.
"""

import atexit
import os
import shutil
import tempfile

MARK = "HPC_TETHER_TEST_STATE"

if not os.environ.get(MARK):
    _tmp = tempfile.mkdtemp(prefix="hpc-tether-tests-")
    os.environ[MARK] = _tmp
    os.environ["HPC_TETHER_AUDIT"] = os.path.join(_tmp, "audit.jsonl")
    os.environ["HPC_TETHER_MANIFEST"] = os.path.join(_tmp, "manifest.json")
    atexit.register(shutil.rmtree, _tmp, True)
