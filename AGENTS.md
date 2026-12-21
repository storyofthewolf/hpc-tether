# AGENTS.md

Canonical developer instructions for `hpc-tether`, a harness-agnostic agent
plugin and toolkit for guarded, audited work on SLURM HPC clusters over a
persistent SSH ControlMaster.

## Architecture and portability

- **Harness-agnostic core.** Everything under `skills/hpc-tether/` (`bin/hpc-*`,
  `hpctether/`, `reference/`, `sites/`) is plain Python and open `SKILL.md`
  instructions. Never introduce provider-specific dependencies or hardcode a
  single harness's environment variables there.
- **Dual-harness plugin manifests.** Keep both root `plugin.json` + `hooks.json`
  (Antigravity native plugin format) and `.claude-plugin/` + `hooks/hooks.json`
  (Claude Code plugin format) in sync whenever hooks change.
- **Single hook protocol adapter.** All hook scripts under `hooks/` route stdin
  parsing and stdout formatting through `hooks/harness.py`, which auto-detects
  Antigravity protojson vs Claude Code JSON. Keep hooks stdlib-only and Python
  3.9+ compatible (`from __future__ import annotations`, no 3.10+ runtime
  syntax), since harnesses may invoke system `/usr/bin/python3`.
- **Safety invariants.** Every guard test must pass for both protocols, and
  Antigravity `PreToolUse` outputs must emit strict protojson (`decision`,
  `reason`) with exit `0` so hooks never fail open. Token approvals must emit
  `force_ask` under Antigravity.

## Testing

From the repo root (using `uv` if `numpy`/`netCDF4` are needed for `hpc-nc`):

```zsh
python3 -m unittest discover -s hooks -p 'test_*.py'
uv run --no-project --with pytest --with numpy --with netCDF4 pytest skills/hpc-tether/tests hooks
```

Every test module imports `isolate_state` so tests never touch `~/.local/state/hpc-tether/`.
