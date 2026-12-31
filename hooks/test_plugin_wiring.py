"""The plugin's hooks.json runs both hooks, under any python3 on PATH."""

import isolate_state  # noqa: F401  (first: tests never touch the real audit log)
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOKS = json.loads((ROOT / "hooks" / "hooks.json").read_text())["hooks"]["PreToolUse"]
COMMANDS = [h["command"] for entry in HOOKS for h in entry["hooks"]]
EVENT = {"tool_name": "Bash", "permission_mode": "auto",
         "tool_input": {"command": "/x/bin/hpc-push f.csv --yes"}}

# Every python3 we can find: the system one (3.9 on macOS) is the one that
# broke the approval hook at import.
PYTHONS = sorted({p for p in ("/usr/bin/python3", shutil.which("python3")) if p and os.path.exists(p)})


class TestHooksJson(unittest.TestCase):
    def test_hooks_registered(self):
        self.assertEqual([e["matcher"] for e in HOOKS],
                         ["Bash", "Edit|Write|MultiEdit|NotebookEdit"])
        bash = [h["command"] for h in HOOKS[0]["hooks"]]
        for name in ("block_raw_ssh.py", "approve_hpc_writes.py", "protect_site_file.py"):
            self.assertTrue(any(name in c for c in bash), name)
        self.assertTrue(all("protect_site_file.py" in h["command"] for h in HOOKS[1]["hooks"]))

    def test_receipts_registered(self):
        events = json.loads((ROOT / "hooks" / "hooks.json").read_text())["hooks"]
        for name in ("SessionStart", "PostToolUse", "PostToolUseFailure"):
            with self.subTest(event=name):
                cmds = [h["command"] for e in events[name] for h in e["hooks"]]
                self.assertTrue(any("receipts.py" in c for c in cmds))
        # The skill's invocation is a first use too: it brings the status.
        self.assertEqual([e["matcher"] for e in events["PostToolUse"]], ["Bash|Skill"])
        self.assertEqual([e["matcher"] for e in events["PostToolUseFailure"]], ["Bash"])
        self.assertTrue((ROOT / "hooks" / "receipts.py").is_file())

    def test_every_hook_file_exists(self):
        for c in COMMANDS:
            rel = c.split('"${CLAUDE_PLUGIN_ROOT}"/', 1)[1]
            self.assertTrue((ROOT / rel).is_file(), rel)

    def test_commands_run_as_claude_code_runs_them(self):
        for py in PYTHONS:
            for c in COMMANDS:
                with self.subTest(python=py, command=c):
                    env = dict(os.environ, CLAUDE_PLUGIN_ROOT=str(ROOT),
                               PATH=f"{Path(py).parent}:/usr/bin:/bin")
                    line = c.replace("${CLAUDE_PLUGIN_ROOT}", "$CLAUDE_PLUGIN_ROOT")
                    p = subprocess.run(["sh", "-c", line], input=json.dumps(EVENT),
                                       capture_output=True, text=True, env=env)
                    self.assertEqual(p.returncode, 0, p.stderr)
                    if "approve" in c:
                        out = json.loads(p.stdout)["hookSpecificOutput"]
                        self.assertEqual(out["permissionDecision"], "ask")

    def test_codex_guards_deny_tokens_and_site_patches(self):
        patch_event = {"tool_name": "apply_patch", "cwd": os.path.expanduser("~"),
                       "tool_input": {"command": "*** Begin Patch\n"
                                                 "*** Delete File: .config/hpc-tether/sites/x.toml\n"
                                                 "*** End Patch\n"}}
        for args, event in ((["approve_hpc_writes.py", "--codex"], EVENT),
                            (["protect_site_file.py"], patch_event)):
            with self.subTest(hook=args[0]):
                p = subprocess.run([PYTHONS[0], str(ROOT / "hooks" / args[0]), *args[1:]],
                                   input=json.dumps(event), capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")


class TestManifests(unittest.TestCase):
    def test_plugin_and_marketplace_agree(self):
        plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
        market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
        self.assertEqual(plugin["name"], "hpc-tether")
        self.assertEqual([p["name"] for p in market["plugins"]], ["hpc-tether"])
        self.assertEqual(market["plugins"][0]["source"], "./")

    def test_skill_where_the_plugin_looks(self):
        self.assertTrue((ROOT / "skills" / "hpc-tether" / "SKILL.md").is_file())

    def test_antigravity_root_manifests_and_hooks(self):
        plugin = json.loads((ROOT / "plugin.json").read_text())
        self.assertEqual(plugin["name"], "hpc-tether")
        hooks = json.loads((ROOT / "hooks.json").read_text())["hpc-tether"]
        pre = hooks["PreToolUse"]
        self.assertEqual([e["matcher"] for e in pre], ["run_command", "edit_file|write_file"])
        # Verify Antigravity PreToolUse protojson contract end-to-end.
        push_event = json.dumps({
            "hookEventName": "PreToolUse",
            "conversationId": "conv-test",
            "toolCall": {
                "id": "call-1",
                "name": "run_command",
                "args": {"CommandLine": "/x/bin/hpc-push f.csv --yes"},
            },
        })
        ssh_event = json.dumps({
            "hookEventName": "PreToolUse",
            "conversationId": "conv-test",
            "toolCall": {
                "id": "call-2",
                "name": "run_command",
                "args": {"CommandLine": "ssh $H ls"},
            },
        })
        site_event = json.dumps({
            "hookEventName": "PreToolUse",
            "conversationId": "conv-test",
            "toolCall": {
                "id": "call-3",
                "name": "write_file",
                "args": {"Path": os.path.expanduser("~/.config/hpc-tether/sites/discover.toml")},
            },
        })
        for py in PYTHONS:
            env = dict(os.environ, PATH=f"{Path(py).parent}:/usr/bin:/bin")
            # approve_hpc_writes -> force_ask
            p = subprocess.run(["sh", "-c", "python3 ./hooks/approve_hpc_writes.py"],
                               cwd=str(ROOT), input=push_event,
                               capture_output=True, text=True, env=env)
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            self.assertEqual(out["decision"], "force_ask")
            self.assertEqual(set(out.keys()), {"decision", "reason"})
            # block_raw_ssh -> deny
            p = subprocess.run(["sh", "-c", "python3 ./hooks/block_raw_ssh.py"],
                               cwd=str(ROOT), input=ssh_event,
                               capture_output=True, text=True, env=env)
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            self.assertEqual(out["decision"], "deny")
            self.assertEqual(set(out.keys()), {"decision", "reason"})
            # protect_site_file on write_file -> deny
            p = subprocess.run(["sh", "-c", "python3 ./hooks/protect_site_file.py"],
                               cwd=str(ROOT), input=site_event,
                               capture_output=True, text=True, env=env)
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            self.assertEqual(out["decision"], "deny")
            self.assertEqual(set(out.keys()), {"decision", "reason"})


if __name__ == "__main__":
    unittest.main()
