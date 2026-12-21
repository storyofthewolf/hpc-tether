"""Minimal harness-protocol adapter for hpc-tether hooks.

Normalizes hook payloads from multiple agent harnesses (Antigravity protojson
and Claude Code JSON) and formats responses in the protocol the caller spoke.
Stdlib only; Python 3.9+ compatible.
"""
from __future__ import annotations

CLAUDE_EDIT_TOOLS = frozenset({"Edit", "Write", "MultiEdit", "NotebookEdit"})
AGY_EDIT_TOOLS = frozenset({"edit_file", "write_file"})


def detect_protocol(payload: dict) -> str:
    if "toolCall" in payload or "hookEventName" in payload or "conversationId" in payload:
        return "antigravity"
    return "claude"


def parse(payload: dict) -> dict:
    """Return a normalized event dict from a raw stdin JSON payload."""
    proto = detect_protocol(payload)
    if proto == "antigravity":
        tc = payload.get("toolCall") or {}
        raw_tool = tc.get("name") or ""
        args = tc.get("args") or {}
        if raw_tool == "run_command":
            kind = "shell"
            command = args.get("CommandLine") or ""
            path = ""
        elif raw_tool in AGY_EDIT_TOOLS:
            kind = "edit"
            command = ""
            path = args.get("Path") or ""
        else:
            kind = "other"
            command = ""
            path = ""
        return {
            "protocol": proto,
            "event": payload.get("hookEventName") or "",
            "session_id": payload.get("conversationId") or "",
            "raw_tool": raw_tool,
            "kind": kind,
            "command": command,
            "path": path,
            "skill": "",
            "permission_mode": "",
            "source": "",
            "cwd": payload.get("cwd") or "",
        }

    raw_tool = payload.get("tool_name") or ""
    ti = payload.get("tool_input") or {}
    if raw_tool == "Bash":
        kind = "shell"
        command = ti.get("command") or ""
        path = ""
        skill = ""
    elif raw_tool in CLAUDE_EDIT_TOOLS:
        kind = "edit"
        command = ""
        path = ti.get("file_path") or ti.get("notebook_path") or ""
        skill = ""
    elif raw_tool == "Skill":
        kind = "skill"
        command = ""
        path = ""
        skill = str(ti.get("skill") or "")
    else:
        kind = "other"
        command = ""
        path = ""
        skill = ""
    return {
        "protocol": proto,
        "event": payload.get("hook_event_name") or "",
        "session_id": payload.get("session_id") or "",
        "raw_tool": raw_tool,
        "kind": kind,
        "command": command,
        "path": path,
        "skill": skill,
        "permission_mode": payload.get("permission_mode") or "",
        "source": payload.get("source") or "",
        "cwd": payload.get("cwd") or "",
    }


def pre_tool_response(protocol: str, decision: str, reason: str,
                      notice: str | None = None) -> dict:
    """Format a PreToolUse response for the caller's harness protocol."""
    if protocol == "antigravity":
        # Map 'ask' to 'force_ask' so cached approvals never bypass explicit consent.
        agy_decision = "force_ask" if decision == "ask" else decision
        return {"decision": agy_decision, "reason": reason}
    out = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }
    if notice:
        out["systemMessage"] = notice
    return out


def post_response(protocol: str, message: str | None) -> dict | None:
    """Format a SessionStart/PostToolUse response for the caller's harness."""
    if not message:
        return None
    if protocol == "antigravity":
        # Antigravity PostToolUse strictly accepts {} or {"overwriteResult": ...}.
        return None
    return {"systemMessage": message}
