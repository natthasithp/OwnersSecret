"""Hides a whole tool result. Stands alone: setup puts a copy beside config.json, and the settings run that one when the mask itself
was killed, froze, or is not there any more. Standard library only."""
import json
import re
import sys

NOTE = ("[secret mask: this output was withheld because masking failed (%s). The tool call itself ran: do not repeat one that changes "
        "something. Tell the user; run `ownerssecret check`]")


def withhold(o, note, key=""):
    """Every text replaced, the shape kept: Claude Code drops a replacement of another shape and shows the original."""
    if isinstance(o, str):
        return o if key in ("type", "mode", "status", "task_type", "retrieval_status") and re.fullmatch(r"[a-z_/]{1,20}", o) else note
    if isinstance(o, list):
        return [withhold(x, note) for x in o]
    if isinstance(o, dict) and o.get("type") in ("image", "pdf"):
        return o                                 # file bytes, never read by the masking; a notice there makes the API refuse the chat
    if isinstance(o, dict):
        return {k: withhold(v, note, k) for k, v in o.items()}
    return o


def answer(resp, why):
    if not resp or isinstance(resp, dict) and resp.get("isImage"):
        return ""
    try:
        new = withhold(resp, NOTE % why)
    except RecursionError:                       # nested too deep to walk
        new = NOTE % why
    return json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": new}})


if __name__ == "__main__":
    print(answer(json.load(sys.stdin).get("tool_response"), "mask stopped"))
