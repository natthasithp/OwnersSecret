"""The Claude Code hook. Before a call: sends back two kinds of commands. After it: the masked result, or none at all when masking fails."""
import json
import os
import re
import signal
import sys
import time

from .learn import read_config
from .withhold import answer

LIMIT = 11          # seconds; the settings stop the hook at 20 and withhold the result then
NOTE = ("Secret values in this result were replaced with a mark that keeps their name before you saw them. The command itself ran normally. "
        "You do not need the value: use the variable by name. Never write such a mark back into a file.")

# options that take a value (docker exec -u root, ssh -i key) are stepped over; every gap is bounded
# one way only to read each option: two ways (`-e A=1` as a pair, or as `-e` and `A=1`) doubled the time with every option, 25 = minutes
_RUN = r"(?:(?:/usr)?/bin/)?(?:(?:command|nohup|sudo(?:\s+-[A-Z]+)*|timeout(?:\s+-\S+)*\s+\S+)\s+)?(?:(?:/usr)?/bin/)?"
_START = (r"(?:^|[;&|({\n]|\s-\w*c\s+['\"]?|\bssh\s+(?:-[iplFoJ]\s+[^\s-]\S*\s+|-\S+\s+)*[^\s-]\S*\s+['\"]?"
          r"|\bexec\s(?:(?:-[uwe]|--user|--workdir|--env)\s+[^\s-]\S*\s+|-(?!(?:[uwe]|-user|-workdir|-env)\s+[^\s-])\S+\s+|\w+=\S+\s+)*(?:(?:-[uwe]|--user|--workdir|--env)\s+)?[\w.-]+\s)\s{0,20}" + _RUN)
_STORE = (r"(?:(?:^|[\s/'\"=<])(?!process\.env)(?<!>)(?<!> )[\w-]{0,60}\.env(?![a-z])(?!\.(?:example|template))(?:[.\w-]{0,80})(?=$|[\s'\";|&)<>])"
          r"|[\s/]\.e[nv]*\*|/run/secrets/\S|/proc/\S+/environ%s)")
DUMPS = (
    _START + r"(?:env(?:\s+(?:-0|--null))?|printenv\b[^;|&\n]*)\s*(?=$|[;|&)>}'\"]|\d>)",
    r"(?:^|[;&|\n])\s{0,20}set\s{0,20}(?=$|[;|>])",
    r"\bprint\([^\n]{0,400}?\bopen\([^\n)]{0,400}?STORE",
    r"\b(?:export|declare|typeset)\s+-p\b",
    r"\bdocker\s+(?:container\s+)?inspect\b(?![^;|&\n]*(?:-f|--format)[\s=](?![^;&\n]*(?:Env|json \.\s*\}|json \.Config\s*\}|\{\{\s*\.\s*\}\}|\.Config\s*\}\})))",
    r"\bdocker[ -]compose\b[^;|&\n]{0,400}\s(?:config|convert)(?![\w-])(?![^;|&\n]*\s(?:-q|--quiet|--services|--images|--volumes|--profiles|--networks|--hash)\b)",
    r"(?:\b(?:cat|bat|rg|head|tail|less|more|sed(?!\s+-i)|awk|strings|nl|tac|xxd|od|base64|sort|uniq|diff|jq|tr|rclone cat)\b"
    r"|\bcut\b(?![^;|&\n]*-f\s?1\b)|\b[ef]?grep\b(?![^;|&\n]*\s-\w*[clqL]))[^;|&\n]{0,400}?STORE",
    r"\bprint\([^\n]{0,400}?os\.environ\b(?<!len\(os\.environ)(?<!bool\(os\.environ)(?<!sorted\(os\.environ)(?<!list\(os\.environ)(?<!in os\.environ)(?<!import os\.environ)|\bdict\(os\.environ\)|\bos\.environ\.items\b",
)
ENDS_OK = re.compile(r"(?:;|\|\||\n)\s*(?:true|:|exit 0)\s*$")
CAN_STOP = re.compile(r"\bset\s+-\w*e|\bexit\s+(?!0\b)\S", re.M)
CAPTURE = re.compile(r"(\b(?:echo|printf)\b[^\n;|&]*?)?(?:\$\([^()]*\)|`[^`\n]*`)")
TO_FILE = re.compile(r"\bcat\s*>{1,2}\s*\S+\s*<<-?\s*['\"]?(\w+)['\"]?[ \t]*\n.*?^[ \t]*\1[ \t]*$", re.M | re.S)
MESSAGE = re.compile(r"(\bcommit\b[^\n;|&\"']{0,200}\s-m\s+)(?:'[^']*'|\"(?:[^\"\\`$]|\\.)*\")")      # a commit message is text; one with $(…) is kept
DUMP_DENY = ("This command prints whole settings, and a hook can mask the values only when the command ends in success. "
             "Run it again with `; true` as the last step and without `set -e` or a non-zero `exit` (print the code instead: `echo rc=$?; true`). "
             "If names are enough: `cut -d= -f1 FILE`, `grep -c NAME FILE`, or `docker inspect -f '{{.State.Status}}' NAME`.")
MARK = re.compile(r"<masked [\w-]{1,80}>")
MARK_DENY = "This would save a mask text (<masked …>) over the real value. Change only the other lines, or use the variable by name."


def unmaskable_dump(cmd, stores):
    cmd = MESSAGE.sub(r"\1x", re.sub(r"\n\s+", "\n", cmd))
    cmd = TO_FILE.sub(":", cmd)                  # text written to a file is not run and prints nothing
    cmd = CAPTURE.sub(lambda m: m[0] if m[1] else "''", cmd)      # X=$(cat key) hands the value on, prints nothing
    store = _STORE % "".join(r"|%s\S*[^\s/]" % re.escape(x) for x in stores)
    return any(re.search(d.replace("STORE", store), cmd, re.M) for d in DUMPS) and (not ENDS_OK.search(cmd) or bool(CAN_STOP.search(cmd)))


def writes_mark(tool, tin):
    """a mask text on its way into a file; in an edit only when it was not there before"""
    if tool == "Bash":
        cmd = tin.get("command") or ""
        return bool(MARK.search(cmd) and re.search(r"(?<![\d&])>{1,2}\s*(?!/dev/|&)\S|\btee\s", MARK.sub("", cmd)))
    if "ownerssecret" in str(tin.get("file_path")):              # this package and its tests
        return False
    return bool(set(MARK.findall(str(tin.get("content") or tin.get("new_string") or ""))) - set(MARK.findall(str(tin.get("old_string") or ""))))


def log(folder, line):
    try:
        with open(os.path.join(folder, "mask.log"), "a", encoding="utf-8") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), line))
    except OSError as e:
        print("ownerssecret: log failed: %s" % type(e).__name__, file=sys.stderr)


def mask_saved_file(m, path):
    """Output is also kept in the session's tool-results or tasks folder; mask that copy too, nothing outside them."""
    real = os.path.realpath(path)
    if os.path.basename(os.path.dirname(real)) not in ("tool-results", "tasks") or not os.path.isfile(real):
        return
    with open(real, encoding="utf-8", errors="surrogateescape") as f:
        old = f.read()
    new = m.text(old)
    if new != old:
        signal.alarm(0)                          # never stop halfway through the write
        with open(real, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write(new)


class TooSlow(BaseException):
    """Not an Exception: the file reading skips every OSError (a TimeoutError is one), and the limit must get past that."""


def _too_slow(*_):
    raise TooSlow


def before(d, folder):
    """The reason to send a call back, or "". Any error here is a failed hook, and that stops the call."""
    tin, stores = d.get("tool_input") or {}, read_config(folder)["stores"]
    if writes_mark(d.get("tool_name"), tin):
        return MARK_DENY
    return DUMP_DENY if not tin.get("run_in_background") and unmaskable_dump(tin.get("command") or "", stores) else ""


def after(d, folder):
    """The JSON answer for a finished call, "" when nothing was secret."""
    resp, session = d.get("tool_response"), str(d.get("session_id"))[:8]
    if not resp or isinstance(resp, dict) and resp.get("isImage"):
        return ""
    signal.signal(signal.SIGALRM, _too_slow)
    signal.alarm(LIMIT)
    try:
        from .mask import Masker                 # here, so that broken code withholds the result
        m = Masker(folder)
        new = m.walk(resp)
        if isinstance(resp, dict) and resp.get("persistedOutputPath"):
            try:
                mask_saved_file(m, resp["persistedOutputPath"])
            except (Exception, TooSlow) as e:    # that copy reaches the session only through a tool, and is masked then
                log(folder, "ERROR saved file %s" % type(e).__name__)
        signal.alarm(0)
        if not m.names:
            return ""
        log(folder, "masked tool=%s session=%s names=%s unreadable=%d" % (d.get("tool_name"), session, ",".join(sorted(m.names))[:400], m.unreadable))
        out = {"hookEventName": "PostToolUse", "additionalContext": NOTE}
        if new != resp:
            out["updatedToolOutput"] = new
        return json.dumps({"hookSpecificOutput": out})           # ASCII: half an emoji in a cut output cannot be printed as it is
    except (Exception, TooSlow) as e:            # the type only, a message could carry a value
        signal.alarm(0)
        log(folder, "ERROR %s" % type(e).__name__)
        return answer(resp, type(e).__name__)


def main(folder):
    d = json.load(sys.stdin)
    if d.get("hook_event_name") != "PreToolUse":
        print(after(d, folder))
        return
    why = before(d, folder)
    if why:
        log(folder, "sent back session=%s" % str(d.get("session_id"))[:8])
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": why}}))
