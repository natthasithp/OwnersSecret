"""ownerssecret setup FOLDER | check FOLDER, and hook | file, which the settings call."""
import json
import os
import shlex
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = "Bash|Read|Grep|Edit|Write|TaskOutput|Monitor|mcp__.*"
FAKE = "Zq7TfK2mWx9LpB4vRd8NcH3s"           # made up, valid nowhere
USAGE = "ownerssecret setup FOLDER   write what is missing there, print the Claude Code settings\nownerssecret check FOLDER   try the mask on a made-up value"


def setup(folder):
    """config.json is only written when there is none; the two helpers always fit this version. Returns the settings for Claude Code."""
    os.makedirs(folder, exist_ok=True)
    for name in ("config.json", "withhold.py", "bash_env.sh"):
        path = os.path.join(folder, name)
        if name != "config.json" or not os.path.exists(path):
            with open(os.path.join(HERE, name), encoding="utf-8") as f:
                text = f.read()
            if name == "bash_env.sh":
                text = text.replace("@PYTHON@", shlex.quote(sys.executable)).replace("@FOLDER@", shlex.quote(folder))
            with open(path + ".new", "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(path + ".new", path)
    hook = shlex.join([sys.executable, "-I", "-m", "ownerssecret", "hook", folder])
    # the plain Python under a venv, and a file outside the package: still there while the package is being replaced
    last = shlex.join([os.path.realpath(sys.executable), "-I", os.path.join(folder, "withhold.py")])
    after = 'i=$(cat); o=$(printf %%s "$i" | timeout -k 1 20 %s) && printf %%s "$o" || printf %%s "$i" | %s' % (hook, last)
    return {"env": {"CLAUDE_ENV_FILE": os.path.join(folder, "bash_env.sh")},
            "hooks": {event: [{"matcher": TOOLS, "hooks": [{"type": "command", "command": cmd, "timeout": limit, "onFailure": "block"}]}]
                      for event, cmd, limit in (("PreToolUse", hook, 30), ("PostToolUse", after, 60))}}


def check(folder):
    """What is wrong, as a list: the commands of the settings run on a made-up value, then the real config is read."""
    from . import Masker
    from .learn import files, read_config
    bad = []
    with tempfile.TemporaryDirectory() as t:
        os.mkdir(t + "/tasks")
        for name, text in (("config.json", '{"settings": [".env"]}'), (".env", "DEMO_API_TOKEN=%s\n" % FAKE), ("tasks/a.output", "is %s\n" % FAKE)):
            with open(os.path.join(t, name), "w", encoding="utf-8") as f:
                f.write(text)
        hooks = setup(t)["hooks"]

        def run(cmd, data=None):
            return subprocess.run(["sh", "-c", cmd], input=json.dumps(data), capture_output=True, text=True, timeout=60)
        call = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_response": {"stdout": "is " + FAKE, "stderr": ""}}
        for event in hooks:
            r = run(hooks[event][0]["hooks"][0]["command"], dict(call, hook_event_name=event))
            if r.returncode or FAKE in r.stdout or ("DEMO_API_TOKEN" in r.stdout) != (event == "PostToolUse"):
                bad.append("the %s hook does not work" % event)
        run(shlex.join([sys.executable, "-I", "-m", "ownerssecret", "file", t, t + "/tasks/a.output"]))
        with open(t + "/tasks/a.output", encoding="utf-8") as f:
            if "DEMO_API_TOKEN" not in f.read():
                bad.append("the output of a failed command is not masked")
    r = subprocess.run(["bash", "-c", '. "$1"; exit 3', "_", os.path.join(folder, "bash_env.sh")], capture_output=True, text=True, timeout=60)
    if (r.returncode, r.stdout.strip()) != (0, "[exit code 3]"):      # no output file here: the code is printed instead
        bad.append("bash_env.sh does not work: run setup again")
    if not os.path.isfile(os.path.join(folder, "withhold.py")):
        bad.append("withhold.py is missing: run setup again")
    try:
        m = Masker(folder)
        config = read_config(folder)
        print("%d secret values known, %d files not readable" % (m.known, m.unreadable))
        print("\n".join("no file fits: " + g for k in ("settings", "by_name", "secrets") for g in config[k] if not files(folder, g)))
    except (OSError, ValueError) as e:
        bad.append("config.json: %s" % type(e).__name__)
    return bad


def main():
    what, folder, *rest = sys.argv[1:] + [""] * (3 - len(sys.argv))
    if what not in ("hook", "file", "setup", "check") or not folder:
        sys.exit(USAGE)
    folder = os.path.abspath(os.path.expanduser(folder))
    if what == "hook":
        from .hook import main as hook
        hook(folder)
    elif what == "file":                         # a failed command, before Claude Code reads its output (bash_env.sh)
        from .hook import mask_saved_file
        from .mask import Masker
        mask_saved_file(Masker(folder), rest[0])
    elif what == "setup":
        print(json.dumps(setup(folder), indent=2))
    else:
        bad = check(folder)
        print("\n".join(bad) or "ok")
        sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
