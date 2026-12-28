"""Which values are secret: the files named in config.json, read fresh on every call. Values stay in memory, never cached or logged."""
import glob
import json
import os
import re

MIN = 12            # shorter values are masked only when they cannot be an ordinary word (see learn)
KEYS = {"settings", "by_name", "secrets", "words", "stores"}
SECRET_WORDS = r"KEY|TOKEN|SECRET|PASS|PWD|CREDENTIAL|DSN|PRIVATE|SALT|COOKIE|AUTH(?!OR)|CHANNEL_ACCESS"
PLAIN_NAME = re.compile(r"((^|_)ID|_IDS|_FILE|_PATH|_DIR|_NAME|_URL|_URI|_HOST|_ENDPOINT|_USER|_TO|_TOKENS|_MODE|_TTL|_COUNT|uid)$"
                        r"|^(?!.*(?:TOKEN|PASS|PASSWORD|PWD|SECRET)$).*(?:PUBLIC|PAGE|CURSOR|CONTINUATION|CACHE|IDEMPOT|DEDUP|SORT|PRIMARY|FOREIGN)"
                        # a token with one of those words is plain only as a paging or repeat marker (SHOP_PAGE_TOKEN is a key)
                        r"|(?:(?:^|NEXT_?|PREV_?|PREVIOUS_?|START_?)PAGE|CURSOR|CONTINUATION|IDEMPOT\w{0,10}|DEDUP\w{0,10})_?TOKEN$", re.I)
PASSWORD_NAME = re.compile(r"(?:PASS|PASSWD|PASSWORD|PASSPHRASE|PWD|SECRET|TOKEN|KEY)\d*$", re.I)
_WEB = r"(?:https?|git|ssh|ftps?)://"
URL_PW = re.compile(r"(?P<head>\b(?:%s[^\s:/@\"'<>]{0,200}:(?=[^\s/@\"'<>${}*]{6,500}@)"
                    # other addresses (databases, queues): people paste passwords with @ and / unescaped, so up to the last @
                    r"|(?!%s)[a-z][a-z0-9+.-]{0,20}://[^\s:/@\"'<>]{0,200}:(?!\d{2,5}[/?,])))"
                    r"(?P<pw>(?:(?!://)[^\s\"'<>${}*]){6,500})(?=@[\w.\[-])" % (_WEB, _WEB))
CHANGE = re.compile(r"(?<=[a-z])[A-Z0-9]|(?<=[A-Z])[a-z0-9]|(?<=[0-9])[A-Za-z]")
SETTING = re.compile(r"\s*(?:export\s+)?([A-Za-z_]\w*)=(.*)$")
SPACED = re.compile(r"\s*(?:export\s+)?([A-Za-z_]\w*)\s{0,20}=(.*)$")      # ini style: name = value


def read_config(folder):
    with open(os.path.join(folder, "config.json"), encoding="utf-8") as f:
        c = json.load(f)
    if set(c) - KEYS or not all(isinstance(v, list) and all(isinstance(x, str) for x in v) for v in c.values()):
        raise ValueError("config.json: only lists of texts under " + ", ".join(sorted(KEYS)))
    return {k: c.get(k, []) for k in KEYS}


def files(folder, pattern):
    """A pattern starts at the folder of config.json, at / or at ~."""
    return [p for p in glob.glob(os.path.join(folder, os.path.expanduser(pattern)))
            if os.path.isfile(p) and not p.endswith((".example", ".template"))]


def kinds(v):
    out = set()
    for c in v:
        if c.isalnum():
            out.add("d" if c.isdigit() else "u" if c.isupper() else "l")
            if len(out) == 3:
                break
    return out


def random_looking(v, least=20, busy=0.2):
    """Keys switch between digits, upper and lower case all the time; names, dates and model labels do not."""
    return len(v) >= least and not v.startswith(("http://", "https://")) and len(CHANGE.findall(v)) >= len(v) * busy


def _json_pairs(o, name):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _json_pairs(v, str(k))
    elif isinstance(o, list):
        for v in o:
            yield from _json_pairs(v, name)
    elif isinstance(o, str):
        yield name, o


def _pairs(path, whole, seen):
    """(name, value) of one file. whole = everything in it is secret, also a value without a name. seen = the lines looked at already."""
    with open(path, "rb") as f:
        raw = f.read(800_000)
    base = os.path.basename(path)
    if whole:
        text = raw.decode("utf-8", "replace")[:200_000]
        if "PRIVATE KEY" in text:
            return [(base + "_PRIVATE_KEY", ln.strip()) for ln in text.splitlines() if len(ln.strip()) >= 40 and "-----" not in ln]
        if "-----BEGIN" in text:                                 # certificate or public key
            return []
        if text.lstrip()[:1] in ("{", "["):
            try:
                return list(_json_pairs(json.loads(text), base))
            except ValueError:
                pass                                             # not JSON after all: line by line
    if len(raw) > 200_000:
        raw = raw.decode("utf-8", "replace")[:200_000].encode()
    # old copies of a settings file repeat the same lines, thousands of them: compared as they stand in the file, only new ones are read
    lines = raw.splitlines()
    fresh = set(lines).difference(seen)
    seen.update(fresh)
    out, new = [], b"\n".join([ln for ln in dict.fromkeys(lines) if ln in fresh]) if fresh else b""
    for ln in dict.fromkeys(new.decode("utf-8", "replace").splitlines()):
        m = (SPACED if whole else SETTING).match(ln)
        if m:
            v = m[2].strip()
            q = re.match(r"""(["'])(.*?)\1\s*(?:#.*)?$""", v)    # KEY="value"  # comment
            out.append((m[1], q[2] if q else v))
            if not q and re.search(r"\S\s+#", v):                # KEY=value  # comment: a program prints the value alone
                out.append((m[1], re.split(r"\s+#", v, maxsplit=1)[0]))
        elif whole and len(ln.split()) == 1:                     # a bare value, mailbox:password, or https://user:key@host
            v = ln.strip()
            u, (user, _, rest) = URL_PW.search(v), v.partition(":")
            out += [(base + "_SECRET", x) for x in (u and u["pw"], v, "@" in user and rest) if x]
    return out


def learn(folder, config, secret_name):
    """(exact, short, beside, unreadable): exact and short = {value: name}, masked anywhere; beside = {(name, value)}, only next to the name."""
    exact, short, beside, bad, seen = {}, {}, set(), 0, set()
    for kind, path in ((k, p) for k in ("settings", "by_name", "secrets") for g in config[k] for p in files(folder, g)):
        try:
            pairs = _pairs(path, kind == "secrets", seen)
        except OSError:
            bad += 1                                             # counted in the log line
            continue
        for name, v in pairs:
            if len(v) < 5 or v.startswith("# ") or "://" in v:   # nothing but a comment · an address: its own rule masks the password
                continue
            named = secret_name(name) or "PRIVATE" in name.upper()
            if not named and (len(v) < MIN or kind == "by_name" or PLAIN_NAME.search(name) or not random_looking(v)):
                continue
            k = kinds(v)
            if len(v) < MIN:
                if len(k) == 3 and PASSWORD_NAME.search(name):
                    short[v] = name
                elif re.search(r"(?:PASS(?:WORD|WD|PHRASE)?|PWD)\d*$", name, re.I):
                    beside.add((name, v))
            elif v.startswith("/") and not random_looking(v):    # a path
                continue
            # one kind only could be an ordinary word, unless it stands alone in a secret file (an app password of 16 small letters)
            elif len(k) > 1 or kind == "secrets" and name.endswith("_SECRET") and len(v) >= 16 and v.isalnum():
                exact[v] = name
            else:
                beside.add((name, v))
    return exact, short, beside, bad
