"""Replaces secret values in a text, or in every text of a tool result, with a mark that keeps the name."""
import base64
import bisect
import json
import re
from urllib.parse import quote, quote_plus

from .learn import MIN, PASSWORD_NAME, PLAIN_NAME, SECRET_WORDS, URL_PW, kinds, learn, random_looking, read_config

MARK = "<masked %s>"
GRAM, STEP = 8, 5           # every 5th place of a value is kept, 8 characters long: finds any piece of 12 (GRAM + STEP - 1)
SEP = re.compile(r"(?:\\[nrtx]|[\W_])+")
# Every repeat below is bounded: one unbroken megabyte (hex dump, minified file) must not outlast the time limit.
_VAL = r"[^\s\"'`,;(){}\[\]<>\\=$][^\s\"'`,;(){}\[\]<>\\]{%d,4000}"
VAL12, VAL5 = (re.compile(_VAL % n + r"(?=[\s\"'`,;(){}\[\]<>\\&]|$)") for n in (11, 4))
_VAL %= 11
NAME_SEP = (r"(?<![A-Za-z0-9_])(?P<name>[A-Za-z_][A-Za-z0-9_]{0,79}%s)"
            r"(?:\\?[\"']?\s{0,20}[:=]\s{0,20}\\?[\"']?|[ \t]{0,40}[|│][ \t]{0,40}|(?P<gap>[ \t]{1,40}))")
RUN = re.compile(r"[\w+/=.~-]{0,4000}")
RUN_END = re.compile(r"[\s\"'`,;(){}\[\]<>\\]")
NAME_VALUE = re.compile(r"(?P<head>\b(?:name|key|variable)\\?[\"']?\s{0,3}[:=]\s{0,3}\\?[\"']?(?P<name>[A-Za-z_]\w{0,79})\\?[\"']?(?:,\s{0,40}|\s{1,40})\\?[\"']?value\\?[\"']?"
                        r"\s{0,3}[:=]\s{0,3}\\?[\"']?)(?P<val>" + _VAL + ")", re.I)
AUTHZ = re.compile(r"(?P<head>\bAuthorization\\?[\"']?\s{0,3}[:=]\s{0,3}\\?[\"']?(?:[A-Za-z]{2,20}\s{1,4})?)(?P<val>" + _VAL + ")", re.I)
BEARER = re.compile(r"(?P<head>\b(?:Bearer|Basic)\s{1,4})(?P<val>" + _VAL + ")", re.I)
TOKEN = re.compile(r"(?P<head>)(?P<val>\b(?:sk-|gh[pousr]_|github_pat_|glpat-|AIza|xox[abeprs]-|AKIA|pylf_|hf_|npm_|tvly-|gsk_|r8_|whsec_|[sr]k_(?:live|test)_|GOCSPX-|ya29\.|AGE-SECRET-KEY-)"
                   r"[A-Za-z0-9_-]{16,300}|\beyJ[\w-]{10,2000}\.[\w-]{10,4000}(?:\.[\w-]{0,1000})?|\bEAA[A-Za-z0-9]{40,500}"
                   r"|\bSG\.[\w-]{16,32}\.[\w-]{30,60}|\b\d{8,10}:AA[\w-]{33})")      # EAA = Meta · SG = SendGrid · last = Telegram bot
AWS_ID = re.compile(r"AKIA(?!.*EXAMPLE)[A-Z2-7]{16}")            # capitals and few digits: does not look random, but has a fixed form
# from the header to the end line or to the first text that is no key body; line numbers may stand in front, JSON writes \n
PEM = re.compile(r"(-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----)(?=[^A-Za-z+/]{0,12}[A-Za-z0-9+/]{40})[\s\w+/=\\→]{40,20000}")
# three or more full lines out of the middle of a key. They have no header, so a certificate cut the same way goes too
KEY_LINES = re.compile(r"(?:^[ \t]{0,10}(?:\d{1,7}[\t→:])?(?=[a-z0-9+/]*[A-Z])(?=[A-Z0-9+/]*[a-z])(?=[A-Za-z+/]*\d)(?:[A-Za-z0-9+/]{64}|[A-Za-z0-9+/]{70})(?:\r?\n|$)){3,2000}"
                       r"(?:[A-Za-z0-9+/]{2,70}={1,2}$)?", re.M)


def forms(v):
    """The ways a value is printed: as it is, escaped, backwards, hex, base64 (alone or inside a longer text)."""
    raw = v.encode("utf-8", "replace")
    out = {v, v.replace("$", "$$"), json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=False)[1:-1], quote(raw), quote(raw, safe=""), quote_plus(raw),
           v[::-1], raw.hex(), raw.hex().upper()}
    for shift, start in enumerate((0, 2, 3)):                    # only the characters no neighbour can change
        for f in (base64.b64encode, base64.urlsafe_b64encode):
            out.add(f(b"\0" * shift + raw).decode()[start:(shift + len(raw)) * 8 // 6])
    return out


class Finder:
    """Finds many values at once. pieces = also a part of 12 characters or more, when that part looks random itself."""

    def __init__(self, pieces):
        self.pieces, self.grams, self.waiting, self.finds = pieces, {}, [], 0

    def add(self, form, value, name):
        if self.pieces:
            self.waiting.append((form, value, name))
        else:
            self.grams.setdefault(form[:GRAM], []).append((0, form, value, name))

    def _index(self, only=None):
        """{8 characters: places in the values}. only = the ones of one text: a hook looks at one or two texts, and all of them take far longer"""
        g = {}
        for form, value, name in self.waiting:
            for at in range(0, len(form) - GRAM + 1, STEP):
                k = form[at:at + GRAM]
                if only is None or k in only:
                    g.setdefault(k, []).append((at, form, value, name))
        return g

    def find(self, s):
        end = -1
        if self.waiting:
            self.finds += 1
            if self.finds > 3:                                   # many texts in one result: from here on the whole index is cheaper
                self.grams, self.waiting = self._index(), []
        g = self._index({s[i:i + GRAM] for i in range(len(s) - GRAM + 1)}) if self.waiting else self.grams
        for i in [i for i in range(len(s) - GRAM + 1) if s[i:i + GRAM] in g] if g else ():
            if i + GRAM <= end:
                continue
            for at, form, value, name in g[s[i:i + GRAM]]:
                a, b, n, zero = at, at + GRAM, len(form), i - at
                while a and zero + a and s[zero + a - 1] == form[a - 1]:
                    a -= 1
                while b < n and zero + b < len(s) and s[zero + b] == form[b]:
                    b += 1
                part = value[a * len(value) // n:-(-b * len(value) // n)]
                if b - a == n or self.pieces and random_looking(part, MIN, 0.3):
                    end = max(end, zero + b)
                    yield zero + a, zero + b, name, b - a == n


class Masker:
    """folder = the one with config.json. names = what was masked so far."""

    def __init__(self, folder):
        self.config = read_config(folder)
        words = "".join("|" + re.escape(w) for w in self.config["words"])
        self.secret, self.name_sep = re.compile("(%s%s)" % (SECRET_WORDS, words), re.I), re.compile(NAME_SEP.replace("%s", words))
        exact, self.short, self.beside, self.unreadable = learn(folder, self.config, self.secret_name)
        self.known, self.names = len(exact) + len(self.short) + len(self.beside), set()
        self.whole, self.squeezed = Finder(False), Finder(True)
        for v, name in exact.items():
            fs, bare = forms(v), SEP.sub("", v)
            for f in fs:
                self.whole.add(f, v, name)
            # also found with line ends, blanks or commas between its characters. The first line of a key file begins alike in all of them
            if random_looking(bare, MIN) and not re.search(r"\s|^(?:MII|b3BlbnNzaC1)", v):
                back = SEP.sub("", v[::-1])
                for f in {f if f.isalnum() else SEP.sub("", f) for f in fs}:
                    self.squeezed.add(f, back if f == back else bare, name)

    def secret_name(self, n):
        return bool(self.secret.search(n)) and not PLAIN_NAME.search(n)

    def _spans(self, s):
        """(start, end, name) of every value of the own files, in all its forms."""
        yield from (x[:3] for x in self.whole.find(s))
        for v, name in self.short.items():
            if v in s:
                yield from ((m.start(), m.end(), name) for m in re.finditer(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(v), s))
        hits = list(self.squeezed.find(SEP.sub("", s)))
        if hits:                                                 # back to places in the real text: where each unbroken run starts, in both
            at, to, n, last = [], [], 0, 0
            for a, b in [m.span() for m in SEP.finditer(s)] + [(len(s), len(s))]:
                if a > last:
                    at.append(n)
                    to.append(last)
                    n += a - last
                last = b
            for a, b, name, full in hits:
                i, j = bisect.bisect_right(at, a) - 1, bisect.bisect_right(at, b - 1) - 1
                a, b = to[i] + a - at[i], to[j] + b - at[j]
                if not full:                                     # maybe another key that only begins alike: take all of it
                    b = RUN.match(s, b).end()
                    a -= RUN.match(s[max(0, a - 4000):a][::-1]).end()
                yield a, b, name

    def _known(self, s):
        out, done = [], 0
        for a, b, name in sorted(self._spans(s), key=lambda x: (x[0], -x[1])):
            if a >= done:
                out += [s[done:a], MARK % name]
                self.names.add(name)
            done = max(done, b)
        return "".join(out) + s[done:]

    def _named(self, m):
        n = m.groupdict().get("name") or "token"
        if (n, m["val"]) not in self.beside and not AWS_ID.fullmatch(m["val"]) and not (random_looking(m["val"]) and (n == "token" or self.secret_name(n))):
            return m[0]
        self.names.add(n)
        return m["head"] + MARK % n

    def _new(self, n, val, after):
        """A key in no file yet, given away by its name: from 20 characters on, or from 12 when it can be no word, path, call or number."""
        if not self.secret_name(n) or random_looking(val):
            return self.secret_name(n)
        k = kinds(val)                                           # letters alone: they must change case far more often than camelCase does
        return {"u", "l"} <= k and val.isalnum() and after != "(" and random_looking(val, MIN, 0.2 if "d" in k else 0.45) and bool(PASSWORD_NAME.search(n))

    def _pairs(self, s):
        """NAME=value, NAME: value, --name value, NAME<tab>value. Looks at every name, so "app.env:3:NAME=" cannot hide one."""
        out, done, run_end, tries = [], 0, 0, 0
        for m in self.name_sep.finditer(s):
            n, start, at = m["name"], m.start(), m.end()
            if start < done or not self.secret.search(n):
                continue
            if m["gap"] and not ("_" in n or re.search(r"(?:^|\s)--[\w-]{0,40}$", s[max(0, start - 42):start])):
                continue                                         # "the key abc": prose, not a setting
            if at >= run_end:                                    # a new unbroken run of characters
                e = RUN_END.search(s, at)
                run_end, tries = e.start() if e else len(s), 0
            tries += 1
            if tries > 30:                                       # "key:key:key:…" for a megabyte: 30 names in one run are enough
                continue
            v = VAL12.match(s, at) or self.beside and VAL5.match(s, at)
            if not v:
                continue
            val = v[0]
            if "&" in val and start and s[start - 1] in "?&":    # address query: the value ends at &
                val = val.split("&", 1)[0]
            if (n, val) in self.beside or self._new(n, val, s[at + len(val):at + len(val) + 1]):
                self.names.add(n)
                out += [s[done:at], MARK % n]
                done = at + len(val)
        return "".join(out) + s[done:]

    def _url(self, m):
        self.names.add("url-password")
        return m["head"] + MARK % "password"

    def text(self, s):
        if len(s) < 5:
            return s
        s = self._known(s)
        if "://" in s:
            s = URL_PW.sub(self._url, s)
        rx, new = (PEM, r"\1" + MARK % "private key") if "-----BEGIN" in s else (KEY_LINES, MARK % "private key" + "\n")
        s, n = rx.subn(new, s)
        self.names.update(["private-key"] * bool(n))
        for rx in (NAME_VALUE, AUTHZ, BEARER, TOKEN):
            s = rx.sub(self._named, s)
        return self._pairs(s)

    def walk(self, o, key=""):
        """A structured result: the name of a value is the key of its field."""
        if isinstance(o, str):
            if (key, o) in self.beside or self.secret_name(key) and random_looking(o) and not re.search(r"\s", o):
                self.names.add(key)
                return MARK % key
            return self.text(o)
        if isinstance(o, list):
            return [self.walk(x) for x in o]
        if isinstance(o, dict):
            return {k: self.walk(v, k) for k, v in o.items()}
        return o
