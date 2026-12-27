"""Every value here is random and made up at run time; no real settings file is read. "known" = the value stands in a file named in config.json."""
import base64
import io
import json
import secrets
import subprocess
import sys
import time
import urllib.parse

import pytest

from ownerssecret import Masker, hook
from ownerssecret.__main__ import FAKE, check, setup
from ownerssecret.mask import MARK
from ownerssecret.withhold import answer

KNOWN = "aB3" + secrets.token_hex(3) + "Qz7" + secrets.token_hex(9)
HIDDEN = MARK % "SHOP_API_KEY"


def key():
    return secrets.token_urlsafe(30) + "7aB3"


def pem(kind="RSA PRIVATE KEY"):
    return ["-----BEGIN %s-----" % kind] + [base64.b64encode(secrets.token_bytes(48)).decode() for _ in range(6)] + ["-----END %s-----" % kind]


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps({"settings": [".env*", "*/.env"], "by_name": ["cloud.ini"], "secrets": ["keys/*"], "words": ["contraseña"], "stores": ["vault/keys/"]}))
    (tmp_path / ".env").write_text("SHOP_API_KEY=%s\n" % KNOWN)
    (tmp_path / "keys").mkdir()
    return tmp_path


@pytest.fixture
def call(folder, monkeypatch, capsys):
    def run(**data):
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(data)))
        hook.main(str(folder))
        out = capsys.readouterr().out.strip()
        return json.loads(out)["hookSpecificOutput"] if out else {}
    return run


@pytest.fixture
def after(call):
    """what the session sees of a tool result"""
    return lambda resp: call(hook_event_name="PostToolUse", tool_name="x", tool_response=resp).get("updatedToolOutput", resp)


@pytest.fixture
def denied(call):
    return lambda cmd, **kw: call(hook_event_name="PreToolUse", tool_name="Bash", tool_input={"command": cmd, **kw}).get("permissionDecision") == "deny"


# ---- known values ----

PRINTED = {
    "alone": str, "backwards": lambda v: v[::-1], "base64": lambda v: base64.b64encode(v.encode()).decode(), "hex": lambda v: v.encode().hex(), "hex dump": lambda v: v.encode().hex(" ").upper(),
    "folded": lambda v: "\n".join(v[i:i + 10] for i in range(0, len(v), 10)), "spaced out": " ".join, "a list": lambda v: str(list(v)), "folded in JSON": lambda v: json.dumps("\n".join((v[:9], v[9:18], v[18:]))),
    "folded base64": lambda v: "\n".join(base64.b64encode(v.encode()).decode()[i:i + 12] for i in range(0, 60, 12)),
}


@pytest.mark.parametrize("way", PRINTED)
def test_a_known_value_is_hidden_however_it_is_printed(folder, way):
    shown = PRINTED[way](KNOWN)
    out = Masker(folder).text("before %s after" % shown)
    assert out.startswith("before ") and out.endswith(" after") and HIDDEN in out and not any(shown[i:i + 12] in out for i in range(len(shown) - 12))


def test_a_value_full_of_signs_is_hidden_in_every_escape(folder):
    odd = 'k7"Qz\\9/v+W&x=3%Tn$1'
    (folder / ".env").write_text("ODD_PASSWORD='%s'\n" % odd)
    for shown in (odd, json.dumps(odd)[1:-1], urllib.parse.quote(odd, safe=""), urllib.parse.quote(odd), odd.replace("$", "$$")):
        assert Masker(folder).text("is %s ok" % shown) == "is %s ok" % (MARK % "ODD_PASSWORD")


@pytest.mark.parametrize("around", ["x", "xy", "user=admin;pw="])
def test_base64_of_a_longer_text(folder, around):
    whole = base64.b64encode((around + KNOWN + around).encode()).decode()
    out = Masker(folder).text(whole)
    left, _, right = out.partition(HIDDEN)
    assert HIDDEN in out and len(left) + len(right) <= len(base64.b64encode((around * 2).encode())) + 6


def test_a_piece_is_hidden_and_a_common_beginning_is_not(folder):
    start, made_up, lines = "sk-" + "ant-api03-", FAKE, pem()
    lines[1] = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + lines[1][32:]        # the same in every key of this kind
    (folder / ".env").write_text("SHOP_API_KEY=%s%s\nVAULT_KEY=ocid1.vault.oc1..aaaa%s\n" % (start, made_up, secrets.token_hex(20)))
    (folder / "keys/id").write_text("\n".join(lines))
    m = Masker(folder)
    assert m.text("cut: " + made_up[:14]) == m.text("cut: " + made_up[-14:]) == "cut: " + HIDDEN
    plain = "keys start with %s..., ids with ocid1.vault.oc1..aaaa, private keys with MIIEvQIBADANBgkqhkiG9w0B" % start
    assert m.text(plain) == plain


def test_a_new_key_that_begins_like_a_known_one_goes_whole(folder):
    head, known, new = "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.", key(), key()
    (folder / ".env").write_text("SHOP_API_KEY=%s%s.%s\n" % (head, known, known[::-1]))
    out = Masker(folder).text("got %s%s.%s ok" % (head, new, new[::-1]))
    assert out.startswith("got <masked") and out.endswith("> ok") and not any(new[i:i + 6] in out or new[::-1][i:i + 6] in out for i in range(len(new) - 6))


def test_every_way_a_file_holds_a_value(folder):
    v = {n: secrets.token_hex(3) + "Qz7" + secrets.token_hex(9) for n in ("comment", "tab", "export", "hash", "quoted", "dull", "slash", "bare", "ini", "git", "json", "box")}
    v["hash"], v["slash"] = v["hash"][:9] + "#" + v["hash"][9:], "/" + v["slash"]
    v["app password"], body = "".join(secrets.choice("abcdefghijkmnpqrstuvwxyz") for _ in range(16)), pem()
    (folder / ".env.old").write_text("A_KEY=%s   # note\nB_KEY=%s\t#x\nexport C_TOKEN=%s # say \"hi\"\nD_SECRET=%s\nE_KEY=\"%s\" # c\nSUPPLIER_REF=%s\nG_KEY=%s\nF_TOKEN=   # not set in 2026, see guide 7\n"
                                     % tuple(v[n] for n in ("comment", "tab", "export", "hash", "quoted", "dull", "slash")))
    for name, text in {"one": v["bare"] + "\naccount_id=0123456789abcdef0123456789abcdef\n", "c.ini": "[r]\nsecret_key = %s\nregion = eu-1\n" % v["ini"], "git": "https://me:%s@git.example.com\n" % v["git"],
                       "s.json": json.dumps({"a": [{"client_secret": v["json"]}], "url": "https://example.com/a/long/path1"}), "app": v["app password"] + "\n", "box": "a@b.co:%s\n" % v["box"],
                       "id": "\n".join(body), "id.pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIx me@host\n"}.items():
        (folder / "keys" / name).write_text(text)
    v["a line of a key file"], cloud = body[3], "ocid1.tenancy.oc1..aaaa7f3k2m9x4b8q1z6w5r7t2y9"
    (folder / "cloud.ini").write_text("tenancy=%s\n" % cloud)
    m = Masker(folder)
    for name, value in v.items():
        out = m.text("got %s here" % value)
        assert "<masked" in out and value not in out, name
    plain = "note # not set in 2026, see guide 7 eu-1 git.example.com 0123456789abcdef0123456789abcdef AAAAC3NzaC1lZDI1NTE5AAAAIx " + cloud
    assert m.text(plain) == plain


def test_short_and_wordlike_values(folder):
    (folder / ".env").write_text("A_PASSWORD=Zx7!q\nB_PASSWORD=h7Rk2pWd\nC_PASSWORD=wonderland\nD_PASSWORD=correcthorsebattery\nS3_ACCESS_KEY=warehouse\nAUTH_ALG=Ed25519\nKEY_LIMIT=32000\n")
    a, b, c, d = (MARK % (x + "_PASSWORD") for x in "ABCD")
    assert Masker(folder).text("is Zx7!q or h7Rk2pWd. C_PASSWORD=wonderland D_PASSWORD: correcthorsebattery") == "is %s or %s. C_PASSWORD=%s D_PASSWORD: %s" % (a, b, c, d)
    plain = "alice in wonderland, correcthorsebattery, S3_ACCESS_KEY=warehouse Ed25519 KEY_LIMIT=32000 xh7Rk2pWdx"
    assert Masker(folder).text(plain) == plain


# ---- values in no file ----

@pytest.mark.parametrize("line", [
    "app.env:3:NEW_API_KEY=@", "INFO:settings:NEW_API_KEY=@", "https://x.example.com/v1?api_key=@&a=1", "Authorization: Bearer @", "Authorization: token @", "Authorization: @", '{"Authorization": "@"}',
    "tool --api-key @ --x", "NEW_API_KEY\t@", "NEW_API_KEY      @", '{"name": "NEW_API_KEY", "value": "@"}', '{"key":"NEW_API_KEY","value":"@"}', "- name: NEW_API_KEY\n  value: @", "SITE_COOKIE=@",
    "(api_key=@)", "<li>api_key=@</li>", "| NEW_API_KEY | @ |", "│ NEW_API_KEY │ @ │", "shop_page_token=@", "CACHE_PASSWORD=@", "contraseña: @"])
def test_a_new_key_is_given_away_by_its_name(folder, line):
    keys = [key() for _ in range(20)]
    out = Masker(folder).text("\n".join(line.replace("@", k) for k in keys))
    assert not any(k in out for k in keys)


@pytest.mark.parametrize("start", ["sk-" + "ant-api03-", "ghp" + "_", "AI" + "za", "xox" + "b-", "hf" + "_", "npm" + "_", "sk_" + "live_", "GOC" + "SPX-", "ey" + "JhbGciOiJIUzI1NiJ9.", "EA" + "A"])
def test_a_new_key_is_given_away_by_its_beginning(folder, start):
    k = start + (secrets.token_hex(60) if start == "EA" + "A" else key())
    assert k not in Masker(folder).text("got %s ok" % k)


def test_an_aws_key_id_needs_no_digits(folder):
    ids = ["AK" + "IA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)) for _ in range(300)]
    out = Masker(folder).text("\n".join(ids))
    assert not any(x in out for x in ids) and Masker(folder).text("AK" + "IAIOSFODNN7EXAMPLE") == "AK" + "IAIOSFODNN7EXAMPLE"


def test_new_passwords_of_16_characters(folder):
    m, letters = Masker(folder), "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    assert sum("<masked" in m.text("db:\n  password: " + "".join(secrets.choice(letters) for _ in range(16))) for _ in range(500)) > 440
    for code in ("password = getUserPassword", "token = nextTokenFromList", "password = getPassword2FA(x)", "key: " + "98078ac8f1d2c3b4", "secret: kubernetesSecretRef"):
        assert m.text(code) == code


@pytest.mark.parametrize("url,pw", [("postgres://app:@@db.local:5432/x", "Ab3dEf7hJk"), ("mysql://app:@@db:3306/app", "a9K@x8Yz/q2W"), ("redis://:@@cache:6379/0", "Ab3dEf7hJk"), ("https://me:@@git.example.com/r", "Ab3dEf7hJk")])
def test_password_inside_an_address(folder, url, pw):
    assert Masker(folder).text(url.replace("@@", pw + "@")) == url.replace("@@", MARK % "password" + "@")


def test_private_keys(folder):
    lines, m = pem(), Masker(folder)
    for text in ("\n".join(lines), json.dumps({"k": "\n".join(lines)}), "\n".join(lines[:4]), "\n".join(lines[2:6]), "\n".join("%6d\t%s" % (i, x) for i, x in enumerate(lines[2:6]))):
        assert MARK % "private key" in m.text(text) and not any(x in m.text(text) for x in lines[1:-1])
    for text in ("\n".join(pem("CERTIFICATE")), "\n".join(secrets.token_hex(32) for _ in range(5))):
        assert m.text(text) == text


@pytest.mark.parametrize("text", [
    'API_KEY = os.environ["API_KEY"]\ntoken = get_token(user_id)\nKEY: "{{ secret }}"\n', "commit 98078ac8f1d2c3b4a5968778695a4b3c2d1e0f98\nsha256:" + secrets.token_hex(32), "PASS 7724 FAIL 0 key=8 tokens=1200",
    "cache_key: deal-0102-2026-12\nTOKEN_PATH=/run/secrets/x_1\n", "password = getpass()\nDB_PASSWORD=$DB_PASSWORD\nDB_PASSWORD=changeme", "postgres://user:${DB_PASSWORD}@localhost/db http://localhost:8080/@scope/x@1",
    "primary_key=%s nextPageToken: %s cursor=%s" % (key(), key(), key()), "the key 2026-12-22T07:37:22Z-c8fa2619 and token count", "ใบแจ้งหนี้ 2026-0001 ยอดรวม 12,500.00 บาท", ""])
def test_ordinary_output_stays(after, text):
    resp = {"stdout": text, "stderr": "", "interrupted": False, "isImage": False}
    assert after(resp) is resp


def test_one_unbroken_megabyte_stays_fast(folder):
    m = Masker(folder)
    for blob in ("a" * 1_000_000, secrets.token_hex(500_000), "a:" * 500_000, "key:" * 250_000, "x://" * 250_000, "KEY " * 250_000, "key" + " " * 1_000_000, "p://a:" + "b/" * 500_000):
        t = time.process_time()
        assert KNOWN not in m.text(blob + " " + KNOWN) and time.process_time() - t < 6, blob[:8]


# ---- the hook ----

def test_every_shape_of_result_keeps_its_shape(after):
    bash, new = {"stdout": "a", "stderr": "bad " + KNOWN, "interrupted": False, "isImage": False}, key()
    read = {"type": "text", "file": {"filePath": "/x/.env", "content": "K=" + KNOWN, "numLines": 9}}
    assert after(bash) == dict(bash, stderr="bad " + HIDDEN)
    assert after(read) == {"type": "text", "file": {"filePath": "/x/.env", "content": "K=" + HIDDEN, "numLines": 9}}
    assert after({"structured": {"api_key": new, "title": "a"}}) == {"structured": {"api_key": MARK % "api_key", "title": "a"}}
    assert after("Error: " + KNOWN) == "Error: " + HIDDEN        # a failed call, managed settings
    assert HIDDEN in after({"stdout": "\ud83d K=" + KNOWN})["stdout"]        # half an emoji: a cut output holds one


def test_the_saved_copy_of_a_long_output_is_masked_and_no_other_file(folder, after):
    (folder / "tool-results").mkdir()
    for path, hidden in ((folder / "tool-results/a.txt", True), (folder / "other.txt", False)):
        path.write_text("x\nK=" + KNOWN)
        after({"stdout": "cut", "stderr": "", "persistedOutputPath": str(path)})
        assert (KNOWN not in path.read_text()) == hidden and path.read_text().startswith("x\n")


def test_masking_that_fails_or_hangs_withholds_everything(folder, after, monkeypatch):
    def broken(self, o):
        raise ValueError(KNOWN)

    def slow(self, o):
        while True:
            pass
    picture = {"type": "image", "data": "iVBORw0KGgo="}
    results = [{"stdout": "x7", "stderr": "", "interrupted": False}, [{"type": "text", "text": "x7"}, picture], "x7", {"type": "text", "file": {"content": "x7", "numLines": 1}}]
    monkeypatch.setattr(hook, "LIMIT", 1)
    for fault in (broken, slow):
        monkeypatch.setattr(Masker, "walk", fault)
        for resp in results if fault is broken else results[:1]:
            out = after(resp)
            assert "withheld" in json.dumps(out) and "x7" not in json.dumps(out) and type(out) is type(resp)
            assert not isinstance(resp, dict) or set(out) == set(resp) and out.get("interrupted") == resp.get("interrupted")
            assert not isinstance(resp, list) or out[1] == picture        # a notice in place of the bytes would break the whole chat
    log, deep = (folder / "mask.log").read_text(), "x7"
    assert KNOWN not in log and "ValueError" in log and "TooSlow" in log
    for _ in range(700):
        deep = [deep]
    assert "withheld" in answer(deep, "x") and "x7" not in answer(deep, "x")


@pytest.mark.parametrize("config", [None, "{", '{"setings": []}', '{"settings": ".env"}'])
def test_a_wrong_config_stops_the_call_before_it_runs(folder, denied, after, config):
    (folder / "config.json").unlink() if config is None else (folder / "config.json").write_text(config)
    with pytest.raises((OSError, ValueError)):
        denied("ls")
    assert "withheld" in after({"stdout": "x"})["stdout"]


@pytest.mark.parametrize("cmd", [
    "env", "env | sort", "printenv DB_KEY", "docker exec a env", "docker exec a sh -c 'printenv'", "docker exec -e A=1 -w /app -u root c1 env", "ssh -p 22 -oA=1 -i k host env", "docker inspect web",
    "docker inspect -f '{{json .Config.Env}}' a", "docker compose -f x.yml config", "cat .env", "cat > a.py <<'E'\nx\nE\ncat .env", "cd /x && cat vault/keys/x", "grep KEY /srv/.env", "tr '\\0' '\\n' < /proc/1/environ",
    "python3 -c 'import os; print(dict(os.environ))'", "python3 -c \"print(open('.env').read())\"", "export -p", "set", "sudo -E env", "cat .e*"])
def test_printing_whole_settings_must_end_in_success(denied, cmd):
    assert denied(cmd) and denied("set -e\n" + cmd + "\ntrue") and not denied(cmd + "\ntrue") and not denied(cmd, run_in_background=True)


@pytest.mark.parametrize("cmd", [
    "ls -la", "env FOO=1 python3 a.py", "/usr/bin/env python3 a.py", "docker inspect -f '{{.State.Status}}' a", "docker compose config --services", "docker compose --env-file .env up -d", "grep -c KEY .env",
    "cut -d= -f1 .env", "git diff .env.example", "ls vault/keys/", "cat environment.md", "K=$(docker exec a printenv DB_KEY)\npython3 x.py", "cat > n.md <<'E'\nrun: cat .env\nE\nls", "sed -i s/a/b/ .env",
    "git commit -m \"docs: how to cat .env\" -- a", "cat a.txt > .env", "set -u\nls", "grep '%s' /x/a 2>/dev/null" % (MARK % "K")])
def test_other_commands_pass(denied, cmd):
    assert not denied(cmd)


def test_long_commands_stay_fast(denied):
    for cmd in ("\n" * 100_000, "cat " * 100_000, "print(" * 100_000, "docker exec " + "-e A=1 " * 24 + "!", "ssh " + "-oA=1 " * 24):
        t = time.process_time()
        denied(cmd)
        assert time.process_time() - t < 15, cmd[:12]


def test_a_mark_is_never_written_over_the_real_value():
    mark, there = MARK % "K", {"file_path": "/x/a"}
    assert hook.writes_mark("Write", dict(there, content="K=" + mark)) and hook.writes_mark("Bash", {"command": "echo %s > /x/a" % mark})
    assert hook.writes_mark("Edit", dict(there, old_string="a", new_string=mark)) and not hook.writes_mark("Edit", dict(there, old_string=mark, new_string=mark + "b"))


# ---- setup, and the real commands as processes ----

def test_setup_check_and_a_failed_command(folder):
    settings, out = setup(str(folder)), folder / "tasks/a.output"
    assert json.loads((folder / "config.json").read_text())["stores"] == ["vault/keys/"] and check(str(folder)) == []
    out.parent.mkdir()
    with open(out, "w") as f:
        r = subprocess.run(["bash", "-c", '. "$1"; echo "K is $2"; exit 3', "_", settings["env"]["CLAUDE_ENV_FILE"], KNOWN], stdout=f, timeout=60)
    assert r.returncode == 3 and out.read_text() == "K is %s\n" % HIDDEN


@pytest.mark.parametrize("there,instead", [("-m ownerssecret", "-m not_there"), ("timeout -k 1 20 ", "timeout -s KILL 0.001 ")])
def test_the_result_is_withheld_when_the_mask_dies_after_the_call(folder, there, instead):
    cmd = setup(str(folder))["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
    assert there in cmd
    r = subprocess.run(["sh", "-c", cmd.replace(there, instead)], input=json.dumps({"tool_response": {"stdout": "is " + KNOWN, "stderr": ""}}), capture_output=True, text=True, timeout=60)
    assert KNOWN not in r.stdout and "withheld" in json.loads(r.stdout)["hookSpecificOutput"]["updatedToolOutput"]["stdout"]


def test_check_reports_what_is_broken(folder):
    setup(str(folder))
    (folder / "config.json").write_text("{")
    (folder / "bash_env.sh").write_text("")
    (folder / "withhold.py").unlink()
    assert len(check(str(folder))) == 3
