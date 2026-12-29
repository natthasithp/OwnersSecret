# OwnersSecret

Hides your secret values in what an AI coding agent reads back from its tools. A hook for Claude Code.

An agent that looks for a fault prints settings: `env`, `docker inspect`, `cat .env`, a log line with a password in an address. Forbidding those commands
stops real work. OwnersSecret lets them run and replaces each value with its name before the agent sees it. If the masking fails, the agent gets no result
at all.

On our own server it has run in the hooks of every Claude Code session since 27 December 2026. Two of our scripts also use its `Masker` class to clean text:
one before a question goes to a cheaper model, one before test data leaves the server.

## Install

Give it a virtual environment of its own, outside your projects:

```bash
python3 -m venv ~/.ownerssecret/venv
~/.ownerssecret/venv/bin/pip install ownerssecret
~/.ownerssecret/venv/bin/ownerssecret setup ~/.ownerssecret/mask > settings.json
```

It needs Linux, Python 3.10 or newer and [Claude Code](https://code.claude.com/docs/en/hooks) 2.1.295 or later. No other dependencies.

`setup` writes a first `~/.ownerssecret/mask/config.json` and never touches that file again. `settings.json` now holds the hooks. Name your secret files
in `config.json` ([Settings](#settings)), then give the hooks to Claude Code:

```bash
sudo install -D -m 644 settings.json /etc/claude-code/managed-settings.json
```

- There it also masks the errors of MCP tools, and an agent without root rights cannot take the hooks out. If you have that file already, merge the two.
- It then applies to every Claude Code on the machine, also to programs of yours that start it through the Agent SDK. Try those afterwards.
- Without root, merge it into `~/.claude/settings.json`. The errors of MCP tools then stay unmasked.

Check it, then start a new Claude Code session:

```bash
~/.ownerssecret/venv/bin/ownerssecret check ~/.ownerssecret/mask
```

`check` runs the real hook commands on a made-up value, and tells how many of your values are known and which patterns fit no file. After every update run
`setup` and `check` again.

## Example

What the agent sees:

```
$ docker exec shop env; true
PORT=3000
SHOP_API_KEY=<masked …>
DATABASE_URL=postgres://app:<masked …>@db:5432/shop
```

Where the example shows `…` stands the name of the value, so the agent knows which one it was and can go on working with the name.

From Python:

```python
from ownerssecret import Masker

Masker("/home/me/.ownerssecret/mask").text("some text")
```

## Settings

`config.json`:

| Key | What goes there |
|---|---|
| `settings` | files with `NAME=value` lines, like `.env`. Secret there: values with a name like KEY, TOKEN or PASSWORD, and any value that looks random |
| `by_name` | the same, but only the name decides. For files with account ids you want to keep readable |
| `secrets` | files where everything is secret: keys, tokens, password lists, JSON credentials |
| `words` | more words that make a name secret, in your language |
| `stores` | folder names; printing a file from there counts as printing settings |

A pattern starts at the folder of `config.json`, at `/` or at `~`. Use full paths, such as `/srv/shop/.env*`.

## What it hides

**Values from your files, anywhere in a result.** The files are read fresh on every call; no value is stored or logged. A value is found as it is, escaped,
backwards, in base64 (alone or inside a longer text), hex or percent signs, broken over lines, spaced out, and as a piece of 12 characters or more, if the
piece looks random itself.

**Values it has never seen**, when something gives them away: a secret-looking name beside a random-looking value, `Bearer`, a known key beginning (OpenAI,
Anthropic, GitHub, AWS, Slack, Stripe and others), a password inside an address, a private key, also a few lines out of its middle.

**It also sends two kinds of commands back:** one that prints whole settings and may end in an error (the agent adds `; true`), and one that would write a
mask text over the real value in a file.

## When the mask itself breaks

| What happens | What the agent gets |
|---|---|
| Python, the package or `config.json` is missing or broken | the tool call is stopped before it runs |
| the masking fails, or takes longer than 11 seconds | a notice instead of the result |
| the mask is killed or freezes after the call, or the package disappears | a notice instead of the result |

So a broken mask stops all work of the agent until you repair it from a terminal of your own. `ownerssecret check` says what is wrong. Install the package
again, then run `setup`.

## Limits

- **An agent that wants the value gets it.** This is a net for accidents, not a wall. Base64 done twice, every second character, compressing, encrypting: all
  get through. So does sending the value somewhere, because only what comes back is looked at. If an agent must not have a secret, do not let its user
  read the file.
- **What you or the agent type.** Prompts, files you attach, and values inside a command are not looked at.
- **A value in none of your files** that is short, looks like a word, or stands without its name.
- **Short values.** Under 5 characters: never. From 5 to 11: anywhere only when they mix capital letters, small letters and digits, otherwise only a password
  beside its own name. Encoded or in pieces: never.
- **Hex dumps with columns** (`xxd`). A value broken over two lines shows a few of its characters.
- **Errors of MCP tools, and failed commands that end in `exec` or set their own `trap ... EXIT`.** Masked only with managed settings, and there only in the
  main conversation, not in subagents. Every other failed command is masked everywhere.
- **The small shell that starts the mask.** If exactly that process is killed or frozen after the call, Claude Code shows the original result.
- **Files your user cannot read.** Their values are unknown to the mask. `check` counts them.
- **Pictures and PDF pages.** They pass as they are.
- **Anything outside the conversation.** Logs, telemetry and other programs are not touched.

It can also hide too much. A file path or an id that looks random and stands beside the word `key` is taken for a secret. Three or more full lines of base64,
64 or 70 characters wide, count as a piece of a private key, even when they come out of a certificate. If a harmless value of yours is masked, its name is in
`mask.log` (names only, never values): move its file to `by_name` or take it out.

## Measured

On 27 December 2026, 64 made-up leaks went through the real Claude Code 2.1.358 with version 0.1.0 and a stand-in for the model that recorded everything it was
sent: failed commands, subagents, background runs, MCP, 26 cases of new keys, 11 of encodings.

| | Result |
|---|---|
| 64 leaks, managed settings | 64 hidden; the same with two more sets of random values |
| 64 leaks, user settings | 63 hidden |
| 9 ordinary outputs | unchanged |
| 4 files the agent read and wrote back | kept their real value |

**The list was known while the mask was written, so expect less from cases nobody thought of.** 0.1.1 is faster and hides the same: compared on 5,700 texts with a
known value in them.

Time, on 29 December 2026 with 0.1.1 and 550 made-up values: the two hooks together add about 0.15 seconds to a tool call, about 0.2 seconds when the values also
stand in 40 old copies of the file. Masking takes about one second for each megabyte. A result of more than roughly 10 MB runs into the time limit and is
withheld.

## Releases

A new version is published as a trial first, with a number that ends in `rc1`. pip gives you a trial only when you ask for it, by that exact number or
with `--pre`. We run the trial on our own server. If nothing breaks, the same code is published as the real version. If something does, we fix it and
publish the next trial. We started this on 29 December 2026; 0.1.1 came out before that.

What changed in each version is in the [CHANGELOG](https://github.com/natthasithp/OwnersSecret/blob/main/CHANGELOG.md).

## The Owners packages

Each one installs and works on its own.

- [OwnersAsk](https://github.com/natthasithp/OwnersAsk): hands a whole task to a cheaper model and returns one small packet
- [OwnersEdit](https://github.com/natthasithp/OwnersEdit): picks which past edits the next AI draft may see
- [OwnersFix](https://github.com/natthasithp/OwnersFix): checks a fix an AI made by itself before it goes in
- [OwnersMask](https://github.com/natthasithp/OwnersMask): turns a database dump into a copy with made-up people in it
- [OwnersNumbers](https://github.com/natthasithp/OwnersNumbers): checks that every figure in a text stands in its sources
- [OwnersRead](https://github.com/natthasithp/OwnersRead): turns books and documents into checked, searchable notes
- [OwnersSecret](https://github.com/natthasithp/OwnersSecret): hides secret values in what an AI coding agent reads back
- [OwnersTrace](https://github.com/natthasithp/OwnersTrace): counts the library functions your tests really call
- [OwnersUpdate](https://github.com/natthasithp/OwnersUpdate): updates a Docker Compose service, and rolls it back with its data when the check fails
- [OwnersWord](https://github.com/natthasithp/OwnersWord): lets an AI agent act only on an order the owner typed

MIT licensed.

## Development

```bash
pip install -e ".[test]"
pytest
```

A leak you found is best reported as one more line in `PRINTED` in the tests, **with a made-up value**.
