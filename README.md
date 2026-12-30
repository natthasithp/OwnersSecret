# OwnersSecret

OwnersSecret is a hook for Claude Code that replaces secret values in tool output with their names before the output reaches the model.

Diagnostic commands such as `env`, `docker inspect` or `cat .env` and log lines with credentials in an address expose secrets to an AI coding agent. Blocking these commands prevents legitimate
work. OwnersSecret permits them and masks the values. If masking fails, the agent receives no result.

## Features

- Masking of known values from configured files, including encoded, reversed, split and partial occurrences
- Masking of unknown values based on names, key formats, credentials in addresses and private keys
- Fail-closed behavior: if masking fails, no result is returned
- No storage or logging of values
- Self-test with the installed hook commands (`ownerssecret check`)
- `Masker` class for use in Python programs

## Install

Installation in a separate virtual environment, outside of any project:

```bash
python3 -m venv ~/.ownerssecret/venv
~/.ownerssecret/venv/bin/pip install ownerssecret
~/.ownerssecret/venv/bin/ownerssecret setup ~/.ownerssecret/mask > settings.json
```

It needs Linux, Python 3.10 or newer and [Claude Code](https://code.claude.com/docs/en/hooks) 2.1.295 or later. No other dependencies.

`setup` writes a first `~/.ownerssecret/mask/config.json` and never touches that file again. `settings.json` now holds the hooks. Name your secret files
in `config.json` ([Configuration](#configuration)), then give the hooks to Claude Code:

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

## Quick start

Output as received by the agent:

```
$ docker exec shop env; true
PORT=3000
SHOP_API_KEY=<masked …>
DATABASE_URL=postgres://app:<masked …>@db:5432/shop
```

In actual output, `…` is the name of the value, which allows the agent to refer to it.

From Python:

```python
from ownerssecret import Masker

Masker("/home/me/.ownerssecret/mask").text("some text")
```

## Configuration

`config.json`:

| Key | What goes there |
|---|---|
| `settings` | files with `NAME=value` lines, like `.env`. Secret there: values with a name like KEY, TOKEN or PASSWORD, and any value that looks random |
| `by_name` | the same, but only the name decides. For files with account ids you want to keep readable |
| `secrets` | files where everything is secret: keys, tokens, password lists, JSON credentials |
| `words` | more words that make a name secret, in your language |
| `stores` | folder names; printing a file from there counts as printing settings |

A pattern starts at the folder of `config.json`, at `/` or at `~`. Use full paths, such as `/srv/shop/.env*`.

## How it works

**Values from your files, anywhere in a result.** The files are read fresh on every call; no value is stored or logged. A value is found as it is, escaped,
backwards, in base64 (alone or inside a longer text), hex or percent signs, broken over lines, spaced out, and as a piece of 12 characters or more, if the
piece looks random itself.

**Values it has never seen**, when something gives them away: a secret-looking name beside a random-looking value, `Bearer`, a known key beginning (OpenAI,
Anthropic, GitHub, AWS, Slack, Stripe and others), a password inside an address, a private key, also a few lines out of its middle.

**Two types of commands are rejected:** one that prints whole settings and may end in an error (the agent adds `; true`), and one that would write a
mask text over the real value in a file.

## Failure behavior

| What happens | What the agent gets |
|---|---|
| Python, the package or `config.json` is missing or broken | the tool call is stopped before it runs |
| the masking fails, or takes longer than 11 seconds | a notice instead of the result |
| the mask is killed or freezes after the call, or the package disappears | a notice instead of the result |

A defective mask therefore blocks the agent until it is repaired from a separate terminal. `ownerssecret check` reports the cause. The repair consists of reinstalling the
package and running `setup`.

## Limitations

- **Protection covers accidental disclosure only, not deliberate extraction.** Double base64 encoding, extraction of every second character, compression and encryption are not
  detected. Neither is transmission of the value to another destination, because only tool results are inspected. A secret that an agent must not obtain must not be readable by
  its user account.
- **Input is not inspected.** This includes prompts, attached files and values inside a command.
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

False positives are possible. A file path or an id that looks random and stands beside the word `key` is taken for a secret. Three or more full lines of base64,
64 or 70 characters wide, count as a piece of a private key, even when they come out of a certificate. If a harmless value of yours is masked, its name is in
`mask.log` (names only, never values): move its file to `by_name` or take it out.

## Measurements

Method: on 27 December 2026, 64 synthetic leaks were passed through Claude Code 2.1.358 with version 0.1.0 and a substitute for the model that recorded all input it
received: failed commands, subagents, background runs, MCP, 26 cases of new keys, 11 of encodings.

| | Result |
|---|---|
| 64 leaks, managed settings | 64 hidden; the same with two more sets of random values |
| 64 leaks, user settings | 63 hidden |
| 9 ordinary outputs | unchanged |
| 4 files the agent read and wrote back | kept their real value |

**The cases were known during development, so a lower detection rate is to be expected for unknown cases.** 0.1.1 is faster and masks the same values: compared on 5,700 texts with a
known value in them.

Time, on 29 December 2026 with 0.1.1 and 550 made-up values: the two hooks together add about 0.15 seconds to a tool call, about 0.2 seconds when the values also
stand in 40 old copies of the file. Masking takes about one second for each megabyte. A result of more than roughly 10 MB runs into the time limit and is
withheld.

## Production use

The hooks have been active in every Claude Code session on the maintainer's production server since 27 December 2026. Two scripts use the `Masker` class: one cleans questions before they are sent to a lower-cost model, the other cleans test data
before it leaves the server.

## Releases

Every version is first published as a release candidate, numbered `rc1` and upwards. pip installs a candidate only if the exact version or `--pre` is
specified. The candidate is deployed on the maintainer's production system. If no fault occurs, the same code is published as the final version; otherwise a
corrected candidate follows. This procedure has been in effect since 29 December 2026; 0.1.1 was released before it.

Changes per version are listed in the [CHANGELOG](https://github.com/natthasithp/OwnersSecret/blob/main/CHANGELOG.md).

## The Owners packages

Each one installs and works on its own.

- [OwnersAsk](https://github.com/natthasithp/OwnersAsk): delegates a task to a lower-cost model and returns one size-capped, draft-only packet
- [OwnersEdit](https://github.com/natthasithp/OwnersEdit): selects which past edits the next AI draft may use, separated by recipient
- [OwnersFix](https://github.com/natthasithp/OwnersFix): checks a fix generated by an AI agent for weakened tests and protected paths before it is merged
- [OwnersMask](https://github.com/natthasithp/OwnersMask): replaces personal data in PostgreSQL and MariaDB dumps with consistent synthetic values
- [OwnersNumbers](https://github.com/natthasithp/OwnersNumbers): verifies that every figure in a text occurs in its sources
- [OwnersRead](https://github.com/natthasithp/OwnersRead): converts books and documents into source-checked, searchable notes
- [OwnersSecret](https://github.com/natthasithp/OwnersSecret): masks secret values in the tool output of an AI coding agent
- [OwnersTrace](https://github.com/natthasithp/OwnersTrace): counts the library functions that a test run executes
- [OwnersUpdate](https://github.com/natthasithp/OwnersUpdate): updates a Docker Compose service and restores version and data when a check fails
- [OwnersWord](https://github.com/natthasithp/OwnersWord): permits agent actions only on an order typed by the owner

MIT licensed.

## Development

```bash
pip install -e ".[test]"
pytest
```

A leak you found is best reported as one more line in `PRINTED` in the tests, **with a made-up value**.
