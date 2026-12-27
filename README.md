# OwnersSecret

**Hides your secret values in what an AI coding agent reads back from its tools. When the mask breaks, nothing gets through.**

Built for a one-person company run with AI agents. It is shaped by how one owner really uses it every day; if you work the same
way, it should fit you too.

An agent that looks for a fault prints settings: `env`, `docker inspect`, `cat .env`, a log line with an address in it. Forbidding those
commands stops real work. OwnersSecret lets them run and replaces the value before the agent sees it:

```
$ docker exec shop env; true
PORT=3000
SHOP_API_KEY=<masked …>
DATABASE_URL=postgres://app:<masked …>@db:5432/shop
```

Where the example shows `…` stands the name of the value, so the agent knows which one it was and can go on working with the name.

A hook for [Claude Code](https://code.claude.com/docs/en/hooks) 2.1.295 or later · Linux · Python 3.10+, no other dependencies · MIT licensed · alpha

## Set it up

Give it a virtual environment of its own, outside your projects:

```bash
python3 -m venv ~/.ownerssecret/venv
~/.ownerssecret/venv/bin/pip install ownerssecret
~/.ownerssecret/venv/bin/ownerssecret setup ~/.ownerssecret/mask > settings.json
```

1. **Name your secret files** in `~/.ownerssecret/mask/config.json` (setup writes a first version and never touches it again):

   | Key | What goes there |
   |---|---|
   | `settings` | files with `NAME=value` lines, like `.env`. Secret there: values with a name like KEY, TOKEN or PASSWORD, and any value that looks random |
   | `by_name` | the same, but only the name decides. For files with account ids you want to keep readable |
   | `secrets` | files where everything is secret: keys, tokens, password lists, JSON credentials |
   | `words` | more words that make a name secret, in your language |
   | `stores` | folder names; printing a file from there counts as printing settings |

   A pattern starts at the folder of `config.json`, at `/` or at `~`. Use full paths, such as `/srv/shop/.env*`.

2. **Give the settings to Claude Code.** `settings.json` now holds the hooks. The best place, also for a single person:

   ```bash
   sudo install -D -m 644 settings.json /etc/claude-code/managed-settings.json
   ```

   There it also masks the errors of MCP tools, and an agent without root rights cannot take the hooks out. If you have that file already, merge the two.
   It then applies to every Claude Code on the machine, also to programs of yours that start it through the Agent SDK. Try those afterwards.
   Without root, merge it into `~/.claude/settings.json`; the errors of MCP tools then stay unmasked.

3. **Try it.** `~/.ownerssecret/venv/bin/ownerssecret check ~/.ownerssecret/mask` runs the real commands on a made-up value, and tells how many
   of your values are known and which patterns fit no file. Then start a new Claude Code session. After every update run `setup` and `check` again.

From Python: `Masker("/path/to/mask").text("some text")`.

## What it hides

**Values from your files, anywhere in a result.** The files are read fresh on every call; no value is stored or logged. Found as they are,
escaped, backwards, in base64 (alone or inside a longer text), hex or percent signs, broken over lines, spaced out, and as a piece of 12
characters or more, if the piece looks random itself.

**Values it has never seen**, when something gives them away: a secret-looking name beside a random-looking value, `Bearer`, a known key beginning
(OpenAI, Anthropic, GitHub, AWS, Slack, Stripe and others), a password inside an address, a private key, also a few lines out of its middle.

**And it sends two kinds of commands back:** one that prints whole settings and may end in an error (the agent adds `; true`), and one that
would write a mask text over the real value in a file.

## When the mask itself breaks

| What happens | What the agent gets |
|---|---|
| Python, the package or `config.json` is missing or broken | the tool call is stopped before it runs |
| the masking fails, or takes longer than 11 seconds | a notice instead of the result |
| the mask is killed or freezes after the call, or the package disappears | a notice instead of the result |

So a broken mask stops all work of the agent until you repair it from a terminal of your own: `ownerssecret check` says what is wrong; install the
package again, then run `setup`.

## What it does not protect against

- **An agent that wants the value.** This is a net for accidents, not a wall. Base64 done twice, every second character, compressing,
  encrypting: all get through. So does sending the value somewhere, because only what comes back is looked at. If an agent must not have a
  secret, do not let its user read the file.
- **What you or the agent type.** Prompts, files you attach, and values inside a command are not looked at.
- **A value in none of your files** that is short, looks like a word, or stands without its name.
- **Short values.** Under 5 characters: never. From 5 to 11: anywhere only when they mix capital letters, small letters and digits, otherwise only a password
  beside its own name. Encoded or in pieces: never.
- **Hex dumps with columns** (`xxd`). A value broken over two lines shows a few of its characters.
- **Errors of MCP tools, and failed commands that end in `exec` or set their own `trap ... EXIT`.** Masked only with managed settings, and there
  only in the main conversation, not in subagents. Every other failed command is masked everywhere.
- **The small shell that starts the mask.** If exactly that process is killed or frozen after the call, Claude Code shows the original result.
- **Files your user cannot read.** Their values are unknown to the mask. `check` counts them.
- **Pictures and PDF pages.** They pass as they are.
- **Anything outside the conversation.** Logs, telemetry and other programs are not touched.

It can also hide too much: a file path or an id that looks random and stands beside the word `key` is taken for a secret, and three or more full lines of base64, 64 or 70 characters wide, count as a piece of a private key, even when they come out of
a certificate. If a harmless value of yours is masked, its name is in `mask.log` (names only, never values): move its file to `by_name` or
take it out.

## Measured

On 27 December 2026, 64 made-up leaks went through the real Claude Code 2.1.358, with a stand-in for the model that recorded everything it was sent: failed commands,
subagents, background runs, MCP, 26 cases of new keys, 11 of encodings. Hidden: all 64 with managed settings, 63 with user settings;
two more sets of random values gave the same with managed settings.
9 of 9 ordinary outputs stayed as they were, and 4 of 4 files the agent read and wrote back kept their real value. **The list was known while the
mask was written, so expect less from cases nobody thought of.**

With 550 known values a tool call takes roughly half a second longer, and masking takes about one second for each megabyte. A result of more than roughly
10 MB runs into the time limit and is withheld.

## Family

[OwnersWord](https://github.com/natthasithp/OwnersWord) (an AI acts only on the owner's own word) · [OwnersFix](https://github.com/natthasithp/OwnersFix) ·
[OwnersAsk](https://github.com/natthasithp/OwnersAsk) · [OwnersNumbers](https://github.com/natthasithp/OwnersNumbers) · [OwnersEdit](https://github.com/natthasithp/OwnersEdit)

## Development

```
pip install -e ".[test]"
pytest
```

A leak you found is best reported as one more line in `PRINTED` in the tests, **with a made-up value**.
