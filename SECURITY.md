# Security

Please report a security problem privately through "Report a vulnerability" on the Security tab of the GitHub
repository, not in a public issue. **Never send a real secret, use a made-up one.** These count as one: a way to make the mask fail
so that the original result comes through, a value in `mask.log`, and anything in a tool result that makes the mask run code or write to
a file other than the saved copy of that result.

A new way to print a value that the mask does not recognise is welcome as a normal issue, with a small made-up example. The README lists what is
known to get through.

`ownerssecret` opens no network connection. The hook reads the files you name in `config.json`, appends to `mask.log` beside it, and rewrites only
files in the `tasks` and `tool-results` folders of Claude Code.
