# Security policy

## Do not post vendor vulnerabilities here

This repository is a research harness. Issues, pull requests and discussions are
public. **Never use them for an unfixed vulnerability in Apple's or anyone else's
software**, including crash logs, proof-of-concept code or hints about where the bug is.

Report it to the vendor instead. For Apple: <https://security.apple.com>.

If you post one by accident, delete it at once and tell the vendor. Assume it was seen.

## Reporting a problem in the harness itself

Report privately if the harness could harm the person running it. For example:

* a way past the `asbflag fire` gates that the README does not already describe;
* a crafted input (crash log, kernel collection, finding directory) that makes a tool
  run code or write outside the kit;
* a command described as non-destructive that is not;
* private data that ends up in a packaged submission or in a tracked file.

Use **Security → Report a vulnerability** on this repository's GitHub page. If that
button is missing, open an issue that says only that you need a private contact, with no
details.

Please include the commit, your macOS version and build, the exact command, and what
happened. This is maintained by one person in spare time, so there is no guaranteed
response time. You will be credited unless you ask not to be.

A scanner that misses a bug or flags safe code is an ordinary bug: open a public issue,
as long as it does not reveal an unfixed vulnerability.

## Known limits, not vulnerabilities

* The gates on `fire` prevent accidents. They are not a sandbox.
* `deliver`, `race measure`, `rehearse` and `standalone` run the command or PoC you give
  them, with your privileges. That is their purpose.
* `fire` refuses without an interactive terminal, but an agent that allocates a
  pseudo-terminal passes that check. Set `ASBFLAG_NO_FIRE=1` for agent sessions.
* Approval rules, such as those in `.claude/settings.json`, belong to one agent. Others
  need their own.

## Supported versions

Only the latest commit on `main` is supported.
