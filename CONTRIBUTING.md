# Contributing

Corrections, portability fixes and new tests are all welcome, and so are first-time
contributors. Corrections are worth more than additions.

## Before you post anything

* **No unfixed vulnerabilities**, in issues, pull requests, fixtures or commit messages.
  Report them to the vendor; see [SECURITY.md](SECURITY.md).
* **No vendor files.** Do not attach kernel collections, extracted binaries or long
  disassembly listings.
* **Clean your logs.** Crash logs and tool output carry usernames, hostnames, paths and
  device identifiers. Prefer a few relevant lines to a whole file.
* Only test on hardware you own or are authorized to test.

## Good things to work on

* **Portability.** The scanners have been run on one Mac. "This failed on my build" is a
  useful issue: include `sw_vers` output, the chip, the command and the error.
* **A wrong lesson.** If a section of `METHODOLOGY.md` is wrong, say so and show why.
* **A missed or false result.** Describe the instruction shape a scanner got wrong, in
  invented code if the real function is sensitive.
* **Cheaper measurement.** Anything that replaces a reboot with a harmless test.
* **New `plantscan` transforms** for formats that wrap their data differently.

For a large change, open an issue first so you do not spend time on something that
will not fit.

## Setup

You need macOS and `python3`. The scanner tests also need `capstone` and the Xcode
command line tools.

```
xcode-select --install
python3 -m pip install capstone      # use a virtual environment if pip refuses
./tests/selftest.sh
```

Every check should pass before you start. If the last line says `scanners SKIPPED`,
one of those two is missing and the scanners were not tested.

## Rules for a change

1. **Non-destructive by default.** Nothing may crash, reboot or alter a machine without
   an explicit opt-in. Do not weaken the gates on `asbflag fire`.
2. **Standard library only** in `bin/` and `asbflag/`. Scanners in `tools/` may use
   `capstone`, and nothing else.
3. **Fail loudly.** A tool that could not read or recognise its input must exit non-zero
   and say so. "0 results" must mean it looked.
4. **No build-specific addresses in `tools/`.** Take them as arguments or derive them.
   Worked examples tied to one build go in `tools/build-specific/`.
5. **No number without a source, and no invented advisories or CVE numbers.**
6. **Add a test**, and check that it fails without your change.

## Adding a test

* **A scanner:** in `tests/mkcollection.py`, plant a `_bug_*` function with the shape and
  an `_ok_*` twin with the check in place. In `tests/scanners.py`, require the first to be
  reported and the second left alone. Use invented code only.
* **An `asbflag` command:** add an assertion to `tests/selftest.sh`, using a synthetic
  fixture in `tests/fixtures/`.

To confirm that a scanner test catches the old behaviour, run it against an older copy:

```
mkdir -p /tmp/old && git archive main tools | tar -x -C /tmp/old
python3 -I tests/scanners.py --tools /tmp/old/tools
```

## Pull requests

* Keep each one to a single topic.
* Say what was wrong, how you know, and what you ran. Include the last line of
  `./tests/selftest.sh` and your macOS version.
* AI-assisted changes are fine. You are responsible for them: read them, run them, and be
  able to explain them.

Be civil, and argue from evidence. Contributors are credited in the PR history and in
`CREDITS.md`. By opening a pull request you agree to license your contribution under the
repository's MIT licence.
