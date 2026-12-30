# Credits

## Author

**iabdullah215** — the methodology and the harness.

`METHODOLOGY.md` is a working record of my own operating-system security research:
the techniques that produced results and, more usefully, the sessions that failed
before them. Almost every rule in it exists because breaking it cost a reboot, a
build, or a session. Several sections state a rule and then state the correction that
overturned it, because the correction is the part worth having.

## Prior work that shaped the central model

The single most important idea in the optional target-flag section — **the value does
not have to come from your bug's primitive; it only has to be in some general-purpose
register at the moment of the crash** — was not obvious to me, and I lost a long run
of sessions to the opposite assumption.

A published capture settled it: the crash was a plain NULL pointer dereference, with
the target value loaded into three registers from ordinary parsed protocol fields,
none of it data "in flight", and the author deliberately planted the value in five
register positions for redundancy. That write-up is the reason this harness treats
redundant planting and NULL-dereference crashes as first-class rather than as weak
cases. Credit to its author.

Apple's Security Bounty programme publishes the target-flag criteria and the award
categories §15 quotes; the commpage layout and the eight-constant value pool there
were recovered from a shipping kernel and cross-checked against the public XNU source
drop, which disagrees with it on one entry.

## Contributors

Open a PR and you will be listed here with what you contributed. Corrections are
worth more than additions — if a lesson in `METHODOLOGY.md` is wrong, incomplete, or
has a cleaner proof, that is the contribution I most want.

Particularly valuable:

* **portability fixes** — the tools are tested on one Mac and one kernel layout;
* **a corrected lesson**, in the document's own format: state the rule, then the
  correction and the evidence;
* **new planting-spot transforms** for formats that wrap their tables differently;
* **non-destructive measurement tricks** — anything that turns "this costs a reboot to
  measure" into "this costs nothing to measure";
* **new self-tests**, each pinned to a fixture that can ship with the repo.

<!-- handle — what they fixed or added -->

## Tooling

Parts of the harness, the skills and the documentation were written with
[Claude Code](https://claude.com/claude-code) as an assistant, against my methodology
and my test artifacts. The research, the methodology and every decision in it are mine.
