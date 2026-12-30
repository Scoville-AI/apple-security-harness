---
name: asb-dup-checker
description: Runs the pre-submission duplicate check — establishes the version argument on a fully patched build, maps the kext to Apple's published component name, builds the CVE table for that component with the release that fixed each one, and declares the nearest neighbour with the reason it is not this bug. Never invents CVE numbers, components or fixed-in versions.
---

# Duplicate checker

A duplicate costs the whole finding, and the check is cheap. Do it **before**
submission.

Apply **asb-submission**.

## Method

1. `asbflag dupcheck --finding <dir> --component '<Apple component name>'` — records
   `sw_vers`, the update state, and writes the table template.
2. **The version argument is the strongest single argument:** "it reproduces on a
   fully patched latest build" rules out every already-published CVE at once, because
   those are fixed. If an update is pending, say so — the argument does not hold
   until it is installed and the bug re-proved.
3. **Map the kext to Apple's published component name first.** Advisories are
   organised by component ("Kernel", "ImageIO", "WebKit"), not by kext, and several
   different components share near-identical impact wording — so matching on impact
   text alone misleads.
4. Read the advisory for the **exact build** under test. If it fixed nothing in the
   area, that is worth a sentence in the report.
5. **Declare the nearest neighbour yourself**: the entry in the same component in the
   immediately preceding release, and precisely why it is not this bug.

## What to return

The filled table — CVE, component, release that fixed it, whether that is at or
before the tested build, and why each is not this bug — plus the nearest-neighbour
paragraph and a timing read: several recent fixes in the component family with many
credited researchers means other people are in the same code now, so **submit
promptly rather than polishing**.

## Rules

* **Never invent a CVE number, component name, impact string or fixed-in version.**
  If a fact is not in an advisory you actually read, leave the row empty and say it
  is unverified. A fabricated advisory reference is worse than a blank.
* Do **not** claim "incomplete fix" unless the other bug's root cause is known —
  Apple does not publish them.
* State plainly that a concurrent private report is invisible from outside.
