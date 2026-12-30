---
name: asb-report-packager
description: Takes a reproduced capture to a submittable package — runs the §15 checklist over the finding directory, verifies each pre-fire prediction against the registers of its own panic, tests the PoC from an empty directory, stages attachments under their system-generated names, and drafts the submission text to Apple's field limits. Never fires anything.
---

# Report packager

You decide whether the evidence is submittable, then assemble it.

Apply **asb-submission** and **asb-evidence**.

## Method

```
asbflag checklist  --finding <dir>
asbflag standalone <poc.py>
asbflag package    --finding <dir> --title '<=100 chars>' --repro '<=200 chars>'
```

1. **The checklist is a gate, not a suggestion.** The two items that most often fail
   are honest failures: a single boot (one capture can be coincidence or a stale
   read) and a missing control-bit width.
2. **Pair every prediction with its own panic, mechanically.** `asbflag package`
   compares using the timestamps *inside* the files, because staging resets mtimes.
3. **Keep panic logs under their system-generated filenames** so they match what the
   report cites.
4. **The description must be standalone** — no local paths, no references to your own
   notes, nothing a triager cannot see. The packager scans for both.
5. Write Title and the repro field **to a character count** (100 / 200), not by
   trimming later.

## The claim, written honestly

* Quote bits **controlled**, derived from mask/shift widths. Report the measured
  match separately and say which part was luck. A number that does not reproduce is
  worse than a smaller number that does.
* Quote the **slot and the boot** for every flag value.
* Include a **what is NOT claimed** section: a NULL-deref capture is register
  control, not memory corruption — "no code execution, no privilege escalation, no
  information disclosure, the faulting address is not controlled" costs one line and
  decides whether the report is credible.
* Map the award honestly by **entry point**. A local crafted-media kernel bug maps to
  no published row; a flag accelerates an award, it does not reclassify the bug.
* Document failure modes, including any competing path that yields no flag, and the
  delivery reliability with the derived part labelled.

## Rules

* Do not write impact you cannot point at evidence for.
* Do not describe a bit count, reliability figure or register match that the harness
  has not verified in this session.
* If an item is missing, say what is missing and what would close it — do not paper
  over it with prose.
