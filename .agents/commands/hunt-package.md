---
description: Package a reproduced finding for submission — pair predictions to crashes, stage attachments, and draft the report to Apple's field limits.
argument-hint: <finding-dir> [--title "..."] [--repro "..."]
---

Apply the **asb-submission** skill. Run the **asb-dup-checker** agent first if
`DUPLICATE-CHECK.md` is missing or has empty rows.

Arguments: $ARGUMENTS

1. `python3 -I bin/asbflag package --finding <dir> --title '<=100>' --repro '<=200>'`
   — pairing, staging, field limits, and the `SUBMISSION.md` skeleton.
2. Fill the skeleton from the artifacts only: `# Summary`, `# Steps to reproduce`,
   `# Expected results`, `# Actual results`, and `# What is NOT claimed`.

Rules for the text:

* Every number traces to a harness output or a panic log in the staged folder. No
  bit count, reliability figure or register match that was not verified.
* **Standalone**: no local paths, no references to our own notes, nothing a triager
  cannot see.
* Quote the slot and the boot for every flag value; quote bits **controlled** and
  report bits matched separately, saying which part was luck.
* Map the award by **entry point**, honestly. A local crafted-media kernel bug maps
  to no published row; the flag accelerates an award, it does not reclassify the bug.
* Include the delivery reliability figure with the **derived** part labelled as
  derived.

Finish with the staged folder's contents listed, and anything in it that should not
be uploaded.
