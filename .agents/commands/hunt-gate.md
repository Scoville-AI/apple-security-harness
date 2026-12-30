---
description: Run the pre-submission gate over a finding — the §15 checklist, standalone PoC test, and what is still missing.
argument-hint: <finding-dir>
---

Apply the **asb-submission** skill.

Finding: $ARGUMENTS

Run from the kit root:

1. `python3 -I bin/asbflag checklist --finding <dir>`
2. `python3 -I bin/asbflag standalone <the PoC in that dir>`
3. `python3 -I bin/asbflag verify <each panic> --prefire <its record> --control-bits <n> --mask <mask>`

Report:

* **Verdict**: submittable, or the exact list of what is missing.
* For each failed item, the cheapest action that closes it — and if the answer is "a
  second boot", say so plainly rather than suggesting the single capture is enough.
* The claim as it would appear in the report: register, slot, boot, bits
  **controlled**, bits matched separately with the luck identified, and the "what is
  NOT claimed" line.

Do not soften a failed gate with prose. One capture can be coincidence or a stale
read; the gate exists because the evidence, not the belief, is what gets reviewed.
