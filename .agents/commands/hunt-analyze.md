---
description: Analyse a kernel panic log or a userspace .ips crash report — planting spots, register liveness, and what the dump actually proves.
argument-hint: <panic-log|report.ips> [crafted-input ...] [--fault 0xVA] [--disasm <listing>]
---

Apply the **asb-planting-spots** skill.

Arguments: $ARGUMENTS

Run from the kit root, in this order, and report what each one actually shows:

1. `python3 -I bin/asbflag verify <panic>` — the frame, esr decode, unslide
   arithmetic.
2. `python3 -I bin/asbflag plantscan <panic> <crafted inputs...>` — verbatim,
   truncated, derived, ASCII and base64 passes.
3. If a disassembly listing and fault address were given:
   `python3 -I bin/asbflag liveness <listing> --fault 0xVA`.

Then answer:

* **Which register can carry the flag, and how many bits wide is the transform?**
  Under 33 bits, say there is no credit to win rather than reporting a candidate.
* Is the candidate **planted** (the parser copies your bytes) or **geometric** (the
  parser computes a value)? For a geometric one, give the algebraic relation and
  verify it against this dump's numbers, arithmetic shown.
* What **one input change** would confirm causality on the next shot?

For an `.ips`, also report the crashed process's userID and parent, and whether the
flag register is the faulting instruction's operand (§14). If the process runs as
the same user as the trigger, say that no boundary is crossed yet and apply
**asb-privileged-consumer**.

If `plantscan` found nothing, say explicitly that this is the §4 WARNING case and
not an answer — a zero-hit byte search once nearly closed a finding that had a
60-bit planting spot in the dump.
