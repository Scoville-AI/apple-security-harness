---
description: Print the order of work and place the current task in it, routing to the right skill.
---

Apply the **asb-hunt** skill.

Run `python3 -I bin/asbflag plan` from the kit root, then work out where this task
actually is in that order, using what is on disk (findings/, any panic logs, any
pre-fire records) rather than assuming.

Target or situation: $ARGUMENTS

Answer three things, briefly:

1. **Where we are** — which phase, and what evidence on disk puts us there.
2. **The single next action** — one harness command or one disassembly read, not a
   list of possibilities.
3. **What would make this a wasted reboot** — the specific unproved assumption that
   would burn the next shot (delivery not proved, path-selecting argument not read,
   register width not measured, prediction not committed).

Do not propose firing anything. Staging ends at a pre-fire record.
