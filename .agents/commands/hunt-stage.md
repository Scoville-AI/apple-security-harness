---
description: Stage a shot — bit ceiling by exhaustion, rehearsal, and a timestamped pre-fire prediction. Stops before firing.
argument-hint: <finding-dir> [--mask 0x...] [--forced 0x...] [--reg xN] [--predict 0x...]
---

Apply the **asb-bit-ceiling** and **asb-evidence** skills.

Arguments: $ARGUMENTS

Stage the shot, in this order, from the kit root:

1. `python3 -I bin/asbflag ceiling --mask <controlled> --forced <forced>` — the
   exhaustion over the eight-value pool. If no entry is reachable at 64/64, report
   that as a proved impossibility, and consider the planted route (a copied register
   inherits no bound).
2. Name the exact function that produces the pointer the PoC parses, and read the
   **mode/flags argument at our own call site** — not the general case.
3. `python3 -I bin/asbflag rehearse ...` with a **benign** variant and an `--expect`
   regex that is a positive observation, not an absence of failure. Then flip one
   field.
4. `python3 -I bin/asbflag prefire --finding <dir> --reg xN --predict 0x... --control-bits N --note '<derivation>' --artifact <what will be fired> --fire-cmd '<exact command>'`

Then hand over to the human with exactly this:

* the fire command, verbatim;
* the pre-fire record path;
* the predicted register and value, and the bits **controlled** (not matched);
* the verification command to run after the reboot;
* a one-line reminder that the artifact must be rebuilt from a fresh commpage read
  if the machine reboots before the shot.

**Do not fire.** `asbflag fire` refuses outside an interactive terminal and when
`ASBFLAG_NO_FIRE` is set; that is deliberate.
