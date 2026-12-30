---
description: Read this boot's ASB flag slots, classify them against the value pool, and show the state of every finding in the kit.
---

Report the current target-flag state (§15). Run, from the kit root:

1. `python3 -I bin/asbflag commpage` — the four live slots, each classified against
   the eight-entry pool, plus the boot history recorded so far.
2. `python3 -I bin/asbflag pool` — the pool itself.
3. For every directory under `findings/`, run
   `python3 -I bin/asbflag checklist --finding <dir>` and summarise in one line each:
   what is captured, what is missing, what the next action is.

$ARGUMENTS

Then state, in two lines:

* which slot is the kernel target this boot, its value, and the pool index;
* whether any staged shot in the kit still matches **this** boot's value — a
  pre-fire record naming a different value means the artifact is stale and must be
  rebuilt from a fresh read before firing (METHODOLOGY §5).
