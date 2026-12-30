---
name: asb-evidence
description: Evidence discipline for any result that has to survive review — committing the prediction to a timestamped pre-fire record, reproducing under different conditions, verifying matches mechanically, keeping logs that survive what the shot causes, validating an oracle against a known positive, and shipping one standalone PoC that restores what it touches. Use before firing any shot, right after a crash lands, when writing the claim, or when deciding whether the evidence would survive a skeptical reviewer.
---

# Evidence that survives review (§15, §5, §6)

## The flag values are known constants — so a match alone proves little (§15)

```
  COMM_PAGE64_BASE 0x0000000FFFFFC000
    +0x320  ASB_TARGET_VALUE        +0x328  ASB_TARGET_ADDRESS
    +0x330  ASB_TARGET_KERN_VALUE   +0x338  ASB_TARGET_KERN_ADDRESS
```

Plain dereference from any process — no API, no sysctl, no entitlement.
`asbflag commpage` reads all four, classifies each against the eight-entry pool, and
appends the observation to a boot log.

There are only **eight possible values**, they are public, and one
(`0x7365636e6f6f544f`) is ASCII `"OToonces"`. Three consequences:

1. **A matching register is weak evidence on its own** — the value is a constant that
   could appear by accident or by copying something you already knew. What carries
   the claim is a **pre-fire record naming the value before the shot**, plus a
   reproduction on a boot where the slot holds a *different* entry.
2. **Always quote the slot AND the boot.** The pool **migrates between slots**: the
   same constant was the user value on one boot and the kernel value on the next.
   "A GPR held `0x93e7…`" is worthless; "`x9` == `+0x330` as read at 2026-01-15
   00:46, recorded pre-fire" is the claim.
3. **A changed value is not proof a fresh random was drawn**, and a value matching
   one you saw earlier is not proof of a capture — it may simply have migrated into
   the slot you are reading.

Take the table from the **shipping kernel**, not the source drop: they disagree on
entry 7, and the shipping one is what you will read.
`asbflag pool --harvest <kernelcache> --save` recovers it.

## Commit the prediction before firing (§6)

**The single cheapest credibility step in the whole methodology.**

```
asbflag prefire --finding <dir> --reg x9 --predict 0xffffbbd12c4a594e \
  --control-bits 53 --note "<the algebraic relation, verified against a real dump>" \
  --artifact <the input you will fire> --fire-cmd '<the exact command>'
```

It writes `prefire-<ISO8601>.txt` plus two independent durable logs. Two rules, both
paid for:

* **Per-shot timestamped filename, never a fixed one.** A fixed name is overwritten
  by the next shot, and after two shots you cannot tell which prediction belonged to
  which panic. (one run briefly concluded a prefire write had been "lost in the panic"
  when the driver had simply moved to timestamped records and the fixed-name file was
  a stale leftover. **Check what the current writer does before concluding evidence
  was lost.**)
* **Two independent records cost nothing.** A timestamped file *and* a `tee -a` line
  in the run log is exactly the redundancy you want when the claim rests on "I
  predicted this before I fired".

## Keep logs that survive the reboot your own win causes (§6)

A driver that logs into a `mktemp -d` under `TMPDIR` loses its attempt counts when the
reboot clears it. You cannot quote a reliability figure without spending more reboots.
**Tee progress into the findings directory.**

And: **do the non-destructive work before the destructive shot.** Ordering
exploration *after* a fire wastes the session the panic ends. Stage the shot, finish
the analysis, fire last.

## Verify mechanically, never by eye (§4, §6)

```
asbflag verify <panic> --flag 0x... --control-bits <n> --mask 0x... \
  --prefire <record> --expect-reg x9 --expect-value 0x...
```

Parse the dump, compare each register as a 64-bit integer, count matching bits, and
separate **bits matched** from **bits controlled**. A hand-computed offset error once
shipped into a report before this was mechanised.

Two parsing traps the harness avoids, because both produced a wrong verdict once:

* a dict comprehension over the whole file takes the **last** match for a register
  name, picking up an `lr:` from a later backtrace frame and reporting a PASS as
  FAIL. Use first-match and **anchor on the faulting frame**, not the file.
* the register dump lives inside an escaped `panicString`; parse the string first.

## Reproduce on a second boot (§15)

**One capture can be coincidence or a stale read; two on different boots cannot.**
`asbflag checklist` fails until two panics from distinct boot sessions match two
*different* pool values (under the claimed mask, for a partial capture).

## Ship ONE standalone file (§5)

A target-flag PoC has a property most PoCs do not: **the value it must plant changes
every boot**, so a prebuilt artifact is dead on arrival.

* **Rule 1 — it rebuilds from the live commpage at run time.** Read the slot, derive
  the planted field, construct the artifact, then fire, all in one process. Ship the
  fixed artifact too, but label it as *structure to inspect*, not as something that
  can reproduce the capture.

  ```python
  import ctypes
  KERN_VALUE = ctypes.c_uint64.from_address(0x0000000FFFFFC000 + 0x330).value
  ```

* **Rule 2 — run it from an empty directory before calling it standalone.**
  `asbflag standalone <poc.py>` does exactly this. A PoC that worked perfectly in
  the project tree and died immediately in a bare directory: it called
  `os.setxattr`, which does not exist on macOS and had never been reached because
  the project's image was prebuilt. Anything that only works next to your other
  files is not standalone, and a triager who hits that cannot tell a broken PoC from
  a patched kernel.

Also build in, all cheap:

* a **`--no-fire` mode** that builds and verifies but attaches nothing — it is what
  the person replaying runs first, and what you run after every edit;
* **verify by re-reading, not by trusting your own buffer** (this
  catches patcher bugs such as writing a stale snapshot back over a patched field);
* **resolve structure dynamically, hardcode nothing** — a block number can
  differ between runs, and a hardcoded one looks like the bug has stopped working;
* **print the predicted register state and the unslide arithmetic**
  (`pc - KernelCache slide == <unslid VA>`) with a worked example from a real log;
* **say plainly what is not claimed** — "no code execution, no privilege escalation,
  no information disclosure, the fault is a read of address 0" costs one line and is
  the difference between a credible report and one that gets argued down.

## Userspace captures (§8)

The discipline is identical; three details differ.

```
asbflag prefire --finding F --userspace --process <daemon> --client-uid N \
    --expect x10=0x<flag> --expect x1=0x<derived> --expect far=x0+x8
```

* The target slot is **+0x320** (`ASB_TARGET_VALUE`); `--userspace` selects it.
* Predict the **derived** registers as well as the flag (index, byte offset, `far`
  as an expression of two registers): they prove the crash took the modelled path.
* Nothing reboots, so evidence is easy to lose by *editing*: keep every pre-fire record
  verbatim (`cp -p`). A hand-written record needs an in-file `written <date> <time> <TZ>`
  line — git drops mtimes, and the harness pairs by the in-file time.

