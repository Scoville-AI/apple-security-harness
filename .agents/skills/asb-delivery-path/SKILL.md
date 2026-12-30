---
name: asb-delivery-path
description: Proves attacker input actually reaches the code you analysed — pushing the minimal malformed input through the real vendor tool, beating a userspace validator with a RENAME_SWAP TOCTOU race, measuring the race's reliability without crashing, simulating the parser, and establishing exposure by entitlement sweep. Use BEFORE designing any geometry, when a vendor tool rejects your crafted input, when asked how reliable the exploit is, or when a reviewer says "that is not the default path".
---

# The delivery path (§1, §15, §5, §7, §8)

## Do this FIRST — it is the most expensive lesson in the methodology (§1)

One run read an in-kernel defect correctly, proved five kernel-side preconditions live
against a minimally-different safe control, built the trigger — and the shot died in
**userspace**:

```
$ <vendor tool> case.bin
error: corrupt input      <- the kernel never saw it
```

The vendor tool's own validator enforces exactly the invariant whose violation the
kernel code exists to absorb. Disassembling the kext shows
every kernel-side gate and **none of the userspace ones**, so "I read every
instruction between the branch and the sink" does not establish reachability when
something upstream filters the input first.

**Before any geometry, planting or capture design:**

```
asbflag deliver <minimal-malformed-input> [more variants] --probe '<real tool> {img}'
```

One attempt costs seconds. Then **pin the rule by experiment**: a handful of attempts is
usually enough to state the validator's rule as one sentence, which says which
malformations are worth building.

Generalises to every surface reached through a vendor tool, framework or daemon
rather than a raw syscall. And note the gate may be an **entitlement on the tool**,
not on you: if the tool holds a private entitlement and you cannot open the interface
directly as a normal user, the tool is the entitled intermediary.

## A userspace validator is not a gate when the kernel re-reads the input (§1)

Ask: **do the validator and the kernel read the same attacker-controlled bytes
twice?** If the tool validates the file and then the kernel's own object re-reads
the header and metadata from that same file, those are two independent reads — a
TOCTOU window, not a wall.

Two things make the race practical:

* **Swap atomically, do not hammer content.** `renameatx_np(a, b, RENAME_SWAP)`
  alternates which of two prebuilt files lives at a path, so **every open sees one
  complete, self-consistent file**. Content hammering with `pwrite` produced torn
  reads whose parse outcome was unattributable, and one read wedged in
  uninterruptible wait.
* **Make the two files byte-identical in length and in every header the kernel reads
  first.** A first attempt whose files differed in length let the kernel pair one
  file's trailer with the other's metadata and produce a table that was neither —
  which hung instead of firing.

```
asbflag race preflight A B --trailer-bytes 512     # or --header-bytes N
```

Cost of a failed race: nothing. Cost of a won race: the bug fires. So the loop is
free to retry — and pick an observable that **only** the malicious input can produce, so
attribution is clean.

## Measure reliability WITHOUT crashing (§7)

A triager will ask how often it works, and measuring it the obvious way costs one
reboot per data point. Race **two benign inputs that differ only in an observable
property**, so a won race is a changed observation instead of a crash:

```
asbflag race measure --a valid1 --b valid2 --target raced-path \
  --observe '<tool> {img}' --win-re '<regex of the changed observation>' \
  --attempts 150 --benign-only --log <finding>/race-log.txt
```

A win is an observed property that does not match the file the validator had accepted.
Example output:

```
RESULT attempts=150 accepted=150 rejected_by_userspace=0 WINS=86 other=0      (57%)
```

No crashes, one run, a hard number — and it doubles as **independent proof that the
window exists**, because in those wins the consumer demonstrably parsed a different input
than userspace validated. That evidence stands even if someone disputes the bug.

Then derive the exploit's rate honestly and **say which part is derived**: the
malicious input is normally invalid, so the validator rejects the attempts where it
sees that file, giving roughly `P(validator sees benign) × 0.57 ≈ 0.28` per attempt.
Inferred from the measurement, not measured, because measuring it directly costs a
crash per win.

## Planting can break delivery — and may be useless anyway (§15)

Filling every spare field with the flag is normally free, but not always: planting into
reserved or checksum areas can make the **userspace validator reject the input**. Bisect it,
holding everything else constant. And it buys nothing if the faulting path never loads
those fields into a register, which an earlier crash log will already show.

**Verify planting survives validation, and prefer a capture that is *geometric* (a
value the parser computes) over one that is *planted* (a value the parser copies).**
The geometric one needs no spare fields and cannot be screened out. (Invert when the
geometry is capped — asb-bit-ceiling §15.)

## Build a simulator of the parser (§5)

Transcribing the parser's table builder and lookup into Python, instruction by instruction,
turns guesswork into arithmetic: it finds the minimal malformed layout in seconds and maps
which parts of the input are safe to touch.

**Calibrate it on known-good data** — a well-formed table must return the exact
correct length for every input. But know the trap: **calibration only validates the
paths the calibration data exercises.** A simulator can model a clamp wrongly and still
pass, because well-formed input never takes the clamp. If a path matters to your attack, calibrate something that
exercises **that** path, or re-read it by hand.

## Exposure: a non-default path is not a mitigation (§8)

* **Establish the default.** Show the ordinary path does not instantiate the
  vulnerable class.
* **Note who chooses the path.** If the selector is a caller-supplied flag and the
  attacker is the caller, the non-default path is no mitigation against this
  attacker. Say that plainly.
* **Enumerate the other callers by entitlement** — the set of binaries holding it
  *is* the set of possible callers. `grep` will not find entitlements; they live in
  the DER signature blob:

  ```
  asbflag exposure com.apple.private.<entitlement> --dir /usr/bin --dir /usr/sbin --dir /usr/libexec
  ```

  Root daemons in that list turn "obscure legacy flag" into "maintained facility on a
  root path".
* **Then kill your own escalation theory if it does not hold.** Check whether each holder
  enforces its own privilege check and whether its input directories are
  attacker-writable. Writing those negatives down is worth more than implying an EoP you cannot demonstrate.
