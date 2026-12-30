# Reading an XNU panic log for a flag capture

Where they land:

```
/Library/Logs/DiagnosticReports/*.panic
/Library/Logs/DiagnosticReports/Retired/*.panic      # rotated
```

Keep them under their **system-generated filenames** — the report text will cite
them, and a renamed log is one more thing a triager has to take on trust (§13).

## File shape

A `.panic` file is **two concatenated JSON objects**: a one-line header, then a body
whose `panicString` field holds the entire human-readable panic — register dump and
all — as a single escaped string.

```json
{"bug_type":"210","timestamp":"2026-01-15 00:46:23.00 +0000","os_version":"ExampleOS 1.0 (00A000)", ...}
{
  "kernel" : "Darwin Kernel Version ...",
  "panicString" : "panic(cpu 0 caller 0xfffffe0011112222): Kernel data abort. at pc 0xfffffe0011113333, lr 0x... \n\t  x0:  0x... x1:  0x...\n ...",
  ...
}
```

So: parse the string first, then the registers out of the string. `asbflag verify`
and `asbflag plantscan` both do this; `asbflag verify <panic>` alone is the quickest
way to get a readable summary.

## Two parsing traps, both of which produced a wrong verdict once

1. **Take the FIRST match for each register name, not the last.** A dict
   comprehension over the whole file picks up an `lr:` from a later backtrace frame
   and will report a genuine PASS as a FAIL. The harness uses first-match and anchors
   on the faulting frame — the text between `panic(` and `Debugger message:` — rather
   than the file.
2. **Never hand-compute an offset or a bit count.** A hand-computed offset error
   shipped into a report before this was mechanised.

## Fields that matter, and why

| field | why you need it |
|---|---|
| `timestamp` | pairs the panic with the pre-fire record written before it (§6) |
| `os_version` / `OS version:` | the build the capture reproduces on — the version argument (§12) |
| `Boot session UUID` | proves two panics came from **different boots** (§15) |
| `KernelCache slide` | unslides `pc`/`lr` so an address maps to a function |
| `x0`–`x28`, `fp`, `lr`, `sp` | the capture itself: criterion 1 is a GPR holding the target value |
| `pc` | criterion 3 would need this to equal the target address |
| `far` | the faulting address; criterion 2 would need this to be the target address |
| `esr` | what kind of fault, and **whether it was a read or a write** |

## Unsliding

```
unslid VA = VA - KernelCache slide
```

Put the worked example in the report. `asbflag verify` prints the arithmetic and the
unslid `pc`/`lr`, so a reviewer does not have to do it.

## ESR decode

```
ESR_EL1:  bits 31:26 = EC (exception class)
          bit  6     = WnR  (1 = write, 0 = read)   [data aborts]
          bits 5:0   = DFSC (fault status)
```

| EC | meaning |
|---|---|
| `0x20` / `0x21` | instruction abort (lower EL / same EL) |
| `0x24` / `0x25` | data abort (lower EL / same EL) |
| `0x3c` | BRK |

| DFSC | meaning |
|---|---|
| `0x04`–`0x07` | translation fault, level 0–3 |
| `0x09`–`0x0b` | access flag fault, level 1–3 |
| `0x0d`–`0x0f` | permission fault, level 1–3 |
| `0x10` | external abort |
| `0x21` | alignment fault |

Worked: `esr = 0x96000044` → EC `0x25` data abort, WnR `1` **write**, DFSC `0x04`
translation fault level 0. `esr = 0x96000004` is the same fault as a **read**.

**A read fault is the better capture geometry** (§4): the flag is live and the kernel
writes nothing, so the honest framing is "register control, not memory corruption".

## What the dump tells you about the flag

1. **Any GPR holding the target value satisfies criterion 1** — it does not have to be
   the data in flight inside the faulting operation. This is the single most expensive
   lesson in the methodology (§15).
2. **The faulting load's destination register keeps its old value.** On AArch64 a
   synchronous data abort does not write the destination, so after `ldr x8, [x20]`
   faults, `x8` still holds whatever it held before — often the best planting spot
   there is (§4).
3. **Small, odd-looking register values are suspects, not noise.** `x8 = 0x10` and
   `x9 = 3` were the two halves of a 64-bit input field, one of them a 60-bit-wide
   planting spot (§4, the transformed-field case).
4. **A big OOB copy is usually bad geometry.** A large `memmove` faults at the first
   unmapped page, so the registers hold bytes from just *before* that boundary —
   adjacent heap, not your controlled bytes at the start of the copy (§4). The
   exception is deliberate over-copying to plant (§15).

## After a panic, in order

```
asbflag verify    <panic>                               # read it
asbflag plantscan <panic> <crafted input...>            # where could the flag live
asbflag liveness  <disassembly> --fault 0xVA            # will it survive
```

And if the shot was a staged capture:

```
asbflag verify <panic> --flag 0x... --control-bits N --mask 0x... --prefire <record>
```

Then reproduce on a second boot whose slot holds a **different** pool value. One
capture can be coincidence or a stale read; two on different boots cannot.

## Userspace crash reports (.ips) — §8

A userspace capture lands as an `.ips`, not a `.panic`:

```
/Library/Logs/DiagnosticReports/<process>-<date>.ips      # root daemons: root:_analyticsusers 0660
~/Library/Logs/DiagnosticReports/<process>-<date>.ips     # your own processes
```

Same two-object shape, different body: line 1 is a header (`bug_type` 309, `timestamp`),
then a JSON body. No `panicString`; the registers are structured:

```json
"faultingThread" : 1,
"threads" : [ ..., { "threadState" : {
    "x"   : [ {"value": 137438953472}, {"value": 189164293}, ... ],   <- x0..x28, DECIMAL
    "far" : {"value": 137450776240},
    "esr" : {"value": 2449473542, "description": "(Data Abort) byte read Translation fault"},
    "pc"  : {"value": 4294983744, "matchesCrashFrame": 1}, ... },
  "frames" : [ {"imageIndex": 1, "symbol": "ExReadEntry", "symbolLocation": 64}, ... ] } ],
"procName" : "exampled", "pid" : 536, "userID" : 0, "parentProc" : "launchd",
"captureTime" : "2026-01-08 17:27:18.00 +0500", "bootSessionUUID" : "CCCCCCCC-..."
```

What differs from a panic, and why it matters:

* **Registers are decimal.** `x10 = 625143970569546501` is `0x08acf5210b466b05`. A reviewer
  grepping the report for the hex flag finds nothing — state both in the report.
  `asbflag verify` prints both.
* **The target slot is +0x320** (`ASB_TARGET_VALUE`), not +0x330.
* **No slide arithmetic for the kernel.** Frames are already symbolicated
  (`ExampleParser`ExReadEntry+64`); quote them.
* **`userID` and `parentProc` are the privilege boundary.** A same-user crash crosses
  none. The *client's* uid is not in the `.ips` — prove it from the unified log
  (`asbflag attribute`) and match the log's boot UUID to `bootSessionUUID`.
* **`captureTime`** is the fault; `timestamp` is when the report was written, up to
  seconds later. Pair predictions against `captureTime`.
* **ESR is decoded in the report** (`description`). `verify` decodes it independently —
  a mismatch means you are reading the wrong thread.
* Expect **two reports per shot** for a launchd daemon (relaunch + client retry), and
  sometimes only one: ReportCrash may not write the retry.

