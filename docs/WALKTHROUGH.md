# Walkthrough — the whole loop, on the bundled fixtures

Every block below is a **live run** of this kit against `tests/fixtures/` on macOS.
`tests/selftest.sh` asserts the same results, so if the harness ever stops reproducing
them the test fails. The fixtures are synthetic: a kernel crash log with its pre-fire
record, two delivery blobs, a fault disassembly, two userspace `.ips` reports with
their records, and a system log. Nothing here needs a real bug, a real image or a
reboot, so you can run the entire tour before you have a finding of your own.

Paths are relative to the repo root, and `$ asbflag` stands for
`python3 -I bin/asbflag`.

---

## 1. Does the input even arrive? (§1)

This is step one, before any geometry. A delivery tool's own validator often enforces
exactly the invariant whose violation the sink exists to absorb:

```
$ asbflag deliver case.img --probe '<the real vendor tool> {img}'
  REJECTED  rc=1    case.img    corrupt image
```

A rejection is not a wall. If the validator reads the file and the consumer then
re-reads the same file, that is two independent reads — a TOCTOU window. Check the two
race files are safe to swap first:

```
$ asbflag race preflight tests/fixtures/delivery-valid.bin \
      tests/fixtures/delivery-evil.bin --trailer-bytes 512

=== race preflight (§1) ===
  [PASS] both files are the same length                     1659 vs 1659
  differing byte ranges        1
    [16, 512)  496 bytes
  [PASS] last 512 bytes identical (a header copy, a footer, a superblock copy) 
  [PASS] renameatx_np(RENAME_SWAP) works on these paths     swapped twice, back to the original arrangement
```

Equal length and a byte-identical trailer mean every open sees one complete,
self-consistent file — the condition that makes a desynchronised sequence of reads
harmless instead of producing something that is neither file. The win rate is then
measured with **two benign inputs**, so nothing crashes:

```
$ asbflag race measure --a benign-a.img --b benign-b.img --target raced.img \
    --observe '<tool that reports the observable> {img}' --win-re '<regex>' \
    --attempts 150 --benign-only --log findings/<f>/race-log.txt

  RESULT attempts=150 accepted=150 rejected_by_userspace=0 WINS=86 other=0   (57%)
```

That number also proves the window exists independently of any defect: in 86 of 150
runs the consumer demonstrably parsed a different input than the validator checked.
`race measure` refuses to run without `--benign-only`, so the measurement cannot
quietly become the exploit.

---

## 2. Where can attacker data live at the fault? (§4)

```
$ asbflag plantscan tests/fixtures/kernel-capture.panic tests/fixtures/delivery-evil.bin

=== delivery-evil.bin  (1659 bytes) ===
  decoded b64@0x263 (384 bytes) - the parsed table may live only here

=== NOTHING MATCHED - this is the transformed-field case (§4), not an answer ===
  Zero hits does NOT mean no flag. A real capture once showed zero hits with two attacker-controlled registers in the dump, one of them 60 bits wide.
  Suspects to disassemble backwards from the fault - small or odd-looking values are exactly what an extracted field looks like:
    x13  0x0000000000002a00  <- could be a tag, count, low bits or index of something you control
  -> next: `asbflag liveness` over the disassembly of the fault site, and §6 - fire one INFORMATION shot, derive the algebraic relation between your fields and the surviving register, then engineer the capture.
```

**Zero hits, and that is the warning case, not an answer.** A byte search only finds
values the parser copied *whole*. A register holding a masked, shifted, byte-swapped or
derived view of your bytes is still attacker-controlled and still invisible here. Note
the harness decoded the base64 payload anyway, because a parsed table often lives
inside a `<data>` element where a raw file search is blind.

What works instead (§6): fire **one information shot** with no capture designed, purely
to see which registers survive, then derive the algebraic relation from the disassembly
and confirm it against that one real dump — for example
`x9 = next_entry.start - requested`, verified `-64 = 192 - 256`.

For the *planted* case the same tool is decisive:

```
$ asbflag plantscan tests/fixtures/planted.panic tests/fixtures/planted-input.bin

  VERBATIM  x13  0x93e78adcded4d3d5 at planted-input.bin+0x8 (LE)  <- planting spot
  DERIVED   x8   == (input & 2^60-1) at planted-input.bin+0x8 LE   -> 60-BIT PLANTING SPOT
```

---

## 3. Will the register survive to the fault? (§4)

```
$ asbflag liveness tests/fixtures/fault-s8.txt --fault 0x10007fc

=== fault site ===
  010007fc  ldr     x8, [x20]

=== §4 - the faulting load's destination register ===
  [PASS] x8 is the destination of the faulting load         a data abort does not write it - whatever it held SURVIVES
  -> PRIME planting spot. Find what wrote x8 last (below) and check nothing between there and the fault overwrites it.

=== last writer before the fault, per register ===
  x20  compute  mov     64 bits  @0x10007f8  x20, #0
  x9   EXTRACT  lsr      4 bits  @0x10006cc  x9, x9, #60   CALL BETWEEN: ...
  x8   EXTRACT  and     60 bits  @0x10006c4  x8, x9, #0xfffffffffffffff  ...  <== faulting dest (§4)

=== test 1 - is one scratch register carrying every field? ===
  no single-register funnel in the preceding block (x9 x1)

=== test 2 - does the faulting function have a prologue? ===
  [PASS] no prologue found before the fault                 the caller's callee-saved set is intact at the fault

=== test 3 - fault before the damaging operation? ===
  [PASS] the fault is a READ                                best geometry: value live, nothing written
```

The whole lesson is in two instructions: `x8` is both the 60-bit extract of an
attacker-controlled word **and** the destination of the faulting load. On AArch64 a
synchronous data abort does not write the destination register, so `x8` still holds
that value when the dump is taken. No heap grooming, no guard-page lottery.

The second fixture shows the failure mode — one scratch register carrying every field,
so nothing survives:

```
$ asbflag liveness tests/fixtures/fault-funnel.txt --fault 0x1000764
  x9 is the destination of 6 loads in this block - a single-scratch funnel
  [warn] prologue at 0x1000760 (stp x29, x30, [sp, #-16]) - this function may spill and reuse the very register you are counting on. Check the caller's live set instead.
```

---

## 4. How many bits do we actually control? (§11)

```
$ asbflag ceiling --mask 0x001fffffffffffff --forced 0xffe0000000000000

  64/64 reachable              NONE of the 8 entries
  -> 64/64 is STRUCTURALLY IMPOSSIBLE on this primitive, proved by exhaustion over the whole value space - put that sentence in the report; it is stronger than an inequality.
```

Derive the mask from the instruction that imposes it, not from what one run produced:
an `and` width, a shift, a sign extension, a signed comparison upstream, or an
addressability limit measured by experiment. The exhaustion is the strong sentence —
"impossible for every value in the space" beats "greater than".

A route that keeps the top nibble free *is* cooperative on one value in eight:

```
$ asbflag ceiling --mask 0x0fffffffffffffff
  64/64 reachable on entries   #6
  per-boot chance              1/8 = 12%
```

Firing is itself the reroll, and you owe a second boot anyway (§15).

---

## 5. Commit the prediction, then fire (§6)

```
$ asbflag prefire --finding findings/<f> --reg x9 \
    --predict 0xffffbbd12c4a594e --control-bits 53 \
    --note 'x9 = next.start - requested, verified -64 = 192 - 256 against the real dump' \
    --artifact case.img --fire-cmd './fire.sh 200 500'
```

Writes `prefire-<ISO8601>.txt` plus two durable logs. **Timestamped, never a fixed
filename** — after two shots a fixed name cannot tell you which prediction belonged to
which crash. The durable log matters because a reboot clears `TMPDIR`, which is
exactly where a reliability figure tends to be sitting when you need to quote it.

The harness will not fire for you. `asbflag fire` refuses unless a recent pre-fire
record names **this boot's** live value, and it refuses to run
outside an interactive terminal, which is where most AI agents run commands.

---

## 6. Verify mechanically (§4, §11)

```
$ asbflag verify tests/fixtures/kernel-capture.panic \
    --flag 0x67dfbbd12c4a594e --control-bits 53 --mask 0x001fffffffffffff \
    --prefire tests/fixtures/prefire-kernel.txt \
    --expect-reg x9 --expect-value 0xffffbbd12c4a594e

=== bit overlap per register (top 6) - MATCHED, not controlled ===
  x9   0xffffbbd12c4a594e  60/64 bits agree, low 53 bits equal
  ...
  a high overlap with no structural reason is coincidence. §11: quote the width you CONTROL, not the number one boot produced.

=== masked comparison (your controlled window) ===
  [PASS] x9 matches the flag inside mask 0x001fffffffffffff 0xffffbbd12c4a594e

=== the claim ===
  bits CONTROLLED (quote this) 53
  bits MATCHED on this panic   60  (x9)
  -> 7 of the matched bits are luck - the masked-off field agreed with the flag by accident. Report 53 and say so.

=== pre-registered prediction ===
  [PASS] predicted register x9 present                      0xffffbbd12c4a594e
  [PASS] x9 == predicted 0xffffbbd12c4a594e                 0xffffbbd12c4a594e

=== pre-fire pairing ===
  [PASS] prediction written BEFORE the panic
  [PASS] the record names the predicted register value      0xffffbbd12c4a594e
```

Read that carefully, because it is the §11 lesson:

* **60 bits matched. 53 bits controlled. Quote 53.**
* The 7 extra bits are the masked-off field agreeing by accident. A reviewer re-running
  the PoC under different conditions measures 53, and a number that does not reproduce
  is worse than a smaller number that does.
* The prediction was written **before** the crash, and the record names both the value
  and the predicted register. Without that, a match against a known public constant is
  post-hoc pattern matching.

Run it with no `--prefire` and the harness says so outright:

```
$ asbflag verify tests/fixtures/kernel-capture.panic --flag 0x67dfbbd12c4a594e
  [warn] no --prefire record paired. A match with no prior written prediction is post-hoc pattern matching on a known constant (§15, §6).
```

---

## 7. A crash in a userspace process (§8)

An `.ips` instead of a `.panic`: no reboot, decimal registers, and a privilege boundary
that has to be **proved** rather than assumed.

```
$ asbflag verify tests/fixtures/exampled-2026-01-08-172718.ips \
    --prefire tests/fixtures/prefire-userspace-2.txt --control-bits 64 \
    --client-uid 501 --expect x10=0x08acf5210b466b05 --expect x1=0xb466b05 \
    --expect x8=0xb466b0 --expect far=x0+x8

  process                      exampled pid 536  userID 0  parent launchd
  esr                          0x0000000092000006  data abort (lower EL), translation fault L2, READ
  [PASS] exact 64/64 match in a GPR                         x10
  as the .ips writes it        x10 = 625143970569546501  (DECIMAL - a reviewer grepping for the hex finds nothing; quote both)
  [PASS] x1 == 0xb466b05
  [PASS] x8 == 0xb466b0
  [PASS] far == x0+x8                                       0x0000002000b466b0 vs 0x0000002000b466b0
  [PASS] prediction written BEFORE the panic
  [PASS] client uid 501 -> process uid 0 crosses a user boundary
```

Three things in that output carry the finding and none of them is the value itself:

* **the derived registers.** Predicting `x1`, `x8` and `far = x0+x8` proves the crash
  took the path you modelled. The value alone cannot.
* **decimal.** Crash reports render registers in decimal; quote both forms or a
  reviewer searching for your hex finds nothing.
* **the boundary.** A crash in a process running as your own user crosses nothing.

Prove the client's uid from the log, never from how you launched it:

```
$ asbflag attribute --client examplectl --daemon exampled \
      --from-file tests/fixtures/userspace-log.ndjson

  client examplectl              uid 501
  daemon exampled                uid 0
  [PASS] client and daemon run as different users           [501] -> [0]
  boot UUID(s)                 CCCCCCCC-0000-1111-2222-DDDDDDDDDDDD
```

Match that boot UUID against the `.ips` `bootSessionUUID` — it ties the log to the
crash report of the same boot. And find out who else runs the code:

```
$ asbflag consumers <symbol> --dir /usr/libexec
  <name>  LaunchDaemon com.example.<name> -> runs as ROOT
```

---

## 8. Gate, then package (§11, §12, §13)

```
$ asbflag claim --finding <f> --reg x9 --mask 0x001fffffffffffff \
    --control-bits 53 --matched-bits 60 \
    --forced-reason 'top 11 bits are the sign extension; the magnitude is bounded by the requested offset, itself capped by a signed 64-bit type' \
    --delivery '<tool>; validator bypassed by a RENAME_SWAP TOCTOU race' \
    --entry-point 'local user opens a crafted file'

$ asbflag checklist --finding <f>
  [FAIL] a PoC file
  [FAIL] panics from two or more distinct boot sessions     1 distinct
  [FAIL] benign control: same command, stock input, exit 0, no report (proves the route is ordinary and your bytes are the cause) missing
  [FAIL] duplicate-check record                             run `asbflag dupcheck`

$ asbflag dupcheck  --finding <f> --component '<the vendor's published component name>'
$ asbflag standalone poc.py
$ asbflag package   --finding <f> --title '<=100 chars>' --repro '<=200 chars>'
  [PASS] exampled-2026-01-08-171257.ips <- prefire-userspace-1.txt #5 in x10, named in the record
  [PASS] exampled-2026-01-08-172718.ips <- prefire-userspace-2.txt #6 in x10, named in the record
```

The checklist is a gate, not advice. It fails on a single result because one result can
be coincidence or a stale read. `package` pairs each prediction against the registers
of **its own** crash using the timestamps *inside* the files, because staging an
artifact resets its mtime. And it enforces the vendor's field limits before you hit a
form that silently truncates:

```
$ asbflag package --finding <f> --title 'x' --repro 'y'
  [PASS] attachments <= 8 (Apple's form)                    4 staged
  [PASS] Title <= 100 chars                                 1 chars
```

---

## 9. State what is not claimed

Whatever you have, write the negatives down in one line. For a register-control result
with an uncontrolled faulting address that is:

* register control: **yes**, 53 bits, reproduced on a second boot;
* a read or write of the target address: **no** — the faulting address is not controlled;
* pc control: **no**;
* no code execution, no privilege escalation, no information disclosure.

That line costs nothing and protects everything else in the report (§11).

---

## A finding with no crash at all

Not every finding goes through this loop. An authorization defect found with §9 — an
exported interprocess method that skips the caller check its siblings perform — has no
crash log, no pre-fire record and no `CLAIM.json`, because nothing is ever fired. What
it needs instead is the sibling contrast, the measured impact ladder, the exact minimum
of user interaction, and a PoC that restores anything it overwrites (§5). Use the
`FINDING.md` skeleton in `FINDING-TEMPLATE.md` and drop the capture sections.

---

## The two seams that need no crash at all (§9, §9b)

Neither of these fires anything, so neither costs a reboot or ends the session. Run them
when the corruption queue is thin — or first, since they cost minutes.

### The authorization seam: invert the gate question

Do not scan a method's body for a check; the gate lives in a helper, a block, a shared
second-level method or a caller (§2). Find the gate, map everything that reaches it, and
name the **exported** entry points missing from that map:

```sh
python3 -I tools/authzscan.py <binary> --gate _check_authz \
    --entries exported.txt --bounds fnbounds.txt --protected
```

On the synthetic fixture, with three exported methods, one of which skips the check:

```
UNGATED    0x...1330 _svc_ungated      no path to any gate within depth 3
PROTECTED  0x...1310 _svc_gated        reaches _check_authz at depth 1
PROTECTED  0x...1320 _svc_wrapped      reaches _svc_gated at depth 2
// 1 of 3 entry points reach no gate
// NOT MODELLED: an indirect or virtual call to a gate ... and whether the gate's RESULT
// is consumed - a call site proves the check RAN, not that it GATED (§2).
```

The `PROTECTED` rows are not noise — they are the contrast that makes the finding, because
they show the check was *expected* rather than merely absent. The wrapper row is why body
scanning fails: nothing in `_svc_wrapped` contains a check.

Two things the tool says it cannot answer, and you must: resolve any indirect call to a
gate (`vtresolve.py`, `pacdisc.py`) and pass it as another `--gate`, and read the one
branch that consumes the check's result.

### The disclosure seam: sweep, but prove the sweep works

```sh
python3 -I tools/vascan.py tests/fixtures/property-dump.bin \
    --lo 0xfffffe0000000000 --hi 0xffffffffffffffff --canary 0xfffffe00abcdef00
```

```
RAW        0xfffffe0007004000  word~ x1    property-dump.bin+0xdf
RAW        0xfffffe00abcdef00  hex   x1    property-dump.bin:hex
// vascan: 4 distinct in-range values  RAW=2 TAGGED=0  (noise: SIGNEXT32=1 ASCII=0 OVERLAP=1)
// canary 0xfffffe00abcdef00 seen as RAW - the scanner is validated against a known positive
```

The fixture plants the same leak twice, as hex text and as a word inside a binary blob,
alongside the three standing false positives: a sign-extended counter, eight printable
bytes that land in range, and a byte-shifted view of the planted pointer. All three are
classified out, and the two real values survive.

**Always pass `--canary`.** On this seam the expected answer is "nothing", so a clean sweep
and a broken scanner are the same output. Without a planted positive the negative is not
evidence, and `vascan` refuses to let you quote it — it exits non-zero when the canary does
not come back.

### Before a campaign: measure, do not assume (§3b)

Before fuzzing a parser for a week, hand-build the inputs it is *supposed* to reject and
count how many it does. All of them detected means move on. And where the question is
whether something initialises what it returns:

```sh
python3 -I tools/poison.py fill out.bin --size 256     # 0xAA, not zero
<run the operation>
python3 -I tools/poison.py diff out.bin --expect 0x0-0x40
```

```
WRITTEN   0x000000-0x000040      64 bytes
INTACT    0x000040-0x000100     192 bytes   <- still the poison: never written
// 192 intact byte(s) in 1 region(s). If any of this is handed back to a caller, THAT is
// the disclosure - in a real run those bytes hold whatever was there before.
```

"Partially initialised" is not a finding until it is this map, and `--expect` turns the
reading into an assertion a harness can fail on.
