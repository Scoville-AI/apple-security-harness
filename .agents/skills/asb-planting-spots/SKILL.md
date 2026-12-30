---
name: asb-planting-spots
description: Finds where attacker data can live at the moment of a crash — the empirical byte search over your own input, the transformed and derived fields that search is blind to, register liveness at the fault site, and the faulting load's destination register. Use when a crash log exists and you need to know which register can carry your data, when a byte search returned nothing, or when deciding whether a bug is worth a reboot at all.
---

# Planting spots (§4, §6)

## The empirical trick — highest value, no reverse engineering

**After any panic, search your own input for every 64-bit register value in the dump.**

```
asbflag plantscan <panic> <your-crafted-input> [more inputs...]
```

Registers whose contents exist verbatim in your input are the planting spots: the
parser loaded your bytes there and they survived to the fault. This evidence is often
already sitting in old crash logs that nobody searched.

The harness also runs the passes the plain search cannot:

* **byte-aligned truncations** — catches `& 0xffffffff`, `>> 32` and friends;
* **shift × width grid** — nibble-aligned masks and shifts, reporting the width;
* **ASCII** — decimal/hex text, because plists and JSON carry numbers as strings;
* **base64 payloads** — some formats keep their whole parsed table inside a plist
  `<data>` element, so a raw search over the file is blind to every parsed field.

## Zero hits is NOT an answer (§4 WARNING)

`struct.pack('<Q', v)` only finds values the parser copied **whole**. It misses
every register holding a *derived* view — masked, shifted, bitfield-extracted,
byte-swapped, sign-extended. one run ran the search, got zero hits, and almost wrote up
"no flag" while two registers held 60 bits and 4 bits of a field it had written
itself:

```
and  x8, x9, #0xfffffffffffffff   ; x8 = field & 2^60-1   <- 60 bits of MY bytes
lsr  x9, x9, #60                  ; x9 = field >> 60      <- 4 bits of MY bytes
```

`x8 = 0x10` and `x9 = 3` look like boring small integers. **Small, odd-looking
values are the giveaway**, not noise. On a zero-hit run, treat every such register
as a suspect and disassemble backwards.

## Register liveness — decide before spending a reboot (§4)

```
asbflag liveness <disassembly> --fault 0xVA
```

Three one-minute tests:

1. **Which scratch register do the field copies route through?** A parser that lifts
   sixteen on-disk fields through one reused `x8` *reads* them and never *holds*
   them — nothing survives to a later fault. The harness flags a register that is
   the destination of ≥4 loads in the preceding block.
2. **Does the faulting callee have a prologue?** A function that faults on its first
   load, before saving anything, preserves the caller's whole callee-saved set —
   exactly where a planted value is still live. A callee *with* a prologue may spill
   and reuse the register you are counting on.
3. **Prefer a fault BEFORE the damaging operation.** A read fault on a wild pointer
   with your value already loaded gets you the flag while the kernel writes nothing.

The right question is not "is it callee-saved?" but **"what wrote this register
last, and does anything between there and the fault overwrite it?"** A `bl` in
between is a risk, not a verdict — read the callee.

**Corollary on memmove-shaped faults:** a large copy faults at the first unmapped
page, so the registers then hold bytes from *just before* that boundary — adjacent
heap, not your controlled bytes at the start. A big OOB copy is good evidence of a
defect and usually bad geometry for a flag. (The exception is deliberate: see
asb-bit-ceiling §15.)

## The best planting spot is often the faulting load's destination (§4)

**On AArch64 a synchronous data abort does not write the destination register.**
After `ldr x8, [x20]` faults, `x8` still holds whatever it held before. That makes
it a first-class planting spot — the register the crash site just touched, with no
dependence on anything surviving a call boundary. One real capture is two
instructions:

```
10006c4  and  x8, x9, #0xfffffffffffffff   ; x8 = 60 bits of my input field
10007fc  ldr  x8, [x20]                    ; x20 == NULL -> abort; x8 UNCHANGED
```

**How to hunt it:**
find a reachable faulting dereference, read backwards for the nearest instruction
that puts attacker-derived data into any register — including that destination —
then check nothing in between overwrites it.

The shape to look for, with no tag and no mask:

```
ldr  xN, [key_or_header, #off]   ; full 64-bit attacker field
...                              ; nothing that writes xN
ldr  xN, [something_that_faults] ; abort -> xN survives
```

## When nothing is verbatim: fire an information shot (§6)

1. Fire once with **no capture designed**, purely to see which registers survive.
2. From the disassembly, derive the **algebraic relation** between your input
   fields and the surviving register, and confirm it against that one real dump —
   e.g. `x9 = next.start - requested`, verified as
   `-64 = 192 - 256`.
3. Solve the relation for the flag. The capture stops being a lottery.

## Confirm causally, never by pattern (§4)

**Change the input and re-fire.** A register that tracks your change is a planting
spot whether or not its value ever appeared verbatim; one that does not is a
coincidence. Then measure the transform's **width** — that is your ceiling.

## Before you commit

* Plant in **several** 64-bit fields; the SMB capture used five. Registers get
  clobbered unpredictably and redundancy is normally free.
* But **bisect every plant against a parse test**: overwriting one field may be harmless
  while its neighbour breaks the format, so the bug never runs (§15).
* And check planting survives the delivery validator — sometimes it does not, and
  sometimes it buys nothing anyway (§15, asb-delivery-path).
* 32-bit fields are near-useless: a partial award at best.
