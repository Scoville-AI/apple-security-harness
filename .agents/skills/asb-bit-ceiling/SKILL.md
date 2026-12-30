---
name: asb-bit-ceiling
description: Derives how many bits of a value a result actually controls, proves a full-width ceiling possible or impossible by exhaustion, and decides between a computed and a copied route. Use when a register matches partially, when writing a bit count into a report, when asked "why not the full width?", or when an arithmetic route is capped and you need more width.
---

# The bit ceiling (§11, §15)

```
asbflag ceiling --mask <bits you control> [--forced <value of the bits you do not>]
```

## Report the structural floor, not the lucky maximum (§11)

Quote the width you **control**, derived from the mask/shift widths in the
disassembly — not the bits that happened to match on one boot.

Example: a run matches **62 of 64 bits**, but the mask is 60 bits wide, so **60** is the
claim. The extra two bits are coincidence: the masked-off nibble happened to agree with
the zeros the mask leaves behind. Against a different value the same PoC measures less.

A reviewer will re-run the PoC against a different flag value. **A number that does
not reproduce is worse than a smaller number that does.** So:

* state bits of control, from the disassembly;
* report the measured match **separately**, and say which part was luck;
* if partial, say what the missing bits **are** (a type tag the dispatcher requires,
  a sign extension, a nibble the preamble masks) and what would close the gap.

## The pool makes the ceiling provable, not arguable (§15, §11)

There are only **eight possible flag values** — eight hardcoded constants, one
random byte picking a starting index, four consecutive entries filling the four
slots. So a ceiling claim is an **exhaustion**, which is far stronger than an
inequality. `asbflag ceiling` prints the per-entry table and the verdict.

Worked example, a computed route: `x9 = next.start - requested`, where

* the bug needs `x9 < 0`, and `next.start` is never negative ⇒ `|x9| ≤ requested`;
* `requested` is itself capped by a signed 64-bit type elsewhere on the path. Measure such
  a cap by experiment rather than assuming it.

⇒ 53 bits controlled, top 11 forced to the sign extension, and **no pool entry is
reachable at 64/64** — proved by exhaustion:

```
asbflag ceiling --mask 0x001fffffffffffff --forced 0xffe0000000000000
```

**Then check the other candidate register and show why it is not better.** Writing both
derivations down is what stops a triager asking "why not 64?".

## Waiting for a cooperative value IS a strategy (§15)

An earlier version of this lesson said the pool's values all have inconvenient high
nibbles so waiting "can wait forever". **Wrong on both counts.**

**If your primitive loses its top *n* bits to a fixed mask, it reaches full width
for free on the ~1-in-2^n of boots whose flag has those bits zero — and firing is
itself the reroll.** You were going to reproduce on a second boot anyway, so the
extra boots cost nothing you were not already spending. A boot that draws
`0x08acf5210b466b05` — zero top nibble — takes a 60-bit route to an exact **64/64**
with the PoC unchanged.

So: do not pad a claim down to a partial award because the first boot was
inconvenient. Make the PoC **print the condition on each boot**
(`asbflag commpage --control-bits <n>` does this), keep firing while you reproduce,
and report the exact match when it lands — while still describing the primitive's
guaranteed width honestly.

Prefer, where one exists, a field with **no mask at all**, so the question never
arises (asb-planting-spots §4).

## When arithmetic caps you, PLANT instead (§15)

A *computed* register inherits every bound the parser imposes. A *copied* register
inherits **none** — it is whatever you put in the file. When a
register-arithmetic route is capped by structural limits, abandon it:

1. find a sink that moves attacker **bytes** rather than computing a value — a copy,
   a decompress, a read-into-buffer;
2. make it copy far more than the destination holds;
3. fill the source with the target value repeated, **little-endian**, so the bytes
   equal the value when loaded as a 64-bit integer;
4. let it run off the end of the mapped destination.

`_memmove` loads 64 bytes at a time into `x8`–`x15` and stores them forward: the
load comes from your buffer, the store faults at the page boundary, and the panic
captures **eight registers all holding the target exactly**.

Two practical notes:

* **Size the overflow generously.** The fault lands wherever the destination's
  mapped region ends, which you do not control. A copy that completes without
  faulting is a silent failure, so err large.
* **The faulting address is not controlled, only the registers.** Say so: criterion
  1 is satisfied, criterion 2 is not, and claiming it would be wrong.

§15 says prefer geometric over planted when planting can be screened out by a
validator. **Invert that when the geometry is capped and the planting medium is the
payload itself.**
