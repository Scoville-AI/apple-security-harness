---
name: asb-kernel-surface
description: Finds and ranks attack surface worth an attempt — unprivileged-openable user clients and their selector tables, variable-size structure selectors, on-disk and wire parsers, exported interprocess methods, plus the two reusable discovery techniques (diffing a function against its sibling to find a missing check, enumerating callbacks by PAC discriminator). Use when choosing what to attack next, when triaging a component for parsing surface, or when a reachability probe says a bug looks fixed.
---

# Finding surface worth attacking

## What makes a target flag-capable

Ranked, highest first:

1. **Complex attacker-controlled parsing in kernel** — bitstream/image decode, disk
   image and filesystem metadata, wire protocols, manifest/signature blobs. These
   carry **64-bit fields** (timestamps, ids, offsets, sizes) that make planting
   spots.
2. **Security-critical state** — keystores, integrity and credential managers.
3. **Coprocessor / IPC / DMA** surfaces.

A surface with only 32-bit fields is a bad flag target regardless of how buggy it
is: 32 bits cannot hold the value and qualifies for a partial award at best.

## The user-client sweep

The kit's probe tools open every matching service without calling any external
method, so the sweep itself is harmless:

```
cc -o /tmp/ucprobe <kit>/tools/ucprobe.c && /tmp/ucprobe     # which classes open, by type
cc -o /tmp/ucsurf  <kit>/tools/ucsurf.c  && /tmp/ucsurf      # surface per class
```

Then, per candidate, recover the dispatch table from the kernel collection:

```
python3 -I <kit>/tools/uchandlers.py <kc> <class>    # IOUserClient2022 dispatch array
python3 -I <kit>/tools/ucmeta.py     <kc> <class>    # per-selector counts and sizes
python3 -I <kit>/tools/dispscan.py   <kc>            # dispatch tables across the collection
```

**Flag every selector declaring `kIOUCVariableStructureSize` (0xffffffff)** — those
are the ones where the framework delegates length validation to the driver, which is
where the flag-capable bugs live.

## Scanners in the kit

| tool | finds |
|---|---|
| `boundcheck.py`, `lencheck.py` | length/bound comparisons and the ones that are missing |
| `guardscan.py`, `gatescan.py` | guards and gates on a path |
| `allocscan.py`, `uafscan.py` | allocation shapes, use-after-free patterns |
| `copysites.py` | copy sinks — the §15 planting medium |
| `taintparams.py`, `argsize.py`, `inoutlen.py` | attacker-controlled parameters and widths |
| `xref.py`, `callgraph.py`, `rcallgraph.py`, `calleelist.py` | reachability both directions |
| `ptrfind.py`, `vtresolve.py`, `stubmap.py` | pointers, vtable slots, stubs |
| `entryscan.py`, `migscan.py` | userspace entry tables, MIG surfaces |
| `descscan.py`, `propscan.py`, `cppscan.py`, `emscan.py`, `idxscan.py` | descriptors, properties, C++ shapes, indexing |
| `pacdisc.py` | every function signed with a PAC discriminator (needs capstone) |

## Two techniques worth reusing (§2)

* **Diff a function against its sibling to find a missing check.** When two functions
  compute the same thing, the guards are the interesting part. If one validates a value
  before the arithmetic and its sibling performs the identical arithmetic **with no
  guard**, that asymmetry *is* the bug, and comparison finds it where scanning does not.
* **Enumerate callbacks by PAC discriminator, not by tracing callers.**
  `pacdisc.py` scans for `adrp/add + mov x17,#DISC + pacia` and returns every
  function signed with that discriminator, including any reachable only through
  **pass-through wrappers** that a caller trace would miss.

## Verify the caller selects the path your geometry assumes (§2)

A buffer geometry derived correctly from one function can be **irrelevant** because
the route never calls it. A dispatcher may pick between several implementations on a mode
argument, and the caller may hardcode the one where your geometry does not exist.

Before a reboot:

1. Name the exact function that will produce the pointer your PoC parses.
2. Prove the route reaches *that* function, not a sibling with the same job —
   unslide a real backtrace if you have one.
3. Check for a mode/flags/size argument that switches behaviour, and **read its value
   at your call site** rather than assuming the general case.

Consolation: a wrong-route fire is not a wasted reboot if you read the dump
properly. The panic that disproved one geometry is the panic that revealed the §4
capture.

## "Looks fixed" is not fixed (§2)

A reachability probe that says "fixed" means one **route** is gated, not that the defect
is gone. **A mitigation that depends on userspace cooperating is not a fix.** When a probe
says "fixed", disassemble the defect itself, then enumerate every route to the gate.

## Pitfalls that cost real sessions (§15)

* **Heap grooming does not work for this.** XNU zeroes zone elements on free, so
  planted bytes do not survive a free.
* **Guard-page placement is not controllable.** Probabilistic GZAlloc decides which
  allocation gets a guard page; no sysctls, no boot-args. Any plan whose success
  depends on *where* the fault lands is a lottery — redesign so the flag is live
  regardless.
* **Competing crash paths.** A defect reachable two ways may have one route that
  carries the flag and one that does not. Whichever fires first wins, so trigger the
  right one directly and immediately rather than letting the OS decide.
* **Chase the one path you could not explain.** Answering "who calls this?" for a single
  unexplained arm can lead to a class nobody had looked at,
  with its own attacker-controlled on-disk format.
