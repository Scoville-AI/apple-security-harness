---
name: asb-kc-ground-truth
description: Keeps binary-analysis facts trustworthy — re-hashing the collection and re-deriving addresses after any OS update, unsliding crash addresses, extracting the fileset, building the symbol cache, and re-verifying inherited claims from the disassembly before building on them. Use before relying on any recorded VA, symbol or offset, when a crash address must be mapped back to a function, or when a note from a previous session is load-bearing.
---

# Ground truth in the kernel collection (§15, §2)

## Re-derive addresses after any update — same version string is not the same layout

A collection can keep the **same version string and the same byte size** across
builds and still relocate what you care about. **Re-hash the collection and
re-derive every VA you are about to rely on**:

```
shasum -a 256 <kernelcache>            # record it next to the finding
```

The nuance that matters: "every recorded kext VA is stale after an OS update" is
**false** for kexts laid out *before* the one that grew. Check **per kext**, by
byte-diffing the segment, rather than discarding everything or trusting everything.

## Get the code out

Kexts in `/System/Library/Extensions/` are frequently **plist-only** — no executable.
The code lives in the Boot Kernel Collection:

```
/System/Volumes/Preboot/<UUID>/boot/<hash>/System/Library/Caches/com.apple.kernelcaches/kernelcache
```

Its payload is usually `IMG4` → `IM4P` (type `krnl`) with magic `bvx2` = LZFSE, so
`otool` reports 0 `LC_FILESET_ENTRY` until it is decompressed. Either install the
**KDK for the exact build** (ships kext binaries *and* dSYMs, solving symbolisation
at the same time) or unpack with `pyimg4` / `ipsw`. The kit's `kcextract.c` handles
the fileset once the payload is decompressed.

Set `ASB_KC` to the extracted collection so the kit's tools find it:

```
export ASB_KC=/path/to/bootkc-<build>.macho
python3 -I <kit>/tools/kexts.py   "$ASB_KC"      # fileset entries
python3 -I <kit>/tools/dis.py     "$ASB_KC" <sym|0xVA> [nbytes]
```

`dis.py` builds a symbol cache at `<kit>/state/.syms.cache` on first run (override
with `ASB_SYMS`). The shipping kernel is stripped of local symbols for syscalls and
mach traps, so **reachability cannot be seeded by name** — `entryscan.py` recovers
the entry tables instead.

## The flag pool must come from the shipping kernel (§15)

The public source drop and the shipping kernelcache **disagree on entry 7** of the
ASB value table, and the shipping one is what you will read at run time. Harvest it:

```
asbflag pool --harvest "$ASB_KC" --save
```

The harness anchors on a known entry, reads the neighbouring qwords, and reports any
entry that differs — that discrepancy is load-bearing, not noise.

## Unslide a panic address

Every panic log carries `KernelCache slide:`. `asbflag verify` prints the arithmetic
and the unslid `pc`/`lr` for you:

```
unslid VA = VA - KernelCache slide
```

Put the worked example in the report — a triager should not have to do it.

## Verify inherited notes before building on them (§2)

Three claims carried in a previous session's handoff were wrong or misleading, and
each cost real work:

* *"every recorded kext VA is stale after an OS update"* — false for kexts laid out
  before the one that grew; check per kext.
* *"these parsers parse in place; nothing copies"* — false for the **initialising**
  variant, which allocates and `memmove`s. That inverts a finding from "OOB read" to
  "OOB read into memory the attacker can read back".
* *"this validator only logs"* — false; it logged **and returned an error and skipped
  initialisation**, which closed a whole attack idea built on the opposite
  assumption.

**Re-derive the one or two facts your plan actually rests on, from the disassembly,
every time.** It is cheaper than the wrong build.

## Recovering an undocumented hash or checksum (§5)

When a format embeds a checksum you must forge, **do not read specifications**.
Harvest ground-truth pairs from a real artifact and **search the parameter space** —
three pairs kill every wrong variant.

The search is small: a few CRC polynomials × init `{0, ~0}` × xorout `{0, ~0}` × reflect-in ×
reflect-out × input encodings × final extractions is a few thousand combinations.

Notes that generalise:

* **Search, don't guess.** Trying the "obvious" variants by hand tends to end in "it is not
  the standard algorithm", which is true and useless.
* **Length fields and hash inputs often disagree** — one includes a terminator the other
  excludes. That off-by-one accounts for most failed guesses.
* **Probe the edges separately** — case handling and invalid input are distinct
  behaviours, each needing its own ground-truth sample.
* **Then exploit the algebra.** CRCs are affine over GF(2) and their byte tables
  satisfy `T[a^b] == T[a]^T[b]`, so a target hash is *solved*, not searched: express
  the final register as `base ^ da[a] ^ db[b] ^ dc[c]` and meet in the middle. That is the
  difference between a
  usable tool and a flaky one when a PoC must solve for a checksum at fire time.
