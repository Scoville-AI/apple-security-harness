#!/usr/bin/env python3
"""Where are the compiler-inserted BOUNDS TRAPS, and what does their absence actually mean?

A bounds-safety trap is a `brk` with an immediate from a known family, emitted where the
compiler proved it had to check and could not prove the check passes.  Two different things
follow from finding them, and they are easy to confuse:

  * A trap tells you the code was COMPILED with that checking, so an out-of-bounds access
    there aborts deliberately instead of corrupting memory.  Useful for ranking targets.
  * A trap also DUMPS REGISTER STATE when it fires, where a plain abort may not - which makes
    a detected violation a usable evidence vehicle rather than a dead end (§4, §15).

What it does NOT tell you:

  ZERO TRAPS DOES NOT MEAN "NO BOUNDS CHECKS".  It means no trap of this family.  Hand-written
  comparisons, saturating conversions, shift tests and type narrowing all bound a value with no
  trap and often no compare at all (§10), and a target with zero traps can still reject every
  malformed input you build.  Rank by how the code ANSWERS your inputs, not by this count (§3b).

usage: python3 -I tools/bsafescan.py <macho> [0xLO 0xHI] [--imm 0x5500-0x55ff] [--bounds f]
                                    [--per-function] [--all-imms]
  --imm           immediate range that counts as a bounds trap (default 0x5500-0x55ff)
  --all-imms      tabulate every brk immediate found, which is how you LEARN the family
  --per-function  one row per function instead of a tally
"""
import bisect, os, re, struct, sys

LC_SEGMENT_64 = 0x19


def segments(buf):
    n = struct.unpack_from("<I", buf, 16)[0]
    off, segs = 32, []
    for _ in range(n):
        c, cs = struct.unpack_from("<2I", buf, off)
        if c == LC_SEGMENT_64:
            segs.append((buf[off + 8:off + 24].rstrip(b"\0").decode(),)
                        + struct.unpack_from("<4Q", buf, off + 24))
        off += cs
    return segs


def text_ranges(segs):
    return [(vm, vm + vs, fo, min(fs, vs)) for nm, vm, vs, fo, fs in segs
            if "TEXT" in nm and fs and vs]


TAKES_VALUE = ("--imm", "--bounds")
pos, opt, flags, it = [], {}, set(), iter(sys.argv[1:])
for a in it:
    if a in TAKES_VALUE:
        try:
            opt[a] = next(it)
        except StopIteration:
            sys.exit("bsafescan: %s needs a value" % a)
    elif a.startswith("--"):
        flags.add(a)
    else:
        pos.append(a)
if not pos:
    sys.exit(__doc__)
macho = pos[0]
rng = opt.get("--imm", "0x5500-0x55ff")
try:
    ILO, IHI = [int(x, 16) for x in rng.split("-")]
except ValueError:
    sys.exit("bsafescan: --imm wants LO-HI in hex, e.g. 0x5500-0x55ff")
PER_FN, ALL_IMMS = "--per-function" in flags, "--all-imms" in flags

buf = open(macho, "rb").read()
segs = segments(buf)
if not segs:
    sys.exit("bsafescan: no LC_SEGMENT_64 in %s - not a Mach-O?" % macho)
ranges = text_ranges(segs)
if len(pos) >= 3:
    lo, hi = int(pos[1], 16), int(pos[2], 16)
    ranges = [(max(vm, lo), min(vmend, hi), fo + max(0, lo - vm), fs)
              for vm, vmend, fo, fs in ranges if vm < hi and vmend > lo]
if not ranges:
    sys.exit("bsafescan: the requested range does not intersect any executable segment")

cache = os.environ.get("ASB_SYMS") or os.path.join(
    os.environ.get("ASB_HOME") or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "state", ".syms.cache")
SA, SN = [], []
try:
    for line in open(cache):
        a, t, n = line.split(" ", 2)
        if t in ("T", "t", "S", "s"):
            SA.append(int(a, 16))
            SN.append(n.rstrip("\n"))
except OSError:
    SA, SN = [], []
order = sorted(range(len(SA)), key=lambda i: SA[i])
SA = [SA[i] for i in order]
SN = [SN[i] for i in order]

BOUNDS = []
if "--bounds" in opt:
    for line in open(opt["--bounds"]):
        if line.startswith("#") or not line.strip():
            continue
        BOUNDS.append(int(line.split()[0], 16))
    BOUNDS.sort()


def owner(va):
    """Which function a trap belongs to - LC_FUNCTION_STARTS or fnbounds is the right
    answer here, because the nearest preceding symbol attributes a trap to whatever was
    last named, which in stripped code is somebody else entirely."""
    if BOUNDS:
        i = bisect.bisect_right(BOUNDS, va) - 1
        if i >= 0:
            va = BOUNDS[i]
    i = bisect.bisect_right(SA, va) - 1
    if i < 0:
        return "0x%x" % va
    return SN[i] if SA[i] == va else "%s+0x%x" % (SN[i], va - SA[i])


words = 0
imms, per_fn, rows = {}, {}, []
for vm, vmend, fo, _fs in ranges:
    for va in range(vm, vmend, 4):
        o = fo + (va - vm)
        if o + 4 > len(buf):
            break
        words += 1
        w = struct.unpack_from("<I", buf, o)[0]
        if w & 0xffe0001f == 0xd4200000:                 # brk #imm16
            imm = (w >> 5) & 0xffff
            imms[imm] = imms.get(imm, 0) + 1
            if ILO <= imm <= IHI:
                fn = owner(va)
                per_fn[fn] = per_fn.get(fn, 0) + 1
                rows.append((va, imm, fn))

if not words:
    sys.exit("bsafescan: no instruction word read; that zero is a bad range, not a clean result")

if ALL_IMMS:
    print("// every brk immediate in range (learn the family before trusting --imm):")
    for imm, n in sorted(imms.items(), key=lambda kv: -kv[1]):
        mark = " <- counted" if ILO <= imm <= IHI else ""
        print("   #%#06x  x%d%s" % (imm, n, mark))
if PER_FN:
    for fn, n in sorted(per_fn.items(), key=lambda kv: -kv[1]):
        print("%-6d %s" % (n, fn))
else:
    for va, imm, fn in rows[:200]:
        print("TRAP   0x%-16x #%#06x  %s" % (va, imm, fn))
    if len(rows) > 200:
        print("... %d more" % (len(rows) - 200))

print("// bsafescan: %d trap(s) in %#x-%#x across %d function(s), %d instruction words scanned"
      % (len(rows), ranges[0][0], ranges[-1][1], len(per_fn), words))
if not rows:
    print("// ZERO traps of family %s. That is NOT 'no bounds checks' - it is no trap of this "
          "family. Re-run with --all-imms to see whether another immediate is in use, then rank "
          "this target by how it answers malformed input instead (§3b)." % rng)
else:
    print("// a trap that FIRES aborts deliberately AND dumps register state, which is why a "
          "detected violation can still carry evidence (§4).")
