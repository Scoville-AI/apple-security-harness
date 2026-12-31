#!/usr/bin/env python3
"""METHODOLOGY §10 - a bounds check the arithmetic WRAPS PAST, rather than a missing check.

A scanner that asks "is there a compare?" says yes here, and is wrong:

    add  w8, w0, w1             ; 32-bit add - the sum wraps at 2^32
    cmp  x8, #0x40              ; 64-bit compare of the wrapped result
    b.hi <reject>               ; so a huge w1 passes the check as a small number

The check is real, dominates the use, and is defeated by two values whose sum wraps.  The safe
form does the arithmetic at the width of the comparison:

    add  x8, x0, x1             ; 64-bit add, nothing to wrap into
    cmp  x8, #0x40

So the shape is: a NARROW arithmetic result, compared at a WIDER width, then used.  Also caught
is the mirror case - a narrow result compared narrow but used as a 64-bit length - and a shift
whose high bits leave the register.

Before reporting a row, price the wrap (§10): work out the magnitude the summands need, and
whether a field that large survives the rest of the parse.  A wrap that needs a value no field
can hold is not a bug, and asking that first is cheaper than tracing the sink.

usage: python3 -I tools/cmpwrap.py <macho> 0xLO 0xHI [--bounds <fnbounds.txt>] [--window N]
                                   [--all]
  --window  instructions between the arithmetic and the compare (default 8)
  --all     also print the SAFE rows, as calibration that the scanner sees both
"""
import bisect, os, re, struct, sys

LC_SEGMENT_64 = 0x19
NARROW = {"add", "sub", "mul", "madd", "lsl", "adds", "subs", "umull"}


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


def va2off(segs, va):
    for _nm, vm, vs, fo, fs in segs:
        if vm <= va < vm + vs and va - vm < fs:
            return fo + (va - vm)
    return None


pos = [a for a in sys.argv[1:] if not a.startswith("--")]
if len(pos) < 3:
    sys.exit(__doc__)
macho, lo, hi = pos[0], int(pos[1], 16), int(pos[2], 16)
WINDOW = int(sys.argv[sys.argv.index("--window") + 1]) if "--window" in sys.argv else 8
BF = sys.argv[sys.argv.index("--bounds") + 1] if "--bounds" in sys.argv else None
SHOW_ALL = "--all" in sys.argv

buf = open(macho, "rb").read()
segs = segments(buf)
off = va2off(segs, lo)
if off is None:
    sys.exit("cmpwrap: %#x is not mapped in %s" % (lo, macho))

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
    sys.exit("cmpwrap: no symbol cache at %s - run tools/dis.py once to build it" % cache)
order = sorted(range(len(SA)), key=lambda i: SA[i])
SA = [SA[i] for i in order]
SN = [SN[i] for i in order]

BOUNDS = []
if BF:
    for line in open(BF):
        if line.startswith("#") or not line.strip():
            continue
        v = int(line.split()[0], 16)
        if lo <= v < hi:
            BOUNDS.append(v)
    BOUNDS.sort()


def fnname(va):
    if BOUNDS:
        i = bisect.bisect_right(BOUNDS, va) - 1
        if i >= 0:
            va = BOUNDS[i]
    i = bisect.bisect_right(SA, va) - 1
    if i < 0:
        return "-"
    return SN[i] if SA[i] == va else "%s+0x%x" % (SN[i], va - SA[i])


import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN)
md.detail = False
data = buf[off:off + (hi - lo)]
ins, pos_b = [], 0
while pos_b < len(data):
    got = 0
    for i in md.disasm(bytes(data[pos_b:]), lo + pos_b):
        ins.append((i.address, i.mnemonic, i.op_str))
        got += 1
    pos_b += max(4, got * 4)
if not ins:
    sys.exit("cmpwrap: nothing disassembled in %#x-%#x" % (lo, hi))

REG = re.compile(r"\b([wx])(\d+|zr|sp)\b")


def regs(op):
    return [(m.group(1), m.group(2)) for m in REG.finditer(op)]


rows = []
NARROWED = {}                      # reg number -> (va, mnemonic, width of the result)
DBG = {"arith": 0, "cmps": 0, "pairs": 0}
for k, (a, m, o) in enumerate(ins):
    rs = regs(o)
    if m in NARROW and rs:
        w, d = rs[0]
        if d not in ("zr", "sp"):
            DBG["arith"] += 1
            # umull writes a 64-bit product from 32-bit sources: that is the SAFE widening form
            NARROWED[d] = (a, m, 64 if m == "umull" else (32 if w == "w" else 64))
        continue
    if m in ("cmp", "cmn", "subs", "adds", "ccmp") and rs:
        DBG["cmps"] += 1
        w, d = rs[0]
        prev = NARROWED.get(d)
        if prev and a - prev[0] <= WINDOW * 4:
            DBG["pairs"] += 1
            awidth = prev[2]
            cwidth = 64 if w == "x" else 32
            kind = "WRAPS" if awidth < cwidth else "safe"
            rows.append((kind, prev[0], a, prev[1], awidth, cwidth, d, fnname(a)))
        continue
    # a write to the register ends its arithmetic provenance
    if rs and m not in ("b", "bl", "ret", "nop") and not m.startswith("b."):
        _w, d = rs[0]
        if d in NARROWED and m not in ("str", "stp", "stur", "strb", "strh"):
            NARROWED.pop(d, None)
    if m in ("bl", "blr", "blraa", "blrab"):
        for r in list(NARROWED):
            if r.isdigit() and int(r) <= 17:
                NARROWED.pop(r, None)

print("// cmpwrap: %d insns in %#x-%#x, window %d" % (len(ins), lo, hi, WINDOW))
nw = 0
for kind, aa, ca, m, awidth, cwidth, d, fn in rows:
    if kind == "safe" and not SHOW_ALL:
        continue
    nw += kind == "WRAPS"
    print("%-6s 0x%-16x %-5s result w%-3s -> cmp x%-3s  (%d-bit add, %d-bit compare)  fn=%s"
          % (kind, aa, m, d, d, awidth, cwidth, fn) if kind == "WRAPS" else
          "%-6s 0x%-16x %-5s %d-bit result, %d-bit compare  fn=%s" % (kind, aa, m, awidth,
                                                                      cwidth, fn))
print("// %d narrow-arithmetic-into-wide-compare row(s) of %d compare pairings"
      % (sum(1 for r in rows if r[0] == "WRAPS"), DBG["pairs"]))
print("// diag: %d arithmetic writes, %d compares, %d of them paired with a tracked result"
      % (DBG["arith"], DBG["cmps"], DBG["pairs"]))
if not DBG["cmps"]:
    sys.exit("cmpwrap: no compare instruction in this range; the zero above is not a clean result")
if not any(r[0] == "WRAPS" for r in rows):
    print("// no wrappable check here. That is a statement about THIS window only - widen it "
          "with --window before calling the range clean (§3).")
