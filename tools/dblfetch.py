#!/usr/bin/env python3
"""METHODOLOGY §1 / §4 - the same attacker field READ TWICE, with something in between.

    ldrh w8, [x1, #4]           ; read 1: validated, or used to size a buffer
    bl   _validate              ; ... and in between, the attacker can change it ...
    ldrh w2, [x1, #4]           ; read 2: used as the copy length
    bl   _memmove               ; so pass 1's buffer takes pass 2's length

Two reads of one field are a TOCTOU window whenever the memory can change between them: a
user mapping, a shared buffer, a file re-read, a descriptor the caller still owns.  The same
shape also defeats a bounds check without any race at all, where the second read reloads a
field the first read's check no longer describes.

What this scans for is the pair: an identical (base register, offset, width) load appearing
twice in one function with a call, a branch or a store between them.

TWO THINGS DECIDE WHETHER A ROW IS A BUG, and neither is visible here:

  * whether the memory is attacker-writable between the reads - a kernel copy of the input is
    not, a live user mapping is (so resolve where the base register points, §2);
  * whether a lock held across both reads closes it - a correct double fetch under the right
    lock is safe, and that is the usual answer.

usage: python3 -I tools/dblfetch.py <macho> 0xLO 0xHI [--bounds <fnbounds.txt>] [--min-gap N]
  --min-gap  instructions that must separate the two reads (default 1)
"""
import bisect, os, re, struct, sys

LC_SEGMENT_64 = 0x19
LOADS = ("ldr", "ldrh", "ldrb", "ldur", "ldurh", "ldurb", "ldrsw", "ldrsh", "ldrsb")
BARRIER = ("bl", "blr", "blraa", "blrab", "str", "stp", "stur", "strb", "strh")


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
MIN_GAP = int(sys.argv[sys.argv.index("--min-gap") + 1]) if "--min-gap" in sys.argv else 1
BF = sys.argv[sys.argv.index("--bounds") + 1] if "--bounds" in sys.argv else None

buf = open(macho, "rb").read()
segs = segments(buf)
off = va2off(segs, lo)
if off is None:
    sys.exit("dblfetch: %#x is not mapped in %s" % (lo, macho))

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
    sys.exit("dblfetch: no symbol cache at %s - run tools/dis.py once to build it" % cache)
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


def sym(va):
    i = bisect.bisect_right(SA, va) - 1
    if i < 0:
        return "-"
    return SN[i] if SA[i] == va else "%s+0x%x" % (SN[i], va - SA[i])


def fn_start(va):
    if BOUNDS:
        i = bisect.bisect_right(BOUNDS, va) - 1
        if i >= 0:
            return BOUNDS[i]
    i = bisect.bisect_right(SA, va) - 1
    return SA[i] if i >= 0 else lo


import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN)
md.detail = False
data = buf[off:off + (hi - lo)]
ins, p = [], 0
while p < len(data):
    got = 0
    for i in md.disasm(bytes(data[p:]), lo + p):
        ins.append((i.address, i.mnemonic, i.op_str))
        got += 1
    p += max(4, got * 4)
if not ins:
    sys.exit("dblfetch: nothing disassembled in %#x-%#x" % (lo, hi))

MEM = re.compile(r"\[\s*(x\d+|sp)\s*(?:,\s*#(-?(?:0x[0-9a-f]+|\d+)))?\s*\]")

seen, rows = {}, []
DBG = {"loads": 0, "fns": 0}
cur = None
for k, (a, m, o) in enumerate(ins):
    start = fn_start(a)
    if start != cur:
        cur, seen = start, {}
        DBG["fns"] += 1
    if m not in LOADS:
        if m.startswith(BARRIER):
            for key in seen:
                seen[key] = seen[key][:2] + (True,)          # a barrier stands between
        continue
    mm = MEM.search(o)
    if not mm:
        continue
    DBG["loads"] += 1
    base, disp = mm.group(1), int(mm.group(2) or "0", 0)
    if base == "sp":
        continue                                            # a stack slot is not the caller's
    key = (base, disp, m)
    if key in seen:
        first_va, first_k, barrier = seen[key]
        if barrier and k - first_k >= MIN_GAP:
            rows.append((first_va, a, base, disp, m, sym(start)))
    seen[key] = (a, k, False)

print("// dblfetch: %d insns in %#x-%#x, %d functions, %d memory loads"
      % (len(ins), lo, hi, DBG["fns"], DBG["loads"]))
for first, second, base, disp, m, fn in rows:
    print("DOUBLE   0x%-16x then 0x%-16x  %-6s [%s, #%#x]  fn=%s"
          % (first, second, m, base, disp, fn))
print("// %d field(s) read twice with a call, branch or store between the reads" % len(rows))
if not DBG["loads"]:
    sys.exit("dblfetch: no memory load in this range; the zero above is not a clean result (§3)")
if rows:
    print("// NOT a finding yet: resolve where the base register points (is that memory "
          "attacker-writable between the reads?) and whether one lock covers both (§1).")
