#!/usr/bin/env python3
"""METHODOLOGY §10 - what ALLOCATES the destination, asked before anything else.

Most apparent overflows die on one question, and it is cheaper to ask it than to trace the
length: a destination sized FROM the length field cannot be overflowed by that length.

    mov  x0, x3                 ; the untrusted length ...
    bl   _alloc                 ; ... is the allocation size
    mov  x2, x3                 ; and the same value is the copy size
    bl   _memmove               ; SELF-SIZED: dead by construction, whatever the bounds look like

    mov  x0, #0x40              ; a constant-sized destination ...
    bl   _alloc
    mov  x2, x3                 ; ... with an untrusted copy size
    bl   _memmove               ; FIXED-DST: this is the one to audit

So each copy site is classified by where its destination came from:

  SELF-SIZED  allocation size traces to the same value as the copy length -> closed
  FIXED-DST   allocation size is a constant, or does not involve the length -> audit
  STACK-DST   destination is a stack slot -> audit, and resolve the frame size
  NO-ALLOC    no allocation seen in the window -> the destination comes from elsewhere;
              resolve it before believing any verdict about this row

Resolve BOTH sides before claiming an overflow (§10): equal source and destination sizes make
"data in flight" and "destination out of bounds" mutually exclusive.

usage: python3 -I tools/dstalloc.py <macho> 0xLO 0xHI [--bounds <fnbounds.txt>]
                                    [--window N] [--all]
  --window  instructions to look back for the allocation (default 24)
  --all     print the closed SELF-SIZED rows too
"""
import bisect, os, re, struct, sys

LC_SEGMENT_64 = 0x19
ALLOC = re.compile(r"(alloc|malloc|_new|OSMalloc|kalloc|calloc|realloc|AllocMem)", re.I)
COPY = re.compile(r"(memmove|memcpy|bcopy|copyin|copyout|strlcpy|strncpy|strcpy|BlockMove)", re.I)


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
WINDOW = int(sys.argv[sys.argv.index("--window") + 1]) if "--window" in sys.argv else 24
BF = sys.argv[sys.argv.index("--bounds") + 1] if "--bounds" in sys.argv else None
SHOW_ALL = "--all" in sys.argv

buf = open(macho, "rb").read()
segs = segments(buf)
off = va2off(segs, lo)
if off is None:
    sys.exit("dstalloc: %#x is not mapped in %s" % (lo, macho))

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
    sys.exit("dstalloc: no symbol cache at %s - run tools/dis.py once to build it" % cache)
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


def fnname(va):
    if BOUNDS:
        i = bisect.bisect_right(BOUNDS, va) - 1
        if i >= 0:
            return sym(BOUNDS[i])
    return sym(va)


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
    sys.exit("dstalloc: nothing disassembled in %#x-%#x" % (lo, hi))

BASE = segs[0][1]


def deref(va):
    f = va2off(segs, va)
    if f is None or f + 8 > len(buf):
        return None
    raw = struct.unpack_from("<Q", buf, f)[0]
    if raw == 0:
        return 0
    return BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))


_nc = {}


def callee(t):
    """Resolve a bl target, THROUGH a stub trampoline if that is what it hits.

    Naming a branch by its nearest preceding symbol makes a copy, a string routine and a
    privilege check indistinguishable (§2), and a kext's stubs sit outside the range being
    scanned, so without this every cross-kext call resolves to the wrong name.
    """
    if t is None:
        return "?"
    if t in _nc:
        return _nc[t]
    r = sym(t)
    f = va2off(segs, t)
    stub = list(md.disasm(buf[f:f + 16], t)) if f is not None else []
    if len(stub) == 4:
        (m0, o0), (m1, o1), _, (m3, _o3) = [(x.mnemonic, x.op_str) for x in stub]
        if m0 == "adrp" and m1 == "add" and m3 in ("braa", "br", "braaz"):
            mp = re.match(r"x\d+, (0x[0-9a-f]+)", o0)
            mi = re.match(r"x\d+, x\d+, #(0x[0-9a-f]+|\d+)", o1)
            if mp and mi:
                tt = deref(int(mp.group(1), 16) + int(mi.group(1), 0))
                if tt:
                    r = sym(tt)
    _nc[t] = r
    return r


FLAGS_ONLY = ("cmp", "cmn", "tst", "ccmp", "ccmn")
STORES = ("str", "stp", "stur", "strb", "strh", "sturb", "sturh")


def fn_start(va):
    """Start of the function a VA lies in, or None when nothing says."""
    if BOUNDS:
        i = bisect.bisect_right(BOUNDS, va) - 1
        if i >= 0:
            return BOUNDS[i]
    i = bisect.bisect_right(SA, va) - 1
    return SA[i] if i >= 0 else None


def src_of(k, reg, floor=None):
    """Walk back from instruction k for the last writer of xREG, as a short tag.

    Stops at the first redefinition, which is the whole point of the walk (§4): a stale
    earlier write is not the value at the call. `floor` stops it at the function entry -
    without that, a value set in the PREVIOUS function reads as this one's.
    """
    pat = re.compile(r"^[wx]%s$" % reg)
    for j in range(k - 1, max(-1, k - WINDOW * 2), -1):
        _a, m, o = ins[j]
        if floor is not None and _a < floor:
            return "entry"
        if m in FLAGS_ONLY or m.startswith(STORES):
            continue                      # writes flags or memory, not the register
        if m in ("bl", "blr", "blraa", "blrab") and int(reg) <= 17:
            return "call-result"
        if not pat.match(o.split(",")[0].strip()):
            continue
        if "#" in o and m in ("movz", "movn", "mov", "orr"):
            return "const"
        if m in ("mov", "orr"):
            mm = re.search(r",\s*[wx](\d+)", o)
            return "x%s" % mm.group(1) if mm else "mov?"
        if m.startswith("ldr"):
            return "load"
        if m in ("add", "sub", "mul", "lsl", "madd", "umull"):
            return "arith"
        return m
    return "?"


rows = []
DBG = {"allocs": 0, "copies": 0}
for k, (a, m, o) in enumerate(ins):
    if m != "bl":
        continue
    try:
        tgt = int(o, 16)
    except ValueError:
        continue
    nm = callee(tgt)
    if ALLOC.search(nm):
        DBG["allocs"] += 1
        continue
    if not COPY.search(nm):
        continue
    DBG["copies"] += 1
    floor = fn_start(a)
    lensrc = src_of(k, "2", floor)
    # look back for the allocation that produced this destination, WITHIN this function:
    # an allocation in the previous function is not this destination's allocator
    alloc_at, alloc_size = None, None
    for j in range(k - 1, max(-1, k - WINDOW), -1):
        aj, mj, oj = ins[j]
        if floor is not None and aj < floor:
            break
        if mj != "bl":
            continue
        try:
            tj = int(oj, 16)
        except ValueError:
            continue
        if ALLOC.search(callee(tj)):
            alloc_at, alloc_size = aj, src_of(j, "0", floor)
            break
    stack_dst = any(re.match(r"x0,\s*sp", ins[j][2]) and ins[j][1] in ("add", "mov")
                    and (floor is None or ins[j][0] >= floor)
                    for j in range(max(0, k - WINDOW), k))
    if alloc_at is not None:
        kind = "SELF-SIZED" if (alloc_size == lensrc and alloc_size not in ("?", "const")) \
            else "FIXED-DST"
        note = "alloc@%#x size=%s, copy len=%s" % (alloc_at, alloc_size, lensrc)
    elif stack_dst:
        kind, note = "STACK-DST", "destination is a stack slot, copy len=%s" % lensrc
    else:
        kind, note = "NO-ALLOC", "no allocation within %d insns, copy len=%s" % (WINDOW, lensrc)
    rows.append((kind, a, nm, note, fnname(a)))

print("// dstalloc: %d insns in %#x-%#x, window %d" % (len(ins), lo, hi, WINDOW))
for kind, a, nm, note, fn in sorted(rows, key=lambda r: (r[0] == "SELF-SIZED", r[1])):
    if kind == "SELF-SIZED" and not SHOW_ALL:
        continue
    print("%-11s 0x%-16x %-22s %-52s fn=%s" % (kind, a, nm[:22], note, fn))
tally = {}
for r in rows:
    tally[r[0]] = tally.get(r[0], 0) + 1
print("// %s" % ("  ".join("%s=%d" % kv for kv in sorted(tally.items())) or "no copy sites"))
print("// diag: %d allocation calls, %d copy calls recognised" % (DBG["allocs"], DBG["copies"]))
if not DBG["copies"]:
    sys.exit("dstalloc: no copy call recognised in this range; the zero above is not a clean "
             "result (§3)")
if tally.get("NO-ALLOC"):
    print("// a NO-ALLOC row is NOT a verdict: the destination came from somewhere this window "
          "cannot see. Resolve its allocator - including the base class's, which is usually the "
          "one that allocates (§2) - before auditing or dismissing it.")
