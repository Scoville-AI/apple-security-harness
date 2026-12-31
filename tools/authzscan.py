#!/usr/bin/env python3
"""METHODOLOGY §9 / §2 - which entry points does the authorization check NOT protect?

Scanning a function's body for a check produces false "no check" rows, because the gate can
live in a helper, in a block, in a shared second-level method or in a caller (§2).  So this
inverts the question: find the GATE, map everything that reaches it, and then name the entry
points that are missing from that map.

    python3 -I tools/authzscan.py <macho> --gate _check_authz --entries entries.txt

`--gate` may be given more than once: a service usually has several, and a method that calls
any one of them is not the bug you are looking for.  `--entries` is one `0xVA [name]` per line
- the EXPORTED interface, as §9 step 4 insists, because a private method with no check is not
reachable surface.  With no --entries the whole range is treated as entry points, which is a
triage view, not an answer.

Reachability is computed over direct calls to a configurable depth, so a gate called through
one wrapper still counts as protecting its caller.  Two things it cannot see, both stated in
the output rather than left for you to remember:

  * an indirect or virtual call to the gate - resolve those with vtresolve.py / pacdisc.py and
    pass the resolved targets as extra --gate values;
  * whether the gate's RESULT is consumed.  A call site proves the check ran, not that it
    gated anything (§2), so every PROTECTED row still needs that one read by hand.

usage: python3 -I tools/authzscan.py <macho> --gate SYM|0xVA [--gate ...]
                                     [--entries <file>] [--bounds <fnbounds.txt>]
                                     [--lo 0xVA --hi 0xVA] [--depth N] [--protected]
"""
import bisect, os, re, struct, sys

LC_SEGMENT_64 = 0x19
M64 = (1 << 64) - 1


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


def text_ranges(segs):
    return [(vm, vm + vs, fo) for nm, vm, vs, fo, fs in segs
            if "TEXT" in nm and fs and vs]


TAKES_VALUE = ("--entries", "--lo", "--hi", "--depth", "--bounds")
MULTI = ("--gate",)
pos, opt, multi, flags, it = [], {}, [], set(), iter(sys.argv[1:])
for a in it:
    if a in TAKES_VALUE or a in MULTI:
        try:
            v = next(it)
        except StopIteration:
            sys.exit("authzscan: %s needs a value" % a)
        (multi.append(v) if a in MULTI else opt.__setitem__(a, v))
    elif a.startswith("--"):
        flags.add(a)
    else:
        pos.append(a)
if not pos or not multi:
    sys.exit(__doc__)
macho = pos[0]
DEPTH = int(opt.get("--depth", 3))
SHOW_PROTECTED = "--protected" in flags

buf = open(macho, "rb").read()
segs = segments(buf)
if not segs:
    sys.exit("authzscan: no LC_SEGMENT_64 in %s - not a Mach-O?" % macho)

# --- symbols, from the cache the other tools build -------------------------------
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
    sys.exit("authzscan: no symbol cache at %s - run tools/dis.py once to build it" % cache)
order = sorted(range(len(SA)), key=lambda i: SA[i])
SA = [SA[i] for i in order]
SN = [SN[i] for i in order]
BY_NAME = {}
for a, n in zip(SA, SN):
    BY_NAME.setdefault(n, a)


def sym(va):
    i = bisect.bisect_right(SA, va) - 1
    if i < 0:
        return "-"
    return SN[i] if SA[i] == va else "%s+0x%x" % (SN[i], va - SA[i])


BOUNDS = []


def fnof(va):
    """The function a VA lies in, as a (start, name) pair.

    "Nearest preceding symbol" is wrong wherever the binary is stripped, which is why
    fnbounds.py exists; pass its output as --bounds and this uses it instead.
    """
    if BOUNDS:
        i = bisect.bisect_right(BOUNDS, va) - 1
        if i >= 0:
            return BOUNDS[i], sym(BOUNDS[i])
    i = bisect.bisect_right(SA, va) - 1
    return (SA[i], SN[i]) if i >= 0 else (va, "-")


def resolve(tok):
    if tok.startswith("0x"):
        return int(tok, 16)
    for cand in (tok, "_" + tok):
        if cand in BY_NAME:
            return BY_NAME[cand]
    sys.exit("authzscan: gate %r is not in the symbol cache - pass its 0xVA instead" % tok)


GATES = {resolve(g): g for g in multi}

LO = int(opt["--lo"], 16) if "--lo" in opt else min(r[0] for r in text_ranges(segs))
HI = int(opt["--hi"], 16) if "--hi" in opt else max(r[1] for r in text_ranges(segs))

if "--bounds" in opt:
    for line in open(opt["--bounds"]):
        if line.startswith("#") or not line.strip():
            continue
        BOUNDS.append(int(line.split()[0], 16))
    BOUNDS.sort()

# --- the direct call graph, built from bl/b encodings alone -----------------------
# No disassembler: a bl is 0x94000000|imm26 and a b is 0x14000000|imm26, which is all a
# reachability map needs.  Anything indirect is invisible here and is said so below.
CALLS = {}
EDGES = 0
for vm, vmend, fo in text_ranges(segs):
    lo = max(vm, LO)
    hi = min(vmend, HI)
    for va in range(lo, hi, 4):
        off = fo + (va - vm)
        if off + 4 > len(buf):
            break
        w = struct.unpack_from("<I", buf, off)[0]
        if (w & 0xfc000000) in (0x94000000, 0x14000000):
            imm = w & 0x03ffffff
            if imm & 0x02000000:
                imm -= 0x04000000
            tgt = (va + imm * 4) & M64
            CALLS.setdefault(fnof(va)[0], set()).add(tgt)
            EDGES += 1
if not EDGES:
    sys.exit("authzscan: no direct call found in %#x-%#x - that empty map is a bad range, "
             "not a service without calls" % (LO, HI))

# --- which functions reach a gate, to --depth ------------------------------------
reaches, why = set(GATES), {}
frontier = set(GATES)
for d in range(DEPTH):
    nxt = set()
    for fn, tgts in CALLS.items():
        if fn in reaches:
            continue
        hitg = tgts & frontier
        if hitg:
            nxt.add(fn)
            why[fn] = (d + 1, sorted(hitg)[0])
    if not nxt:
        break
    reaches |= nxt
    frontier = nxt

# --- the entry points to judge ----------------------------------------------------
entries = []
if "--entries" in opt:
    for line in open(opt["--entries"]):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        f = line.split()
        entries.append((int(f[0], 16), " ".join(f[1:]) or sym(int(f[0], 16))))
else:
    seen = set()
    for fn in sorted(CALLS):
        if LO <= fn < HI and fn not in seen:
            seen.add(fn)
            entries.append((fn, sym(fn)))

rows = []
for va, name in entries:
    start = fnof(va)[0]
    if start in reaches and start not in GATES:
        d, g = why.get(start, (0, 0))
        rows.append(("PROTECTED", va, name, "reaches %s at depth %d" % (GATES.get(g, sym(g)), d)))
    elif start in GATES:
        rows.append(("PROTECTED", va, name, "is the gate"))
    else:
        rows.append(("UNGATED", va, name, "no path to any gate within depth %d" % DEPTH))

print("// authzscan: %d entry point(s), %d direct call edges, gates: %s"
      % (len(entries), EDGES, ", ".join("%s@%#x" % (n, a) for a, n in GATES.items())))
if "--entries" not in opt:
    print("// no --entries: every function with a call was treated as an entry point. That is "
          "triage. A private method with no check is NOT reachable surface (§9 step 4).")
nung = 0
for kind, va, name, note in sorted(rows, key=lambda r: (r[0] != "UNGATED", r[1])):
    if kind == "PROTECTED" and not SHOW_PROTECTED:
        continue
    nung += kind == "UNGATED"
    print("%-10s 0x%-16x %-52s %s" % (kind, va, name[:52], note))
print("// %d of %d entry points reach no gate" % (
    sum(1 for r in rows if r[0] == "UNGATED"), len(rows)))
print("// NOT MODELLED: an indirect or virtual call to a gate (resolve with vtresolve.py / "
      "pacdisc.py and pass the target as another --gate), and whether the gate's RESULT is "
      "consumed - a call site proves the check RAN, not that it GATED (§2).")
if not any(r[0] == "PROTECTED" for r in rows):
    print("// no entry point reaches a gate at all. Before reporting that, check the gate name "
          "is right and resolve a call target by hand: a scanner that resolves nothing reports "
          "exactly this (§3).")
