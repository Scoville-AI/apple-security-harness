#!/usr/bin/env python3
"""Which kexts does a USER-CLIENT sweep never look at - and are therefore unaudited?

A sweep seeded from dispatch tables and `externalMethod` overrides covers the drivers a
process can open a connection to.  It silently omits every driver that publishes no user
client at all, and that omission reads like coverage.

A driver with no user client is still attacker-reachable: something has to make it match and
hand it input - a device appearing, a volume being attached, a descriptor being parsed, a frame
arriving.  Its parsers run on that input with no selector anywhere in the path, so the whole
kext is surface that no user-client inventory can see.

Each fileset entry is reported as:

  SWEPT    handlers were found in its executable range -> the user-client sweep covered it
  UNSWEPT  it has executable code and NO handler -> reachable only by matching; unaudited
  NOCODE   no executable segment at all -> a plist-only entry. Check fileset membership
           before auditing a matching dictionary: there may be no code anywhere to read.

usage: python3 -I tools/matchscan.py <macho> [<dispatch-tables.txt>] [--min-size N]
  <dispatch-tables.txt>  output of dispscan.py.  Without it EVERY kext with code reports
                         UNSWEPT, which is the question restated, not an answer.
  --min-size             ignore kexts with less than N bytes of code (default 0)
"""
import re, struct, sys

LC_SEGMENT_64, LC_FILESET_ENTRY = 0x19, 0x80000035

TAKES_VALUE = ("--min-size",)
pos, opt, it = [], {}, iter(sys.argv[1:])
for a in it:
    if a in TAKES_VALUE:
        try:
            opt[a] = next(it)
        except StopIteration:
            sys.exit("matchscan: %s needs a value" % a)
    elif not a.startswith("--"):
        pos.append(a)
if not pos:
    sys.exit(__doc__)
macho = pos[0]
tables = pos[1] if len(pos) > 1 else None
MIN = int(opt.get("--min-size", 0))

buf = open(macho, "rb").read()
if len(buf) < 32 or struct.unpack_from("<I", buf, 0)[0] not in (0xfeedfacf, 0xcffaedfe):
    sys.exit("matchscan: %s is not a 64-bit Mach-O (bad magic or too short)" % macho)


def segs_at(h):
    if h + 32 > len(buf):
        return []
    ncmds = struct.unpack_from("<I", buf, h + 16)[0]
    off, out = h + 32, []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<2I", buf, off)
        if cmd == LC_SEGMENT_64:
            out.append((buf[off + 8:off + 24].rstrip(b"\0").decode(),)
                       + struct.unpack_from("<4Q", buf, off + 24))
        off += cmdsize
    return out


top = segs_at(0)
if not top:
    sys.exit("matchscan: no LC_SEGMENT_64 at offset 0 - not a Mach-O?")
BASE = top[0][1]


def va2off(va):
    for _n, a, s, fo, fs in top:
        if a <= va < a + s and va - a < fs:
            return fo + (va - a)
    return None


def deref(va):
    o = va2off(va)
    if o is None or o + 8 > len(buf):
        return None
    raw = struct.unpack_from("<Q", buf, o)[0]
    if raw == 0:
        return None
    return BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))


kexts = []
ncmds = struct.unpack_from("<I", buf, 16)[0]
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<2I", buf, off)
    if cmd == LC_FILESET_ENTRY:
        vmaddr, fileoff, idoff = struct.unpack_from("<QQI", buf, off + 8)
        name = buf[off + idoff:buf.index(b"\0", off + idoff)].decode()
        te = [s for s in segs_at(fileoff) if s[0] == "__TEXT_EXEC" and s[2]]
        kexts.append((name, te[0][1], te[0][1] + te[0][2]) if te else (name, None, None))
    off += cmdsize
if not kexts:
    sys.exit("matchscan: no LC_FILESET_ENTRY found - this is not a kernel collection, so the "
             "empty list above is the wrong input, not a clean result")

handlers = []
if tables:
    tvas = []
    for line in open(tables):
        m = re.match(r"\s*(\d+)\s+\d+\s+\d+\s+(0x[0-9a-f]+)\s", line)
        if m:
            tvas.append((int(m.group(2), 16), int(m.group(1))))
    for tva, cnt in sorted(set(tvas)):
        for s in range(cnt):                     # the COUNT, not a fixed walk: reading past a
            fp = deref(tva + 40 * s)             # table's length invents entries (§3)
            if fp:
                handlers.append(fp)

counts = {}
for fp in handlers:
    for name, lo, hi in kexts:
        if lo is not None and lo <= fp < hi:
            counts[name] = counts.get(name, 0) + 1
            break

rows = []
for name, lo, hi in kexts:
    size = (hi - lo) if lo is not None else 0
    if size < MIN:
        continue
    n = counts.get(name, 0)
    kind = "NOCODE" if lo is None else ("SWEPT" if n else "UNSWEPT")
    rows.append((kind, name, lo, hi, size, n))

for kind, name, lo, hi, size, n in sorted(rows, key=lambda r: (r[0] != "UNSWEPT", -r[4])):
    rng = "0x%012x-0x%012x" % (lo, hi) if lo is not None else "-"
    print("%-8s %-55s %-27s code=%-9d handlers=%d" % (kind, name[:55], rng, size, n))

tally = {}
for r in rows:
    tally[r[0]] = tally.get(r[0], 0) + 1
print("// matchscan: %d fileset entries  %s"
      % (len(rows), "  ".join("%s=%d" % kv for kv in sorted(tally.items()))))
print("// %d handler(s) placed from %s" % (len(handlers), tables or "NO TABLE FILE GIVEN"))
if not tables:
    print("// without a dispatch-table file every coded kext reports UNSWEPT. Run dispscan.py "
          "and pass its output, or this is the question restated rather than an answer (§3).")
if tally.get("UNSWEPT"):
    print("// an UNSWEPT kext is NOT automatically a target: ask what makes it match and what "
          "input that path hands it. Where the answer is 'nothing an attacker supplies', it is "
          "not surface (§10). Where it is a parser, nobody has looked at it.")
if tally.get("NOCODE"):
    print("// a NOCODE entry has no code in THIS collection. Check for a second collection "
          "before reading its matching dictionary as if it described a driver.")
