#!/usr/bin/env python3
"""Reverse data-pointer lookup: which DATA slot points at this function?

WHY: a function with ZERO `bl` callers looks dead, but it may be a slot in an ops table in
__DATA_CONST.  The only way to see that is to decode every chained fixup in the data segments
and ask which ones land on it.  "No callers" means "look in the data segments" before it means
anything else.

Pointer decode:
    target = BASE + (raw & (0xFFFFFFFF if (raw>>63)&1 else 0xFFFFFFFFF))

usage: python3 -I tools/ptrfind.py <macho> 0xVA [0xVA ...]
"""
import sys, struct

LC_SEGMENT_64 = 0x19

def segments(buf):
    n = struct.unpack_from('<I', buf, 16)[0]
    off, segs = 32, []
    for _ in range(n):
        c, cs = struct.unpack_from('<2I', buf, off)
        if c == LC_SEGMENT_64:
            segs.append((buf[off+8:off+24].rstrip(b'\0').decode(),)
                        + struct.unpack_from('<4Q', buf, off+24))
        off += cs
    return segs

if len(sys.argv) < 3:
    print(__doc__); sys.exit(1)

buf = open(sys.argv[1], 'rb').read()
want = [int(a, 16) for a in sys.argv[2:]]
segs = segments(buf)
BASE = segs[0][1]
hits = {w: [] for w in want}

for nm, vm, vs, fo, fs in segs:
    if nm.startswith('__TEXT_EXEC'):      # code, not pointer storage
        continue
    for p in range(fo, fo + max(0, fs - 8), 8):
        raw = struct.unpack_from('<Q', buf, p)[0]
        if raw == 0:
            continue
        t = BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))
        if t in hits:
            hits[t].append((nm, vm + (p - fo), raw))

for w in want:
    h = hits[w]
    print('target 0x%x: %d data pointer(s)%s'
          % (w, len(h), '  -- called directly / not table-dispatched' if not h else ''))
    for nm, va, raw in h:
        disc = (raw >> 32) & 0xFFFF
        print('   %-14s slot VA 0x%x  raw 0x%016x  PAC disc 0x%04x' % (nm, va, raw, disc))
