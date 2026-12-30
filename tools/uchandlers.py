#!/usr/bin/env python3
"""Print the handler VAs of every recovered dispatch table that live in a given kext.

usage: python3 -I tools/uchandlers.py <macho> <scan/dispatch-tables.txt> 0xLO 0xHI
"""
import sys, re, struct
LC_SEGMENT_64 = 0x19
macho, tables, lo, hi = sys.argv[1], sys.argv[2], int(sys.argv[3], 16), int(sys.argv[4], 16)
buf = open(macho, 'rb').read()
ncmds = struct.unpack_from('<I', buf, 16)[0]
off, segs = 32, []
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<2I', buf, off)
    if cmd == LC_SEGMENT_64:
        segs.append((buf[off+8:off+24].rstrip(b'\0').decode(),) + struct.unpack_from('<4Q', buf, off+24))
    off += cmdsize
BASE = segs[0][1]
def va2off(va):
    for n, a, s, fo, fs in segs:
        if a <= va < a+s and va-a < fs: return fo + (va-a)
    return None
def deref(va):
    o = va2off(va)
    if o is None: return None
    raw = struct.unpack_from('<Q', buf, o)[0]
    return BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))
out = []
for line in open(tables):
    m = re.match(r'\s*(\d+)\s+\d+\s+\d+\s+(0x[0-9a-f]+)\s', line)
    if not m: continue
    tva, cnt = int(m.group(2), 16), int(m.group(1))
    for s in range(cnt):
        fp = deref(tva + 40*s)
        if fp and lo <= fp < hi: out.append(fp)
print(','.join('0x%x' % v for v in sorted(set(out))))
