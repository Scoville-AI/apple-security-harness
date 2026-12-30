#!/usr/bin/env python3
"""Map every recovered dispatch-table handler to the kext that owns it, and print each
owning kext's __TEXT_EXEC range — the ranges worth feeding to guardscan.py.

usage: python3 -I tools/uckexts.py <macho> <scan/dispatch-tables.txt>
"""
import sys, re, struct
LC_SEGMENT_64, LC_FILESET_ENTRY = 0x19, 0x80000035
macho, tables = sys.argv[1], sys.argv[2]
buf = open(macho, 'rb').read()

def segs_at(h):
    ncmds = struct.unpack_from('<I', buf, h+16)[0]
    off, out = h+32, []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<2I', buf, off)
        if cmd == LC_SEGMENT_64:
            out.append((buf[off+8:off+24].rstrip(b'\0').decode(),) + struct.unpack_from('<4Q', buf, off+24))
        off += cmdsize
    return out

top = segs_at(0)
BASE = top[0][1]
def va2off(va):
    for n, a, s, fo, fs in top:
        if a <= va < a+s and va-a < fs: return fo + (va-a)
    return None
def deref(va):
    o = va2off(va)
    if o is None: return None
    raw = struct.unpack_from('<Q', buf, o)[0]
    return BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))

kexts = []
ncmds = struct.unpack_from('<I', buf, 16)[0]
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<2I', buf, off)
    if cmd == LC_FILESET_ENTRY:
        vmaddr, fileoff, idoff = struct.unpack_from('<QQI', buf, off+8)
        name = buf[off+idoff:buf.index(b'\0', off+idoff)].decode()
        te = [s for s in segs_at(fileoff) if s[0] == '__TEXT_EXEC']
        if te: kexts.append((name, te[0][1], te[0][1]+te[0][2]))
    off += cmdsize

tvas = []
for line in open(tables):
    m = re.match(r'\s*(\d+)\s+\d+\s+\d+\s+(0x[0-9a-f]+)\s', line)
    if m: tvas.append((int(m.group(2), 16), int(m.group(1))))

owners = {}
for tva, cnt in sorted(set(tvas)):
    for s in range(cnt):
        fp = deref(tva + 40*s)
        if fp is None: continue
        for name, lo, hi in kexts:
            if lo <= fp < hi:
                owners.setdefault((name, lo, hi), 0)
                owners[(name, lo, hi)] += 1
                break
for (name, lo, hi), n in sorted(owners.items(), key=lambda kv: -kv[1]):
    print('%-55s 0x%x 0x%x  handlers=%d  size=0x%x' % (name, lo, hi, n, hi-lo))
