#!/usr/bin/env python3
"""List LC_FILESET_ENTRY kexts and their __TEXT_EXEC ranges.
usage: python3 -I tools/kexts.py <macho> [name-substring]"""
import sys, struct
LC_SEGMENT_64, LC_FILESET_ENTRY = 0x19, 0x80000035
buf = open(sys.argv[1], 'rb').read()
filt = sys.argv[2] if len(sys.argv) > 2 else None

def segs_at(hoff):
    ncmds = struct.unpack_from('<I', buf, hoff+16)[0]
    off, out = hoff+32, []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<2I', buf, off)
        if cmd == LC_SEGMENT_64:
            name = buf[off+8:off+24].rstrip(b'\0').decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<4Q', buf, off+24)
            out.append((name, vmaddr, vmsize, fileoff, filesize))
        off += cmdsize
    return out

ncmds = struct.unpack_from('<I', buf, 16)[0]
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<2I', buf, off)
    if cmd == LC_FILESET_ENTRY:
        vmaddr, fileoff, entry_id_off = struct.unpack_from('<QQI', buf, off+8)
        end = buf.index(b'\0', off+entry_id_off)
        name = buf[off+entry_id_off:end].decode()
        if filt and filt not in name:
            off += cmdsize; continue
        print('%-55s hdr@0x%x fileoff 0x%x' % (name, vmaddr, fileoff))
        for s in segs_at(fileoff):
            print('    %-18s 0x%012x - 0x%012x  (0x%x)' % (s[0], s[1], s[1]+s[2], s[2]))
    off += cmdsize
