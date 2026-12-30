#!/usr/bin/env python3
"""Disassemble a VA range or symbol out of a MH_FILESET kernel collection.

usage:  python3 -I tools/dis.py <macho> <sym|0xVA> [nbytes]
Symbols resolved from a cached `nm` dump (<kit>/state/.syms.cache, built on first run).
Branch/adrp targets annotated with the nearest preceding symbol.
"""
import sys, os, struct, subprocess, bisect

# --- asb-flag-harness portability shim: symbol cache lives in <kit>/state ---
def _asb_syms_cache():
    import os
    home = os.environ.get("ASB_HOME") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    d = os.path.join(home, "state"); os.makedirs(d, exist_ok=True)
    return os.environ.get("ASB_SYMS") or os.path.join(d, ".syms.cache")

LC_SEGMENT_64 = 0x19

def segments(buf):
    magic, cputype, cpusub, ft, ncmds, szcmds, flags, _ = struct.unpack_from('<8I', buf, 0)
    assert magic == 0xfeedfacf, hex(magic)
    off = 32
    segs = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<2I', buf, off)
        if cmd == LC_SEGMENT_64:
            name = buf[off+8:off+24].rstrip(b'\0').decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<4Q', buf, off+24)
            segs.append((name, vmaddr, vmsize, fileoff, filesize))
        off += cmdsize
    return segs

def va2off(segs, va):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr + vmsize and filesize:
            d = va - vmaddr
            if d < filesize:
                return fileoff + d, name
    return None, None

def load_syms(macho):
    cache = _asb_syms_cache()
    if not os.path.exists(cache) or os.path.getmtime(cache) < os.path.getmtime(macho):
        out = subprocess.run(['nm', '-arch', 'arm64e', macho], capture_output=True, text=True).stdout
        rows = []
        for line in out.splitlines():
            p = line.split(' ', 2)
            if len(p) == 3 and p[1] in ('T', 't', 'S', 's', 'D', 'd', 'b', 'B') and p[0].strip():
                try: rows.append((int(p[0], 16), p[1], p[2]))
                except ValueError: pass
        if not rows:
            sys.exit('dis: nm returned no symbols for %s; not writing an empty symbol cache' % macho)
        rows.sort()
        with open(cache, 'w') as f:
            for a, t, n in rows:
                f.write('%016x %s %s\n' % (a, t, n))
    addrs, names = [], []
    with open(cache) as f:
        for line in f:
            a, t, n = line.split(' ', 2)
            addrs.append(int(a, 16)); names.append((t, n.rstrip('\n')))
    return addrs, names

def sym_for(addrs, names, va):
    i = bisect.bisect_right(addrs, va) - 1
    if i < 0: return None
    base = addrs[i]
    if va - base > 0x40000: return None
    t, n = names[i]
    return n if va == base else '%s+0x%x' % (n, va - base)

def find_sym(addrs, names, needle):
    hits = [(a, names[i][1]) for i, a in enumerate(addrs) if needle in names[i][1]]
    return hits

def main():
    macho = sys.argv[1]
    target = sys.argv[2]
    nbytes = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0
    buf = open(macho, 'rb').read()
    segs = segments(buf)
    addrs, names = load_syms(macho)

    if target.startswith('0x'):
        va = int(target, 16)
        end = va + (nbytes or 0x200)
    else:
        hits = find_sym(addrs, names, target)
        exact = [h for h in hits if h[1] == target or h[1] == '_' + target]
        if exact: hits = exact
        if not hits:
            print('no symbol matching %r' % target); return 1
        if len(hits) > 1 and not nbytes:
            for a, n in hits[:40]: print('%016x %s' % (a, n))
            print('--- %d matches; pass an exact name' % len(hits)); return 1
        va, name = sorted(hits)[0]
        print('// %s @ 0x%x' % (name, va))
        if nbytes:
            end = va + nbytes
        else:
            i = bisect.bisect_right(addrs, va)
            while i < len(addrs) and addrs[i] == va: i += 1
            end = addrs[i] if i < len(addrs) else va + 0x400
            if end - va > 0x4000: end = va + 0x4000

    off, seg = va2off(segs, va)
    if off is None:
        print('VA 0x%x not mapped' % va); return 1
    n = end - va
    code = buf[off:off+n]

    import capstone
    md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    print('// seg %s  fileoff 0x%x  len 0x%x' % (seg, off, n))
    def decode():
        # capstone stops at the first undecodable word: print it and carry on, because
        # copysites.py and rcallgraph.py read this listing
        at = 0
        while at < n:
            got = 0
            for ins in md.disasm(code[at:], va + at):
                yield ins; got += 1
            at += got * 4
            if at + 4 > len(code): return
            print('%016x  %-8s 0x%08x' % (va + at, '.long', struct.unpack_from('<I', code, at)[0]))
            at += 4
    for ins in decode():
        line = '%016x  %-8s %s' % (ins.address, ins.mnemonic, ins.op_str)
        ann = ''
        for tok in ins.op_str.replace(',', ' ').split():
            if tok.startswith('#0xfffffe') or (tok.startswith('0xfffffe')):
                try: t = int(tok.lstrip('#'), 16)
                except ValueError: continue
                s = sym_for(addrs, names, t)
                if s: ann = '  // ' + s
        print(line + ann)
    return 0

sys.exit(main())
