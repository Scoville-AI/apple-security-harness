#!/usr/bin/env python3
"""Find dispatch handlers that take the DESCRIPTOR path for caller input, and the
worker they hand the live mapping to.

usage: python3 -I tools/descscan.py <macho> <tables.txt>

Shape hunted (the map-the-descriptor idiom):

    ldr  x0, [args, #0x40]      ; structureInputDescriptor  (or #0x68 output)
    cbz  x0, inband             ; small input was copied in instead
    ...  blraa  vtable+0x228    ; IOMemoryDescriptor::map(kIOMapReadOnly)
    ...  blraa  vtable+0x138    ; IOMemoryMap::getVirtualAddress()  -> MAPPED
    ...  blraa  vtable+0x1f0    ; IOMemoryDescriptor::getLength()   -> LEN

MAPPED is a kernel VA for pages the caller still owns and can still write.
Anything the callee re-reads out of it is a double fetch.  For each handler we
report which register holds MAPPED/LEN and every `bl` that receives either, with
the argument position -- that list is where to look for one.
"""
import sys, re, struct, bisect, os

LC_SEGMENT_64 = 0x19
def segments(buf):
    ncmds = struct.unpack_from('<I', buf, 16)[0]
    off, segs = 32, []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<2I', buf, off)
        if cmd == LC_SEGMENT_64:
            segs.append((buf[off+8:off+24].rstrip(b'\0').decode(),)
                        + struct.unpack_from('<4Q', buf, off+24))
        off += cmdsize
    return segs
def va2off(segs, va):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr+vmsize and va-vmaddr < filesize:
            return fileoff + (va-vmaddr)
    return None

macho, tables = sys.argv[1], sys.argv[2]
buf = open(macho, 'rb').read()
segs = segments(buf); BASE = segs[0][1]
TE = [s for s in segs if s[0] == '__TEXT_EXEC'][0]
tlo, thi = TE[1], TE[1] + TE[2]

cache = (os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))
A, N = [], []
for line in open(cache):
    a, t, n = line.split(' ', 2)
    if t in ('T', 't', 'S', 's'):
        A.append(int(a, 16)); N.append(n.rstrip('\n'))
o = sorted(range(len(A)), key=lambda i: A[i]); A = [A[i] for i in o]; N = [N[i] for i in o]
def sym(va):
    i = bisect.bisect_right(A, va) - 1
    if i < 0: return '0x%x' % va
    if A[i] == va: return N[i]
    if va - A[i] > 0x40000: return '0x%x' % va
    return '%s+0x%x' % (N[i], va - A[i])
def nextsym(va):
    i = bisect.bisect_right(A, va)
    return A[i] if i < len(A) else va + 0x800

def deref(va):
    f = va2off(segs, va)
    if f is None: return None
    raw = struct.unpack_from('<Q', buf, f)[0]
    return BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))

tvas = []
for line in open(tables):
    m = re.match(r'\s*(\d+)\s+\d+\s+\d+\s+(0x[0-9a-f]+)\s', line)
    if m: tvas.append((int(m.group(2), 16), int(m.group(1))))
tvas = sorted(set(tvas))

handlers, seen = [], set()
for tva, cnt in tvas:
    for s in range(cnt):
        fp = deref(tva + 40*s)
        if fp and tlo <= fp < thi and fp not in seen:
            seen.add(fp); handlers.append((tva, s, fp))

import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail = False
REG  = re.compile(r'\b[wx](\d+)\b')
MEM  = re.compile(r'\[\s*x(\d+)')
IMMO = re.compile(r'#(-?0x[0-9a-f]+|-?\d+)\s*\]')

# vtable slot -> meaning.  +0x228/+0x138/+0x1f0 confirmed by hand; the
# others are the same-shape neighbours worth printing when they show up.
SLOT = {0x228: 'map(ro)', 0x138: 'getVirtualAddress', 0x1f0: 'getLength',
        0x230: 'map', 0x140: 'getAddress', 0x1f8: 'getLength2'}

print('// %d tables, %d distinct handlers' % (len(tvas), len(handlers)))
nhit = 0
for tva, selno, fp in handlers:
    end = min(nextsym(fp), fp + 0x800)
    f = va2off(segs, fp)
    if f is None: continue
    ins = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(buf[f:f+(end-fp)], fp)]

    args = {2}          # IOExternalMethodArguments*
    desc = {}           # reg -> 'inDesc' | 'outDesc'
    mapobj = {}         # reg -> source desc tag
    mapped = {}         # reg -> tag  (the live kernel VA)
    length = {}         # reg -> tag
    slotreg = {}        # reg -> pending vtable slot const (mov x17,#imm)
    events = []
    took_desc = None

    for a, m, o in ins:
        nums = [int(x) for x in REG.findall(o)]
        mm = MEM.search(o); base = int(mm.group(1)) if mm else None
        off = 0
        mo = IMMO.search(o)
        if mo: off = int(mo.group(1), 0)

        if m == 'mov' and len(nums) == 2:
            d, s = nums
            if s in args: args.add(d)
            elif d in args: args.discard(d)
            for st in (desc, mapobj, mapped, length):
                if s in st: st[d] = st[s]
                elif d in st: st.pop(d, None)
            continue
        # mov xN, #imm  -> candidate vtable slot
        if m in ('mov', 'movz') and len(nums) == 1 and o.count('#'):
            try: slotreg[nums[0]] = int(o.split('#')[1].split(',')[0], 0)
            except (ValueError, IndexError): slotreg.pop(nums[0], None)
            continue

        if m in ('ldr', 'ldur') and base is not None and nums:
            d = nums[0]
            if base in args and off in (0x40, 0x68):
                desc[d] = 'inDesc' if off == 0x40 else 'outDesc'
                took_desc = took_desc or desc[d]
                for st in (mapobj, mapped, length): st.pop(d, None)
                args.discard(d); continue
            # ldr x8,[x16] / [x16,#imm] where x16 came from a vtable auth of a desc
            for st in (desc, mapobj, mapped, length):
                st.pop(d, None)
            args.discard(d); continue

        if m == 'blraa':
            # which object?  the vtable was authed from desc/mapobj into x16 and a
            # slot const may sit in x17; recover the slot from the last mov x17,#imm
            slot = slotreg.get(17)
            tag = None
            for r, t in list(desc.items()):
                if r == 0 or 0 in desc: tag = desc.get(0, t); break
            if 0 in mapobj: tag, kind = mapobj[0], 'mapobj'
            elif 0 in desc: tag, kind = desc[0], 'desc'
            else: kind = None
            name = SLOT.get(slot, 'slot_%s' % (hex(slot) if slot else '?'))
            if kind == 'desc' and slot == 0x228:
                mapobj[0] = tag; events.append((a, '%s->map()' % tag))
                mapped.pop(0, None); length.pop(0, None)
            elif kind == 'mapobj' and slot == 0x138:
                mapped[0] = tag; events.append((a, '%s MAPPED=x0' % tag))
                mapobj.pop(0, None)
            elif kind == 'desc' and slot == 0x1f0:
                length[0] = tag; events.append((a, '%s LEN=x0' % tag))
            else:
                for st in (mapobj, mapped, length): st.pop(0, None)
            slotreg.pop(17, None)
            continue

        if m == 'bl':
            try: tgt = int(o, 16)
            except ValueError: tgt = None
            if tgt is not None:
                carry = []
                for r in range(8):
                    if r in mapped: carry.append('x%d=MAPPED(%s)' % (r, mapped[r]))
                    elif r in length: carry.append('x%d=LEN(%s)' % (r, length[r]))
                if carry:
                    events.append((a, 'CALL %s  %s' % (sym(tgt), ', '.join(carry)),
                                   tgt, tuple(sorted(r for r in range(8) if r in mapped))))
            for r in range(9):
                for st in (mapobj, mapped, length, desc): st.pop(r, None)
                args.discard(r)
            continue

        if nums and m not in ('cmp','ccmp','tst','cmn','b','cbz','cbnz','tbz','tbnz',
                              'autda','xpacd','brk','movk','ret'):
            d = nums[0]
            for st in (desc, mapobj, mapped, length, slotreg): st.pop(d, None)
            args.discard(d)

    if took_desc and events:
        nhit += 1
        print('\n=== table 0x%x sel %-3d  %s' % (tva, selno, sym(fp)))
        for e in events:
            print('    0x%x  %s' % (e[0], e[1]))
print('\n// %d handlers take a descriptor path with a resolved mapping' % nhit)
