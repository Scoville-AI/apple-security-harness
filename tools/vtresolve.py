#!/usr/bin/env python3
"""Resolve arm64e virtual calls (`blraa`) by PAC discriminator.

usage:
  python3 -I tools/vtresolve.py <macho> --build            rebuild state/.vtdisc.cache
  python3 -I tools/vtresolve.py <macho> 0xDISC [0xVTOFF]   candidate targets
  python3 -I tools/vtresolve.py <macho> --sym <name>       which disc(s) reach a symbol

Why this works (it is often said `blraa` was unresolvable -- it is not).  Every vtable slot
in the collection is an auth'd chained-fixup pointer whose raw qword carries BOTH the
target and the PAC discriminator:

    disc   = (raw >> 32) & 0xFFFF
    target = BASE + (raw & 0xFFFFFFFF)          # auth'd form

The discriminator is derived from the mangled method signature, so it is effectively unique
per virtual method.  A call site ends

    movk  x16, #DISC, lsl #48
    blraa x8, x16

so DISC identifies the method being called, and the set of vtable slots carrying DISC is
exactly the set of overrides of it -- i.e. every possible callee.  Indexing all slots by
discriminator therefore turns an unresolvable indirect call into a short candidate list.

Passing the vtable byte offset recovered at the call site (`mov x17,#OFF` / `add x16,..,#OFF`)
narrows further: a slot's offset within its own vtable must equal OFF + 0x10, because an
object's vptr points past the 2-word RTTI header.
"""
import sys, os, struct, bisect

# --- asb-flag-harness portability shim ---------------------------------------
def _asb_home():
    import os
    return os.environ.get("ASB_HOME") or os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))


def _asb_dir(sub):
    import os
    d = os.path.join(_asb_home(), sub)
    os.makedirs(d, exist_ok=True)
    return d


def _asb_state(name):
    import os
    return os.path.join(_asb_dir("state"), name)


def _asb_scan(name):
    import os
    return os.path.join(_asb_dir("scan"), name)


def _asb_syms_cache():
    import os
    return os.environ.get("ASB_SYMS") or _asb_state(".syms.cache")


def _asb_kc(argi=1):
    import os, sys
    if len(sys.argv) > argi and os.path.exists(sys.argv[argi]):
        return sys.argv[argi]
    kc = os.environ.get("ASB_KC")
    if not kc:
        sys.exit("%s: pass a kernel collection as an argument or set ASB_KC"
                 % os.path.basename(sys.argv[0]))
    return kc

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

macho = sys.argv[1]
buf = open(macho, 'rb').read()
segs = segments(buf); BASE = segs[0][1]
TE = [s for s in segs if s[0] == '__TEXT_EXEC'][0]
tlo, thi = TE[1], TE[1] + TE[2]

here = os.path.dirname(os.path.abspath(__file__))
symcache = os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(here), 'state', '.syms.cache')
A, N = [], []
VT = []                      # (va, name) for __ZTV* symbols, to compute slot offsets
for line in open(symcache):
    a, t, n = line.split(' ', 2)
    n = n.rstrip('\n')
    if t in ('T', 't', 'S', 's', 'D', 'd'):
        v = int(a, 16)
        A.append(v); N.append(n)
        if n.startswith('__ZTV'):
            VT.append((v, n))
o = sorted(range(len(A)), key=lambda i: A[i]); A = [A[i] for i in o]; N = [N[i] for i in o]
VT.sort()
VTA = [v for v, _ in VT]
def sym(va):
    i = bisect.bisect_right(A, va) - 1
    if i < 0: return '0x%x' % va
    if A[i] == va: return N[i]
    if va - A[i] > 0x40000: return '0x%x' % va
    return '%s+0x%x' % (N[i], va - A[i])
def vtable_of(slotva):
    i = bisect.bisect_right(VTA, slotva) - 1
    if i < 0: return None, None
    v, n = VT[i]
    d = slotva - v
    if d > 0x4000: return None, None
    return n, d

cache = _asb_state('.vtdisc.cache')

def build():
    rows = []
    for name, vm, vs, fo, fs in segs:
        if name not in ('__DATA_CONST', '__DATA', '__DATA_SPTM'):
            continue
        n = fs // 8
        words = struct.unpack_from('<%dQ' % n, buf, fo)
        for i, raw in enumerate(words):
            if not (raw >> 63) & 1:          # auth bit
                continue
            tgt = BASE + (raw & 0xFFFFFFFF)
            if not (tlo <= tgt < thi):
                continue
            disc = (raw >> 32) & 0xFFFF
            if disc == 0:
                continue
            rows.append((disc, vm + i * 8, tgt))
    rows.sort()
    with open(cache, 'w') as f:
        for disc, slot, tgt in rows:
            f.write('%04x %x %x\n' % (disc, slot, tgt))
    return rows

if '--build' in sys.argv or not os.path.exists(cache):
    rows = build()
    print('// built %s: %d auth\'d code pointers indexed by discriminator' % (cache, len(rows)))
    if '--build' in sys.argv:
        sys.exit(0)

IDX = {}
for line in open(cache):
    d, s, t = line.split()
    IDX.setdefault(int(d, 16), []).append((int(s, 16), int(t, 16)))

if '--sym' in sys.argv:
    want = sys.argv[sys.argv.index('--sym') + 1]
    for disc, lst in sorted(IDX.items()):
        for slot, tgt in lst:
            if want in sym(tgt):
                vn, vo = vtable_of(slot)
                print('disc 0x%04x  slot 0x%x  %s  [%s + 0x%x]'
                      % (disc, slot, sym(tgt), vn or '?', vo or 0))
    sys.exit(0)

disc = int(sys.argv[2], 16)
vtoff = int(sys.argv[3], 16) if len(sys.argv) > 3 and sys.argv[3].startswith('0x') else None
lst = IDX.get(disc, [])
print('// disc 0x%04x: %d vtable slot(s)%s'
      % (disc, len(lst), '' if vtoff is None else '  (filtering on vptr+0x%x)' % vtoff))
seen = set()
for slot, tgt in lst:
    vn, vo = vtable_of(slot)
    if vtoff is not None and vo is not None and vo != vtoff + 0x10:
        continue
    key = (tgt, vn)
    if key in seen: continue
    seen.add(key)
    print('  0x%x  %-60s  [%s + 0x%x]' % (tgt, sym(tgt), vn or '?', vo or 0))
if vtoff is not None and not seen:
    print('  (nothing at that vtable offset; rerun without it)')
