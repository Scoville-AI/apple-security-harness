#!/usr/bin/env python3
"""Per-selector CALL SHAPE metadata for every recovered dispatch table -- the input a
dynamic harness needs so its calls are not all rejected at the dispatch layer.

IOUserClient2022::dispatchExternalMethod rejects a call whose scalarInputCount or
structureInputSize does not equal the table's declared value (unless the declared value is
kIOUCVariableStructureSize = 0xffffffff).  So a fuzzer that guesses shapes spends almost all
its calls getting kIOReturnBadArgument.  This emits the declared shape per selector, so the
harness can call with a shape that is ACCEPTED and then fuzz the contents.

IOExternalMethodDispatch2022, 40 B: { fn, u32 checkScalarInputCount, u32 checkStructureInputSize,
u32 checkScalarOutputCount, u32 checkStructureOutputSize, u8 allowAsync, pad, const char *
checkEntitlement }.   VAR = 0xffffffff = no check on that field.

usage: python3 -I tools/ucmeta.py <macho> [scan/dispatch-tables.txt] > scan/uc-callshapes.txt
output: <userClientClass> <tableVA> <sel> <handlerVA> <scalarIn> <structIn> <scalarOut> <structOut> <entitlement|-> <handlerSym>
"""
import sys, re, struct, bisect, os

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
def va2off(segs, va):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr+vmsize and va-vmaddr < filesize:
            return fileoff + (va-vmaddr)
    return None

macho = sys.argv[1]
tbl = sys.argv[2] if len(sys.argv) > 2 else _asb_scan('dispatch-tables.txt')
buf = open(macho, 'rb').read()
segs = segments(buf); BASE = segs[0][1]
TE = [s for s in segs if s[0] == '__TEXT_EXEC'][0]
tlo, thi = TE[1], TE[1]+TE[2]

A, N = [], []
for line in open((os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))):
    a, t, n = line.split(' ', 2)
    if t in ('T', 't', 'S', 's'):
        A.append(int(a, 16)); N.append(n.rstrip('\n'))
o = sorted(range(len(A)), key=lambda i: A[i]); A = [A[i] for i in o]; N = [N[i] for i in o]
def sym(va):
    i = bisect.bisect_right(A, va) - 1
    if i < 0: return ''
    return N[i] if A[i] == va else '%s+0x%x' % (N[i], va-A[i])
def deref(va):
    f = va2off(segs, va)
    if f is None: return None
    raw = struct.unpack_from('<Q', buf, f)[0]
    if raw == 0: return 0
    return BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))
def cstr(va):
    f = va2off(segs, va)
    if f is None: return '-'
    e = buf.index(b'\0', f)
    return buf[f:e].decode('utf-8', 'replace') or '-'

CLS = re.compile(r'^__ZN(\d+)([A-Za-z0-9_]+)')
def cls_of(symname):
    m = CLS.match(symname)
    if not m: return '?'
    n = int(m.group(1))
    return m.group(2)[:n]

rows = []
for line in open(tbl):
    m = re.match(r'\s*(\d+)\s+(\d+)\s+(\d+)\s+(0x[0-9a-f]+)\s+(\S+)', line)
    if not m: continue
    sels, tva = int(m.group(1)), int(m.group(4), 16)
    names = []
    for sel in range(sels):
        ea = tva + 40*sel
        fo = va2off(segs, ea)
        if fo is None: continue
        fn = deref(ea)
        sc, si, so, sos = struct.unpack_from('<4I', buf, fo+8)
        entv = deref(ea+32)
        ent = cstr(entv) if entv and not (tlo <= entv < thi) else '-'
        s = sym(fn) if fn else ''
        if s: names.append(s)
        rows.append((tva, sel, fn or 0, sc, si, so, sos, ent, s))
    # name the table by the commonest class among its handler symbols
    cands = {}
    for s in names:
        c = cls_of(s)
        if c != '?': cands[c] = cands.get(c, 0) + 1
    cname = max(cands, key=cands.get) if cands else '?'
    for i in range(len(rows)-sels, len(rows)):
        if i >= 0: rows[i] = (cname,) + rows[i]

def f(v): return 'VAR' if v == 0xffffffff else str(v)
print('# class tableVA sel handlerVA scalarIn structIn scalarOut structOut entitlement handlerSym')
for r in rows:
    if len(r) != 10: continue
    cname, tva, sel, fn, sc, si, so, sos, ent, s = r
    print('%s 0x%x %d 0x%x %s %s %s %s %s %s'
          % (cname, tva, sel, fn, f(sc), f(si), f(so), f(sos), ent, s or '-'))
