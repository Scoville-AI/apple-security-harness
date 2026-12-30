#!/usr/bin/env python3
"""setProperties type-confusion triage.

usage: python3 -I tools/propscan.py <macho> 0xVA [nbytes]

`setProperties(OSObject*)` receives a caller-built OSDictionary (IORegistryEntry-
SetCFProperties -> OSUnserializeXML -> dict). The classic IOKit bug is pulling a
value out with getObject() and using it WITHOUT OSDynamicCast, i.e. without a
call to OSMetaClassBase::safeMetaCast: the caller then substitutes a different
class and the driver's field reads / virtual calls land on the wrong object.

Counts, per function, calls to getObject-like lookups vs safeMetaCast, resolving
cross-kext GOT stubs (adrp/add/ldr/braa) and virtual calls: a `blraa` whose PAC
discriminator is the one a getObject/getProperty vtable slot is signed with.  A
discriminator is a 16-bit hash, so a rare collision can over-count.  getObject > 0 with safeMetaCast == 0
is the shape to read by hand.
"""
import sys, os, struct, bisect, re, capstone

macho, va = sys.argv[1], int(sys.argv[2], 16)
n = int(sys.argv[3], 0) if len(sys.argv) > 3 else None    # None: up to the next symbol
buf = open(macho, 'rb').read()
ncmds = struct.unpack_from('<I', buf, 16)[0]; off = 32; segs = []
for _ in range(ncmds):
    cmd, cs = struct.unpack_from('<2I', buf, off)
    if cmd == 0x19:
        segs.append((buf[off+8:off+24].rstrip(b'\0').decode(),)
                    + struct.unpack_from('<4Q', buf, off+24))
    off += cs
BASE = segs[0][1]
TE = [s for s in segs if s[0] == '__TEXT_EXEC'][0]
tlo, thi = TE[1], TE[1]+TE[2]
def va2off(v):
    for nm, vm, vs, fo, fs in segs:
        if vm <= v < vm+vs and v-vm < fs: return fo+(v-vm)
def deref(v):
    f = va2off(v)
    return None if f is None else BASE + (struct.unpack_from('<Q', buf, f)[0]
                                          & (0xFFFFFFFF if (struct.unpack_from('<Q',buf,f)[0]>>63)&1
                                             else 0xFFFFFFFFF))
A, N = [], []
VTAB = []                        # vtable start addresses, for the discriminator set
for line in open((os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))):
    a, t, nm = line.split(' ', 2)
    if t in ('T','t','S','s'): A.append(int(a,16)); N.append(nm.rstrip('\n'))
    if nm.rstrip('\n') in ('__ZTV12OSDictionary', '__ZTV15IORegistryEntry'): VTAB.append(int(a,16))
o = sorted(range(len(A)), key=lambda i: A[i]); A=[A[i] for i in o]; N=[N[i] for i in o]
def sym(v):
    i = bisect.bisect_right(A, v)-1
    if i < 0 or v-A[i] > 0x40000: return '0x%x' % v
    return N[i] if A[i]==v else '%s+0x%x' % (N[i], v-A[i])

md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail=False
def resolve_stub(v):
    f = va2off(v)
    if f is None: return v
    ii = list(md.disasm(buf[f:f+16], v))
    if len(ii)==4 and ii[0].mnemonic=='adrp' and ii[1].mnemonic=='add' \
       and ii[2].mnemonic=='ldr' and ii[3].mnemonic in ('braa','br','braaz'):
        try:
            page=int(ii[0].op_str.split(',')[1].strip(),16)
            imm=int(ii[1].op_str.split('#')[1],0)
        except (ValueError,IndexError): return v
        t = deref(page+imm)
        if t and tlo<=t<thi: return t
    return v

GETDISC = {}                     # discriminator -> lookup method it reaches
for vt in VTAB:
    p = va2off(vt) + 16          # past offset-to-top and typeinfo
    while True:
        raw = struct.unpack_from('<Q', buf, p)[0]
        if not raw >> 63: break
        s = sym(BASE + (raw & 0xFFFFFFFF))
        if re.search(r'9getObjectE|11getPropertyE', s): GETDISC[(raw >> 32) & 0xFFFF] = s
        p += 8
if not GETDISC:
    sys.exit('propscan: no getObject/getProperty vtable slot found; virtual lookups would be '
             'invisible, so a zero would mean nothing')

f = va2off(va)
if f is None: sys.exit('propscan: 0x%x is not mapped in this collection' % va)
if n is None:
    i = bisect.bisect_right(A, va)
    n = min(A[i]-va if i < len(A) else 0x4000, 0x4000)
getobj=[]; casts=[]; others=[]; movk={}
for ins in md.disasm(buf[f:f+n], va):
    if ins.mnemonic == 'movk' and 'lsl #48' in ins.op_str:
        r, d = re.match(r'x(\d+), #(0x[0-9a-f]+|\d+)', ins.op_str).groups()
        movk[r] = int(d, 0); continue
    if ins.mnemonic == 'blraa':
        d = movk.get(ins.op_str.split(', x')[-1])
        if d in GETDISC: getobj.append((ins.address, GETDISC[d] + ' [virt]'))
        continue
    if ins.mnemonic != 'bl': continue
    try: t = resolve_stub(int(ins.op_str,16))
    except ValueError: continue
    s = sym(t)
    if 'getObject' in s or 'getProperty' in s: getobj.append((ins.address,s))
    elif 'safeMetaCast' in s or 'metaCast' in s: casts.append((ins.address,s))
    else: others.append(s)
print('%s' % sym(va))
print('  getObject/getProperty calls : %d' % len(getobj))
print('  safeMetaCast (OSDynamicCast): %d' % len(casts))
if getobj and not casts:
    print('  *** getObject WITHOUT any OSDynamicCast -- READ BY HAND ***')
for a_,s in getobj[:6]: print('    get  0x%x %s' % (a_, s[:70]))
