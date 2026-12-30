#!/usr/bin/env python3
"""An UNTRUSTED LENGTH with a ONE-SIDED bound check, used as the size of a copy into a
fixed-size buffer.

Correct code folds a two-sided bound into one compare:

    sub  w13, w3, #MIN
    cmp  w12, w13, uxth
    b.hs <reject>               ; (x - min) >= (max - min)  =>  out of range, BOTH sides

The defect checks only the minimum:

    cmp  w2, w16, uxth          ; minimum length vs untrusted length
    b.hi <reject>               ; LOWER BOUND ONLY -- no maximum

so an oversized length is accepted and reaches the copy size.

THE DISCRIMINATOR IS TWO-SIDED vs ONE-SIDED, and it is mechanically detectable.  That is what this
scans for.  Note the difference from allocscan.py, which models count arithmetic reaching an
ALLOCATOR; this models a length reaching a COPY into a fixed-size destination.

usage: python3 -I tools/lencheck.py <macho> 0xLO 0xHI --bounds <fnbounds.txt> [--all] [--min-len-off N]
  --all also prints the BOTH-sided (i.e. correctly checked) rows, for calibration.
"""
import sys, re, struct, bisect, os

LC = 0x19
def segments(buf):
    n = struct.unpack_from('<I', buf, 16)[0]; off, segs = 32, []
    for _ in range(n):
        c, cs = struct.unpack_from('<2I', buf, off)
        if c == LC:
            segs.append((buf[off+8:off+24].rstrip(b'\0').decode(),)
                        + struct.unpack_from('<4Q', buf, off+24))
        off += cs
    return segs
def va2off(segs, va):
    for nm, vm, vs, fo, fs in segs:
        if vm <= va < vm+vs and va-vm < fs: return fo + (va-vm)
    return None

HERE = os.path.dirname(os.path.abspath(__file__))
macho, lo, hi = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16)
SHOW_ALL = '--all' in sys.argv
BF = sys.argv[sys.argv.index('--bounds')+1] if '--bounds' in sys.argv else None
buf = open(macho, 'rb').read(); segs = segments(buf); BASE = segs[0][1]

A, N, GA, GN = [], [], [], []
for line in open((os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))):
    a, t, n = line.split(' ', 2)
    if t in ('T', 't', 'S', 's'):
        v = int(a, 16); nm = n.rstrip('\n')
        GA.append(v); GN.append(nm)
        if lo <= v < hi: A.append(v); N.append(nm)
o = sorted(range(len(A)), key=lambda i: A[i]); A = [A[i] for i in o]; N = [N[i] for i in o]
o = sorted(range(len(GA)), key=lambda i: GA[i]); GA = [GA[i] for i in o]; GN = [GN[i] for i in o]
def sym(va):
    i = bisect.bisect_right(GA, va) - 1
    if i < 0: return '-'
    return GN[i] if GA[i] == va else '%s+0x%x' % (GN[i], va-GA[i])

BOUNDS = []
if BF:
    for l in open(BF):
        if l.startswith('#') or not l.strip(): continue
        v = int(l.split()[0], 16)
        if lo <= v < hi: BOUNDS.append(v)
    BOUNDS.sort()
if not BOUNDS: BOUNDS = list(A)

import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail = False
def disasm(data, base):
    out, pos = [], 0
    while pos < len(data):
        got = 0
        for i in md.disasm(bytes(data[pos:]), base+pos):
            out.append((i.address, i.mnemonic, i.op_str)); got += 1
        pos += got*4
        if pos < len(data): pos += 4
    return out
ins = disasm(buf[va2off(segs, lo):va2off(segs, lo)+(hi-lo)], lo)
pos_of = {a: k for k, (a, m, o) in enumerate(ins)}

def deref(va):
    f = va2off(segs, va)
    if f is None: return None
    raw = struct.unpack_from('<Q', buf, f)[0]
    if raw == 0: return 0
    return BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))

# resolve a bl target through a kext __auth_stubs trampoline
_nc = {}
def callee(t):
    if t in _nc: return _nc[t]
    r = sym(t)
    # decode at the target itself: a kext's stubs usually lie outside the scanned range
    f = va2off(segs, t)
    stub = list(md.disasm(buf[f:f+16], t)) if f is not None else []
    if len(stub) == 4:
        (m0, o0), (m1, o1), _, (m3, o3) = [(x.mnemonic, x.op_str) for x in stub]
        if m0 == 'adrp' and m1 == 'add' and m3 in ('braa', 'br', 'braaz'):
            mp = re.match(r'x\d+, (0x[0-9a-f]+)', o0)
            mi = re.match(r'x\d+, x\d+, #(0x[0-9a-f]+|\d+)', o1)
            if mp and mi:
                tt = deref(int(mp.group(1), 16) + int(mi.group(1), 0))
                if tt: r = sym(tt)
    _nc[t] = r
    return r

COPY = re.compile(r'mem(cpy|move)|bcopy|_copy_from|_copy_to|__memcpy_chk|__memmove_chk|'
                  r'copyin$|copyout$|strncpy|strlcpy|bzero')
REG = re.compile(r'\b[wx](\d+)\b')
LOADLEN = ('ldrh', 'ldr', 'ldrb', 'ldurh', 'ldur', 'ldurb')
UNSIGNED_CC = ('hs', 'hi', 'ls', 'lo')   # a folded `sub #min` + ANY unsigned compare is the
                                         # two-sided range test; direction is just operand order
PROP = ('mov', 'add', 'sub', 'and', 'orr', 'lsl', 'lsr', 'uxth', 'uxtw', 'uxtb', 'sxth',
        'sxtw', 'madd', 'mul', 'csel', 'adds', 'subs', 'bfxil', 'ubfx', 'eor', 'mvn', 'neg')

rows = []
DBG = {'loads':0,'copies':0,'copies_tainted':0}
for bi, fs in enumerate(BOUNDS):
    fe = BOUNDS[bi+1] if bi+1 < len(BOUNDS) else hi
    p0, p1 = pos_of.get(fs), pos_of.get(fe, len(ins))
    if p0 is None: continue
    # taint: reg -> (origin VA, 'load site' label)
    lenreg = {}
    # per-origin: set of bound-check kinds seen, and whether a `sub #imm` folded check happened
    sides = {}
    folded = {}
    for k in range(p0, min(p1, len(ins))):
        a, m, o = ins[k]
        nums = [int(x) for x in REG.findall(o)]
        # a length load: a 16/8-bit field, or a 32-bit field, off a register base
        mm = re.search(r'\[\s*x(\d+)', o)
        if m in LOADLEN and mm and nums:
            d = nums[0]
            is_narrow = m in ('ldrh', 'ldrb', 'ldurh', 'ldurb') or o.lstrip().startswith('w')
            if is_narrow:
                off = 0
                mo = re.search(r'#(-?0x[0-9a-f]+|-?\d+)\s*\]', o)
                if mo: off = int(mo.group(1), 0)
                lenreg[d] = a
                DBG['loads'] += 1
                sides.setdefault(a, set()); folded.setdefault(a, False)
                continue
            lenreg.pop(d, None); continue
        # folded two-sided idiom: sub tmp, len, #imm   (then an unsigned compare)
        if m in ('sub', 'subs') and nums and len(nums) >= 2 and '#' in o and nums[1] in lenreg:
            folded[lenreg[nums[1]]] = True
            lenreg[nums[0]] = lenreg[nums[1]]
            continue
        # bound compares on the length
        if m in ('cmp', 'cmn', 'ccmp', 'subs', 'tst'):
            fam = [n for n in nums if n in lenreg]
            if fam:
                org = lenreg[fam[0]]
                # the condition of the consuming branch decides which side
                for j in range(k+1, min(k+4, len(ins))):
                    mj, oj = ins[j][1], ins[j][2]
                    if mj.startswith('b.'):
                        cc = mj[2:]
                        sides.setdefault(org, set())
                        if folded.get(org) and cc in UNSIGNED_CC:
                            sides[org] |= {'min', 'max'}      # folded two-sided
                        elif cc in ('hi', 'hs', 'gt', 'ge'):
                            sides[org].add('max')
                        elif cc in ('lo', 'ls', 'lt', 'le'):
                            sides[org].add('min')
                        else:
                            sides[org].add('eq')
                        break
                    if mj in ('cbz', 'cbnz'): break
            continue
        if m in PROP and nums:
            d = nums[0]
            src = [n for n in nums[1:] if n in lenreg]
            if src: lenreg[d] = lenreg[src[0]]
            elif d in lenreg: lenreg.pop(d, None)
            continue
        # the copy: length reaches x2 (size) of a copy routine
        if m == 'bl':
            try: t = int(o, 16)
            except ValueError: t = None
            nm = callee(t) if t is not None else '?'
            if t is not None and COPY.search(nm):
                DBG['copies'] += 1
                if 2 in lenreg: DBG['copies_tainted'] += 1
            if t is not None and COPY.search(nm) and 2 in lenreg:
                org = lenreg[2]
                sd = sides.get(org, set())
                # destination: a struct field or stack slot in x0 => fixed size
                dst = 'unknown'
                for j in range(max(p0, k-8), k):
                    aj, mj, oj = ins[j]
                    if mj == 'add' and re.match(r'x0,\s*(sp|x\d+),\s*#', oj):
                        dst = 'fixed(%s)' % oj.split(',')[1].strip()
                rows.append((a, org, sorted(sd), nm, dst, fs))
            for r in list(lenreg):
                if r <= 17: lenreg.pop(r, None)
            continue
        if nums and m not in ('cmp', 'cmn', 'tst') and not m.startswith('b'):
            lenreg.pop(nums[0], None)

print('// lencheck: %d insns in 0x%x-0x%x, %d function boundaries' % (len(ins), lo, hi, len(BOUNDS)))
nflag = 0
for a, org, sd, nm, dst, fs in rows:
    both = ('min' in sd and 'max' in sd)
    if both and not SHOW_ALL: continue
    if not both: nflag += 1
    print('%-9s 0x%-16x len@0x%-16x sides=%-14s dst=%-18s %-22s fn=%s'
          % ('ONESIDED' if not both else 'ok', a, org, ','.join(sd) or 'NONE', dst, nm[:22], sym(fs)))
print('// %d copies with a length that is NOT two-sided bounded (of %d length-fed copies)'
      % (nflag, len(rows)))
print('// diag: %d narrow length loads tainted, %d copy calls seen, %d of them with a tainted size'
      % (DBG['loads'], DBG['copies'], DBG['copies_tainted']))
if not DBG['copies']:
    sys.exit('lencheck: no copy call recognised in this range; the zero above is not a clean result')
