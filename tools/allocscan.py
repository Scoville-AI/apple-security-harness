#!/usr/bin/env python3
"""Count arithmetic feeding an allocation: `alloc(count * size)` where the product is
computed in 32-bit and can WRAP, after which a loop writes `count` elements into the
short buffer.

usage: python3 -I tools/allocscan.py <macho> 0xSTART 0xEND [--all] [--safe]

Why this shape survives -fbounds-safety: the span is constructed from the
*wrapped* size, so the compiler's bounds check agrees with the wrong length.  guardscan.py
(compare on an index) does not model it.

On arm64 the distinction is visible in the instruction width:

  mul  w8, w9, w10        32-bit product -> truncates at 2^32   WRAP
  lsl  w8, w9, #3         32-bit shift   -> truncates           WRAP
  madd w8, w9, w10, w11   32-bit         -> truncates           WRAP
  umull x8, w9, w10       widening       -> 64-bit result       SAFE  (the hardened form)
  mul  x8, x9, x10        64-bit product -> no realistic wrap   SAFE

A 32-bit result zero-extends into the allocator's size_t argument, so the allocation is
`(count * elemsize) mod 2^32` while the caller's `count` is unchanged.

Allocator size-argument positions are resolved by symbol; cross-kext calls go through GOT
stubs and are resolved through the slot.  For each hit the source registers are
checked for a preceding compare (a cap) in the same function, as guardscan.py does
-- rows with NO compare are the triage queue.
"""
import sys, re, struct, bisect, os

# --- FIX: capstone stops at the first undecodable word, so a
# single md.disasm() over a whole-kext range truncates SILENTLY.  Measured coverage of
# the old single pass: 33.6% of the AGX kext, 0.1% of the kernel's own __TEXT_EXEC.
# Resync 4 bytes past each bad word and continue; recovers ~100%.
def _disasm_resync(md, data, base, tuples=True):
    out = []
    mv = memoryview(data)
    pos, n = 0, len(data)
    while pos < n:
        got = 0
        for i in md.disasm(bytes(mv[pos:]), base + pos):
            out.append((i.address, i.mnemonic, i.op_str) if tuples else i)
            got += 1
        pos += got * 4
        if pos < n:
            pos += 4
    return out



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

macho, lo, hi = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16)
SHOW_ALL = '--all' in sys.argv
SHOW_SAFE = '--safe' in sys.argv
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
NAME2VA = {}
for i, a in enumerate(A):
    NAME2VA.setdefault(N[i], a)
def sym(va):
    i = bisect.bisect_right(A, va) - 1
    if i < 0: return '0x%x' % va
    if A[i] == va: return N[i]
    if va - A[i] > 0x40000: return '0x%x' % va
    return '%s+0x%x' % (N[i], va - A[i])

import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail = False

def deref(va):
    f = va2off(segs, va)
    if f is None: return None
    raw = struct.unpack_from('<Q', buf, f)[0]
    return BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))

_stub = {}
def resolve_stub(va):
    """adrp x17,page; add x17,x17,#imm; ldr x16,[x17]; braa x16,x17 -> real callee."""
    if va in _stub: return _stub[va]
    _stub[va] = va
    f = va2off(segs, va)
    if f is None: return va
    ii = list(md.disasm(buf[f:f+16], va))
    if len(ii) == 4 and ii[0].mnemonic == 'adrp' and ii[1].mnemonic == 'add' \
       and ii[2].mnemonic == 'ldr' and ii[3].mnemonic in ('braa', 'br', 'braaz'):
        try:
            page = int(ii[0].op_str.split(',')[1].strip(), 16)
            imm = int(ii[1].op_str.split('#')[1], 0)
        except (ValueError, IndexError):
            return va
        t = deref(page + imm)
        if t and tlo <= t < thi:
            _stub[va] = t
    return _stub[va]

# allocator -> which register carries the byte size
SIZE_ARG = {}
for nm, reg in (
    ('_kalloc_external', 0), ('_kalloc', 0),
    ('_kalloc_data_external', 0), ('_kalloc_data', 0),
    ('_kalloc_shared_data_external', 0), ('_kalloc_shared_data', 0),
    ('_kalloc_type_var_impl_external', 1), ('_kalloc_type_var_impl', 1),
    ('_kern_os_malloc_external', 0), ('_kern_os_malloc', 0),
    ('_IOMalloc_external', 0), ('_IOMalloc', 0),
    ('_IOMallocZero', 0), ('_IOMallocAligned', 0), ('_IOMallocContiguous', 0),
    ('_IOMallocPageable', 0), ('_IOMallocPageableZero', 0),
    ('_IOMallocData_external', 0), ('_IOMallocData', 0),
    ('_IOMallocZeroData_external', 0), ('_IOMallocZeroData', 0),
    ('_IOMallocDataShareable_external', 0), ('_IOMallocDataShareable', 0),
    ('_IOMallocZeroDataShareable_external', 0), ('_IOMallocZeroDataShareable', 0),
    ('_IOMallocTypeVarImpl', 1),
):
    va = NAME2VA.get(nm)
    if va is not None: SIZE_ARG[va] = (reg, nm)

REG = re.compile(r'\b([wx])(\d+)\b')
CMPS = ('cmp', 'ccmp', 'subs', 'cmn', 'tst', 'ands')

off = va2off(segs, lo)
if off is None:
    print('range 0x%x not mapped' % lo); sys.exit(1)
ins = _disasm_resync(md, buf[off:off+(hi-lo)], lo)
pos_of = {a: k for k, (a, m, o) in enumerate(ins)}

# function start for each instruction, for compare-scoping
def func_start(va):
    i = bisect.bisect_right(A, va) - 1
    return A[i] if i >= 0 else lo

# taint: reg -> (sev, text, srcregs)
val = {}
hits = []
nsafe = 0

def srcregs(o):
    return {int(n) for w, n in REG.findall(o)}

for idx, (a, m, o) in enumerate(ins):
    rs = REG.findall(o)
    nums = [int(n) for w, n in rs]
    w0 = rs[0][0] if rs else 'x'

    # ---- allocation call: is the size argument a wrapped product?
    if m == 'bl':
        try: tgt = resolve_stub(int(o, 16))
        except ValueError: tgt = None
        if tgt in SIZE_ARG:
            reg, nm = SIZE_ARG[tgt]
            if reg in val:
                sev, text, src = val[reg]
                if sev == 'SAFE':
                    nsafe += 1
                    if SHOW_SAFE:
                        hits.append(('SAFE', a, nm, text, '', sym(a)))
                else:
                    # look back for ANY guard on a source register, within this function.
                    # The arm64 overflow-guard idiom is NOT a cmp: it is
                    #     lsr wT, wCount, #(32-log2(elemsize)) ; cbnz wT, bail
                    # which rejects exactly the counts whose shift would wrap. Also
                    # tbnz/tbz straight on the count, and and/ubfx + cbnz.
                    fs = func_start(a)
                    capped = ''
                    for j in range(idx - 1, -1, -1):
                        aj, mj, oj = ins[j]
                        if aj < fs: break
                        cr = srcregs(oj)
                        if not (cr & src):
                            continue
                        if mj in CMPS:
                            # skip only the same-register idiom `cmp x9, w9, sxtw`;
                            # `cmp w9, #imm` is an ordinary cap
                            if not (mj == 'cmp' and '#' not in oj and len(cr) == 1):
                                capped = 'GUARD cmp @0x%x  %s %s' % (aj, mj, oj)
                                break
                        elif mj in ('tbnz', 'tbz'):
                            capped = 'GUARD bittest @0x%x  %s %s' % (aj, mj, oj)
                            break
                        elif mj in ('lsr', 'asr', 'ubfx', 'and', 'bic'):
                            # is the result immediately tested?
                            dj = int(REG.match(oj.strip()).group(2)) \
                                if REG.match(oj.strip()) else None
                            if dj is not None:
                                for k2 in range(j + 1, min(j + 8, len(ins))):
                                    ak, mk, ok = ins[k2]
                                    if mk in ('cbz', 'cbnz', 'tbz', 'tbnz') \
                                       and dj in srcregs(ok):
                                        capped = ('GUARD shift-test @0x%x  %s %s  '
                                                  '-> @0x%x %s %s'
                                                  % (aj, mj, oj, ak, mk, ok))
                                        break
                            if capped:
                                break
                    hits.append((sev, a, nm, text, capped, sym(a)))
        for r in range(19): val.pop(r, None)
        continue
    if m in ('blraa', 'blr', 'blrab', 'blraaz'):
        for r in range(19): val.pop(r, None)
        continue

    if not nums:
        continue
    d = nums[0]

    # ---- 32-bit multiply / shift / multiply-add: WRAPS
    if m == 'mul' and w0 == 'w' and len(nums) == 3:
        val[d] = ('WRAP', 'mul w%d, w%d, w%d' % (d, nums[1], nums[2]),
                  {nums[1], nums[2]}); continue
    if m in ('madd', 'msub') and w0 == 'w' and len(nums) >= 3:
        val[d] = ('WRAP', '%s %s' % (m, o), set(nums[1:])); continue
    if m == 'lsl' and w0 == 'w' and '#' in o and len(nums) == 2:
        val[d] = ('WRAP', 'lsl w%d, w%d, %s' % (d, nums[1], o.split('#')[1]),
                  {nums[1]}); continue
    # 32-bit add/sub of a tainted or plain register: can still carry past 2^32
    if m in ('add', 'sub') and w0 == 'w' and len(nums) >= 2:
        if nums[1] in val and val[nums[1]][0] != 'SAFE':
            sev, text, src = val[nums[1]]
            val[d] = (sev, text + ' ; %s %s' % (m, o), src | set(nums[1:])); continue
        val[d] = ('ADD32', '%s %s' % (m, o), set(nums[1:])); continue

    # ---- widening / 64-bit forms: SAFE
    if m in ('umull', 'smull', 'umaddl', 'smaddl'):
        val[d] = ('SAFE', '%s %s' % (m, o), set(nums[1:])); continue
    if m == 'mul' and w0 == 'x':
        val[d] = ('SAFE', '%s %s' % (m, o), set(nums[1:])); continue
    if m == 'lsl' and w0 == 'x':
        if nums[1] in val:
            sev, text, src = val[nums[1]]
            val[d] = (sev, text + ' ; %s %s' % (m, o), src); continue
        val[d] = ('SAFE', '%s %s' % (m, o), set(nums[1:])); continue

    # ---- moves propagate (a 32-bit op already zeroed the top half)
    if m in ('mov', 'uxtw') and len(nums) == 2:
        s = nums[1]
        if s in val: val[d] = val[s]
        else: val.pop(d, None)
        continue

    val.pop(d, None)

print('// allocscan 0x%x-0x%x   %d instructions   %d allocator entry points known'
      % (lo, hi, len(ins), len(SIZE_ARG)))
wrap = [h for h in hits if h[0] == 'WRAP']
add32 = [h for h in hits if h[0] == 'ADD32']
print('// %d WRAP (32-bit product -> size), %d ADD32, %d SAFE (widening/64-bit)'
      % (len(wrap), len(add32), nsafe))
for label, group in (('WRAP', wrap), ('ADD32', add32 if SHOW_ALL else [])):
    if not group: continue
    print('\n==== %s' % label)
    for sev, a, nm, text, capped, fn in group:
        print('  0x%x  %-28s  %-44s  %s' % (a, nm, text, fn))
        print('        %s' % (capped if capped else '*** no compare on the count in this function ***'))
if SHOW_SAFE:
    for sev, a, nm, text, capped, fn in [h for h in hits if h[0] == 'SAFE']:
        print('  SAFE 0x%x  %-28s  %-44s  %s' % (a, nm, text, fn))
