#!/usr/bin/env python3
"""A CALLER-SUPPLIED SIZE used with no compare, and a
fixed-offset read of the caller's struct with no size check.

WHY NOTHING ELSE MODELS THIS.  On the hand-rolled `externalMethod` surface the driver overrides
the legacy 5-arg form and dispatches by hand, so `IOUserClient2022::dispatchExternalMethod` never
runs and **`checkScalarInputCount` / `checkStructureInputSize` never execute**.  The size fields
are therefore whatever the caller wrote, and `structureInput` is whatever length the caller
declared.  A pointer scan models the caller's data being used as a POINTER (+0x20/+0x30); it does
not model the caller's SIZE being used as a length, or a read past the end of a short struct.

Taint, interprocedural, call-aware:
  args            the register holding IOExternalMethodArguments* on entry (x2 for a legacy
                  5-arg externalMethod override; --argreg to change it)
  size38 / cnt28  ldr wD,[args,#0x38] structureInputSize / #0x28 scalarInputCount
  sIn / sclIn     ldr xD,[args,#0x30] structureInput / #0x20 scalarInput
  propagated through mov/add/sub/lsl/orr/and/mul/madd/ubfx/sxtw/uxtw, and ACROSS CALLS: at a
  `bl`, tainted x0..x7 are handed to the callee in the same registers, so a worker gets the taint
  in whatever register it actually receives it in -- which is the thing that made a per-callee
  `taintparams.py` register list unnecessary.

Reported shapes (a triage queue, NOT findings):
  LEN      a tainted size reaches the length argument of a copy/zero/alloc callee
  IDX      a tainted size is the index register of a memory access, or scales one
  LOOP     a tainted size is the trip count of a backward branch (loop bound)
  FIXREAD  ldr/str at [sIn,#imm] with imm >= --minoff, i.e. a field read at a fixed offset of
           the caller's struct.  Only interesting when the size was never compared, so the row
           carries CMP=no/yes for structureInputSize in the whole scanned closure.
Each row prints CMP=yes/no: whether ANY compare named a register holding that taint on the path.
CMP=no is the interesting half; CMP=yes still deserves a look, because the compare may be against
another caller-controlled value.

usage:
  python3 -I tools/argsize.py <macho> <list.txt> [--argreg N] [--depth N] [--cap N]
                              [--minoff N] [--all] [--quiet]
<list.txt>: lines of `0xVA [name]`, e.g. scan/em-openable-targets.txt or scan/em-workers.txt
            ('//' comments ignored).  --all also prints the CMP=yes rows.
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

macho, listfile = sys.argv[1], sys.argv[2]
def opt(flag, dflt):
    return int(sys.argv[sys.argv.index(flag)+1], 0) if flag in sys.argv else dflt
ARGREG  = opt('--argreg', 2)
RAWARGS = '--rawargs' in sys.argv
MAXDEP  = opt('--depth', 3)
CAP     = opt('--cap', 0x8000)
MINOFF  = opt('--minoff', 8)
SHOWALL = '--all' in sys.argv
QUIET   = '--quiet' in sys.argv

buf = open(macho, 'rb').read()
segs = segments(buf); BASE = segs[0][1]
TE = [s for s in segs if s[0] == '__TEXT_EXEC'][0]
tlo, thi = TE[1], TE[1] + TE[2]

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
    if i < 0: return '0x%x' % va
    return N[i] if A[i] == va else '%s+0x%x' % (N[i], va - A[i])
BOUNDS = []
if '--bounds' in sys.argv:
    for _l in open(sys.argv[sys.argv.index('--bounds')+1]):
        if _l.startswith('#') or not _l.strip(): continue
        BOUNDS.append(int(_l.split()[0], 16))
    BOUNDS.sort()

def nextsym(va):
    if BOUNDS:
        i = bisect.bisect_right(BOUNDS, va)
        return BOUNDS[i] if i < len(BOUNDS) else va + CAP
    i = bisect.bisect_right(A, va)
    return A[i] if i < len(A) else va + CAP
def deref(va):
    f = va2off(segs, va)
    if f is None: return None
    raw = struct.unpack_from('<Q', buf, f)[0]
    return BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))

VTIDX = {}
_vc = _asb_state('.vtdisc.cache')
if os.path.exists(_vc):
    for _l in open(_vc):
        _d, _sl, _t = _l.split()
        VTIDX.setdefault(int(_d, 16), set()).add(int(_t, 16))
MAXCAND = opt('--maxcand', 8)
TRACE = '--trace' in sys.argv

import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail = False

def _disasm_resync(data, base):
    """capstone stops at the first undecodable word and returns normally."""
    out, mv, pos, n = [], memoryview(data), 0, len(data)
    while pos < n:
        got = 0
        for i in md.disasm(bytes(mv[pos:]), base + pos):
            out.append((i.address, i.mnemonic, i.op_str)); got += 1
        pos += got * 4
        if pos < n: pos += 4
    return out

_fn_cache = {}
def body(fp):
    r = _fn_cache.get(fp)
    if r is None:
        end = min(nextsym(fp), fp + CAP)
        f = va2off(segs, fp)
        r = _disasm_resync(buf[f:f+(end-fp)], fp) if f is not None else []
        _fn_cache[fp] = r
    return r

# --- callee naming, with __auth_stubs resolved through the GOT
_name_cache = {}
def callee_name(t):
    r = _name_cache.get(t)
    if r is not None: return r
    r = sym(t)
    ins = body(t)[:4]
    if len(ins) == 4 and ins[0][1] == 'adrp' and ins[1][1] == 'add' \
       and ins[3][1] in ('braa', 'br', 'braaz'):
        mp = re.match(r'x\d+, (0x[0-9a-f]+)', ins[0][2])
        mi = re.match(r'x\d+, x\d+, #(0x[0-9a-f]+|\d+)', ins[1][2])
        if mp and mi:
            tt = deref(int(mp.group(1), 16) + int(mi.group(1), 0))
            if tt: r = sym(tt)
    _name_cache[t] = r
    return r

# length-argument register per callee family (x-number)
LENARG = [
    (re.compile(r'mem(cpy|move)|bcopy|copyin|copyout|copypast|memcpy_chk'), 2, 'len'),
    (re.compile(r'memset|__memset_chk'),                                   2, 'len'),
    (re.compile(r'bzero'),                                                 1, 'len'),
    (re.compile(r'kalloc_type_var_impl|kalloc_type_impl'),                 1, 'size'),
    (re.compile(r'kalloc_data|kalloc_ext|kheap_alloc|kalloc_external|'
                r'IOMalloc|OSMalloc|_MALLOC\b'),                           0, 'size'),
    (re.compile(r'IOMallocData|IOMallocZeroData|IOMallocAligned'),         0, 'size'),
]
def lenarg_for(name):
    for rx, reg, kind in LENARG:
        if rx.search(name): return reg, kind
    return None, None

# IOExternalMethodArguments, layout verified by hand
FIELD = {0x20: 'sclIn', 0x28: 'scalarInputCount', 0x30: 'sIn', 0x38: 'structureInputSize',
         0x40: 'sInDesc', 0x48: 'sclOut', 0x50: 'scalarOutputCount', 0x58: 'sOut',
         0x60: 'structureOutputSize', 0x68: 'sOutDesc'}
SIZES = ('structureInputSize', 'scalarInputCount', 'structureOutputSize', 'scalarOutputCount')
NOISE = re.compile(r'closeGate|openGate|RecursiveLock|current_thread|current_task|'
                   r'retain|release|panic|printf|IOLog|os_log|lck_|assert|free|'
                   r'OSMetaClass|getMetaClass|isInactive|_bzero')
REG   = re.compile(r'\b[wx](\d+)\b')
MEM   = re.compile(r'\[\s*x(\d+)')
MOFF  = re.compile(r'#(-?0x[0-9a-f]+|-?\d+)\s*\]')
MIDX  = re.compile(r'\[\s*x(\d+),\s*[wx](\d+)')
PROP  = ('mov', 'add', 'sub', 'orr', 'and', 'lsl', 'lsr', 'asr', 'mul', 'madd', 'ubfx',
         'sbfx', 'ubfiz', 'sxtw', 'uxtw', 'csel', 'sxth', 'uxth', 'neg', 'mneg', 'umull',
         'smull', 'eor', 'bic', 'adds', 'subs')
CMPS  = ('cmp', 'cmn', 'ccmp', 'ccmn', 'tst', 'subs', 'adds', 'cbz', 'cbnz', 'tbz', 'tbnz')

rows = []
fields_seen = set()
_seen_states = set()
visited = set()
followed = [0]
def scan(fp, taint, depth, chain, cmpseen):
    """taint: {regnum: label}; cmpseen: set of labels compared somewhere on the path"""
    key = (fp, tuple(sorted(taint.items())))
    if key in _seen_states or len(_seen_states) > 20000: return
    _seen_states.add(key)
    ins = body(fp)
    visited.add(fp)
    st = dict(taint)
    here = '%s' % sym(fp)
    movk48 = {}
    for pos, (a, m, o) in enumerate(ins):
        nums = [int(x) for x in REG.findall(o)]
        if m == 'movk' and 'lsl #48' in o and nums:
            try: movk48[nums[0]] = int(o.split('#')[1].split(',')[0], 0)
            except (ValueError, IndexError): pass
            continue

        # a compare naming a tainted register: the size IS bounded somewhere on this path
        if m in CMPS:
            for n_ in nums:
                if n_ in st: cmpseen.add(st[n_])

        # IDX: a tainted value is the index register of an access
        mi = MIDX.search(o)
        if (m.startswith('ld') or m.startswith('st')) and mi:
            ir = int(mi.group(2))
            if ir in st and st[ir] not in ('args', 'sIn', 'sclIn'):
                rows.append(('IDX', st[ir], a, m, o, here, chain))

        # FIXREAD: a field at a fixed offset of the caller's struct
        mm = MEM.search(o)
        if RAWARGS and (m.startswith('ld') or m.startswith('st')) and mm:
            b = int(mm.group(1))
            lab = st.get(b)
            if lab and lab.startswith('uap+'):
                rows.append(('DEREF', lab, a, m, o, here, chain))
        if (m.startswith('ld') or m.startswith('st')) and mm:
            b = int(mm.group(1))
            if st.get(b) == 'sIn':       # NOT sclIn: scalarInput is a fixed uint64_t[16]
                mo = MOFF.search(o)
                off = int(mo.group(1), 0) if mo else 0
                if off >= MINOFF:
                    rows.append(('FIXREAD', '%s+0x%x' % (st[b], off), a, m, o, here, chain))

        # `b <target outside this function>` = tail call: same registers, no clobber.
        if m == 'b':
            try: t = int(o, 16)
            except ValueError: t = None
            if t is not None and tlo <= t < thi and not (fp <= t < fp + len(ins)*4) \
               and depth < MAXDEP and st:
                followed[0] += 1
                scan(t, dict(st), depth+1, chain + ' ~> ' + callee_name(t), cmpseen)
            continue

        # `braa xT, xD` / `blraa` = C++ virtual call, resolved by PAC discriminator
        # (same index callgraph.py --virt uses).
        if m in ('braa', 'brab', 'blraa', 'blrab'):
            regs = [int(x) for x in REG.findall(o)]
            d = movk48.get(regs[1]) if len(regs) == 2 else None
            cands = [c for c in VTIDX.get(d, ()) if tlo <= c < thi] if d is not None else []
            tail = m.startswith('br')
            if cands and len(cands) <= MAXCAND and depth < MAXDEP:
                passed = dict(st) if tail else {r: st[r] for r in st if r <= 7}
                if passed:
                    for c in cands:
                        followed[0] += 1
                        scan(c, dict(passed), depth+1,
                             chain + (' ~virt> ' if tail else ' virt> ') + callee_name(c),
                             cmpseen)
            if not tail:
                for r in list(st):
                    if r <= 17: st.pop(r, None)
            continue

        if m == 'bl':
            try: t = int(o, 16)
            except ValueError: t = None
            if t is not None:
                cname = callee_name(t)
                lreg, kind = lenarg_for(cname)
                if lreg is not None and lreg in st and st[lreg] not in ('args', 'sIn', 'sclIn'):
                    rows.append(('LEN', '%s -> %s(%s=x%d)' % (st[lreg], cname, kind, lreg),
                                 a, m, o, here, chain))
                else:
                    passed = {r: st[r] for r in st if r <= 7}
                    if tlo <= t < thi and depth < MAXDEP and t != fp and passed:
                        followed[0] += 1
                        scan(t, passed, depth+1, chain + ' > ' + cname, cmpseen)
                    elif passed and depth == 0 and not NOISE.search(cname):
                        # the taint leaves our view here: record where it went, or a size
                        # used only inside an unvisited worker produces no row at all.
                        # Root frame only -- deeper frames mis-map x3..x7 into callees that
                        # take fewer arguments.
                        for r, lab in sorted(passed.items()):
                            if r <= 5 and (lab in SIZES or lab in ('sIn', 'sclIn')):
                                rows.append(('PASS', '%s -> %s(x%d)' % (lab, cname, r),
                                             a, m, o, here, chain))
            # caller-saved registers are gone after a call
            for r in list(st):
                if r <= 17: st.pop(r, None)
            continue

        # LOOP: a tainted value drives a backward conditional branch
        if m in ('cbnz', 'cbz') and nums and nums[0] in st and st[nums[0]] not in ('args',):
            try:
                if int(o.split(',')[-1].strip(), 16) <= a:
                    rows.append(('LOOP', st[nums[0]], a, m, o, here, chain))
            except ValueError: pass

        # `ldp xD1,xD2,[args,#0x30]` loads structureInput AND structureInputSize in ONE
        # instruction, because the two fields are adjacent.  Missing this hid the whole
        # shape on the first run: only 2 of 31 dispatchers produced a row.
        if m in ('ldp', 'ldnp') and mm and len(nums) >= 3:
            b = int(mm.group(1))
            mo = MOFF.search(o); off = int(mo.group(1), 0) if mo else 0
            wide = 8 if o.lstrip().startswith('x') else 4
            for k, d in enumerate(nums[:2]):
                st.pop(d, None)
                if st.get(b) == 'args':
                    f = FIELD.get(off + k*wide)
                    if f: fields_seen.add(f); st[d] = f
            continue

        if m in ('ldr', 'ldur', 'ldrb', 'ldrh', 'ldrsw') and mm:
            b = int(mm.group(1)); d = nums[0]
            mo = MOFF.search(o); off = int(mo.group(1), 0) if mo else 0
            if st.get(b) == 'args':
                if RAWARGS:
                    is64 = o.lstrip().startswith('x')
                    if is64 and m in ('ldr', 'ldur'):
                        lab = 'uap+0x%x' % off
                        fields_seen.add(lab); st[d] = lab; continue
                    st.pop(d, None); continue
                f = FIELD.get(off)
                if f:
                    fields_seen.add(f); st[d] = f; continue
            st.pop(d, None)
            continue

        if m in PROP and nums:
            d = nums[0]
            src = [st[n_] for n_ in nums[1:] if n_ in st]
            if src: st[d] = src[0]
            elif d in st: st.pop(d, None)
            continue

        if nums and m not in CMPS and not m.startswith('b'):
            st.pop(nums[0], None)

# ---------------------------------------------------------------- --classify
def classify(fp):
    """Does this override hand the work back to the generic path WITH a dispatch struct?

    That is the question the whole lead rests on.  emscan.py classified by dispatch STYLE,
    but several of these overrides are 13-instruction thunks that compute
    `x3 = &table[selector]`, bound the selector, and TAIL-CALL `super::externalMethod` --
    and `IOUserClient::externalMethod` runs checkScalarInputCount / checkStructureInputSize
    for a non-NULL dispatch.  Those classes are NOT in the sharp set, however they dispatch.
    """
    ins = body(fp)
    dreg = {}            # reg -> data address it holds (adrp page + add #imm), or 'scaled'
    selcmp = None        # immediate of a compare against the selector (w1)
    selcond = None       # the condition that consumes it: range (lo/ls/hs/hi) vs equality
    argfields = []       # args field loads done locally
    x3data = False
    exitkind, exitname = None, None
    st = {ARGREG: 'args', 1: 'sel'}
    movk48 = {}
    for a, m, o in ins:
        nums = [int(x) for x in REG.findall(o)]
        if m == 'movk' and 'lsl #48' in o and nums:
            try: movk48[nums[0]] = int(o.split('#')[1].split(',')[0], 0)
            except (ValueError, IndexError): pass
            continue
        if m == 'adrp' and nums:
            try: dreg[nums[0]] = int(o.split(',')[1].strip(), 16)
            except (ValueError, IndexError): dreg.pop(nums[0], None)
            continue
        if m in ('cmp', 'ccmp', 'subs') and '#' in o and nums and nums[0] in st \
           and st[nums[0]] == 'sel' and selcmp is None:
            try: selcmp = int(o.split('#')[1].split(',')[0], 0)
            except (ValueError, IndexError): pass
        if selcmp is not None and selcond is None:
            if m.startswith('b.'): selcond = m[2:]
            elif m.startswith('cs') and ',' in o: selcond = o.split(',')[-1].strip()
        mm = MEM.search(o)
        if m.startswith('ld') and mm and st.get(int(mm.group(1))) == 'args':
            mo = MOFF.search(o); off = int(mo.group(1), 0) if mo else 0
            f = FIELD.get(off)
            if f: argfields.append(f)
        if m in ('bl', 'b', 'braa', 'brab', 'blraa', 'blrab'):
            if m == 'b':
                try:
                    t = int(o, 16)
                    if fp <= t < fp + len(ins)*4: continue      # local branch, not an exit
                except ValueError: continue
            x3data = dreg.get(3)
            exitkind = m
            if m in ('bl', 'b'):
                try: exitname = callee_name(int(o, 16))
                except ValueError: exitname = '?'
            else:
                d = movk48.get(nums[1]) if len(nums) == 2 else None
                c = sorted(VTIDX.get(d, ())) if d is not None else []
                exitname = ('virt disc 0x%x -> %d candidates' % (d, len(c))) if d is not None \
                           else 'virt (disc unknown)'
                if len(c) == 1: exitname = callee_name(c[0])
            break
        if m in PROP and nums:
            d = nums[0]
            srcs = [n_ for n_ in nums[1:] if n_ in dreg]
            if srcs:
                base = dreg[srcs[0]]
                mi_ = re.search(r'#(0x[0-9a-f]+|\d+)\s*$', o)
                if m == 'add' and mi_ and isinstance(base, int):
                    dreg[d] = base + int(mi_.group(1), 0)
                else:
                    dreg[d] = base                      # scaled/copied: keep the base
            elif d in dreg: dreg.pop(d, None)
            src = [st[n_] for n_ in nums[1:] if n_ in st]
            if src: st[d] = src[0]
            elif d in st: st.pop(d, None)
            continue
        if nums and m not in CMPS and not m.startswith('b'):
            st.pop(nums[0], None); dreg.pop(nums[0], None)
    return selcmp, x3data, exitkind, exitname, sorted(set(argfields)), len(ins), selcond

roots = []
for line in open(listfile):
    if line.lstrip().startswith('//') or not line.strip(): continue
    m = re.match(r'\s*(0x[0-9a-f]+)\s*(.*)', line)
    if m: roots.append((int(m.group(1), 16), m.group(2).strip()))

if '--legacy' in sys.argv:
    # IOUserClient::externalMethod(sel, args, dispatch, target, ref) runs all four checks
    # when `dispatch` is non-NULL (iokit/Kernel/IOUserClient.cpp:6674-6706) -- EXCEPT where the
    # value is kIOUCVariableStructureSize (0xffffffff), which means "no check".  So for an
    # override that tail-calls super with x3 = &table[selector], the sharp selectors are
    # exactly the ones whose checkStructureInputSize is 0xffffffff.
    # Table: { fn, u32 checkScalarInputCount, u32 checkStructureInputSize,
    #          u32 checkScalarOutputCount, u32 checkStructureOutputSize } = 24 bytes.
    print('// argsize.py --legacy: 24-byte IOExternalMethodDispatch tables recovered from the'
          '\n// overrides that hand a dispatch struct to super.  dispscan.py cannot see these --'
          '\n// it strides the 40-byte 2022 layout.  VAR = kIOUCVariableStructureSize = no check.')
    rootlist = []
    for line in open(listfile):
        if line.lstrip().startswith('//') or not line.strip(): continue
        mm_ = re.match(r'\s*(0x[0-9a-f]+)\s*(.*)', line)
        if mm_: rootlist.append((int(mm_.group(1), 16), mm_.group(2).strip()))
    ntab = nsel = nvar = 0
    for fp, label in rootlist:
        selcmp, x3t, ek, en, fields, nins, selcond = classify(fp)
        if not isinstance(x3t, int): continue
        # The compare form decides the entry count: `b.lo`-style means selector < N, so N
        # entries; `b.eq`/`b.ne` means selector == N, so ONE entry at index N.  Getting this
        # wrong prints all-zero rows and hides live entries.  Probe a few past the bound and flag what is there.
        rng = selcond in ('lo', 'ls', 'hs', 'hi', 'cc', 'cs')
        if selcmp is None:
            sels, note = [0], 'no selector compare found -- probing entry 0 only'
        elif rng:
            sels, note = list(range(selcmp)), 'selector < %d' % selcmp
        else:
            sels, note = [selcmp], 'selector == %d (b.%s)' % (selcmp, selcond)
        probe = [x for x in range(max(sels) + 1, max(sels) + 5)]
        ntab += 1
        print('==== %-34s table 0x%x  (override 0x%x)  %s'
              % (label.split()[0], x3t, fp, note))
        for sel in sels + probe:
            ea = x3t + 24*sel
            eo = va2off(segs, ea)
            if eo is None: print('  sel %-3d <unmapped>' % sel); continue
            fn = deref(ea)
            sc, ss, oc, so = struct.unpack_from('<4I', buf, eo+8)
            def f(v): return 'VAR' if v == 0xffffffff else str(v)
            nsel += 1
            if ss == 0xffffffff: nvar += 1
            if fn and not (tlo <= fn < thi):
                if sel in probe: continue          # past the table: other data
                print('  sel %-3d <not a text pointer -- table ends here>' % sel); continue
            if not fn and sel in probe: continue
            print('  sel %-3d%s 0x%-16x scalarIn=%-4s structIn=%-5s scalarOut=%-4s structOut=%-5s %s'
                  % (sel, '*' if sel in probe else ' ', fn or 0, f(sc), f(ss), f(oc), f(so),
                     (sym(fn) if fn else '<NULL -> kIOReturnNoCompletion>')))
    print('// %d tables, %d selectors, %d with structureInputSize = VAR (no dispatch-layer check)'
          % (ntab, nsel, nvar))
    print('// rows marked * are PAST the selector bound this override compares -- live entries'
          '\n// there are reachable only through another path in the override, worth a look.')
    sys.exit(0)

if '--classify' in sys.argv:
    print('// argsize.py --classify  %d roots.  "x3=dispatch" means the override computes a'
          % len(open(listfile).readlines()))
    print('// dispatch-struct pointer and leaves -- IOUserClient::externalMethod then runs'
          '\n// checkScalarInputCount/checkStructureInputSize, so the class is NOT in the'
          '\n// no-automatic-size-check set however it dispatches.')
    rootlist = []
    for line in open(listfile):
        if line.lstrip().startswith('//') or not line.strip(): continue
        mm_ = re.match(r'\s*(0x[0-9a-f]+)\s*(.*)', line)
        if mm_: rootlist.append((int(mm_.group(1), 16), mm_.group(2).strip()))
    nsharp = 0
    for fp, label in rootlist:
        selcmp, x3data, ek, en, fields, nins, selcond = classify(fp)
        sharp = not isinstance(x3data, int)
        nsharp += sharp
        print('%-34s 0x%x  insns=%-5d selbound=%-6s x3table=%-20s exit=%-6s %-34s fields=%s  %s'
              % (label.split()[0][:34], fp, nins,
                 ('#%d' % selcmp) if selcmp is not None else 'NONE',
                 ('0x%x' % x3data) if isinstance(x3data, int) else '-', ek or '-',
                 (en or '-')[:34],
                 ','.join(fields) if fields else '-',
                 'SHARP' if sharp else 'checked-by-super'))
    print('// %d of %d roots are SHARP (no dispatch struct handed to the generic path)'
          % (nsharp, len(rootlist)))
    sys.exit(0)

print('// argsize.py  %d roots  argreg=x%d  depth=%d  cap=0x%x  minoff=%d'
      % (len(roots), ARGREG, MAXDEP, CAP, MINOFF))
nhit = 0
for fp, label in roots:
    rows.clear(); visited.clear(); _seen_states.clear(); fields_seen.clear(); followed[0] = 0
    cmpseen = set()
    scan(fp, {ARGREG: 'args'}, 0, '', cmpseen)
    seen = set()
    out = []
    for kind, what, a, m, o, where, chain in rows:
        key = (kind, what, a)
        if key in seen: continue
        seen.add(key)
        base = what.split(' ')[0].split('+')[0]
        cmp_ = 'yes' if base in cmpseen else 'no'
        if cmp_ == 'yes' and not SHOWALL: continue
        out.append('  %-7s CMP=%-3s %-40s 0x%x  %-6s %-28s %s%s'
                   % (kind, cmp_, what, a, m, o, where, chain if TRACE else ''))
    sizes = [f for f in fields_seen if f in SIZES]
    cmped = sorted(x for x in cmpseen if x in SIZES)
    flag = 'SIZE-NOCMP' if (sizes and not cmped) else ('size-cmp' if sizes else '-')
    if out or not QUIET:
        nhit += 1 if out else 0
        print('==== 0x%-16x %-11s fields=%-58s sizeCMP=%-30s rows=%-3d fns=%-3d calls=%-3d %s'
              % (fp, flag, ','.join(sorted(fields_seen)) or '-',
                 ','.join(cmped) or 'NONE', len(out), len(visited), followed[0], label[:70]))
        for l in out: print(l)
    elif out:
        nhit += 1
print('// %d of %d roots produced rows' % (nhit, len(roots)))
