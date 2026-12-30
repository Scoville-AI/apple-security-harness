#!/usr/bin/env python3
"""Recover IOKit dispatch from hand-rolled `externalMethod` OVERRIDES.

Why this exists: `dispscan.py` finds `IOExternalMethodDispatch2022` *arrays* only.
A driver that overrides externalMethod and dispatches by hand -- a switch, an
if/else chain, a single *inline* dispatch struct, or a command-gate trampoline --
is invisible to it, so it never reaches scan/dispatch-tables.txt, never reaches
scan/handlers.txt, and never reaches any sweep keyed off those files.

usage:
  python3 -I tools/emscan.py <macho>                 # classify every override
  python3 -I tools/emscan.py <macho> --class <Name>  # one class, verbose
  python3 -I tools/emscan.py <macho> --handlers      # emit "<va> <sym>" dispatcher list

What it reports per class:
  SELBOUND  the selector bound found in the override (cmp wSel,#imm), or NONE
  DISPATCH  how it dispatches, one of:
              TABLE2022  calls super/dispatchExternalMethod with an array
              INLINE     an inline IOExternalMethodDispatch struct (name ends Dispatch)
              GATE       hands a pacia-signed code pointer to a command gate (runAction);
                         the real dispatcher is that action -- followed one level
              CALL       tail/direct call into a handle*/dispatch*/*Selector function
              INLINE-SW  dispatches inside the override itself (switch / if-else)
              SUPER      delegates to the superclass only
  TARGET    the VA of the function that actually dispatches -- the thing to sweep

NOTE the security point: when a driver does NOT go through a dispatch struct,
IOUserClient2022::dispatchExternalMethod never runs, so checkScalarInputCount /
checkStructureInputSize NEVER RUN. The handler must validate args->structureInputSize
itself. That is a much weaker default than the table path.
"""
import sys, re, struct, bisect, os, subprocess

LC_SEGMENT_64 = 0x19

def segments(buf):
    ncmds = struct.unpack_from('<I', buf, 16)[0]
    off, segs = 32, []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<2I', buf, off)
        if cmd == LC_SEGMENT_64:
            segs.append((buf[off+8:off+24].rstrip(b'\0').decode(),) + struct.unpack_from('<4Q', buf, off+24))
        off += cmdsize
    return segs

def va2off(segs, va):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr+vmsize and va-vmaddr < filesize:
            return fileoff + (va-vmaddr)
    return None

macho = sys.argv[1]
ONECLASS = None
if '--class' in sys.argv:
    ONECLASS = sys.argv[sys.argv.index('--class')+1]
EMIT = '--handlers' in sys.argv

buf = open(macho, 'rb').read()
segs = segments(buf); BASE = segs[0][1]
TE = [s for s in segs if s[0] == '__TEXT_EXEC'][0]
tlo, thi = TE[1], TE[1] + TE[2]

cache = (os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))
A, N, ALL = [], [], {}
for line in open(cache):
    a, t, n = line.split(' ', 2)
    va = int(a, 16); n = n.rstrip('\n')
    ALL[va] = n
    if t in ('T', 't', 'S', 's'):   # nm types the fileset kernel's text symbols 'S'
        A.append(va); N.append(n)
o = sorted(range(len(A)), key=lambda i: A[i]); A = [A[i] for i in o]; N = [N[i] for i in o]

def sym(va):
    i = bisect.bisect_right(A, va) - 1
    if i < 0: return '0x%x' % va
    return N[i] if A[i] == va else '%s+0x%x' % (N[i], va - A[i])
def nextsym(va):
    i = bisect.bisect_right(A, va)
    return A[i] if i < len(A) else va + 0x800

# demangle in one batch
def strip1(n):
    return n[1:] if n.startswith('_') else n

def demangle_all(names):
    p = subprocess.run(['c++filt'], input='\n'.join(names), capture_output=True, text=True)
    return dict(zip(names, p.stdout.splitlines()))

# every externalMethod override that is CODE
cands = []
for va, n in ALL.items():
    if 'externalMethod' not in n: continue
    if not (tlo <= va < thi): continue           # data symbols (inline structs) excluded
    if '.cold.' in n: continue
    cands.append((va, strip1(n)))
dm = demangle_all([n for _, n in cands])
classes = {}
for va, n in cands:
    d = dm.get(n, n)
    m = re.match(r'(.+?)::externalMethod\(unsigned', d)
    if not m: continue
    cls = m.group(1)
    if '::' in cls or cls.startswith('invocation'): 
        pass
    classes.setdefault(cls, []).append(va)

import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail = False

def disasm(va, cap=0x4000):
    end = min(nextsym(va), va + cap)
    f = va2off(segs, va)
    if f is None: return []
    return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(buf[f:f+(end-va)], va)]

DISPNAME = re.compile(r'[Dd]ispatch(es)?$|Dispatch[A-Za-z0-9_]*$')
FOLLOW   = re.compile(r'handle|[Ss]elector|dispatch|Dispatch|externalMethod')

def analyse(va, depth=0):
    """returns (kind, target_va, selbound, notes)"""
    ins = disasm(va)
    if not ins: return ('EMPTY', None, None, [])
    adrp = {}            # reg -> page
    addr = {}            # reg -> resolved address
    selregs = {1}        # w1 = selector on entry
    bound = None
    notes = []
    inline, gate, call, super_, table = None, None, None, False, None
    for a, m, o in ins:
        # track adrp/add address materialisation
        if m == 'adrp':
            r = re.match(r'x(\d+), (0x[0-9a-f]+)', o)
            if r: adrp[int(r.group(1))] = int(r.group(2), 16); addr.pop(int(r.group(1)), None)
        elif m == 'add':
            r = re.match(r'x(\d+), x(\d+), #(0x[0-9a-f]+|\d+)', o)
            if r:
                d_, s_ = int(r.group(1)), int(r.group(2))
                if s_ in adrp:
                    addr[d_] = adrp[s_] + int(r.group(3), 0)
        elif m == 'mov':
            r = re.match(r'[wx](\d+), [wx](\d+)$', o)
            if r:
                d_, s_ = int(r.group(1)), int(r.group(2))
                if s_ in selregs: selregs.add(d_)
                elif d_ in selregs and d_ != s_: selregs.discard(d_)
                if s_ in addr: addr[d_] = addr[s_]
        elif m == 'cmp':
            r = re.match(r'w(\d+), #(0x[0-9a-f]+|\d+)', o)
            if r and int(r.group(1)) in selregs:
                v = int(r.group(2), 0)
                if bound is None or v > bound: bound = v
        elif m in ('pacia', 'paciza'):
            r = re.match(r'x(\d+)', o)
            if r and int(r.group(1)) in addr:
                t = addr[int(r.group(1))]
                if tlo <= t < thi: gate = gate or t
        elif m in ('bl', 'b'):
            try: t = int(o, 16)
            except ValueError: continue
            s = sym(t)
            if 'dispatchExternalMethod' in s or 'IOUserClient2022' in s: table = True
            if 'externalMethod' in s:
                if t != va: super_ = True
            if FOLLOW.search(s) and t != va and 'externalMethod' not in s:
                call = call or t
        # inline dispatch struct: an address that resolves to a *Dispatch data symbol
        for r_, t in list(addr.items()):
            # a function-local symbol's mangled name carries its function's own signature,
            # which contains `IOExternalMethodDispatch`: a log format string is not a table
            if t in ALL and '_os_log_fmt' not in ALL[t] \
               and DISPNAME.search(strip1(ALL[t])) and not (tlo <= t < thi):
                inline = inline or t
    if inline:  return ('INLINE', inline, bound, notes)
    if gate:
        if depth < 1:
            k2, t2, b2, n2 = analyse(gate, depth+1)
            return ('GATE', t2 if t2 else gate, bound if bound is not None else b2,
                    ['gate action 0x%x -> %s' % (gate, sym(t2 if t2 else gate))])
        return ('GATE', gate, bound, notes)
    if call:
        if depth < 1:
            k2, t2, b2, n2 = analyse(call, depth+1)
            return ('CALL', t2 if (t2 and k2 in ('INLINE','GATE','CALL')) else call,
                    bound if bound is not None else b2, ['-> %s' % sym(call)])
        return ('CALL', call, bound, notes)
    if table:   return ('TABLE2022', va, bound, notes)
    if super_ and bound is None: return ('SUPER', va, bound, notes)
    return ('INLINE-SW', va, bound, notes)

targets = {}
rows = []
for cls in sorted(classes):
    if ONECLASS and ONECLASS not in cls: continue
    for va in sorted(classes[cls]):
        kind, tgt, bound, notes = analyse(va)
        rows.append((cls, va, kind, tgt, bound, notes))
        # --handlers feeds code scanners: when the target is a table (data), emit the override
        code = tgt if tgt and tlo <= tgt < thi else va
        targets[code] = '%s [%s]' % (sym(code), cls)

if EMIT:
    for t in sorted(targets):
        print('0x%x %s' % (t, targets[t]))
else:
    print('// %d externalMethod overrides in %d classes' % (sum(len(v) for v in classes.values()), len(classes)))
    print('// %-44s %-10s %-9s %s' % ('CLASS', 'DISPATCH', 'SELBOUND', 'TARGET (what to sweep)'))
    for cls, va, kind, tgt, bound, notes in rows:
        b = ('0x%x' % bound) if bound is not None else 'NONE'
        print('%-46s %-10s %-9s 0x%x %s' % (cls[:46], kind, b, tgt or 0, sym(tgt) if tgt else ''))
        for n in notes:
            if ONECLASS: print('    // %s' % n)
    from collections import Counter
    c = Counter(k for _, _, k, _, _, _ in rows)
    print('//')
    for k, v in c.most_common(): print('// %-10s %d' % (k, v))
