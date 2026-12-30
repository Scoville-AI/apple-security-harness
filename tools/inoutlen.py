#!/usr/bin/env python3
"""An in/out length passed by address, trusted after the call.

This shape is worth its own scanner because a plain length check cannot see it:

    caller:
        sub  x3, x29, #0x40          ; &len   -- a stack slot, passed BY ADDRESS
        bl   lookup_and_copy         ;         -- callee writes a RAW input value back
        ...
        ldur w2, [x29, #-0x40]       ; read the length BACK
        bl   <memcpy>                ; and use it as a copy SIZE, with no clamp

The defect is not in either function alone: the callee sanitises the value for its own bounds
check and its own copy, then writes the UNSANITISED value into the caller's in/out slot, and the
caller trusts it.  So the detector is interprocedural by construction:

  (1) a stack slot's ADDRESS is handed to a call  (add xN,sp,#K / sub xN,x29,#K, N in 0..7)
  (2) after that call the SAME slot is read back with a narrow load
  (3) the loaded value reaches the size argument (x2) of a copy primitive
  (4) nothing between (2) and (3) clamps it -- no cmp/ccmp/csel/and/subs touching that register

Rule earned the hard way: "when a length is an in/out parameter, find out what the callee writes
back, not just what it copies."

usage: python3 -I tools/inoutlen.py <macho> 0xLO 0xHI --bounds <fnbounds> [--stubs <stubmap>] [--all]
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

macho = sys.argv[1]
LO, HI = int(sys.argv[2], 16), int(sys.argv[3], 16)
BOUNDS = sys.argv[sys.argv.index('--bounds')+1]
STUBS  = sys.argv[sys.argv.index('--stubs')+1] if '--stubs' in sys.argv else None
SHOWALL = '--all' in sys.argv

buf = open(macho, 'rb').read()
segs = segments(buf)
def va2off(va):
    for nm, vm, vs, fo, fs in segs:
        if vm <= va < vm+vs and va-vm < fs: return fo + (va-vm)
    return None

# ---- copy primitives: stub VA -> name (so a `bl <stub>` is recognisable) ----
COPY = {}
if STUBS:
    for ln in open(STUBS):
        p = ln.split()
        if len(p) >= 4 and re.search(r'_(memmove|memcpy|bcopy|copyin|copyout|strlcpy|strncpy)$', p[3]):
            COPY[int(p[0], 16)] = p[3]
# also accept direct symbol targets
syms = {}
for ln in open(_asb_syms_cache()):
    a, t, nn = ln.split(' ', 2)
    v = int(a, 16); nn = nn.strip()
    if t in 'TtSs':
        syms[v] = nn
        if re.fullmatch(r'_(memmove|memcpy|bcopy|copyin|copyout|strlcpy|strncpy)', nn):
            COPY[v] = nn

starts = sorted(int(l.split()[0], 16) for l in open(BOUNDS) if l.strip().startswith('0x'))
def fname(va):
    i = bisect.bisect_right(starts, va) - 1
    s = starts[i] if i >= 0 else va
    best = max((k for k in syms if k <= va), default=None)
    if best is not None and best >= s: return '%s+0x%x' % (syms[best], va-best) if va != best else syms[best]
    return (syms.get(s) or 'sub_%x' % s) + ('+0x%x' % (va-s) if va != s else '')
def fstart(va):
    i = bisect.bisect_right(starts, va) - 1
    return starts[i] if i >= 0 else None

import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN)
md.detail = False

o = va2off(LO)
code = buf[o:o+(HI-LO)]

# decode with resync so one bad word does not truncate a function
insns = []
pos = 0
while pos < len(code):
    got = False
    for ins in md.disasm(code[pos:], LO+pos):
        insns.append(ins); pos = ins.address - LO + 4; got = True
    if not got:
        pos += 4
idx = {ins.address: i for i, ins in enumerate(insns)}

# a kext reaches the kernel's copy routines through __auth_stubs: resolve each bl target's
# adrp/add/ldr/braa thunk through its GOT slot, so no per-build stub map is needed
def stub_target(t):
    f = va2off(t)
    q = [(x.mnemonic, x.op_str) for x in md.disasm(buf[f:f+16], t)] if f is not None else []
    if len(q) != 4 or (q[0][0], q[1][0]) != ('adrp', 'add') or q[3][0] not in ('braa', 'br', 'braaz'):
        return None
    g = va2off(int(q[0][1].split('#')[-1].split(', ')[-1], 0) + int(q[1][1].split('#')[1], 0))
    if g is None: return None
    raw = struct.unpack_from('<Q', buf, g)[0]
    return segs[0][1] + (raw & (0xFFFFFFFF if raw >> 63 else 0xFFFFFFFFF))

ncopy = 0
_seen = {}
for ins in insns:
    if ins.mnemonic != 'bl': continue
    t = int(ins.op_str.lstrip('#'), 0)
    if t not in COPY and t not in _seen:
        _seen[t] = stub_target(t)
        if _seen[t] in COPY: COPY[t] = COPY[_seen[t]]
    ncopy += t in COPY

PASS_ADDR = re.compile(r'^(x[0-7]), (sp|x29), #(0x[0-9a-f]+|\d+)$')
NARROW_LD = ('ldrh', 'ldrb', 'ldr', 'ldur', 'ldurh', 'ldurb', 'ldrsh', 'ldrsw')
CLAMP     = ('cmp', 'ccmp', 'csel', 'csinc', 'csinv', 'and', 'subs', 'ands', 'cmn', 'tst', 'bic', 'ubfx', 'uxth', 'uxtb')

def slot_of(op_str):
    """normalise a [sp,#K] / [x29,#-K] memory operand to a key"""
    m = re.search(r'\[(sp|x29)(?:, #(-?(?:0x[0-9a-f]+|\d+)))?\]', op_str)
    if not m: return None
    base = m.group(1)
    imm = m.group(2)
    v = int(imm, 0) if imm else 0
    return (base, v)

rows = []
f_i = {}
for i, ins in enumerate(insns):
    s = fstart(ins.address)
    if s is None: continue
    f_i.setdefault(s, []).append(i)

for s, ilist in f_i.items():
    # (1) stack slots whose ADDRESS is passed to a call, with the index of that call
    passed = {}          # slotkey -> first instruction index of the `bl` that got it
    pending = {}         # reg -> slotkey
    for i in ilist:
        ins = insns[i]
        m = PASS_ADDR.match(ins.op_str) if ins.mnemonic in ('add', 'sub') else None
        if m:
            reg, base, imm = m.group(1), m.group(2), int(m.group(3), 0)
            if ins.mnemonic == 'sub': imm = -imm
            pending[reg] = (base, imm) if base == 'x29' else ('sp', imm)
            continue
        if ins.mnemonic == 'bl':
            for reg, slot in list(pending.items()):
                if slot not in passed:
                    passed[slot] = i
            pending.clear()
            continue
        # a write to an arg register kills a pending address in it
        d = ins.op_str.split(',')[0].strip()
        if d in pending: del pending[d]

    if not passed: continue

    # (2)+(3)+(4) a narrow load of such a slot reaching a copy size with no clamp
    for i in ilist:
        ins = insns[i]
        if ins.mnemonic != 'bl': continue
        tgt = None
        try: tgt = int(ins.op_str.lstrip('#'), 0)
        except Exception: pass
        if tgt not in COPY: continue
        # backtrack x2 (the size argument)
        want = {'x2', 'w2'}
        found = None
        clamped = False
        for j in range(i-1, max(ilist[0], i-60)-1, -1):
            if j < ilist[0]: break
            p = insns[j]
            if p.mnemonic in ('ret', 'retab', 'bl'):
                if p.mnemonic == 'bl': break
                break
            d = p.op_str.split(',')[0].strip()
            dn = d[1:] if d and d[0] in 'wx' else None
            hit = dn is not None and ('x'+dn in want or 'w'+dn in want)
            if hit and p.mnemonic in CLAMP:
                clamped = True; break
            if hit and p.mnemonic in NARROW_LD:
                sl = slot_of(p.op_str)
                if sl in passed and passed[sl] < j:
                    found = (p, sl, passed[sl])
                break
            if hit and p.mnemonic == 'mov':
                src = p.op_str.split(',')[1].strip()
                if re.fullmatch(r'[wx]\d+', src):
                    want = {'x'+src[1:], 'w'+src[1:]}
                    continue
                break
            if hit:
                break
        if found and not clamped:
            ld, sl, callidx = found
            rows.append((ins.address, COPY[tgt], fname(ins.address),
                         '%s %s' % (ld.mnemonic, ld.op_str),
                         '%s[%+d]' % (sl[0], sl[1]),
                         fname(insns[callidx].address),
                         insns[callidx].op_str))

print('// inoutlen: %d insns in %#x-%#x, %d function starts, %d copy calls seen'
      % (len(insns), LO, HI, len(starts), ncopy))
print('// shape: callee writes a length back into the caller\'s stack slot; caller uses it as a copy size with NO clamp')
for va, prim, fn, ld, slot, callsite, calltgt in rows:
    print('HIT  %#x  %-8s in %s' % (va, prim, fn))
    print('       size <- %-26s slot %-10s filled by the call at %s -> %s' % (ld, slot, callsite, calltgt))
print('// %d candidate(s)' % len(rows))
if not ncopy:
    sys.exit('inoutlen: no copy call recognised in this range; the zero above is not a clean result')
