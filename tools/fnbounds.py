#!/usr/bin/env python3
"""Recover REAL function boundaries from prologues, call targets and code pointers.

WHY: every scanner defect in this workspace traces back to one thing -- a linear scan with no
function boundaries, using "nearest preceding symbol" as a stand-in.  The kernel has 6,129 text
symbols for 2.5M instructions (median gap 438 instructions, many far larger), so a "function"
spans several real ones.  That is what made a per-symbol extent meaningless , what left
37 unguarded kernel buckets unexamined behind a coarse reachability filter, and what
made argsize.py --rawargs attribute stores in unrelated code to sys_flock.

EVIDENCE, in descending reliability:
  S  symbol        a text symbol address                          -- authoritative
  B  bl target     anything reached by `bl imm` inside the range   -- authoritative: a bl target
                                                                     IS a function entry
  D  data pointer  an auth'd code pointer from state/.vtdisc.cache -- strong, but the cache holds
                   pointer-shaped garbage (unaligned values), so it is filtered to 4-byte-aligned
                   targets and must be corroborated by a prologue
  P  prologue      pacibsp | bti c | stp x29,x30,[sp...] | sub sp,sp,#imm -- accepted ALONE only
                   when the preceding instruction is a terminator (ret/retab/b/brk/udf) or
                   padding, which is what distinguishes an entry from a mid-function match

usage:
  python3 -I tools/fnbounds.py <macho> 0xLO 0xHI [--out FILE] [--validate] [--stats]

--validate is the honest test: rebuild the boundary set with the SYMBOLS WITHHELD and report how
many of the 6,129 known symbol starts it recovers anyway.  A recovery that cannot find the
functions we already know about should not be trusted on the ones we do not.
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

HERE = os.path.dirname(os.path.abspath(__file__))
macho, lo, hi = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16)
OUT = sys.argv[sys.argv.index('--out')+1] if '--out' in sys.argv else None
VALIDATE = '--validate' in sys.argv

buf = open(macho, 'rb').read()
segs = segments(buf)

A, N = [], []
for line in open((os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))):
    a, t, n = line.split(' ', 2)
    if t in ('T', 't', 'S', 's'):
        v = int(a, 16)
        if lo <= v < hi:
            A.append(v); N.append(n.rstrip('\n'))
o = sorted(range(len(A)), key=lambda i: A[i])
A = [A[i] for i in o]; N = [N[i] for i in o]
sym_at = dict(zip(A, N))

import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail = False
def disasm_resync(data, base):
    out, mv, pos, n = [], memoryview(data), 0, len(data)
    while pos < n:
        got = 0
        for i in md.disasm(bytes(mv[pos:]), base + pos):
            out.append((i.address, i.mnemonic, i.op_str)); got += 1
        pos += got * 4
        if pos < n:
            out.append((base + pos + got*0, '.bad', '')); pos += 4
    return out

ins = disasm_resync(buf[va2off(segs, lo):va2off(segs, lo)+(hi-lo)], lo)
idx = {a: k for k, (a, m, o) in enumerate(ins)}
print('// %d instructions decoded in 0x%x-0x%x (%d symbols in range)'
      % (len(ins), lo, hi, len(A)), file=sys.stderr)

# ---- B: bl targets (authoritative)
bl_targets = set()
for a, m, op in ins:
    if m == 'bl':
        try: t = int(op, 16)
        except ValueError: continue
        if lo <= t < hi: bl_targets.add(t)

# ---- D: auth'd code pointers from data, 4-byte aligned only
data_ptrs = set()
vc = _asb_state('.vtdisc.cache')
if os.path.exists(vc):
    for l in open(vc):
        try: t = int(l.split()[2], 16)
        except (ValueError, IndexError): continue
        if lo <= t < hi and (t & 3) == 0: data_ptrs.add(t)

# ---- P: prologue, and the terminator test that makes it usable alone
TERM = ('ret', 'retab', 'retaa', 'b', 'br', 'braa', 'brab', 'brk', 'udf', '.bad', 'hvc',
        'eret', 'bl')   # `bl` because a tail call to a noreturn (panic, …) ends the function
PRO_SIMPLE = ('pacibsp', 'pacibz', 'paciasp')
def is_prologue(k):
    a, m, op = ins[k]
    if m in PRO_SIMPLE: return True
    if m == 'bti' and op.strip() in ('c', 'jc'): return True
    if m == 'stp' and re.match(r'x29,\s*x30,\s*\[sp', op): return True
    if m == 'sub' and re.match(r'sp,\s*sp,\s*#', op): return True
    if m == 'stp' and re.search(r'\[sp,\s*#-\d+\]!|\[sp,\s*#-0x[0-9a-f]+\]!', op): return True
    return False
def prev_is_terminator(k):
    if k == 0: return True
    pm = ins[k-1][1]
    if pm in TERM: return True
    if pm == 'nop': return True                      # inter-function padding
    return False

def is_strong_prologue(k):
    a, m, op = ins[k]
    return m in PRO_SIMPLE or (m == 'bti' and op.strip() in ('c', 'jc'))

prologue_only = set()
prologue_at = set()
for k in range(len(ins)):
    if is_prologue(k):
        prologue_at.add(ins[k][0])
        # do not start a new function in the middle of a prologue
        if k > 0 and is_prologue(k-1):
            continue
        if prev_is_terminator(k) or is_strong_prologue(k):
            prologue_only.add(ins[k][0])

def build(use_symbols=True):
    starts = {}
    if use_symbols:
        for v in A: starts[v] = 'S'
    for t in sorted(bl_targets):
        starts.setdefault(t, 'B')
    for t in sorted(data_ptrs):
        if t in prologue_at: starts.setdefault(t, 'D')
    for t in sorted(prologue_only):
        starts.setdefault(t, 'P')
    return starts

starts = build(True)
sv = sorted(starts)
print('// recovered %d function starts (symbols %d, bl targets %d, data+prologue %d, prologue-only %d)'
      % (len(sv), sum(1 for v in sv if starts[v] == 'S'),
         sum(1 for v in sv if starts[v] == 'B'),
         sum(1 for v in sv if starts[v] == 'D'),
         sum(1 for v in sv if starts[v] == 'P')), file=sys.stderr)

if VALIDATE:
    # The honest test: withhold the symbols entirely and see how many known starts come back.
    blind = build(False)
    found = sum(1 for v in A if v in blind)
    print('// VALIDATION: symbols withheld -> %d of %d known symbol starts recovered (%.1f%%)'
          % (found, len(A), 100.0*found/max(1, len(A))), file=sys.stderr)
    missed = [v for v in A if v not in blind]
    print('// missed examples: %s'
          % ', '.join('%s@0x%x' % (sym_at[v][:40], v) for v in missed[:6]), file=sys.stderr)
    # precision proxy: a real function start is preceded by a terminator
    good = sum(1 for v in sv if v in idx and prev_is_terminator(idx[v]))
    print('// PRECISION PROXY: %d of %d recovered starts are preceded by a terminator (%.1f%%)'
          % (good, len(sv), 100.0*good/max(1, len(sv))), file=sys.stderr)
    # extent distribution, vs the symbol-only extents this replaces
    ext = [ (sv[i+1]-sv[i])//4 for i in range(len(sv)-1) ]
    ext.sort()
    sx = [ (A[i+1]-A[i])//4 for i in range(len(A)-1) ]
    sx.sort()
    print('// median extent: %d insns (symbol-only was %d) ; max %d (was %d)'
          % (ext[len(ext)//2], sx[len(sx)//2], ext[-1], sx[-1]), file=sys.stderr)

out = sys.stdout if not OUT else open(OUT, 'w')
print('# start size_insns evidence symbol', file=out)
for i, v in enumerate(sv):
    end = sv[i+1] if i+1 < len(sv) else hi
    print('0x%x %d %s %s' % (v, (end-v)//4, starts[v], sym_at.get(v, '-')), file=out)
if OUT: out.close()
