#!/usr/bin/env python3
"""Classify an unguarded-index access by WHICH non-compare mechanism bounds it.

There are eleven bounds that a compare-scanner cannot see, each found the hard
way: a constant trip count, a loop counter bounded by a compare on a DIFFERENT register, a
byte-width source, a per-CPU index, a parameter type, an option flag on a memory descriptor, a
shift test instead of a cmp, a fixed-size inline MIG array, a constant offset in a register, a
compare on the computed address, and `libkern::bounded_array_ref`.  Every candidate in nineteen
sessions died on one of them.

This encodes the mechanical ones as detectors.  It is only possible now because tools/fnbounds.py
gives REAL function extents -- "is the index bounded anywhere in this function" was meaningless
against nearest-preceding-symbol extents that spanned several functions.

Verdicts:
  TRIPCOUNT  the index is a loop counter (`add idx,idx,#k`) in a loop whose backward branch is
             controlled by a compare/subs on another register -- the bound is the trip count
  CONSTCOUNT the loop counter is initialised from an immediate and decremented to zero
  BYTEIDX    the index derives from a byte/halfword load or an `and #0xff`/`uxtb` -- the bound is
             the width of the value, not a compare
  PERCPU     the index is the CPU number (TPIDR_EL1, or [xN,#0x1b8]) -- bounded by the machine
  CMPOTHER   some compare in the function names a register the index was copied from
  OPEN       none of the above fired -- HAND AUDIT THIS ONE

usage: python3 -I tools/boundcheck.py <macho> <queue.txt> <bounds.txt> [--open-only]
  queue.txt: the ranked triage queue (scan/kernel-triage-queue.txt)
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

macho, queue, boundsf = sys.argv[1], sys.argv[2], sys.argv[3]
OPEN_ONLY = '--open-only' in sys.argv
buf = open(macho, 'rb').read(); segs = segments(buf)
BOUNDS = [int(l.split()[0], 16) for l in open(boundsf) if not l.startswith('#')]
BOUNDS.sort()
SYMOF = {}
for l in open(boundsf):
    if l.startswith('#'): continue
    p = l.split(); SYMOF[int(p[0], 16)] = p[3]

import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail = False
REG = re.compile(r'\b[wx](\d+)\b')

_cache = {}
def body(fs):
    if fs in _cache: return _cache[fs]
    i = bisect.bisect_right(BOUNDS, fs)
    end = BOUNDS[i] if i < len(BOUNDS) else fs + 0x4000
    o = va2off(segs, fs)
    ins = []
    if o is not None:
        data = buf[o:o+(end-fs)]
        pos = 0
        while pos < len(data):
            got = 0
            for x in md.disasm(bytes(data[pos:]), fs+pos):
                ins.append((x.address, x.mnemonic, x.op_str)); got += 1
            pos += got*4
            if pos < len(data): pos += 4
    _cache[fs] = ins
    return ins

def classify(fs, acc_va, idxreg):
    ins = body(fs)
    n = int(REG.findall(idxreg)[0])
    # registers the index may have come from
    fam = {n}
    for a, m, o in ins:
        nums = [int(x) for x in REG.findall(o)]
        if not nums: continue
        if m in ('mov', 'sxtw', 'uxtw', 'add', 'sub', 'lsl', 'orr', 'csel') and nums[0] in fam:
            fam |= set(nums[1:])
    verdicts = []
    for a, m, o in ins:
        nums = [int(x) for x in REG.findall(o)]
        # BYTEIDX: a byte/halfword load, or a width mask, defining a family register
        if m in ('ldrb', 'ldrh', 'ldarb', 'ldurb', 'uxtb', 'uxth') and nums and nums[0] in fam:
            verdicts.append('BYTEIDX')
        if m == 'and' and nums and nums[0] in fam and re.search(r'#0x(ff|ffff|1f|3f|7f)\b', o):
            verdicts.append('BYTEIDX')
        if m == 'ubfx' and nums and nums[0] in fam and re.search(r'#\d+,\s*#(8|16)\b', o):
            verdicts.append('BYTEIDX')
        # PERCPU
        if m == 'mrs' and 'TPIDR_EL1' in o and nums and nums[0] in fam:
            verdicts.append('PERCPU')
        if m in ('ldrh', 'ldr') and '#0x1b8]' in o and nums and nums[0] in fam:
            verdicts.append('PERCPU')
        # TRIPCOUNT: the index is incremented by a constant -> it is a loop counter
        if m in ('add', 'adds') and nums and nums[0] == n and len(nums) >= 2 and nums[1] == n \
           and '#' in o:
            verdicts.append('TRIPCOUNT?')
        # CONSTCOUNT: a counter initialised from an immediate and decremented
        if m in ('subs',) and nums and '#' in o:
            verdicts.append('DECLOOP?')
        if m in ('mov', 'movz') and nums and re.match(r'^[wx]\d+,\s*#', o):
            verdicts.append('IMM?')
        # CMPOTHER: a compare naming a register the index came from
        if m in ('cmp', 'cmn', 'ccmp', 'subs', 'tst') and any(x in fam for x in nums):
            verdicts.append('CMPOTHER')
    v = set(verdicts)
    if 'PERCPU' in v: return 'PERCPU'
    if 'BYTEIDX' in v: return 'BYTEIDX'
    if 'CMPOTHER' in v: return 'CMPOTHER'
    if 'TRIPCOUNT?' in v and ('DECLOOP?' in v or 'CMPOTHER' in v): return 'TRIPCOUNT'
    if 'TRIPCOUNT?' in v and 'IMM?' in v: return 'CONSTCOUNT'
    return 'OPEN'

fs = None
rows = []
for l in open(queue):
    if l.startswith('===='):
        fs = int(l.split()[1], 16); continue
    m = re.match(r'\s+(0x[0-9a-f]+)\s+\[([AB])\]\s+(\S+)\s+(.*?)\s+idx=(\S+)\s*$', l)
    if m and fs:
        rows.append((fs, int(m.group(1), 16), m.group(3), m.group(4).strip(), m.group(5)))

from collections import Counter
cnt = Counter(); openrows = []
for fs, va, mn, op, idx in rows:
    v = classify(fs, va, idx)
    cnt[v] += 1
    if v == 'OPEN': openrows.append((fs, va, mn, op, idx))
print('// %d accesses classified: %s' % (len(rows), dict(cnt)))
print('// OPEN (hand audit): %d accesses in %d functions'
      % (len(openrows), len({r[0] for r in openrows})))
for fs, va, mn, op, idx in openrows:
    print('OPEN 0x%-16x in 0x%-16x %-28s %-6s %-34s idx=%s'
          % (va, fs, SYMOF.get(fs, '-')[:28], mn, op, idx))
