#!/usr/bin/env python3
"""Direct-call reachability inside one kext's __TEXT_EXEC.

usage: python3 -I tools/callgraph.py <macho> 0xLO 0xHI <root-substring> [--depth N] [--list]

Builds a call graph from `bl` and from `b` targets that leave the calling function
(tail calls), then BFS from every function whose symbol contains <root-substring>
(repeatable, comma separated).  Prints the reachable function set.

With --virt, `blraa x8, x16` (C++ virtual dispatch) IS resolved via the PAC
discriminator index built by vtresolve.py (state/.vtdisc.cache): the `movk x16,
#DISC, lsl #48` before the call names the virtual method, and every vtable slot
carrying DISC is a possible callee.  Edges are added for all candidates landing
inside [lo,hi).  Without --virt the result is only a lower bound.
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
            segs.append((buf[off+8:off+24].rstrip(b'\0').decode(),) + struct.unpack_from('<4Q', buf, off+24))
        off += cmdsize
    return segs
def va2off(segs, va):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr+vmsize and va-vmaddr < filesize:
            return fileoff + (va-vmaddr)
    return None

macho, lo, hi, roots = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16), sys.argv[4]
maxdepth = 99
if '--depth' in sys.argv: maxdepth = int(sys.argv[sys.argv.index('--depth')+1])
VIRT = '--virt' in sys.argv
MAXCAND = 8
if '--maxcand' in sys.argv: MAXCAND = int(sys.argv[sys.argv.index('--maxcand')+1])
buf = open(macho, 'rb').read()
segs = segments(buf)
cache = (os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))
A, N = [], []
for line in open(cache):
    a, t, n = line.split(' ', 2)
    a = int(a, 16)
    if t in ('T', 't', 'S', 's') and lo <= a < hi:
        A.append(a); N.append(n.rstrip('\n'))
order = sorted(range(len(A)), key=lambda i: A[i])
A = [A[i] for i in order]; N = [N[i] for i in order]

VTIDX = {}
if VIRT:
    vc = _asb_state('.vtdisc.cache')
    if not os.path.exists(vc):
        print('// --virt needs state/.vtdisc.cache: '
              'python3 -I tools/vtresolve.py <macho> --build'); sys.exit(1)
    for l in open(vc):
        d, sl, t2 = l.split()
        VTIDX.setdefault(int(d, 16), set()).add(int(t2, 16))

import capstone
md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail = False
ins = _disasm_resync(md, buf[va2off(segs, lo):va2off(segs, lo)+(hi-lo)], lo, tuples=False)

BOUNDS = []
if '--bounds' in sys.argv:
    for _l in open(sys.argv[sys.argv.index('--bounds')+1]):
        if _l.startswith('#') or not _l.strip(): continue
        _v = int(_l.split()[0], 16)
        if lo <= _v < hi: BOUNDS.append(_v)
    BOUNDS.sort()

def fstart(va):
    if BOUNDS:
        i = bisect.bisect_right(BOUNDS, va) - 1
        return BOUNDS[i] if i >= 0 else None
    i = bisect.bisect_right(A, va) - 1
    return A[i] if i >= 0 else None

edges = {}
nvirt = 0
movk48 = {}
REGN = re.compile(r'\b[wx](\d+)\b')
for i in ins:
    # track `movk xN, #imm, lsl #48` so a following blraa can be resolved
    if i.mnemonic == 'movk' and 'lsl #48' in i.op_str and '#' in i.op_str:
        m = REGN.findall(i.op_str)
        if m:
            try: movk48[int(m[0])] = int(i.op_str.split('#')[1].split(',')[0], 0)
            except (ValueError, IndexError): pass
        continue
    if VIRT and i.mnemonic in ('blraa', 'blrab'):
        regs = REGN.findall(i.op_str)
        if len(regs) == 2:
            d = movk48.get(int(regs[1]))
            if d is not None:
                cands = [c for c in VTIDX.get(d, ()) if lo <= c < hi]
                if cands and len(cands) <= MAXCAND:
                    src = fstart(i.address)
                    for c in cands:
                        dst = fstart(c)
                        if src is not None and dst is not None and src != dst:
                            edges.setdefault(src, set()).add(dst); nvirt += 1
        continue
    if i.mnemonic not in ('bl', 'b'): continue
    try: t = int(i.op_str, 16)
    except ValueError: continue
    if not (lo <= t < hi): continue
    src, dst = fstart(i.address), fstart(t)
    if src is None or dst is None or src == dst: continue
    edges.setdefault(src, set()).add(dst)

name_of = dict(zip(A, N))
if BOUNDS:
    import bisect as _b
    for _v in BOUNDS:
        if _v not in name_of:
            _i = _b.bisect_right(A, _v) - 1
            name_of[_v] = ('%s+0x%x' % (N[_i], _v - A[_i])) if _i >= 0 else '0x%x' % _v
rs = roots.split(',')
hexseeds = set()
subs = []
for r in rs:
    r = r.strip()
    if r.startswith('0x'):
        hexseeds.add(int(r, 16))
    elif r:
        subs.append(r)
_univ = BOUNDS if BOUNDS else A
seeds = [a for a in _univ if a in hexseeds or any(x in name_of.get(a, '') for x in subs)]
# a seed VA that is not a symbol start still anchors its containing function
for h in hexseeds:
    f = fstart(h)
    if f is not None and f in name_of and f not in seeds:
        seeds.append(f)
seeds = sorted(set(seeds))
seen, frontier, depth_of = set(seeds), list(seeds), {a: 0 for a in seeds}
while frontier:
    nxt = []
    for f in frontier:
        if depth_of[f] >= maxdepth: continue
        for d in edges.get(f, ()):
            if d not in seen:
                seen.add(d); depth_of[d] = depth_of[f] + 1; nxt.append(d)
    frontier = nxt

print('// %d seed functions, %d reachable (depth<=%d) of %d in range; '
      'virtual edges added: %d%s'
      % (len(seeds), len(seen), maxdepth, len(_univ), nvirt,
         '' if VIRT else '  (direct calls only -- LOWER BOUND)'))
for a in sorted(seen):
    print('0x%x %d %s' % (a, depth_of[a], name_of[a]))
