#!/usr/bin/env python3
"""List every copyin/copyout call site in a listing, with what sets the length (x2).

usage: python3 -I tools/copysites.py <listing> [macho] [--sink 0xVA=name ...]
  listing   output of tools/dis.py over the range of interest
  macho     the kernel collection, default $ASB_KC
  --sink    an extra call target to treat as a sink, repeatable

A `bl` target is a sink if its symbol is one of the copy primitives, or if it is a kext
__auth_stubs thunk whose GOT slot resolves to one.  No address is hardcoded.
Exits non-zero if the listing holds no `bl`, or none of them resolves to a sink.
"""
import bisect, os, re, struct, sys

NAMES = {'_copyin': 'copyin', '_copyinstr': 'copyinstr', '_copyout': 'copyout',
         '_copyoutstr': 'copyoutstr'}
args, sinks = sys.argv[1:], {}
while '--sink' in args:
    i = args.index('--sink')
    if i + 1 >= len(args) or '=' not in args[i+1]:
        sys.exit('copysites: --sink wants 0xVA=name')
    va, n = args[i+1].split('=', 1)
    sinks[int(va, 16)] = n
    del args[i:i+2]
if not args:
    print(__doc__)
    sys.exit(2)
macho = args[1] if len(args) > 1 else os.environ.get('ASB_KC')
if not macho:
    sys.exit('copysites: pass a kernel collection or set ASB_KC')
cache = os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache')

buf = open(macho, 'rb').read()
segs, off = [], 32
for _ in range(struct.unpack_from('<I', buf, 16)[0]):
    cmd, size = struct.unpack_from('<2I', buf, off)
    if cmd == 0x19:
        segs.append(struct.unpack_from('<4Q', buf, off+24))
    off += size
BASE = segs[0][0]


def va2off(va):
    for vm, vs, fo, fs in segs:
        if vm <= va < vm+vs and va-vm < fs:
            return fo + (va-vm)
    return None


syms = {}
for l in open(cache):
    a, t, n = l.split(' ', 2)
    if t in 'TtSs':
        syms[int(a, 16)] = n.strip()
addrs = sorted(syms)


def fn(va):
    i = bisect.bisect_right(addrs, va) - 1
    return syms[addrs[i]] if i >= 0 else '?'


def stub_target(va):
    """adrp x17 ; add x17,x17,#imm ; ldr x16,[x17] ; braa x16,x17 -> the GOT slot's target"""
    f = va2off(va)
    if f is None:
        return None
    w = struct.unpack_from('<4I', buf, f)
    if not ((w[0] & 0x9f00001f) == 0x90000011 and (w[1] & 0xffc003ff) == 0x91000231
            and (w[2] & 0xffc003ff) == 0xf9400230 and w[3] == 0xd71f0a11):
        return None
    imm = (((w[0] >> 5) & 0x7ffff) << 2) | ((w[0] >> 29) & 3)
    if imm & (1 << 20):
        imm -= 1 << 21
    s = va2off((va & ~0xfff) + (imm << 12) + ((w[1] >> 10) & 0xfff)
               + ((w[2] >> 10) & 0xfff) * 8)
    if s is None:
        return None
    raw = struct.unpack_from('<Q', buf, s)[0]
    return BASE + (raw & (0xFFFFFFFF if raw >> 63 else 0xFFFFFFFFF))


memo = {}


def sink(t):
    if t not in memo:
        memo[t] = (sinks.get(t) or NAMES.get(syms.get(t))
                   or NAMES.get(syms.get(stub_target(t))))
    return memo[t]


lines = [l.rstrip() for l in open(args[0])]
res, nbl = {}, 0
for i, l in enumerate(lines):
    m = re.match(r'^([0-9a-f]{16})\s+bl\s+#?0x([0-9a-f]+)', l)
    if not m:
        continue
    nbl += 1
    name = sink(int(m.group(2), 16))
    if not name:
        continue
    va, ctx = int(m.group(1), 16), []
    # look back for the instruction that sets x2/w2
    for j in range(i-1, max(-1, i-14), -1):
        if re.search(r'\b[xw]2\b', lines[j]):
            ctx.append(lines[j].split(None, 1)[1].strip())
            if re.match(r'^\S+\s+(mov|ldr|ldrh|ldrb|add|and|orr|ubfiz|sxtw|csel)\s+[xw]2\b',
                        lines[j]):
                break
    res.setdefault((fn(va), name), []).append((va, ' | '.join(ctx[:3]) or '?'))

total = sum(map(len, res.values()))
print('// %d bl instructions, %d copy sites' % (nbl, total))
if not nbl:
    sys.exit('copysites: no bl in %s - is it a tools/dis.py listing?' % args[0])
if not total:
    sys.exit('copysites: no bl in this listing resolves to a copy primitive')
for (f, name), v in sorted(res.items()):
    print('%-10s %2d  %s' % (name, len(v), f))
    for va, c in v:
        print('              %#x  len<= %s' % (va, c))
