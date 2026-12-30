#!/usr/bin/env python3
"""List every function whose C++ signature takes one of the given
types by pointer/reference, with the register that parameter arrives in.

usage: python3 -I tools/taintparams.py <type> [<type> ...]

Demangles with c++filt and splits the top-level parameter list, so parameter N of a
non-static member function arrives in x<N> (x0 is `this`).

CAVEAT: a *static* member function has no `this`, so its parameter N arrives in x<N-1>.
The mangling does not distinguish the two, so the emitted register is the non-static
reading -- correct for the common case, off by one for statics.  Verify any hit by reading
the callee's prologue before believing it.
"""
import sys, os, re, subprocess

TYPES = sys.argv[1:]
if not TYPES:
    print(__doc__); sys.exit(1)

here = os.path.dirname(os.path.abspath(__file__))
rows = []
for line in open((os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))):
    a, t, n = line.split(' ', 2)
    n = n.rstrip('\n')
    if t not in ('T', 't', 'S', 's'):
        continue
    if not any(ty in n for ty in TYPES):
        continue
    rows.append((int(a, 16), n))

if not rows:
    print('// no symbols mention %s' % ', '.join(TYPES)); sys.exit(0)

dem = subprocess.run(['c++filt'], input='\n'.join(n for _, n in rows),
                     capture_output=True, text=True).stdout.splitlines()

def split_params(sig):
    i = sig.find('(')
    if i < 0: return None
    depth, out, cur = 0, [], ''
    for ch in sig[i+1:]:
        if ch in '(<[': depth += 1
        if ch in ')>]':
            if depth == 0: break
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur.strip()); cur = ''; continue
        cur += ch
    if cur.strip(): out.append(cur.strip())
    return out

print('// %d symbol(s) mention: %s' % (len(rows), ', '.join(TYPES)))
seen = set()
for (va, mangled), sig in zip(rows, dem):
    ps = split_params(sig)
    if not ps: continue
    for idx, p in enumerate(ps, start=1):
        base = p.replace('*', '').replace('&', '').replace('const', '').strip()
        if base in TYPES and idx <= 7:
            if (va, idx) in seen: continue
            seen.add((va, idx))
            print('0x%-18x %d   # %s' % (va, idx, sig))
