#!/usr/bin/env python3
"""REVERSE call graph: who (transitively) CALLS these functions?

`callgraph.py` answers "what can this entry point reach" -- forward BFS from seeds.  This answers
the opposite and equally necessary question: given a dangerous sink, what entry point drives it?
It shows whether a sink is reachable from ordinary calls or only from a rarer entry point.

Edges come from a `dis.py` dump, and ONLY from a `bl`/`b` whose target is exactly a function
entry in the --bounds file.  That matters: nearest-preceding-symbol attribution is the root cause
of the extent() defect, the bucket-granularity caveat and the sys_flock misattribution, so a branch into the middle of a function is dropped rather than guessed at.

Walks UP, breadth-first, and stops a path as soon as it reaches an "entry-shaped" name
(--entry, default matches vnop/vfsop/mount/ioctl/fsctl/UserClient/sysctl/...), printing that path.
Does NOT follow indirect calls -- a `braa`/`blraa` edge is invisible here, so a short result means
"no DIRECT path found", never "unreachable".  Use tools/ptrfind.py to find table-dispatched
entries and vtresolve.py for virtual ones.

usage:
  python3 -I tools/dis.py kc/<kernel-collection> 0xLO 0xLEN > /tmp/k.dis
  python3 -I tools/rcallgraph.py /tmp/k.dis --bounds scan/<k>-fnbounds.txt 0xSINK [0xSINK ...]
    [--depth N] [--entry 'regex'] [--all]
"""
import sys, re, bisect, collections

args = sys.argv[1:]
if not args:
    print(__doc__); sys.exit(1)

def opt(name, default=None):
    if name in args:
        i = args.index(name); v = args[i+1]; del args[i:i+2]; return v
    return default

BF    = opt('--bounds')
DEPTH = int(opt('--depth', '6'))
ENTRY = opt('--entry', r'vnop|vfsop|mount|ioctl|fsctl|UserClient|sysctl|syscall|trap')
SHOW_ALL = '--all' in args
if SHOW_ALL: args.remove('--all')
dis, seeds = args[0], [int(x, 16) for x in args[1:]]
if not BF or not seeds:
    print(__doc__); sys.exit(1)

A, N = [], []
for l in open(BF):
    if l.startswith('#') or not l.strip(): continue
    p = l.split(); A.append(int(p[0], 16)); N.append(p[3] if len(p) > 3 else '-')
o = sorted(range(len(A)), key=lambda i: A[i]); A = [A[i] for i in o]; N = [N[i] for i in o]
def fn(va):
    i = bisect.bisect_right(A, va) - 1
    return (A[i], N[i]) if i >= 0 else (0, '?')

callers = collections.defaultdict(set)
name = {}
pat = re.compile(r'^(fffffe[0-9a-f]+)\s+(bl|b)\s+(0xfffffe[0-9a-f]+)')
for line in open(dis):
    m = pat.match(line)
    if not m: continue
    site, tgt = int(m.group(1), 16), int(m.group(3), 16)
    cs, cn = fn(site); ts, tn = fn(tgt)
    if tgt != ts or cs == ts:     # not a function entry, or self-recursive
        continue
    name[cs], name[ts] = cn, tn
    callers[ts].add(cs)

ent = re.compile(ENTRY, re.I)
seen = {s: 0 for s in seeds}
q = collections.deque((s, 0, [name.get(s, fn(s)[1])]) for s in seeds)
out = []
while q:
    v, d, path = q.popleft()
    cs = callers.get(v, ())
    if not cs:
        if SHOW_ALL: out.append((d, ' <- '.join(path) + '   [no direct caller]'))
        continue
    if d >= DEPTH:
        if SHOW_ALL: out.append((d, ' <- '.join(path) + ' <- ...(depth cut)'))
        continue
    for c in cs:
        if c in seen: continue
        seen[c] = d + 1
        nm = name.get(c, '?')
        np = path + [nm]
        if ent.search(nm):
            out.append((d + 1, ' <- '.join(np) + '   ** ENTRY **'))
        else:
            q.append((c, d + 1, np))
for d, p in sorted(out):
    print('d=%d  %s' % (d, p))
print('// %d edges, %d functions reached walking up from %d seed(s); depth<=%d; INDIRECT CALLS NOT FOLLOWED'
      % (sum(len(v) for v in callers.values()), len(seen), len(seeds), DEPTH))
