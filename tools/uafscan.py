"""Grep C source for a lock drop or blocking call inside a list iteration.

usage: python3 -I tools/uafscan.py <file> [<file> ...]
A line-based heuristic over SOURCE, not a kernel collection.  Exits non-zero when no
file is given or one cannot be read.
"""
import os, sys
if len(sys.argv) < 2:
    print(__doc__); sys.exit(2)
_bad = [f for f in sys.argv[1:] if not (os.path.isfile(f) and os.access(f, os.R_OK))]
if _bad:
    sys.exit('uafscan: cannot read: ' + ', '.join(_bad))
import re, sys, os

# Shape: inside an iteration over a kernel object list, do we drop a lock or
# call something that can block/allocate/copy to user? That is the window where
# the object can be freed under us -> freed fields load into registers.
DROP = re.compile(r'\b('
  r'NSTAT_UNLOCK\w*|lck_mtx_unlock|lck_rw_unlock\w*|lck_rw_done|socket_unlock|'
  r'ifnet_lock_done|ifnet_head_done|rnh_unlock|'              # lock drops
  r'ctl_enqueuembuf\w*|ctl_enqueuedata|'                      # can block / sleep
  r'copyout|copyin|SYSCTL_OUT|SYSCTL_IN|'                     # user copies (fault->block)
  r'kalloc\w*|kheap_alloc\w*|mbuf_allocpacket\w*|m_get\w*|mbuf_get\w*|'
  r'msleep|lck_mtx_sleep|thread_block|tsleep|assert_wait'
  r')\s*\(')
FOREACH = re.compile(r'\b(TAILQ_FOREACH\w*|LIST_FOREACH\w*|SLIST_FOREACH\w*|STAILQ_FOREACH\w*|queue_iterate|RB_FOREACH\w*|for\s*\()')
FUNCSTART = re.compile(r'^([A-Za-z_][A-Za-z0-9_ \t\*]*)\b([a-z_][a-z0-9_]*)\s*\(')

def scan(path):
    try: lines=open(path, errors='replace').read().split('\n')
    except Exception: return []
    hits=[]
    fn=None; fnline=0; depth=0
    loop_stack=[]   # (brace_depth_at_loop, loop_line, loop_text)
    for i,l in enumerate(lines, 1):
        s=l.strip()
        if depth==0:
            m=FUNCSTART.match(l)
            if m and not s.startswith(('#','//','*','/*','return','}')) and ';' not in s:
                fn=m.group(2); fnline=i
        opens=l.count('{'); closes=l.count('}')
        # detect loop header
        if FOREACH.search(l) and not s.startswith(('#','//','*')):
            loop_stack.append([depth, i, s[:110]])
        if loop_stack:
            m=DROP.search(l)
            if m:
                ld=loop_stack[-1]
                hits.append((fn or '?', fnline, ld[1], ld[2], i, m.group(1), s[:130]))
        depth += opens - closes
        # pop loops whose scope ended
        while loop_stack and depth <= loop_stack[-1][0]:
            # only pop once we've gone past the loop body start
            if i > loop_stack[-1][1]:
                loop_stack.pop()
            else:
                break
        if depth<=0:
            depth=0; loop_stack=[]
    return hits

targets=sys.argv[1:]
for t in targets:
    h=scan(t)
    if not h: continue
    print(f"\n########## {t}  ({len(h)} hits)")
    last=None
    for fn,fnl,ll,lt,i,what,txt in h:
        if (fn,ll)!=last:
            print(f"\n  [{fn}  @{fnl}]  loop line {ll}: {lt}")
            last=(fn,ll)
        print(f"      {i}: {what:22s} | {txt}")
