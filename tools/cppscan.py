"""Grep C++ driver source for flag-capable shapes: selector->table, user sizes, legacy dispatch.

usage: python3 -I tools/cppscan.py <file> [<file> ...]
A line-based heuristic over SOURCE, not a kernel collection.  Exits non-zero when no
file is given or one cannot be read.
"""
import os, sys
if len(sys.argv) < 2:
    print(__doc__); sys.exit(2)
_bad = [f for f in sys.argv[1:] if not (os.path.isfile(f) and os.access(f, os.R_OK))]
if _bad:
    sys.exit('cppscan: cannot read: ' + ', '.join(_bad))
import re,sys,os

# --- IOKit flag-capable shapes -------------------------------------------------
# A: a user-controlled selector/index reaching a method/dispatch TABLE  -> code exec
SEL_IDX = re.compile(r'(?:\[\s*(?:[a-zA-Z_][\w\.\->]*)?'
    r'(selector|index|idx|type|which|method|cmd|op|code|slot)\b[\w]*\s*\])')
TABLEISH= re.compile(r'(?i)(dispatch|method|sMethods|sTable|table|ops|fMethods|handlers?|funcs?|vtable|array)')
# B: user-sized structure / scalar counts feeding arithmetic or copies  -> OOB r/w
IOSIZE  = re.compile(r'\b(structureInputSize|structureOutputSize|scalarInputCount|'
    r'scalarOutputCount|inputStructCnt|outputStructCnt|inputCount|outputCount|'
    r'structureInputDescriptor|structureOutputDescriptor)\b')
COPYSINK= re.compile(r'\b(memcpy|bcopy|memmove|copyin|copyout|bzero|memset|'
    r'IOMalloc\w*|IONew\w*|kalloc\w*|writeBytes|readBytes|prepare|withAddress\w*)\s*\(')
# C: lock dropped / blocking call inside an iteration -> UAF window
DROP = re.compile(r'\b(IOLockUnlock|IORWLockUnlock|IOSimpleLockUnlock\w*|'
    r'unlockForArbitration|IORecursiveLockUnlock|lck_mtx_unlock|lck_rw_unlock\w*|'
    r'IOLockSleep\w*|IOSleep|thread_block|msleep|copyout|copyin|release\s*\()')
ITER = re.compile(r'\b(getNextObject|OSIterator|TAILQ_FOREACH\w*|LIST_FOREACH\w*|'
    r'queue_iterate|for\s*\(|while\s*\()')
# D: the legacy unchecked dispatch API
LEGACY = re.compile(r'\b(getTargetAndMethodForIndex|getAsyncTargetAndMethodForIndex|'
    r'getExternalMethodForIndex|getExternalAsyncMethodForIndex|'
    r'getTargetAndTrapForIndex|getExternalTrapForIndex)\b')

SKIPLINE = re.compile(r'^\s*(\*|//|/\*|#)')

def scan(path):
    try: lines=open(path,errors='replace').read().split('\n')
    except Exception: return None
    res={'sel':[], 'size':[], 'uaf':[], 'legacy':[]}
    depth=0; inloop=0; loopline=0
    for i,l in enumerate(lines,1):
        s=l.strip()
        if not SKIPLINE.match(l):
            m=SEL_IDX.search(l)
            if m and TABLEISH.search(l):
                res['sel'].append((i,s[:130]))
            if IOSIZE.search(l) and (COPYSINK.search(l) or re.search(r'[-+*/]|sizeof',l)):
                res['size'].append((i,s[:130]))
            if LEGACY.search(l):
                res['legacy'].append((i,s[:130]))
            if ITER.search(l): inloop=depth+1; loopline=i
            if inloop and DROP.search(l):
                res['uaf'].append((i,loopline,s[:120]))
        depth += l.count('{')-l.count('}')
        if inloop and depth < inloop: inloop=0
        if depth<0: depth=0
    return res if any(res.values()) else None

for p in sys.argv[1:]:
    if '/Tests/' in p: continue
    r=scan(p)
    if not r: continue
    tot=sum(len(v) for v in r.values())
    print(f"\n########## {os.path.basename(p)}  (sel={len(r['sel'])} size={len(r['size'])} legacy={len(r['legacy'])} uaf={len(r['uaf'])})")
    for k,label in (('sel','SELECTOR->TABLE'),('legacy','LEGACY-DISPATCH'),('size','USER-SIZE-ARITH')):
        for i,t in r[k][:6]:
            print(f"   {i}: {label:16s} | {t}")
