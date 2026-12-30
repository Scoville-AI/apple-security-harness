"""Grep C source for a user-origin field used as an array index or in pointer arithmetic.

usage: python3 -I tools/idxscan.py <file> [<file> ...]
A line-based heuristic over SOURCE, not a kernel collection.  Exits non-zero when no
file is given or one cannot be read.
"""
import os, sys
if len(sys.argv) < 2:
    print(__doc__); sys.exit(2)
_bad = [f for f in sys.argv[1:] if not (os.path.isfile(f) and os.access(f, os.R_OK))]
if _bad:
    sys.exit('idxscan: cannot read: ' + ', '.join(_bad))
import re,sys
# Shape: a USER-ORIGIN field feeds an array index or pointer arithmetic.
USERFIELD = r'(?:req|uap|kev|msg|hdr|param|params|args|request|in|input|desc|cmd|opt)\s*(?:->|\.)\s*[a-z_][a-z0-9_]*'
IDX  = re.compile(r'\[\s*[^\]]*' + USERFIELD + r'[^\]]*\]')
PMATH= re.compile(USERFIELD + r'\s*\*\s*sizeof|\+\s*' + USERFIELD + r'\s*\*|'
                  r'(?:memcpy|bcopy|copyout|copyin|memmove|bzero|memset)\s*\([^;]*' + USERFIELD)
SKIP = re.compile(r'^\s*(\*|//|/\*|#)')
for path in sys.argv[1:]:
    try: lines=open(path,errors='replace').read().split('\n')
    except Exception: continue
    hits=[]
    for i,l in enumerate(lines,1):
        if SKIP.match(l): continue
        if IDX.search(l):
            hits.append((i,'INDEX',l.strip()[:125]))
        elif PMATH.search(l) and ('sizeof' in l or '*' in l):
            hits.append((i,'PTRMATH',l.strip()[:125]))
    if hits:
        print(f"\n##### {path}  ({len(hits)})")
        for i,k,t in hits[:8]:
            print(f"   {i}: {k:8s} | {t}")
