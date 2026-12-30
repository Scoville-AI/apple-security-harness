#!/usr/bin/env python3
"""Find IOExternalMethodDispatch2022 arrays across a kernel collection.

usage: python3 -I tools/dispscan.py [macho] [method-substring]
  macho             default $ASB_KC
  method-substring  also dump the first table whose first method matches
Exits non-zero if no table is found.
"""
import os, re, struct, subprocess, sys
args = sys.argv[1:]
K = args.pop(0) if args and os.path.isfile(args[0]) else os.environ.get("ASB_KC")
if not K:
    sys.exit("dispscan: pass a kernel collection as argv[1] or set ASB_KC")
d=open(K,'rb').read()
out=subprocess.run(["otool","-l",K],capture_output=True,text=True).stdout
segs=[];cur={}
for line in out.splitlines():
    line=line.strip()
    m=re.match(r'segname (\S+)',line)
    if m: cur={'name':m.group(1)}
    for k in ('vmaddr','vmsize','fileoff','filesize'):
        m=re.match(k+r'\s+(\S+)',line)
        if m and cur:
            cur[k]=int(m.group(1),0)
            if k=='filesize': segs.append(dict(cur))
def seg(n):
    for s in segs:
        if s['name']==n: return s
TE=seg('__TEXT_EXEC'); DC=seg('__DATA_CONST')
if not (TE and DC):
    sys.exit('dispscan: no __TEXT_EXEC/__DATA_CONST segment - not a kernel collection?')
BASE=segs[0]['vmaddr']
TE_LO,TE_HI = TE['vmaddr'], TE['vmaddr']+TE['vmsize']
def v2f(va):
    for s in segs:
        if s.get('filesize') and s['vmaddr']<=va<s['vmaddr']+s['filesize']:
            return s['fileoff']+(va-s['vmaddr'])
def dec(raw):
    if raw==0: return 0
    for mask in (0xFFFFFFFF, 0xFFFFFFFFF):
        va=BASE+(raw&mask)
        if TE_LO<=va<TE_HI: return va
    return None
def cstr(raw,m=96):
    if raw==0: return None
    for mask in (0xFFFFFFFF,0xFFFFFFFFF):
        va=BASE+(raw&mask); fo=v2f(va)
        if fo is None: continue
        e=d.find(b'\x00',fo,fo+m)
        if e<0: continue
        try: s=d[fo:e].decode('ascii')
        except: continue
        if len(s)>3 and re.fullmatch(r'[\x20-\x7e]+',s): return s
    return None
syms={}
for line in subprocess.run(["nm",K],capture_output=True,text=True).stdout.splitlines():
    p=line.split()
    if len(p)>=3:
        try: syms[int(p[0],16)]=p[2]
        except: pass
def sym(va):
    if va in syms: return syms[va]
    best=None
    for cand in (va-4*i for i in range(1,3)):
        if cand in syms: return syms[cand]
    return hex(va)
VAR=0xffffffff
def entry_at(fo):
    func,c0,c1,c2,c3,async_pad,ent = struct.unpack_from('<QIIIIQQ', d, fo)
    allow = async_pad & 0xff
    if (async_pad >> 8) != 0: return None
    if allow not in (0,1): return None
    fva = dec(func)
    if not fva: return None
    for c in (c0,c1,c2,c3):
        if c!=VAR and c>0x10000: return None
    if ent!=0 and cstr(ent) is None: return None
    return (fva,c0,c1,c2,c3,allow,ent)
lo,hi = DC['fileoff'], DC['fileoff']+DC['filesize']
tables=[]; fo=lo
while fo < hi-40:
    e=entry_at(fo)
    if e:
        run=[e]; p=fo+40
        while p<hi-40:
            e2=entry_at(p)
            if not e2: break
            run.append(e2); p+=40
        if len(run)>=3:
            tables.append((DC['vmaddr']+(fo-lo), run))
        fo=p
    else:
        fo+=8
print(f"candidate IOExternalMethodDispatch2022 tables: {len(tables)}\n")
if not tables:
    sys.exit('dispscan: no table found - the layout may have changed; this is not a clean result')
rows=[]
for va,run in tables:
    owner=sym(run[0][0])
    nvar=sum(1 for e in run if e[2]==VAR or e[4]==VAR)
    nent=sum(1 for e in run if e[6]!=0)
    rows.append((len(run),nvar,nent,owner,va))
rows.sort(key=lambda r:-r[0])
print(f"{'sels':>5} {'varsize':>7} {'entitled':>8}  table VA            first method symbol")
# FIX: this was `rows[:40]` -- a hardcoded top-N slice that silently dropped the
# 8 smallest tables, while the line above printed the true count (48).  Those 8 never
# reached scan/dispatch-tables.txt, scan/handlers.txt, or ANY sweep keyed off them.
for n,nvar,nent,owner,va in rows:
    print(f"{n:5d} {nvar:7d} {nent:8d}  {hex(va):18s}  {owner[:70]}")

# --- dump one table in full -------------------------------------------------
want = args[0] if args else None
if want:
    for va,run in tables:
        owner=sym(run[0][0])
        if want.lower() not in owner.lower(): continue
        print(f"\n===== table @{hex(va)}  ({len(run)} selectors)  first={owner[:60]}")
        print(f"{'sel':>4} {'scIn':>6} {'stIn':>10} {'scOut':>6} {'stOut':>10} {'async':>5}  method")
        for i,(f,c0,c1,c2,c3,allow,ent) in enumerate(run):
            fmt=lambda c: "VARIABLE" if c==0xffffffff else str(c)
            mark=" <<< VAR-SIZE" if (c1==0xffffffff or c3==0xffffffff) else ""
            e=cstr(ent) if ent else ""
            print(f"{i:4d} {fmt(c0):>6} {fmt(c1):>10} {fmt(c2):>6} {fmt(c3):>10} {allow:5d}  {sym(f)[:62]}{mark}{(' ent='+e) if e else ''}")
        break
