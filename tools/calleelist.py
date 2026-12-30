#!/usr/bin/env python3
"""List every callee of a function, resolving GOT stubs AND naming virtual calls
via the PAC discriminator index (state/.vtdisc.cache).

usage: python3 -I tools/calleelist.py <macho> 0xVA [nbytes]
A virtual call is printed as the unique target when the discriminator resolves to
one, else as "<virt disc=0xNNNN, N candidates>"."""
import sys,os,struct,bisect,re,capstone,subprocess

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
macho,va=sys.argv[1],int(sys.argv[2],16)
n=int(sys.argv[3],0) if len(sys.argv)>3 else None   # None: up to the next symbol
buf=open(macho,'rb').read()
ncmds=struct.unpack_from('<I',buf,16)[0]; off=32; segs=[]
for _ in range(ncmds):
    cmd,cs=struct.unpack_from('<2I',buf,off)
    if cmd==0x19: segs.append((buf[off+8:off+24].rstrip(b'\0').decode(),)+struct.unpack_from('<4Q',buf,off+24))
    off+=cs
BASE=segs[0][1]; TE=[s for s in segs if s[0]=='__TEXT_EXEC'][0]; tlo,thi=TE[1],TE[1]+TE[2]
def va2off(v):
    for nm,vm,vs,fo,fs in segs:
        if vm<=v<vm+vs and v-vm<fs: return fo+(v-vm)
def deref(v):
    f=va2off(v)
    if f is None: return None
    raw=struct.unpack_from('<Q',buf,f)[0]
    return BASE+(raw&(0xFFFFFFFF if (raw>>63)&1 else 0xFFFFFFFFF))
A=[];N=[]
for line in open((os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))):
    a,t,nm=line.split(' ',2)
    if t in ('T','t','S','s'): A.append(int(a,16)); N.append(nm.rstrip('\n'))
o=sorted(range(len(A)),key=lambda i:A[i]); A=[A[i] for i in o]; N=[N[i] for i in o]
def sym(v):
    i=bisect.bisect_right(A,v)-1
    if i<0 or v-A[i]>0x40000: return '0x%x'%v
    return N[i] if A[i]==v else '%s+0x%x'%(N[i],v-A[i])
VT={}
vc = _asb_state('.vtdisc.cache')
if os.path.exists(vc):
    for l in open(vc):
        d,sl,t=l.split(); VT.setdefault(int(d,16),set()).add(int(t,16))
md=capstone.Cs(capstone.CS_ARCH_AARCH64,capstone.CS_MODE_LITTLE_ENDIAN); md.detail=False
def rs(v):
    f=va2off(v)
    if f is None: return v
    ii=list(md.disasm(buf[f:f+16],v))
    if len(ii)==4 and ii[0].mnemonic=='adrp' and ii[2].mnemonic=='ldr' and ii[3].mnemonic in ('braa','br','braaz'):
        try:
            page=int(ii[0].op_str.split(',')[1].strip(),16); imm=int(ii[1].op_str.split('#')[1],0)
        except (ValueError,IndexError): return v
        t=deref(page+imm)
        if t and tlo<=t<thi: return t
    return v
REG=re.compile(r'\b[wx](\d+)\b')
f=va2off(va); movk={}; out=[]
if f is None: sys.exit('calleelist: 0x%x is not mapped in this collection'%va)
if n is None:
    i=bisect.bisect_right(A,va); n=min(A[i]-va if i<len(A) else 0x4000,0x4000)
if not VT: print('// no state/.vtdisc.cache: virtual calls are unresolved; run tools/vtresolve.py <macho> --build',file=sys.stderr)
for ins in md.disasm(buf[f:f+n],va):
    if ins.mnemonic=='movk' and 'lsl #48' in ins.op_str:
        m=REG.findall(ins.op_str)
        if m:
            try: movk[int(m[0])]=int(ins.op_str.split('#')[1].split(',')[0],0)
            except (ValueError,IndexError): pass
        continue
    if ins.mnemonic=='bl':
        try: out.append((ins.address,sym(rs(int(ins.op_str,16)))))
        except ValueError: pass
    elif ins.mnemonic in ('blraa','blrab'):
        r=REG.findall(ins.op_str)
        d=movk.get(int(r[1])) if len(r)==2 else None
        c=sorted(VT.get(d,())) if d is not None else []
        if len(c)==1: out.append((ins.address,sym(c[0])+'  [virt]'))
        else: out.append((ins.address,'<virt disc=0x%04x, %d cands>'%(d or 0,len(c))))
names=[x[1] for x in out]
dem=subprocess.run(['c++filt'],input='\n'.join(names),capture_output=True,text=True).stdout.splitlines()
print('// %s'%sym(va))
for (a_,_),d in zip(out,dem): print('  0x%x  %s'%(a_,d[:110]))
