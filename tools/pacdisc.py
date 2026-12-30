#!/usr/bin/env python3
"""Enumerate every function signed with a given PAC discriminator in a range:
   adrp xN,PAGE ; add xN,xN,#OFF ; mov x17,#DISC ; pacia xN,x17
Finds the complete set of callbacks of one type.

usage: python3 -I tools/pacdisc.py 0xDISC 0xLO 0xHI [macho]
  0xLO 0xHI   the __TEXT_EXEC range to scan; tools/kexts.py prints it per kext
  macho       the kernel collection, default $ASB_KC
Exits non-zero if the range is not mapped or holds no `pacia` at all, because a zero
from a scan that saw nothing is not a result.
"""
import sys, re, struct, bisect, capstone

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

if len(sys.argv) < 4:
    print(__doc__); sys.exit(2)
DISC, LO, HI = (int(v, 0) for v in sys.argv[1:4])
if LO >= HI:
    sys.exit("pacdisc: empty range")
LC=0x19
buf=open(_asb_kc(4),'rb').read()
n=struct.unpack_from('<I',buf,16)[0]; off=32; segs=[]
for _ in range(n):
    c,cs=struct.unpack_from('<2I',buf,off)
    if c==LC: segs.append((buf[off+8:off+24].rstrip(b'\0').decode(),)+struct.unpack_from('<4Q',buf,off+24))
    off+=cs
def va2off(va):
    for nm,vm,vs,fo,fs in segs:
        if vm<=va<vm+vs and va-vm<fs: return fo+(va-vm)
syms=[]
for ln in open(_asb_syms_cache()):
    a,t,nn=ln.split(' ',2); v=int(a,16)
    if t in 'TtSs': syms.append((v,nn.strip()))
syms.sort(); sa=[a for a,_ in syms]
def nm(va):
    i=bisect.bisect_right(sa,va)-1
    if i<0: return hex(va)
    return syms[i][1] + ('+0x%x'%(va-syms[i][0]) if va!=syms[i][0] else '')
md=capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail=False
o=va2off(LO); e=va2off(HI-4)
if o is None or e is None or e-o != HI-4-LO:
    sys.exit("pacdisc: %#x-%#x is not one mapped range in this collection; addresses move "
             "between builds, re-derive it with tools/kexts.py" % (LO, HI))
# capstone stops at the first undecodable word: resync past it or the scan truncates silently
ins=[]; pos=0
while pos < HI-LO:
    got=0
    for x in md.disasm(buf[o+pos:o+(HI-LO)], LO+pos):
        ins.append(x); got+=1
    pos += got*4
    if pos < HI-LO: pos += 4
nsign=sum(x.mnemonic=='pacia' for x in ins)
print("// scanned %d instructions, %d pacia sites" % (len(ins), nsign))
if not nsign:
    sys.exit("pacdisc: no pacia instruction in range - wrong range?")
found={}
for i,x in enumerate(ins):
    if x.mnemonic!='pacia': continue
    parts=[p.strip() for p in x.op_str.split(',')]
    if len(parts)!=2: continue
    reg,mod=parts
    # the discriminator must be loaded into `mod` just above
    disc=None
    for j in range(i-1,max(0,i-6)-1,-1):
        y=ins[j]
        if y.mnemonic in ('mov','movk','movz') and y.op_str.startswith(mod+','):
            m=re.search(r'#(0x[0-9a-f]+|\d+)', y.op_str)
            if m: disc=int(m.group(1),0); break
    if disc!=DISC: continue
    # recover the function address built in `reg`
    offv=None; page=None
    for j in range(i-1,max(0,i-10)-1,-1):
        y=ins[j]
        if offv is None and y.mnemonic=='add' and y.op_str.startswith(reg+', '+reg+', #'):
            offv=int(y.op_str.split('#')[1],0); continue
        if y.mnemonic=='adrp' and y.op_str.startswith(reg+','):
            page=int(y.op_str.split(', ')[1],0); break
    if page is None: continue
    tgt=page+(offv or 0)
    found.setdefault(tgt,[]).append(x.address)
print("// functions signed with PAC discriminator %#x in range: %d" % (DISC, len(found)))
for tgt in sorted(found):
    print("%#x  %-42s  signed at %s" % (tgt, nm(tgt), ', '.join(nm(a) for a in found[tgt])))
