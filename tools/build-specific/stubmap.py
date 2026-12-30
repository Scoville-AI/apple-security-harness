# Build apfs __auth_stubs VA -> symbol map by decoding adrp/add/ldr/braa thunks
# and resolving the GOT slot's chained fixup.  Writes scan/apfs-stubs.txt
import struct, sys, re, subprocess
MACHO="kc/bootkc-26B131.macho"
buf=open(MACHO,"rb").read()
LC=0x19
n=struct.unpack_from('<I',buf,16)[0]; off=32; segs=[]
for _ in range(n):
    c,cs=struct.unpack_from('<2I',buf,off)
    if c==LC:
        name=buf[off+8:off+24].rstrip(b'\0').decode()
        segs.append((name,)+struct.unpack_from('<4Q',buf,off+24))
    off+=cs
def o(va):
    for nm,vm,vs,fo,fs in segs:
        if vm<=va<vm+vs and va-vm<fs: return fo+(va-vm)
    return None
LO,HI=0xfffffe000b8b2950,0xfffffe000ba1c5c0   # apfs __TEXT_EXEC
# symbol table from nm cache used by dis.py
syms={}
import os
for ln in open("tools/.syms.cache"):
    p=ln.split()
    if len(p)>=3:
        try: syms[int(p[0],16)]=p[2]
        except: pass
BASE=0xfffffe0007004000
def resolve_slot(va):
    f=o(va)
    if f is None: return None
    raw=struct.unpack_from('<Q',buf,f)[0]
    auth=(raw>>63)&1
    return BASE+(raw&0xFFFFFFFF)
out={}
va=LO
while va<HI:
    f=o(va)
    if f is None: break
    w=struct.unpack_from('<4I',buf,f)
    # adrp x17,imm ; add x17,x17,#imm ; ldr x16,[x17] ; braa x16,x17
    if (w[0]&0x9f00001f)==0x90000011 and (w[1]&0xffc003ff)==0x91000231 \
       and (w[2]&0xffc003ff)==0xf9400230 and w[3]==0xd71f0a11:
        immhi=(w[0]>>5)&0x7ffff; immlo=(w[0]>>29)&3
        imm=((immhi<<2)|immlo)
        if imm & (1<<20): imm-=(1<<21)
        page=(va & ~0xfff) + (imm<<12)
        slot=page + ((w[1]>>10)&0xfff)
        tgt=resolve_slot(slot)
        if tgt: out[va]=(slot,tgt,syms.get(tgt,"?"))
    va+=4
with open("scan/apfs-stubs.txt","w") as fh:
    fh.write("// apfs __auth_stubs: stub VA -> GOT slot -> target -> symbol\n")
    for k in sorted(out):
        slot,tgt,nm=out[k]
        fh.write("%#x %#x %#x %s\n"%(k,slot,tgt,nm))
print("stubs resolved:",len(out))
