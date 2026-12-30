# For every AppleAPFSUserClient selector: resolve the handler, then report every
# privilege/entitlement call it makes, resolving __auth_stubs through the GOT.
import struct, re, subprocess, bisect, sys
MACHO="kc/bootkc-26B131.macho"; BASE=0xfffffe0007004000
TABLE=0xfffffe0008a79ec0; N=81; STRIDE=0x18
buf=open(MACHO,"rb").read()
n=struct.unpack_from('<I',buf,16)[0]; off=32; segs=[]
for _ in range(n):
    c,cs=struct.unpack_from('<2I',buf,off)
    if c==0x19: segs.append(struct.unpack_from('<4Q',buf,off+24))
    off+=cs
def o(va):
    for vm,vs,fo,fs in segs:
        if vm<=va<vm+vs and va-vm<fs: return fo+(va-vm)
def slot(va):
    f=o(va)
    if f is None: return None
    return BASE+(struct.unpack_from('<Q',buf,f)[0]&0xFFFFFFFF)
stub={}
for ln in open("scan/apfs-stubs.txt"):
    if ln.startswith("//"): continue
    p=ln.split(); stub[int(p[0],16)]=p[3] if len(p)>3 else "?"
fb=[]
for ln in open("scan/apfs-fnbounds.txt"):
    p=ln.split()
    if len(p)>=4 and p[0].startswith("0x"): fb.append((int(p[0],16),int(p[1])," ".join(p[3:])))
fb.sort(); starts=[f[0] for f in fb]
GATE=re.compile(r"clientHasPrivilege|ClientEntitlement|entitle|kauth_cred_issuser|kauth_cred_getuid|"
                r"kauth_cred_ismember|suser|cs_entitlement|proc_suser|IOTaskHasEntitlement",re.I)
rows=[]
for i in range(N):
    h=slot(TABLE+i*STRIDE)
    if not h: rows.append((i,None,"<no handler>",[])); continue
    j=bisect.bisect_right(starts,h)-1
    name=fb[j][2] if j>=0 and fb[j][0]==h else "?"
    nins=fb[j][1] if j>=0 and fb[j][0]==h else 200
    out=subprocess.run(['python3','-I','tools/dis.py',MACHO,hex(h),hex(max(nins,8)*4)],
                       capture_output=True,text=True).stdout
    hits=[]
    for ln in out.splitlines():
        m=re.search(r'^(fffffe[0-9a-f]+)\s+bl\s+(0x[0-9a-f]+)',ln.strip())
        if not m: continue
        tgt=int(m.group(2),16); nm=stub.get(tgt)
        if nm is None:
            c=re.search(r'//\s*(\S+)',ln); nm=c.group(1) if c else hex(tgt)
        if GATE.search(nm): hits.append((m.group(1),nm))
    rows.append((i,h,name,hits))
with open("scan/apfs-selector-gates.txt","w") as fh:
    fh.write("// AppleAPFSUserClient: privilege/entitlement gate per selector.\n")
    fh.write("// Handlers read from the 2022-style table @0xfffffe0008a79ec0 (stride 0x18, handler at +0x00).\n")
    fh.write("// Every `bl` resolved through scan/apfs-stubs.txt, so STUB-DISPATCHED gates are caught.\n")
    fh.write("// A blank gate column means no DIRECT gate call in the handler body -- it does NOT prove\n")
    fh.write("// the whole path is ungated (a gate may sit in a callee).\n")
    fh.write("// sel  handler              method                                       gate\n")
    for i,h,name,hits in rows:
        g="; ".join("%s->%s"%(a[-7:],b) for a,b in hits) if hits else "-"
        short=name
        m2=re.search(r"19AppleAPFSUserClient\d+(method\w+)", name)
        if m2: short=m2.group(1)
        fh.write("%4d  %-20s %-44s %s\n"%(i, hex(h) if h else "-", short[:44], g))
gated=[r for r in rows if r[3]]
print("selectors:",len(rows)," with a direct gate:",len(gated)," without:",len(rows)-len(gated))
