import struct, subprocess, re
K="/System/Library/Kernels/kernel.release.t8132"
d=open(K,'rb').read(); BASE=0xfffffe0007004000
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
def segof(fo):
    for s in segs:
        if s.get('filesize') and s['fileoff']<=fo<s['fileoff']+s['filesize']:
            return s['name'], s['vmaddr']+(fo-s['fileoff'])
    return None,None
targets={
 'task_set_apt_enabled_external':0xfffffe00073c0fb8,
 'task_set_apt_disabled_external':0xfffffe00073c10b4,
 'apt_get_panic_trace_carveout_info':0xfffffe0007c53300,
 'apt_current_task_traceable':0xfffffe0007c532d0,
}
for name,va in targets.items():
    off=va-BASE
    print(f"\n{name}  (VA {hex(va)}, image offset {hex(off)})")
    found=0
    for i in range(0,len(d)-8,4):
        v=struct.unpack_from('<Q',d,i)[0]
        if v==0: continue
        if (v & 0xFFFFFFFF)==off or (v & 0xFFFFFFFFF)==off:
            sn,sva=segof(i)
            if sn is None: continue
            print(f"   ptr @ {sn} VA {hex(sva)} (fileoff {hex(i)}) raw={hex(v)}")
            found+=1
            if found>=6: break
    if not found: print("   no data-segment pointer found (called directly / not table-dispatched)")
