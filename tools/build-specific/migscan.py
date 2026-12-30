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
def f2v(fo):
    for s in segs:
        if s.get('filesize') and s['fileoff']<=fo<s['fileoff']+s['filesize']:
            return s['vmaddr']+(fo-s['fileoff'])
# known MIG subsystem bases in XNU
KNOWN={200:'mach_vm',617:'mach_voucher',1000:'clock',1200:'clock_priv',
       2000:'host_priv',2200:'host_security',2600:'processor',2700:'processor_set',
       3000:'mach_port',3200:'thread_act',3400:'task',3600:'vm_map',
       4800:'host',5000:'lock_set',5100:'semaphore',6000:'mach_host',
       617000:'x'}
print("subsystem tables found (start,end,count):")
for fo in range(0,len(d)-16,4):
    start,end = struct.unpack_from('<ii', d, fo)
    if start in KNOWN and end>start and (end-start)<400:
        va=f2v(fo)
        if va is None: continue
        print(f"  {KNOWN[start]:14s} start={start} end={end} routines={end-start}  @VA {hex(va)} (fileoff {hex(fo)})")
