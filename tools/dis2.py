#!/usr/bin/env python3
"""Disassemble a VA range out of ANY mach-o (e.g. the standalone kernel), with no
symbol cache and no write access needed next to the file.
usage: python3 -I tools/dis2.py <macho> 0xVA [nbytes]"""
import sys, struct, re, subprocess, capstone
K=sys.argv[1]; va=int(sys.argv[2],16); n=int(sys.argv[3],0) if len(sys.argv)>3 else 0x80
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
fo=None
for s in segs:
    if s.get('filesize') and s['vmaddr']<=va<s['vmaddr']+s['filesize']:
        fo=s['fileoff']+(va-s['vmaddr']); seg=s['name']; break
if fo is None: print('VA not mapped'); sys.exit(1)
print('// seg %s fileoff 0x%x'%(seg,fo))
md=capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN); md.detail=False
for i in md.disasm(d[fo:fo+n], va):
    print('%016x  %-8s %s'%(i.address,i.mnemonic,i.op_str))
