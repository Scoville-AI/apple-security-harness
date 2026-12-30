#!/usr/bin/env python3
"""Flag register-indexed memory accesses that have no bounds compare on the index.

usage: python3 -I tools/guardscan.py <macho> 0xSTART 0xEND [window]

Shape hunted: `ldr/str Xd, [Xb, Xi, lsl #k]` or `add Xd, Xb, Wi, uxtw #k` + deref,
where the index register is not compared against a limit within <window>
instructions (default 40) before the access.

Deliberately NOT counted as a guard:
  * `cmp Xn, Wn, sxtw`  - the -fbounds-safety signed-truncation idiom (same reg twice)
  * `cmp` whose operands do not include the index register
Output is a candidate list for manual triage, not a finding.
"""
import sys, re, struct, bisect, os

LC_SEGMENT_64 = 0x19
def segments(buf):
    ncmds = struct.unpack_from('<I', buf, 16)[0]
    off, segs = 32, []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<2I', buf, off)
        if cmd == LC_SEGMENT_64:
            name = buf[off+8:off+24].rstrip(b'\0').decode()
            segs.append((name,) + struct.unpack_from('<4Q', buf, off+24))
        off += cmdsize
    return segs
def va2off(segs, va):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr+vmsize and va-vmaddr < filesize:
            return fileoff + (va-vmaddr)
    return None
def load_syms():
    cache = (os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))
    addrs, names = [], []
    for line in open(cache):
        a, t, n = line.split(' ', 2)
        if t in ('T', 't', 'S', 's'):
            addrs.append(int(a, 16)); names.append(n.rstrip('\n'))
    return addrs, names
def func_of(addrs, names, va):
    i = bisect.bisect_right(addrs, va) - 1
    return names[i] if i >= 0 else '?'

MEMIDX = re.compile(r'\[\s*(x\d+|sp)\s*,\s*([wx]\d+)')
ADDEXT = re.compile(r'^(x\d+),\s*(x\d+),\s*([wx]\d+)(?:,\s*(uxtw|sxtw|lsl)\s*#?(\d+))?$')
REG    = re.compile(r'\b([wx])(\d+)\b')

def regnum(r):
    return int(r[1:]) if r[1:].isdigit() else None

def main():
    macho, start, end = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16)
    win = int(sys.argv[4]) if len(sys.argv) > 4 else 40
    buf = open(macho, 'rb').read()
    segs = segments(buf)
    off = va2off(segs, start)
    if off is None: sys.exit('guardscan: 0x%x is not mapped in this collection' % start)
    code = buf[off:off + (end-start)]
    addrs, names = load_syms()
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    # capstone stops at the first undecodable word: resync past it
    ins, at = [], 0
    while at < len(code):
        got = 0
        for i in md.disasm(code[at:], start + at):
            ins.append((i.address, i.mnemonic, i.op_str)); got += 1
        at += got * 4
        if at < len(code): at += 4
    starts = set(addrs)

    # map of addr -> position
    def guard_for(pos, idxreg):
        """look back for a real compare on idxreg (or on a reg it was copied from)"""
        tracked = {regnum(idxreg)}
        for j in range(pos-1, max(-1, pos-win), -1):
            if ins[j+1][0] in starts: break      # a compare in the previous function guards nothing
            a, m, o = ins[j]
            rs = [(g[0], int(g[1])) for g in REG.findall(o)]
            nums = [n for _, n in rs]
            if m in ('cmp', 'ccmp', 'subs', 'cmn', 'tst', 'ands'):
                # ignore same-register idiom: cmp x9, w9, sxtw
                if len(set(nums)) <= 1 and not re.search(r'#(?!0x0\b)', o):
                    continue
                if any(n in tracked for n in nums):
                    return (a, m, o)
            if m in ('mov', 'mvn') and rs:
                d = nums[0]
                if d in tracked and len(nums) > 1:
                    tracked.add(nums[1])
            if m in ('and', 'ubfx', 'ubfiz', 'uxtw', 'lsr', 'lsl', 'add', 'sub', 'orr') and rs:
                d = nums[0]
                if d in tracked:
                    for n in nums[1:]:
                        tracked.add(n)
                    # an AND with a small immediate IS a bound
                    mi = re.search(r'#(0x[0-9a-f]+|\d+)\s*$', o)
                    if m in ('and', 'ubfx', 'ubfiz') and mi:
                        return (a, m, o + '   [mask]')
            if m.startswith('b') and m != 'bti' or m == 'ret' or m == 'retab':
                pass  # control flow: keep scanning, conservative
        return None

    results = []
    for pos, (a, m, o) in enumerate(ins):
        if m.startswith('ld') or m.startswith('st'):
            mm = MEMIDX.search(o)
            if mm:
                base, idx = mm.group(1), mm.group(2)
                g = guard_for(pos, idx)
                results.append((a, m, o, idx, g))
    print('// range 0x%x-0x%x  %d insns  %d register-indexed accesses' % (start, end, len(ins), len(results)))
    nu = 0
    for a, m, o, idx, g in results:
        tag = 'GUARDED  ' if g else 'UNGUARDED'
        if not g: nu += 1
        line = '%s 0x%x  %-6s %-34s idx=%-4s %-58s' % (tag, a, m, o, idx, func_of(addrs, names, a))
        if g: line += '  <- %s %s' % (g[1], g[2])
        print(line)
    print('// %d unguarded of %d' % (nu, len(results)))

main()
