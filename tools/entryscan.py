#!/usr/bin/env python3
"""Recover the kernel's USERSPACE ENTRY TABLES from the boot collection -> the
reachability seed set that name alone cannot seed.

WHY IT HAS TO READ TABLES, NOT NAMES: the shipping kernel is stripped of the local
symbols for every syscall and mach trap.  Measured here: of 455 names in
bsd/kern/syscalls.master, exactly 1 has a kernel symbol; of 63 MACH_TRAP names, 0 do.
So "reachable from userspace" cannot be seeded by name -- it must come from the
dispatch tables themselves.

LAYOUTS -- both verified against xnu-12377 sources AND against the binary:
  sysent[]          bsd/sys/sysent.h, 24B: sy_call, sy_arg_munge32, i32 sy_return_type,
                    i16 sy_narg, u16 sy_arg_bytes.   Invariant used: sy_arg_bytes == 4*sy_narg,
                    and sy_arg_munge32 == NULL exactly when sy_narg == 0.
  mach_trap_table[] osfmk/kern/syscall_sw.h, 24B: u8 arg_count, u8 u32_words,
                    u8 returns_port, u8 pad, u32 pad, fn, munge32.   128 entries.
                    (counts come FIRST -- the struct is NOT fn-first.)
  CONFIG_REQUIRES_U32_MUNGING is ON in this build: both tables carry a munge pointer.

HOW EACH TABLE IS FOUND (fingerprint, not a hardcoded address):
  sysent          the sy_narg prefix of syscalls 0..19 = 0,1,0,3,3,3,1,4,0,2,1,0,1,1,3,2,3,0,3,0
                  with sy_arg_bytes == 4*sy_narg at every one.  Unique in the collection.
  mach_trap_table 10 entries whose counts are 0 and whose fn is one repeated value
                  (kern_invalid, traps 0-9), immediately followed by (4,5) = trap 10
                  _kernelrpc_mach_vm_allocate_trap.
The code and search ranges come from the collection's own __TEXT_EXEC and __DATA_CONST
segments.  Exits non-zero if a requested table is not found.  Index i IS syscall/trap i -- the
alignment was checked against syscalls.master (enosys rows land on the _enosys symbol)
and against syscall_sw.c (the (arg_count,u32_words) pairs agree entry for entry).

Pointer decode: auth'd -> BASE+(raw&0xFFFFFFFF),
plain rebase -> BASE+(raw&0xFFFFFFFFF).

usage: python3 -I tools/entryscan.py <macho> [--sysent] [--traps] [--seeds] [--names]
  (no flag)  both tables, readable, with the source name of each row
  --seeds    one hex VA per line, deduped, trivial stubs dropped -> feed callgraph.py
"""
import sys, struct, bisect, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.environ.get('ASB_XNU_SRC', '')          # the 12377 checkout, for row NAMES only
NARG_PREFIX = [0, 1, 0, 3, 3, 3, 1, 4, 0, 2, 1, 0, 1, 1, 3, 2, 3, 0, 3, 0]

def segments(buf):
    ncmds = struct.unpack_from('<I', buf, 16)[0]
    off, segs = 32, []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<2I', buf, off)
        if cmd == 0x19:
            segs.append((buf[off+8:off+24].rstrip(b'\0').decode(),)
                        + struct.unpack_from('<4Q', buf, off+24))
        off += cmdsize
    return segs

def va2off(segs, va):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr+vmsize and va-vmaddr < filesize:
            return fileoff + (va-vmaddr)
    return None

def load_syms():
    A, N = [], []
    for line in open((os.environ.get('ASB_SYMS') or os.path.join(
    os.environ.get('ASB_HOME') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'state', '.syms.cache'))):
        a, t, n = line.split(' ', 2)
        if t in ('T', 't', 'S', 's'):
            A.append(int(a, 16)); N.append(n.rstrip('\n'))
    o = sorted(range(len(A)), key=lambda i: A[i])
    return [A[i] for i in o], [N[i] for i in o]

def sym_for(A, N, va):
    i = bisect.bisect_right(A, va) - 1
    if i < 0: return ''
    if va == A[i]: return N[i]
    return '%s+0x%x' % (N[i], va-A[i]) if va-A[i] < 0x40000 else ''

def src_syscall_names():
    out = {}
    try:
        for l in open(os.path.join(SRC, 'bsd/kern/syscalls.master')):
            m = re.match(r'^\s*(\d+)\s+\S+\s+\S+\s+\{\s*(.*)', l)
            if not m: continue
            m2 = re.match(r'.*?\b(\w+)\s*\(', m.group(2))
            if not m2: continue
            k, v = int(m.group(1)), m2.group(1)
            # an index can appear twice (an #if/#else pair).  Keep the REAL name:
            # the placeholder arm is always enosys/nosys, and taking the last match
            # silently relabels live syscalls as unimplemented (it mislabelled 556/557).
            if k in out and v in ('enosys', 'nosys'): continue
            out[k] = v
    except OSError: pass
    return out

def src_trap_names():
    out = {}
    try:
        for l in open(os.path.join(SRC, 'osfmk/kern/syscall_sw.c')):
            m = re.search(r'/\*\s*(\d+)\s*\*/\s*MACH_TRAP\(\s*(\w+)', l)
            if not m: continue
            k, v = int(m.group(1)), m.group(2)
            if k in out and v == 'kern_invalid': continue   # the #else arm
            out[k] = v
    except OSError: pass
    return out

macho = sys.argv[1]
SEEDS = '--seeds' in sys.argv
WANT_S = ('--sysent' in sys.argv) or not ('--traps' in sys.argv)
WANT_T = ('--traps' in sys.argv) or not ('--sysent' in sys.argv)
buf = open(macho, 'rb').read()
segs = segments(buf)
BASE = segs[0][1]
A, N = load_syms()

def ptr(o):
    raw = struct.unpack_from('<Q', buf, o)[0]
    if raw == 0: return 0
    return BASE + (raw & (0xFFFFFFFF if (raw >> 63) & 1 else 0xFFFFFFFFF))

def seg_ranges(name):
    """mapped (lo, hi) of every top-level segment with this name"""
    r = [(vm, vm + min(vs, fs)) for n, vm, vs, fo, fs in segs if n == name and fs]
    if not r:
        sys.exit('entryscan: no top-level %s segment - not a kernel collection?' % name)
    return r

KTEXT = seg_ranges('__TEXT_EXEC')
SEARCH = seg_ranges('__DATA_CONST')

def in_ktext(v): return any(lo <= v < hi for lo, hi in KTEXT)

def sysent_entry(o):
    """-> (fn, munge, ret, narg, argbytes)"""
    return (ptr(o), ptr(o+8)) + struct.unpack_from('<ihH', buf, o+16)

def ok_sysent(e):
    fn, mg, ret, narg, ab = e
    # sy_arg_bytes is the 32-bit ABI arg size: 4 bytes per int arg, 8 for a 64-bit
    # one, so it is 4*narg only when every arg is 32-bit (true for syscalls 0..67,
    # which is why the prefix fingerprint can use equality -- the table at large cannot).
    return (in_ktext(fn) and 0 <= ret <= 8 and 1 <= narg <= 9
            and 4*narg <= ab <= 8*narg and mg != 0) or (
            in_ktext(fn) and 0 <= ret <= 8 and narg == 0 and ab == 0 and mg == 0)

def find_sysent():
    for lo, hi in SEARCH:
        o0 = va2off(segs, lo)
        for s in range(0, hi-lo-24*len(NARG_PREFIX), 4):
            hit = True
            for i, v in enumerate(NARG_PREFIX):
                narg, ab = struct.unpack_from('<hH', buf, o0+s+i*24+20)
                if narg != v or ab != 4*v: hit = False; break
            if hit:
                n = len(NARG_PREFIX)
                while ok_sysent(sysent_entry(o0+s+n*24)): n += 1
                return lo+s, n
    return None, 0

def trap_entry(o):
    """-> (argc, u32words, returns_port, fn, munge)"""
    argc, u32, rp, pad = struct.unpack_from('<4B', buf, o)
    pad2 = struct.unpack_from('<I', buf, o+4)[0]
    return argc, u32, rp, ptr(o+8), ptr(o+16), (pad | pad2)

def find_traps():
    for lo, hi in SEARCH:
        o0 = va2off(segs, lo)
        for s in range(0, hi-lo-24*12, 8):
            e0 = trap_entry(o0+s)
            if e0[0] or e0[1] or e0[2] or e0[5] or not in_ktext(e0[3]) or e0[4]:
                continue
            good = True
            for i in range(1, 10):
                e = trap_entry(o0+s+i*24)
                if e[0] or e[1] or e[3] != e0[3] or e[4]: good = False; break
            if not good: continue
            e10 = trap_entry(o0+s+10*24)
            if (e10[0], e10[1]) != (4, 5) or not in_ktext(e10[3]):
                continue
            return lo+s, 128
    return None, 0

seeds = []
missing = []
if WANT_S:
    va, cnt = find_sysent()
    if va is None:
        missing.append('sysent')
    else:
        names = src_syscall_names()
        if not SEEDS: print('// sysent @0x%x  %d entries' % (va, cnt))
        o = va2off(segs, va)
        trivial = {}
        for i in range(cnt):
            fn, mg, ret, narg, ab = sysent_entry(o+i*24)
            trivial[fn] = trivial.get(fn, 0) + 1
        for i in range(cnt):
            fn, mg, ret, narg, ab = sysent_entry(o+i*24)
            if not SEEDS:
                print('sys %3d  0x%-16x narg=%d ret=%d  %-34s %s'
                      % (i, fn, narg, ret, names.get(i, '?'), sym_for(A, N, fn)))
            if trivial[fn] < 20:            # drop nosys/enosys (hundreds of rows)
                seeds.append(fn)
if WANT_T:
    va, cnt = find_traps()
    if va is None:
        missing.append('mach_trap_table')
    else:
        names = src_trap_names()
        if not SEEDS: print('// mach_trap_table @0x%x  %d entries' % (va, cnt))
        o = va2off(segs, va)
        invalid = trap_entry(o)[3]
        for i in range(cnt):
            argc, u32, rp, fn, mg, _ = trap_entry(o+i*24)
            if not SEEDS:
                print('trap %3d  0x%-16x argc=%d u32=%d rp=%d  %-34s %s'
                      % (i, fn, argc, u32, rp, names.get(i, '?'), sym_for(A, N, fn)))
            if fn != invalid:
                seeds.append(fn)
if SEEDS:
    for v in sorted(set(seeds)):
        print('0x%x' % v)
if missing:
    sys.exit('entryscan: NOT FOUND: %s - the layout may have changed; this is not a clean result'
             % ', '.join(missing))
