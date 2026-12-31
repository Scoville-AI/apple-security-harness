#!/usr/bin/env python3
"""Build a tiny synthetic kernel collection with planted shapes, for tests/scanners.py.

usage: python3 -I tests/mkcollection.py <out> [--no-tables]

Standard library only, and nothing in it comes from a real kernel: every function is a few
invented instructions.  Each `bug_*` function carries the shape one scanner looks for, and
its `ok_*` twin is the same code with the check in place.  The first word of the kext is
undecodable on purpose: a scanner that stops there sees nothing after it.
--no-tables zeroes __DATA_CONST, to prove the table scanners fail loudly.

As a module: build(tables=True) -> (bytes, {symbol: VA}, {name: value}).
"""
import struct, sys

BASE = 0xfffffe0007004000
DATA, TEXT, LINK = 0x4000, 0xc000, 0x10000          # file offset == VA - BASE
KEXT_HDR, STRINGS = 0x2000, 0x3000
KEXT, KEXT_END, STUBS = 0xd000, 0xe000, 0xe000      # the stubs lie OUTSIDE the scanned range
DISC_GETOBJECT, DISC_CALLBACK, DISC_OTHER = 0xd1c7, 0x1234, 0x5678
NARG = [0, 1, 0, 3, 3, 3, 1, 4, 0, 2, 1, 0, 1, 1, 3, 2, 3, 0, 3, 0]   # syscalls 0..19
NSYS = 25
SP, ZR = 31, 31
CC = {'hs': 2, 'lo': 3, 'hi': 8}

# --- the handful of AArch64 encodings needed ---------------------------------
RET, PACIBSP, RETAB, NOP, BRAA = 0xd65f03c0, 0xd503237f, 0xd65f0fff, 0xd503201f, 0xd71f0a11
def movz(d, i): return 0xd2800000 | i << 5 | d
def movk48(d, i): return 0xf2e00000 | i << 5 | d
def movr(d, s): return 0xaa0003e0 | s << 16 | d
def addi(d, n, i): return 0x91000000 | i << 10 | n << 5 | d
def subi(d, n, i): return 0xd1000000 | i << 10 | n << 5 | d
def cmpw(n, i): return 0x7100001f | i << 10 | n << 5
def cmpx(n, i): return 0xf100001f | i << 10 | n << 5
def andff(d, n): return 0x12001c00 | n << 5 | d                       # and wD, wN, #0xff
def addw(d, n, m): return 0x0b000000 | m << 16 | n << 5 | d           # add wD, wN, wM (32-bit)
def addx(d, n, m): return 0x8b000000 | m << 16 | n << 5 | d           # add xD, xN, xM (64-bit)
def brk(imm): return 0xd4200000 | imm << 5
def mulw(d, n, m): return 0x1b007c00 | m << 16 | n << 5 | d
def umull(d, n, m): return 0x9ba07c00 | m << 16 | n << 5 | d
def ldrx(d, n, o=0): return 0xf9400000 | o // 8 << 10 | n << 5 | d
def ldrw(d, n, o=0): return 0xb9400000 | o // 4 << 10 | n << 5 | d
def ldrh(d, n, o=0): return 0x79400000 | o // 2 << 10 | n << 5 | d
def ldrx_idx(d, n, m): return 0xf8607800 | m << 16 | n << 5 | d       # [xN, xM, lsl #3]
def pacia(d, n): return 0xdac10000 | n << 5 | d
def blraa(n, m): return 0xd73f0800 | n << 5 | m
def bcc(cc, words): return 0x54000000 | (words & 0x7ffff) << 5 | CC[cc]


class Text:
    """functions laid out at file offsets; ('bl', name) and ('adr', reg, name) are fixups"""
    def __init__(self):
        self.words, self.sym, self.fix = {}, {}, []

    def at(self, off): self.pos = off

    def fn(self, name, *ins, sym=True):
        self.pos = (self.pos + 15) & ~15
        if name: self.sym[name] = (self.pos, sym)
        for i in ins:
            if isinstance(i, tuple):
                self.fix.append((self.pos, i))
                self.pos += 8 if i[0] == 'adr' else 4
            else:
                self.words[self.pos] = i
                self.pos += 4

    def link(self, addr):
        for pos, f in self.fix:
            t = addr[f[-1]]
            if f[0] == 'bl':
                self.words[pos] = 0x94000000 | ((t - pos) // 4 & 0x3ffffff)
            else:
                page = (t >> 12) - (pos >> 12) & 0x1fffff
                self.words[pos] = 0x90000000 | (page & 3) << 29 | page >> 2 << 5 | f[1]
                self.words[pos + 4] = addi(f[1], f[1], t & 0xfff)


GETOBJECT = '__ZNK12OSDictionary9getObjectEPKc'
METACAST = '__ZN15OSMetaClassBase12safeMetaCastEPKS_PK11OSMetaClass'
EXTM = '14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv'
KERNEL = ['_nosys', '_munge', '_kern_invalid', '_vm_allocate_trap', '_copyin', '_memmove',
          '_IOMalloc_external', '_helper', '_callback_a', '_callback_b', GETOBJECT, METACAST]
IMPORTS = ['_copyin', '_memmove', '_IOMalloc_external', METACAST]


def code():
    t = Text()
    t.at(TEXT)
    for n in KERNEL: t.fn(n, PACIBSP, NOP, RETAB)
    for i in range(NSYS): t.fn('_sys_%d' % i, PACIBSP, NOP, RETAB)

    t.at(KEXT)
    t.words[KEXT] = 0xffffffff                       # undecodable
    t.pos += 4
    call = lambda n: ('bl', 'stub:' + n)
    # allocscan: a 32-bit product used as an allocation size
    t.fn('_bug_alloc_wrap', PACIBSP, mulw(0, 0, 1), call('_IOMalloc_external'), RETAB)
    t.fn('_ok_alloc_wide', PACIBSP, umull(0, 0, 1), call('_IOMalloc_external'), RETAB)
    t.fn('_ok_alloc_capped', PACIBSP, cmpw(0, 16), bcc('hi', 3), mulw(0, 0, 1),
         call('_IOMalloc_external'), RETAB)
    # guardscan: the compare on x1 in the function BEFORE the bug must not count as its guard
    t.fn('_ok_index', cmpx(1, 8), bcc('hs', 2), ldrx_idx(0, 0, 1), RET)
    t.fn('_bug_index', ldrx_idx(0, 0, 1), RET)
    # lencheck: a length with a lower bound only
    t.fn('_bug_len_onesided', PACIBSP, ldrh(2, 1), cmpw(2, 4), bcc('lo', 2), call('_memmove'), RETAB)
    t.fn('_ok_len_twosided', PACIBSP, ldrh(2, 1), cmpw(2, 4), bcc('lo', 4), cmpw(2, 64),
         bcc('hi', 2), call('_memmove'), RETAB)
    # inoutlen: a length written back through a stack slot, then trusted
    t.fn('_bug_inout', PACIBSP, subi(SP, SP, 32), addi(3, SP, 8), ('bl', '_helper'),
         ldrw(2, SP, 8), call('_memmove'), addi(SP, SP, 32), RETAB)
    t.fn('_ok_inout', PACIBSP, subi(SP, SP, 32), addi(3, SP, 8), ('bl', '_helper'),
         ldrw(2, SP, 8), andff(2, 2), call('_memmove'), addi(SP, SP, 32), RETAB)
    # copysites
    t.fn('_ioctl_copy', PACIBSP, movz(2, 32), call('_copyin'), RETAB)
    # pacdisc
    t.fn('_register', ('adr', 16, '_callback_a'), movz(17, DISC_CALLBACK), pacia(16, 17),
         ('adr', 16, '_callback_b'), movz(17, DISC_OTHER), pacia(16, 17), RET)
    # propscan / calleelist: a virtual getObject, without and with a cast
    get = [movk48(17, DISC_GETOBJECT), blraa(8, 17)]
    t.fn('__ZN9BugClient13setPropertiesEP8OSObject', PACIBSP, *get, RETAB)
    t.fn('__ZN8OkClient13setPropertiesEP8OSObject', PACIBSP, *get, call(METACAST), RETAB)
    # emscan: a real method table, and a log string whose mangled name looks like one
    t.fn('__ZN8OkClient' + EXTM, PACIBSP, ('adr', 3, 'tbl'), RETAB)
    t.fn('__ZN9LogClient' + EXTM, PACIBSP, ('adr', 3, 'log'), RETAB)
    # descscan: map a caller's descriptor and pass the live mapping on
    t.fn('__ZN8OkClient8s_mappedEv', PACIBSP, ldrx(0, 2, 0x40), movz(17, 0x228), blraa(8, 17),
         movz(17, 0x138), blraa(8, 17), ('bl', '_helper'), RETAB)
    t.fn('__ZN8OkClient7s_plainEv', PACIBSP, ('bl', '_helper'), RETAB)
    # argsize: the caller's structureInputSize used as a length
    t.fn('_bug_argsize', PACIBSP, ldrx(1, 2, 0x30), ldrw(2, 2, 0x38), call('_memmove'), RETAB)
    t.fn('_ok_argsize', PACIBSP, ldrx(1, 2, 0x30), ldrw(2, 2, 0x38), cmpw(2, 64), bcc('hi', 2),
         call('_memmove'), RETAB)
    # cmpwrap: a 32-bit add whose result is bounded by a 64-bit compare, so the wrap
    # happens before the check ever sees it; the twin does the add at full width
    t.fn('_bug_cmp_narrow', PACIBSP, addw(8, 0, 1), cmpx(8, 64), bcc('hi', 2),
         call('_memmove'), RETAB)
    t.fn('_ok_cmp_wide', PACIBSP, addx(8, 0, 1), cmpx(8, 64), bcc('hi', 2),
         call('_memmove'), RETAB)
    # dstalloc: a destination allocated FROM the copy length cannot be overflowed by it;
    # the twin allocates a constant and copies an untrusted length into it
    t.fn('_ok_dst_selfsized', PACIBSP, movr(0, 3), call('_IOMalloc_external'), movr(2, 3),
         call('_memmove'), RETAB)
    t.fn('_bug_dst_fixed', PACIBSP, movz(0, 64), call('_IOMalloc_external'), movr(2, 3),
         call('_memmove'), RETAB)
    # dblfetch: the same field read twice with a call between the reads
    t.fn('_bug_double_fetch', PACIBSP, ldrh(8, 1, 4), ('bl', '_helper'), ldrh(2, 1, 4),
         call('_memmove'), RETAB)
    t.fn('_ok_single_fetch', PACIBSP, ldrh(8, 1, 4), ('bl', '_helper'), movr(2, 8),
         call('_memmove'), RETAB)
    # bsafescan: a compiler-inserted bounds trap, and the same check without one
    t.fn('_bug_bounds_trap', PACIBSP, cmpx(1, 8), bcc('lo', 2), brk(0x5500), RETAB)
    t.fn('_ok_no_trap', PACIBSP, cmpx(1, 8), bcc('lo', 2), NOP, RETAB)
    # authzscan: one exported method calls the gate, one reaches it through a wrapper,
    # and one skips it - which is the whole finding (§9)
    t.fn('_check_authz', PACIBSP, NOP, RETAB)
    t.fn('_svc_gated', PACIBSP, ('bl', '_check_authz'), ('bl', '_helper'), RETAB)
    t.fn('_svc_wrapped', PACIBSP, ('bl', '_svc_gated'), RETAB)
    t.fn('_svc_ungated', PACIBSP, ('bl', '_helper'), RETAB)
    # fnbounds: a function nm knows nothing about
    t.fn('stripped', PACIBSP, NOP, RETAB, sym=False)
    assert t.pos <= KEXT_END

    t.at(STUBS)
    for n in IMPORTS:
        t.fn('stub:' + n, ('adr', 17, 'got:' + n), ldrx(16, 17), BRAA, sym=False)
    return t


def build(tables=True):
    t = code()
    addr = {n: o for n, (o, _) in t.sym.items()}
    data, dsym = bytearray(LINK), {}

    auth = lambda n, disc=0: 1 << 63 | disc << 32 | addr[n]
    def put(off, fmt, *v): struct.pack_into('<' + fmt, data, off, *v)
    pos = DATA
    for n in IMPORTS:
        addr['got:' + n] = pos
        put(pos, 'Q', auth(n)); pos += 8
    vtab = pos = pos + 32
    put(vtab + 16, 'Q', auth(GETOBJECT, DISC_GETOBJECT))
    addr['tbl'] = tbl = 0x4200
    for i, h in enumerate(['__ZN8OkClient8s_mappedEv', '__ZN8OkClient7s_plainEv', '_helper']):
        put(tbl + 40 * i, 'Q4IQQ', auth(h), i, 0xffffffff if i == 0 else 8, 0, 0, 0, 0)
    sysent, traps = 0x4400, 0x5000
    for i in range(NSYS):
        n = NARG[i] if i < len(NARG) else 2
        put(sysent + 24 * i, 'QQihH', auth('_sys_%d' % i), auth('_munge') if n else 0, 1, n, 4 * n)
    for i in range(128):
        argc, w, f = (4, 5, '_vm_allocate_trap') if i == 10 else (0, 0, '_kern_invalid')
        put(traps + 24 * i, '4BIQQ', argc, w, 0, 0, 0, auth(f), auth('_munge') if argc else 0)
    if not tables: data[DATA:TEXT] = bytes(TEXT - DATA)

    addr['log'] = STRINGS
    data[STRINGS:STRINGS + 12] = b'fixture log\0'
    t.link(addr)
    for off, w in t.words.items(): put(off, 'I', w)

    dsym['__ZTV12OSDictionary'] = (vtab, 2)
    dsym['__ZZN8OkClient' + EXTM + 'E8sMethods'] = (tbl, 2)
    dsym['__ZZN9LogClient' + EXTM + 'E11_os_log_fmt'] = (STRINGS, 1)
    syms = dict(dsym)
    for n, (o, s) in t.sym.items():
        # kernel functions sit in another section, so nm types them S as in a real collection
        if s: syms[n] = (o, 2 if o < KEXT else 3)
    nlist, strs = b'', b'\0'
    for n, (o, sect) in sorted(syms.items(), key=lambda kv: kv[1]):
        nlist += struct.pack('<IBBHQ', len(strs), 0x0f, sect, 0, BASE + o)      # N_SECT|N_EXT
        strs += n.encode() + b'\0'

    def seg(name, off, size, sect=None, skip=0):         # skip: headers before the section
        body = struct.pack('<16s4Q4I', name, BASE + off, size, off, size, 7, 5, 1 if sect else 0, 0)
        if sect:
            body += struct.pack('<16s16s2Q8I', sect, name, BASE + off + skip, size - skip,
                                off + skip, 2, 0, 0, 0, 0, 0, 0)
        return struct.pack('<2I', 0x19, 8 + len(body)) + body
    def header(cmds, ftype):
        return struct.pack('<8I', 0xfeedfacf, 0x100000c, 0xc0000002, ftype, len(cmds),
                           sum(map(len, cmds)), 0, 0) + b''.join(cmds)
    ident = b'com.example.fixture\0'.ljust(24, b'\0')
    const = seg(b'__DATA_CONST', DATA, TEXT - DATA, b'__const')
    link = [seg(b'__LINKEDIT', LINK, len(nlist) + len(strs)),
            struct.pack('<6I', 2, 24, LINK, len(nlist) // 16, LINK + len(nlist), len(strs))]
    top = [seg(b'__TEXT', 0, DATA, b'__cstring', STRINGS), const,
           seg(b'__TEXT_EXEC', TEXT, LINK - TEXT, b'__text'), *link,
           struct.pack('<2IQQ2I', 0x80000035, 32 + len(ident), BASE + KEXT_HDR, KEXT_HDR, 32, 0) + ident]
    # nm reads a fileset's symbols through each entry's own header
    kext = [seg(b'__TEXT', KEXT_HDR, DATA - KEXT_HDR, b'__cstring', STRINGS - KEXT_HDR), const,
            seg(b'__TEXT_EXEC', KEXT, LINK - KEXT, b'__text'), *link]
    for off, blob in ((0, header(top, 12)), (KEXT_HDR, header(kext, 11))):
        data[off:off + len(blob)] = blob
    va = {n: BASE + o for n, o in addr.items()}
    va.update({n: BASE + o for n, (o, _) in syms.items()})
    return bytes(data) + nlist + strs, va, {
        'lo': BASE + KEXT, 'hi': BASE + KEXT_END, 'sysent': BASE + sysent, 'traps': BASE + traps,
        'getobject_slot': BASE + vtab + 16, 'text': BASE + TEXT}


if __name__ == '__main__':
    if len(sys.argv) < 2: sys.exit(__doc__)
    open(sys.argv[1], 'wb').write(build('--no-tables' not in sys.argv)[0])
