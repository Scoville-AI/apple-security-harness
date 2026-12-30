"""METHODOLOGY §4 (+ the §4 WARNING) - find the planting spots.

The fast first pass: after any panic, search your own input for every 64-bit
register value in the dump. Registers whose contents exist verbatim in your
input are the planting spots.

The pass is INCOMPLETE and knowing how is the point. `struct.pack('<Q', v)`
only finds values the parser copied whole; it is blind to every register holding
a derived view - masked, shifted, bitfield-extracted, byte-swapped or
sign-extended. A run that used only the plain search got zero hits and almost wrote up
"no flag" while two registers in the dump held 60 bits and 4 bits of an input
field. So this tool also:

  * searches byte-aligned truncations (catches `& 0xffffffff`, `>> 32`, ...);
  * runs a nibble-aligned shift x width grid over the input for small inputs;
  * and when nothing matches, names the registers that LOOK like extracted
    fields so you disassemble backwards instead of concluding there is no flag.

Nothing here is proof. A planting spot is confirmed CAUSALLY: change the input,
re-fire, and see the register track your change.
"""
import struct
from . import panic as panicmod, util

NOISE = {0, 1, 2, 3, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100, 0xffffffff}
SHIFTS = list(range(0, 64, 4))
WIDTHS = list(range(4, 68, 4))          # 4..64


def _interesting(v):
    """Filter kernel pointers and trivia out of the register set."""
    if v in NOISE:
        return False
    if v >> 40 in (0xfffffe, 0xffffff):   # kernel VA
        return False
    return True


def _entropy_tag(v):
    pc = util.popcount(v)
    if v < (1 << 16) or pc < 6 or pc > 58:
        return "weak"      # low-entropy: expect false positives
    return "strong"


def _scan_buf(buf, cand, label, deep, deep_limit, out):
    """Run every pass over one buffer. Returns True if anything matched."""
    hit = False

    # ---- pass 1: verbatim, both byte orders ----------------------------
    for v, n in sorted(cand.items(), key=lambda kv: kv[1]):
        for order, fmt in (("LE", "<Q"), ("BE", ">Q")):
            off = buf.find(struct.pack(fmt, v))
            if off >= 0:
                hit = True
                print("  VERBATIM  %-4s %s at %s+%#x (%s)  <- planting spot"
                      % (n, util.h64(v), label, off, order))

    # ---- pass 2: byte-aligned truncation -------------------------------
    for v, n in sorted(cand.items(), key=lambda kv: kv[1]):
        for w in (7, 6, 5, 4):
            frag = struct.pack("<Q", v)[:w]
            if len(set(frag)) < 2:
                continue
            off = buf.find(frag)
            if off >= 0 and struct.pack("<Q", v) not in buf:
                hit = True
                print("  TRUNC     %-4s low %d bytes (%d bits) at %s+%#x LE  "
                      "-> masked/extracted field, %s"
                      % (n, w, w * 8, label, off, _entropy_tag(v)))
                break

    # ---- pass 3: ASCII, because plists and JSON carry numbers as text ---
    text = buf
    for v, n in sorted(cand.items(), key=lambda kv: kv[1]):
        forms = [("decimal", str(v)), ("signed decimal", str(util.s64(v))),
                 ("hex", "%x" % v), ("HEX", "%X" % v), ("0x hex", "0x%x" % v)]
        for why, f in forms:
            if len(f) < 5:
                continue
            off = text.find(f.encode())
            if off >= 0:
                hit = True
                print("  ASCII     %-4s %s as %s %r at %s+%#x"
                      % (n, util.h64(v), why, f, label, off))
                break

    # ---- pass 4: shift x width grid ------------------------------------
    if deep or len(buf) <= deep_limit:
        lookup = dict(cand)
        seen = set()
        for off in range(0, max(0, len(buf) - 8)):
            for order, fmt in (("LE", "<Q"), ("BE", ">Q")):
                q = struct.unpack_from(fmt, buf, off)[0]
                if q == 0:
                    continue
                for k in SHIFTS:
                    d = q >> k
                    # a low-entropy register matches a shifted anything; only a
                    # wide, high-entropy value is evidence (cf. §4: confirm causally)
                    if (d in lookup and _entropy_tag(d) == "strong"
                            and (lookup[d], "shift", k) not in seen):
                        seen.add((lookup[d], "shift", k))
                        hit = True
                        print("  DERIVED   %-4s == (input >> %2d) at %s+%#x %s   "
                              "source %s" % (lookup[d], k, label, off, order, util.h64(q)))
                for w in WIDTHS:
                    d = q & ((1 << w) - 1)
                    if (d != q and d in lookup and (lookup[d], "mask", w) not in seen
                            and (w >= 33 or _entropy_tag(d) == "strong")):
                        seen.add((lookup[d], "mask", w))
                        hit = True
                        print("  DERIVED   %-4s == (input & 2^%d-1) at %s+%#x %s   "
                              "source %s -> %d-BIT PLANTING SPOT"
                              % (lookup[d], w, label, off, order, util.h64(q), w))
                sw = int.from_bytes(struct.pack("<Q", q), "big")
                if sw in lookup and (lookup[sw], "bswap", 0) not in seen:
                    seen.add((lookup[sw], "bswap", 0))
                    hit = True
                    print("  DERIVED   %-4s == byteswap(input) at %s+%#x %s"
                          % (lookup[sw], label, off, order))
                for bits in (8, 16, 32):
                    lo = q & ((1 << bits) - 1)
                    se = (lo - (1 << bits) if lo >> (bits - 1) else lo) & util.M64
                    if (se != lo and se in lookup and _entropy_tag(se) == "strong"
                            and (lookup[se], "sext", bits) not in seen):
                        seen.add((lookup[se], "sext", bits))
                        hit = True
                        print("  DERIVED   %-4s == sign_extend_%d(input) at %s+%#x %s"
                              % (lookup[se], bits, label, off, order))
    else:
        out.note("%s is larger than %d bytes - shift/mask grid skipped. Re-run with "
                 "--deep, or point it at the crafted region only." % (label, deep_limit))
    return hit


def _b64_blobs(buf, minlen=64):
    """Yield (label, decoded) for base64 payloads - plist <data>, XML, JSON.

    Some formats keep their whole parsed table inside a base64 <data> element, so
    a raw byte search over the file is blind to every field the kernel parses.
    """
    import base64, re as _re
    for m in _re.finditer(rb"<data>\s*([A-Za-z0-9+/=\s]{%d,})</data>" % minlen, buf):
        try:
            yield ("b64@%#x" % m.start(1), base64.b64decode(m.group(1), validate=False))
        except Exception:
            continue
    if not _re.search(rb"<data>", buf):
        for m in _re.finditer(rb"[A-Za-z0-9+/]{%d,}={0,2}" % minlen, buf):
            try:
                d = base64.b64decode(m.group(0) + b"==", validate=False)
            except Exception:
                continue
            if len(d) >= 32:
                yield ("b64@%#x" % m.start(0), d)


def scan(panic_path, inputs, deep_limit=256 * 1024, deep=False, out=None):
    out = out or util.Out()
    p = panicmod.Panic(panic_path).summary(out)
    regs = p.gprs()

    cand = {v: n for n, v in sorted(regs.items()) if _interesting(v)}
    out.head("register values worth searching for: %d of %d" % (len(cand), len(regs)))
    for v, n in sorted(cand.items(), key=lambda kv: kv[1]):
        print("  %-4s %s   %s" % (n, util.h64(v), _entropy_tag(v)))

    any_hit = False
    for path in inputs:
        buf = util.read_maybe_gz(path)
        base = path.split("/")[-1]
        out.head("%s  (%d bytes)" % (base, len(buf)))
        any_hit |= _scan_buf(buf, cand, base, deep, deep_limit, out)

        for label, blob in _b64_blobs(buf):
            out.note("decoded %s (%d bytes) - the parsed table may live only here"
                     % (label, len(blob)))
            any_hit |= _scan_buf(blob, cand, "%s:%s" % (base, label), deep,
                                 deep_limit, out)
    if not any_hit:
        out.head("NOTHING MATCHED - this is the transformed-field case (§4), not an answer")
        out.note("Zero hits does NOT mean no flag. A real capture once showed zero hits with two "
                 "attacker-controlled registers in the dump, one of them 60 bits wide.")
        out.note("Suspects to disassemble backwards from the fault - small or "
                 "odd-looking values are exactly what an extracted field looks like:")
        for n, v in sorted(regs.items()):
            if v in NOISE or (v >> 40 in (0xfffffe, 0xffffff)):
                continue
            if v < (1 << 24) or util.popcount(v) < 8:
                print("    %-4s %s  <- could be a tag, count, low bits or index of "
                      "something you control" % (n, util.h64(v)))
        out.rule("next: `asbflag liveness` over the disassembly of the fault site, and "
                 "§6 - fire one INFORMATION shot, derive the algebraic relation between "
                 "your fields and the surviving register, then engineer the capture.")
    else:
        out.head("confirm causally (§4)")
        out.rule("change the input and re-fire. A register that tracks your change is a "
                 "planting spot whether or not the value ever appeared verbatim. "
                 "A register that does not is a coincidence.")
        out.rule("then measure the transform's WIDTH - it is your ceiling (§4). "
                 "32-bit fields are near-useless: partial award at best.")
    return out
