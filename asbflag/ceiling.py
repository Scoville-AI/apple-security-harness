"""METHODOLOGY §11 / §15 - the bit ceiling, derived structurally.

Model: your primitive controls the bits in `mask`; every other bit is forced to
whatever `forced` says (a sign extension, a type tag the dispatcher requires, a
nibble a preamble masks off). Then, because the flag pool is only eight public
constants (§15), the ceiling is not an inequality - it is an EXHAUSTION over
eight values, which is a far stronger thing to put in a report.

Two outcomes are worth writing down:

  * some entries reachable at 64/64  -> firing is the reroll (§15);
    keep firing while you reproduce and report the exact match when it lands,
    while still stating the guaranteed width.
  * none reachable                   -> 64/64 is structurally impossible on this
    primitive, proved by exhaustion. Then read §15: a COPIED register inherits
    no bound, so look for a bulk copy and plant instead.
"""
from . import commpage, pool, util


def analyse(mask, forced=0, out=None, label="", live=True):
    out = out or util.Out()
    mask &= util.M64
    forced &= util.M64
    free = ~mask & util.M64
    width = util.popcount(mask)

    out.head("constraint model%s" % (" - " + label if label else ""))
    out.kv("controlled mask", "%s  (%d bits)" % (util.h64(mask), width))
    out.kv("forced bits", "%s  (value %s)" % (util.h64(free), util.h64(forced & free)))
    out.kv("structural width", "%d bits - THIS is what the claim quotes (§11)" % width)
    if width < 33:
        out.rule("under 33 bits: no credit to win. Full 64 = category maximum, "
                 "33-63 = partial award, below that nothing (§15).")

    d = pool.load()
    entries = pool.values(d)
    out.head("exhaustion over the flag pool (%s)" % d.get("source", "?"))
    reachable = []
    for i, f in enumerate(entries):
        best = (f & mask) | (forced & free)
        bits = util.match_bits(best, f)
        full = (f & free) == (forced & free)
        if full:
            reachable.append(i)
        print("  #%d %s  best achievable %s  %2d/64%s"
              % (i, util.h64(f), util.h64(best), bits, "   <- 64/64 REACHABLE" if full else ""))

    out.head("conclusion")
    if reachable:
        out.kv("64/64 reachable on entries", ", ".join("#%d" % i for i in reachable))
        out.kv("per-boot chance", "%d/8 = %.0f%%" % (len(reachable), 100.0 * len(reachable) / 8))
        out.rule("§15: do NOT pad the claim down to a partial award because "
                 "the first boot was inconvenient. You owe a second boot anyway - fire "
                 "the reproductions, make the PoC PRINT whether this boot is cooperative, "
                 "and report the exact match when it lands.")
    else:
        out.kv("64/64 reachable", "NONE of the 8 entries")
        out.rule("64/64 is STRUCTURALLY IMPOSSIBLE on this primitive, proved by "
                 "exhaustion over the whole value space - put that sentence in the "
                 "report; it is stronger than an inequality (§15 consequence 1).")
        out.rule("then §15: a COMPUTED register inherits every bound the parser imposes; "
                 "a COPIED register inherits none. Find a sink that moves attacker BYTES "
                 "(a copy, a decompress, a read-into-buffer), fill the source with the "
                 "value repeated little-endian, and let it run off the end of the mapped "
                 "destination - memmove loads 64 bytes into x8-x15 and you capture eight "
                 "registers at once.")

    if live and util.is_macos():
        try:
            slots = commpage.read_slots()
        except Exception:
            slots = None
        if slots:
            out.head("this boot")
            for off, name in ((0x330, "KERN_VALUE"), (0x320, "VALUE")):
                f = slots[off]
                full = (f & free) == (forced & free)
                bits = util.match_bits((f & mask) | (forced & free), f)
                out.check(full, "+%#05x %s cooperative" % (off, name),
                          "%s -> %d/64 achievable" % (util.h64(f), bits))
    out.head("also check the alternative register (§11)")
    out.rule("name the other candidate register and show why it is NOT better - "
             "'why not 64?' is the first question a triager asks, and answering it "
             "before it is asked is most of the credibility.")
    return out
