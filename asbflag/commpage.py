"""METHODOLOGY §15 / §5 - read the live ASB target slots.

    COMM_PAGE64_BASE 0x0000000FFFFFC000
      +0x320  _COMM_PAGE_ASB_TARGET_VALUE
      +0x328  _COMM_PAGE_ASB_TARGET_ADDRESS
      +0x330  _COMM_PAGE_ASB_TARGET_KERN_VALUE
      +0x338  _COMM_PAGE_ASB_TARGET_KERN_ADDRESS

Plain dereference from any process - no API, no sysctl, no entitlement.
A PoC must read these at RUN TIME: a prebuilt artifact carries a dead value
(§5 rule 1). The values move BETWEEN SLOTS across boots, so a claim must quote
the slot AND the boot (§15 consequence 3).
"""
import ctypes, struct
from . import pool, util

BASE = 0x0000000FFFFFC000
SLOTS = [
    (0x320, "ASB_TARGET_VALUE", "user"),
    (0x328, "ASB_TARGET_ADDRESS", "user"),
    (0x330, "ASB_TARGET_KERN_VALUE", "kernel"),
    (0x338, "ASB_TARGET_KERN_ADDRESS", "kernel"),
]
BOOTS_FILE = "boots.jsonl"


def read_slots():
    """Returns {offset: value}. Raises on a non-macOS / unmapped commpage."""
    out = {}
    for off, _name, _dom in SLOTS:
        out[off] = ctypes.c_uint64.from_address(BASE + off).value
    return out


def snapshot():
    """A full, self-describing record of this boot's flag state."""
    vals = read_slots()
    d = pool.load()
    rec = {
        "read_at_utc": util.utc_now(),
        "host": util.host_line(),
        "boottime": util.boot_time(),
        "build": util.sw_vers().get("BuildVersion", "?"),
        "slots": {},
    }
    for off, name, dom in SLOTS:
        kind, idx, ham = pool.classify(vals[off], d)
        rec["slots"]["+%#05x" % off] = {
            "name": name,
            "domain": dom,
            "value": util.h64(vals[off]),
            "pool": kind,
            "pool_index": idx,
            "hamming_to_nearest": ham,
        }
    return rec


def cooperative(flag, forced_zero_bits=0, mask=None):
    """§15 - is THIS boot's flag value cooperative?

    If the primitive cannot set the top `forced_zero_bits` bits (or anything
    outside `mask`), the capture still reaches 64/64 on a boot whose flag has
    those bits zero. Firing is itself the reroll, so this is a strategy, not a
    wish - but it must be checked against the real value, per boot.
    """
    if mask is None:
        mask = util.M64 >> forced_zero_bits if forced_zero_bits else util.M64
    outside = flag & ~mask & util.M64
    return outside == 0, outside


def record(rec=None):
    rec = rec or snapshot()
    util.append_jsonl(util.state_path(BOOTS_FILE), rec)
    return rec


def history():
    return util.read_jsonl(util.state_path(BOOTS_FILE))


def report(out=None, mask=None, control_bits=None, save=True):
    out = out or util.Out()
    if not util.is_macos():
        out.note("not macOS - cannot read the commpage here")
        return None
    try:
        rec = snapshot()
    except (ValueError, OSError) as e:
        out.note("commpage read failed: %s" % e)
        return None

    out.head("live ASB target slots")
    out.kv("read at (UTC)", rec["read_at_utc"])
    out.kv("host / build", rec["host"])
    for off, name, _dom in SLOTS:
        s = rec["slots"]["+%#05x" % off]
        tag = ("pool entry #%d" % s["pool_index"]) if s["pool"] == "exact" \
            else ("derived, nearest #%d (hamming %d)" % (s["pool_index"], s["hamming_to_nearest"]))
        print("  +%#05x  %-24s %s   %s" % (off, name, s["value"], tag))

    # A live read is the cheap confirmation that a table harvested on an older
    # build still describes this one: exact hits can only come from the table.
    was, now, same = pool.drift()
    if same is False:
        exact = sum(1 for off, _n, _d in SLOTS
                    if rec["slots"]["+%#05x" % off]["pool"] == "exact")
        if exact:
            out.kv("stored table", "harvested on %s, %d of 4 live slots are exact entries "
                                   "-> it still holds on %s" % (was, exact, now))
        else:
            out.kv("stored table", "harvested on %s and NO live slot is an exact entry - "
                                   "re-harvest before quoting it (§15)" % was)

    kern = util.parse_u64(rec["slots"]["+0x330"]["value"])
    user = util.parse_u64(rec["slots"]["+0x320"]["value"])

    out.head("what to quote in a claim (§15)")
    out.note('"<reg> == _COMM_PAGE_ASB_TARGET_KERN_VALUE (+0x330) = %s, '
             'as read at %s" - slot AND boot, both.' % (util.h64(kern), rec["read_at_utc"]))
    out.note("a bare match is weak evidence: the value is one of 8 public constants. "
             "What carries the claim is a pre-fire record naming it before the shot (§6).")

    if mask is not None or control_bits is not None:
        m = mask if mask is not None else (util.M64 >> (64 - control_bits))
        out.head("is this boot cooperative? (§15)")
        for label, flag in (("kernel +0x330", kern), ("user +0x320", user)):
            ok, outside = cooperative(flag, mask=m)
            out.check(ok, "%s reachable at full 64/64 under your mask" % label,
                      "bits outside mask: %s" % util.h64(outside))
        if not cooperative(kern, mask=m)[0]:
            got = util.popcount(m)
            out.rule("this boot caps you at %d controlled bits; firing is itself the "
                     "reroll, and you owe a second boot anyway (§15) - keep firing "
                     "and report the exact match when a cooperative value lands." % got)

    seen = history()
    if seen:
        out.head("boots recorded here: %d" % len(seen))
        distinct = {}
        for r in seen:
            for k, s in r.get("slots", {}).items():
                distinct.setdefault(s["value"], set()).add(k)
        for v, slots in sorted(distinct.items()):
            kind, idx, ham = pool.classify(util.parse_u64(v))
            print("  %s seen in slots %-28s %s#%d" % (
                v, ",".join(sorted(slots)), "" if kind == "exact" else "~", idx))
        out.note("a value appearing in a different slot is MIGRATION, not a fresh "
                 "random - and not proof of a capture (§15).")

    if save:
        record(rec)
        out.note("appended to %s" % util.state_path(BOOTS_FILE))
    return rec
