"""METHODOLOGY §15 - the ASB flag value pool.

The four commpage slots are filled from a table of eight hardcoded 64-bit
constants in osfmk/arm/commpage/commpage.c: one random byte picks a starting
index and the four slots take four consecutive entries. So the value space is
*enumerable*, which is what makes a ceiling proof by exhaustion possible
(§11) - and what makes a bare register match weak evidence (§15 consequence 2).

The shipping kernelcache and the public source drop DISAGREE on entry 7.
Always harvest from the kernel you will actually run.
"""
import os, re, struct
from . import util

POOL_FILE = "pool.json"

# Seeded from the shipping kernelcache (build 26B131, file offset 0xfae0).
SEED = {
    "source": "shipping kernelcache 26B131 @ file offset 0xfae0",
    "build": "26B131",
    "entries": [
        "0x93e78adcded4d3d5",
        "0xd16c5b76ad99bccf",
        "0x67dfbbd12c4a594e",
        "0x7365636e6f6f544f",   # ASCII "OToonces" little-endian
        "0x239a974c9811e04b",
        "0xbf60e7fa45741446",
        "0x08acf5210b466b05",
        "0xc7df4666456a598b",   # shipping only; the source drop has 0x67dfbbd12c4a594e here
    ],
}

# Any one of these, found in a kernel collection, anchors the table.
ANCHORS = [0x7365636e6f6f544f, 0x93e78adcded4d3d5, 0x239a974c9811e04b]


def load():
    p = util.state_path(POOL_FILE)
    d = util.load_json(p, None)
    if d is None:
        d = dict(SEED)
        util.save_json(p, d)
    return d


def save(d):
    util.save_json(util.state_path(POOL_FILE), d)


def values(d=None):
    d = d or load()
    return [util.parse_u64(x) for x in d["entries"]]


def drift(d=None):
    """Compare the build the table was harvested on against the live build.

    The table is a property of the kernel you are RUNNING, so a stored table
    carries the build it came from. When those differ the table is not wrong -
    it is unverified, and the two cases need different words. Returns
    (harvested_build, live_build, same) with same=None when either is unknown.
    """
    d = d or load()
    was = d.get("build")
    now = util.sw_vers().get("BuildVersion")
    if not was or not now:
        return was, now, None
    return was, now, was == now


def classify(v, d=None):
    """Return (kind, index, hamming) for a slot value against the pool.

    kind is 'exact' (a raw table entry) or 'derived' (nearest entry; the ADDRESS
    slots are a table entry put through `% range + min`, so they show up as
    near-misses) .
    """
    vals = values(d)
    for i, e in enumerate(vals):
        if e == v:
            return "exact", i, 0
    best = min(range(len(vals)), key=lambda i: util.popcount(vals[i] ^ v))
    return "derived", best, util.popcount(vals[best] ^ v)


def harvest(path, out=None):
    """§15: recover the eight entries from a kernel collection.

    Finds an anchor constant, then reads the eight consecutive qwords whose
    window best matches the known table. Reports any entry that differs - that
    is the shipping-vs-source discrepancy, and it is load-bearing.
    """
    out = out or util.Out()
    buf = util.read_maybe_gz(path)
    known = set(values())

    hits = []
    for a in ANCHORS:
        needle = struct.pack("<Q", a)
        start = 0
        while True:
            off = buf.find(needle, start)
            if off < 0:
                break
            hits.append((off, a))
            start = off + 1
    if not hits:
        out.head("harvest")
        out.note("no anchor constant found in %s" % path)
        out.note("the file may be compressed (bvx2/LZFSE) - extract the fileset first")
        return None

    best = None
    for off, anchor in hits:
        for k in range(8):                      # anchor may be any of the 8 entries
            base = off - k * 8
            if base < 0 or base + 64 > len(buf):
                continue
            ents = list(struct.unpack_from("<8Q", buf, base))
            score = sum(1 for e in ents if e in known)
            if all(e != 0 for e in ents) and (best is None or score > best[0]):
                best = (score, base, ents)
    if best is None:
        out.note("anchor found but no plausible 8-entry window around it")
        return None

    score, base, ents = best
    out.head("pool harvest from %s" % os.path.basename(path))
    out.kv("file offset", hex(base))
    out.kv("entries matching current pool", "%d/8" % score)
    cur = values()
    for i, e in enumerate(ents):
        tag = "same" if i < len(cur) and cur[i] == e else "DIFFERS from current pool"
        extra = ""
        ascii_le = struct.pack("<Q", e)
        if all(32 <= c < 127 for c in ascii_le):
            extra = '  ASCII LE %r' % ascii_le.decode()
        print("  %d  %s  %-28s%s" % (i, util.h64(e), tag, extra))
    if score < 8:
        out.rule("take the SHIPPING table, not the source drop (§15). "
                 "Re-run with --save to adopt this one.")
    return {"offset": base, "entries": [util.h64(e) for e in ents]}


def adopt(harvested, build=None, source=None):
    d = load()
    d["entries"] = harvested["entries"]
    d["source"] = source or "harvested @ %s" % hex(harvested["offset"])
    if build:
        d["build"] = build
    save(d)
    return d
