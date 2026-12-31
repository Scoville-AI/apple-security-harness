#!/usr/bin/env python3
"""METHODOLOGY §9b - find privileged ADDRESSES in a dump an unprivileged process can read.

Feed it whatever a restricted process can get out of an introspection channel: a serialised
property tree, a statistics dump, a counter table, a descriptor listing, a blob of opaque
bytes.  It reports every value shaped like a privileged address, classified by shape, because
the shape is what decides whether there is a finding:

  RAW        a bare address in the privileged range                      -> the finding
  TAGGED     high bits set in a pointer-signing pattern                  -> usually a finding
  SIGNEXT32  a 32-bit negative widened to 64 bits (a counter, a cap)     -> NOISE, the common
                                                                            false positive
  ASCII      eight printable bytes that happen to land in range          -> NOISE
  OVERLAP    a byte read that overlaps one already reported                -> NOISE: two reads
                                                                              less than 8 bytes
                                                                              apart are one
                                                                              stored pointer seen
                                                                              at two phases

Three passes, because the same value is reported in different forms by different channels and a
scanner that reads only one of them under-reports: decimal integers, hex text, and the raw bytes
read as little-endian words.  The byte pass reads all eight alignment phases - bytes embedded in
a serialised dump start wherever their tag ended, not on a multiple of 8 - and marks a hit from
an unaligned phase `word~`, which is the usual shape of packed-field noise.

VALIDATE IT BEFORE BELIEVING A ZERO (§3).  This seam's expected answer IS "nothing", so a clean
sweep and a broken scanner look identical.  --canary makes the tool prove it can see a value you
planted: it exits non-zero unless that exact address is reported.

usage: python3 -I tools/vascan.py <dump>... [--lo 0xVA] [--hi 0xVA] [--canary 0xVA]
                                            [--all] [--quiet]
  --lo/--hi   the privileged range.  DERIVE IT on the machine you are testing - the built-in
              default is a wide 64-bit kernel-half guess and will over-report.
  --canary    require this address to be found (the planted-positive test)
  --all       print the NOISE rows too, which is how you check the classifier is not eating hits
  --quiet     counts and diagnostics only
"""
import os, re, struct, sys

LO_DEFAULT, HI_DEFAULT = 0xffff000000000000, 0xffffffffffffffff
M64 = (1 << 64) - 1


def u64(s):
    return int(s, 0) & M64


TAKES_VALUE = ("--lo", "--hi", "--canary")
files, opt, flags, it = [], {}, set(), iter(sys.argv[1:])
for a in it:
    if a in TAKES_VALUE:
        try:
            opt[a] = next(it)
        except StopIteration:
            sys.exit("vascan: %s needs a value" % a)
    elif a.startswith("--"):
        flags.add(a)
    else:
        files.append(a)
if not files:
    sys.exit(__doc__)
LO = u64(opt.get("--lo", hex(LO_DEFAULT)))
HI = u64(opt.get("--hi", hex(HI_DEFAULT)))
CANARY = u64(opt["--canary"]) if "--canary" in opt else None
SHOW_ALL, QUIET = "--all" in flags, "--quiet" in flags
defaulted = "--lo" not in opt and "--hi" not in opt


def tagged(v):
    """A signed pointer is OUTSIDE the plain address range by construction.

    Signing overwrites the high bits, so the range test can never admit one: it has to
    be admitted on shape instead. The shape worth matching is the half-of-address-space
    bit still set, with the top of the original address still visible below it.
    """
    return bool(v >> 55 & 1) and (v >> 40 & 0xff) in (0xfe, 0xff) and not LO <= v <= HI


def classify(v):
    """Shape of a value already admitted by range or by tag."""
    b = struct.pack("<Q", v)
    if all(32 <= c < 127 for c in b):
        return "ASCII"
    if v >> 32 == 0xffffffff and v & 0x80000000:
        return "SIGNEXT32"
    if tagged(v):
        return "TAGGED"
    return "RAW"


SEEN, ROWS = {}, []
STAT = {"ints": 0, "hex": 0, "words": 0, "files": 0, "bytes": 0}


def hit(kind, v, where, span=None):
    """span: (file, offset) for a hit read out of the bytes, so overlapping reads of one
    stored pointer can be collapsed afterwards. Text hits have no span."""
    if not (LO <= v <= HI) and not tagged(v):
        return
    shape = classify(v)
    key = (v, shape)
    SEEN.setdefault(key, []).append(where)
    if len(SEEN[key]) == 1:
        ROWS.append([shape, v, kind, where, span])


for path in files:
    try:
        raw = open(path, "rb").read()
    except OSError as e:
        sys.exit("vascan: %s" % e)
    STAT["files"] += 1
    STAT["bytes"] += len(raw)
    name = os.path.basename(path)

    # pass 1+2: the textual view - decimal integers and hex literals
    try:
        text = raw.decode("utf-8", "replace")
    except ValueError:
        text = ""
    for m in re.finditer(r"-?\b\d{6,20}\b", text):
        STAT["ints"] += 1
        n = int(m.group())
        hit("int", n & M64 if n < 0 else n, "%s:int" % name)
    for m in re.finditer(r"0x([0-9a-fA-F]{8,16})\b", text):
        STAT["hex"] += 1
        hit("hex", int(m.group(1), 16), "%s:hex" % name)

    # pass 3: the binary view.  Embedded bytes are NOT aligned to the start of the file -
    # a blob inside a serialised dump begins wherever its tag ended - so read all eight
    # phases and mark which are aligned within the file.  An unaligned hit is a weaker
    # row (it is the usual shape of packed-field noise), not a discarded one.
    for phase in range(8):
        end = len(raw) - (len(raw) - phase) % 8
        for i, (v,) in enumerate(struct.iter_unpack("<Q", raw[phase:end])):
            STAT["words"] += 1
            off = phase + i * 8
            hit("word" if phase == 0 else "word~", v, "%s+%#x" % (name, off), (name, off))

byte_rows = sorted((r for r in ROWS if r[4]), key=lambda r: (r[4][0], r[4][1],
                                                                 r[2] != "word"))
kept = {}
for r in byte_rows:
    fname, o = r[4]
    prev = kept.get(fname)
    if prev is not None and o - prev < 8:
        r[0] = "OVERLAP"                      # a shifted view of the value kept at `prev`
    else:
        kept[fname] = o

examined = STAT["ints"] + STAT["hex"] + STAT["words"]
if not examined:
    sys.exit("vascan: no value of any kind parsed out of %d file(s) - that zero is a broken "
             "read, not a clean result (§3)" % STAT["files"])

if not QUIET:
    for shape, v, kind, where, _span in sorted(ROWS, key=lambda r: (r[0] != "RAW", r[0], r[1])):
        if shape in ("ASCII", "SIGNEXT32", "OVERLAP") and not SHOW_ALL:
            continue
        n = len(SEEN[(v, shape)])
        print("%-10s 0x%016x  %-5s x%-4d %s" % (shape, v, kind, n, where))

counts = {}
for shape, v, _k, _w, _s in ROWS:
    counts[shape] = counts.get(shape, 0) + 1
real = counts.get("RAW", 0) + counts.get("TAGGED", 0)
print("// vascan: %d distinct in-range values  RAW=%d TAGGED=%d  "
      "(noise: SIGNEXT32=%d ASCII=%d OVERLAP=%d)"
      % (len(ROWS), counts.get("RAW", 0), counts.get("TAGGED", 0),
         counts.get("SIGNEXT32", 0), counts.get("ASCII", 0), counts.get("OVERLAP", 0)))
unaligned = sum(1 for r in ROWS if r[2] == "word~" and r[0] != "OVERLAP")
if unaligned:
    print("// %d row(s) came from an unaligned phase (`word~`). One stored pointer shows up "
          "there as several byte-shifted views, so resolve the field's real offset before "
          "counting any of them as a distinct leak." % unaligned)
print("// diag: %d files, %d bytes, examined %d ints + %d hex literals + %d words (8 phases)"
      % (STAT["files"], STAT["bytes"], STAT["ints"], STAT["hex"], STAT["words"]))
print("// range: %#x-%#x%s" % (LO, HI, "  (DEFAULT - derive it on the live machine)"
                               if defaulted else ""))
if not real:
    print("// no address-shaped value found. State the COVERAGE with this negative: which "
          "channels, which shapes, under which conditions, and what was not reached (§9b).")

if CANARY is not None:
    found = [r[0] for r in ROWS if r[1] == CANARY]
    if not found:
        sys.exit("vascan: CANARY %#x was NOT reported - the scanner is not seeing what it "
                 "claims to see, so every negative above is void (§3)" % CANARY)
    print("// canary %#x seen as %s - the scanner is validated against a known positive"
          % (CANARY, ",".join(sorted(set(found)))))
