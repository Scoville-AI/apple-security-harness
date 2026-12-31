#!/usr/bin/env python3
"""METHODOLOGY §3 - poison a destination, then show WHO WROTE WHAT.

"Partially initialised" is not a finding until you can point at the bytes the code wrote and
the bytes it left.  A zero-filled buffer cannot tell you that, because zero is also a perfectly
ordinary value to write; a recognisable pattern can.

    python3 -I tools/poison.py fill out.bin --size 4096         # 4096 bytes of 0xAA
    <run the operation, which writes into out.bin>
    python3 -I tools/poison.py diff out.bin                     # what changed, and what did not

`diff` prints the byte ranges still holding the pattern (never written) against those that do
not (written), so the answer is a map rather than an impression.  Leftover pattern in a region
the caller is handed back IS the disclosure: whatever the pattern would have been in the real
run is whatever was in that memory before.

  --pattern 0xAA   any byte, or a repeating sequence like 0xDEADBEEF
  --expect LO-HI   require exactly that span to have been written, and exit non-zero otherwise,
                   which is how this becomes an assertion in a harness rather than a reading

usage: python3 -I tools/poison.py fill <file> --size N [--pattern P]
       python3 -I tools/poison.py diff <file> [--pattern P] [--expect LO-HI] [--max-rows N]
"""
import os, sys

TAKES_VALUE = ("--size", "--pattern", "--expect", "--max-rows")
pos, opt, it = [], {}, iter(sys.argv[1:])
for a in it:
    if a in TAKES_VALUE:
        try:
            opt[a] = next(it)
        except StopIteration:
            sys.exit("poison: %s needs a value" % a)
    elif not a.startswith("--"):
        pos.append(a)
if len(pos) < 2 or pos[0] not in ("fill", "diff"):
    sys.exit(__doc__)
mode, path = pos[0], pos[1]

ptxt = opt.get("--pattern", "0xAA")
try:
    v = int(ptxt, 16 if ptxt.lower().startswith("0x") else 10)
except ValueError:
    sys.exit("poison: --pattern wants a byte or a hex sequence, e.g. 0xAA or 0xDEADBEEF")
nbytes = max(1, (v.bit_length() + 7) // 8)
PAT = v.to_bytes(nbytes, "big")
MAXROWS = int(opt.get("--max-rows", 40))

if mode == "fill":
    if "--size" not in opt:
        sys.exit("poison: fill needs --size N")
    n = int(opt["--size"], 0)
    body = (PAT * (n // len(PAT) + 1))[:n]
    with open(path, "wb") as f:
        f.write(body)
    print("poisoned %s with %d bytes of %s" % (path, n, PAT.hex()))
    print("// re-read it with `poison.py diff` AFTER the operation. Verify by re-reading what "
          "the code wrote, never by trusting your own buffer (§5).")
    sys.exit(0)

try:
    data = open(path, "rb").read()
except OSError as e:
    sys.exit("poison: %s" % e)
if not data:
    sys.exit("poison: %s is empty - nothing to compare, which is not the same as nothing "
             "written (§3)" % path)

expected = (PAT * (len(data) // len(PAT) + 1))[:len(data)]
# group into runs of "still the pattern" / "changed"
runs, start, same = [], 0, data[0:1] == expected[0:1]
for i in range(1, len(data) + 1):
    cur = (i < len(data)) and data[i] == expected[i]
    if i == len(data) or cur != same:
        runs.append((start, i, same))
        start, same = i, cur

written = [(a, b) for a, b, s in runs if not s]
intact = [(a, b) for a, b, s in runs if s]
nw = sum(b - a for a, b in written)

for a, b, s in runs[:MAXROWS]:
    print("%-9s 0x%06x-0x%06x  %6d bytes%s"
          % ("INTACT" if s else "WRITTEN", a, b, b - a,
             "   <- still the poison: never written" if s else ""))
if len(runs) > MAXROWS:
    print("... %d more run(s)" % (len(runs) - MAXROWS))

print("// poison: %d of %d bytes written (%.1f%%), %d run(s), pattern %s"
      % (nw, len(data), 100.0 * nw / len(data), len(runs), PAT.hex()))
if intact:
    print("// %d intact byte(s) in %d region(s). If any of this is handed back to a caller, "
          "THAT is the disclosure - in a real run those bytes hold whatever was there before."
          % (sum(b - a for a, b in intact), len(intact)))
else:
    print("// every byte was written. There is no initialisation defect here, which is a "
          "result worth recording rather than an absence of one.")

if "--expect" in opt:
    try:
        elo, ehi = [int(x, 0) for x in opt["--expect"].split("-")]
    except ValueError:
        sys.exit("poison: --expect wants LO-HI")
    got = (written == [(elo, ehi)])
    print("// expect 0x%06x-0x%06x written: %s" % (elo, ehi, "PASS" if got else "FAIL"))
    if not got:
        sys.exit("poison: written span is %s, not [(%d, %d)]" % (written, elo, ehi))
