"""METHODOLOGY §5 - dress-rehearse the capture without firing it.

A capture PoC is two independent things bolted together: a REACHABILITY CHAIN
(does my crafted input get parsed, by the function I think, with the field I
think?) and a CRASH. Reboots are only needed for the second. Validate the first
offline, every time.

The trick: build the SAME artifact, but replace the crashing record with a
BENIGN one that produces an observable success. One successful rehearsal can
confirm several independent guesses at once, none of which would have been
distinguishable in a panic log.

Build the rehearsal FIRST, then flip one field. If the real fire then produces
no panic, you know the failure is in the one thing you changed, not in the forty
you assumed. And pick probes whose outcomes are DISTINGUISHABLE: two operations
that fail differently tell you which path ran.
"""
import os, re
from . import util


def run(benign_build=None, observe=None, expect=None, benign_artifact=None,
        capture_artifact=None, out=None):
    out = out or util.Out()
    ok_all = True

    if benign_build:
        out.head("build the benign variant")
        out.kv("cmd", benign_build)
        rc, so, se = util.run(benign_build, shell=True, timeout=900)
        ok_all &= out.check(rc == 0, "benign build succeeded", "rc=%d" % rc)
        for line in (so + se).strip().splitlines()[-10:]:
            print("    | %s" % line)

    if observe:
        out.head("observe a POSITIVE outcome (not an absence of failure)")
        out.kv("cmd", observe)
        rc, so, se = util.run(observe, shell=True, timeout=900)
        blob = (so + se).strip()
        for line in blob.splitlines()[-20:]:
            print("    | %s" % line)
        if expect:
            hit = bool(re.search(expect, blob))
            ok_all &= out.check(hit, "observable success matched /%s/" % expect,
                                "" if hit else "NOT FOUND - the reachability chain is "
                                "not proved; do not spend a reboot")
        else:
            out.warn("no --expect regex: 'it did not error' is not an observable "
                     "success. Name the thing you expect to see.")

    if benign_artifact and capture_artifact:
        out.head("§5 - did you flip ONE field?")
        a = util.read_maybe_gz(benign_artifact)
        b = util.read_maybe_gz(capture_artifact)
        out.check(len(a) == len(b), "same length",
                  "%d vs %d" % (len(a), len(b)))
        n = min(len(a), len(b))
        ranges, start = [], None
        for i in range(n):
            if a[i] != b[i]:
                if start is None:
                    start = i
            elif start is not None:
                ranges.append((start, i)); start = None
        if start is not None:
            ranges.append((start, n))
        out.kv("differing byte ranges", len(ranges))
        for s, e in ranges[:16]:
            print("    [%d, %d)  %d bytes" % (s, e, e - s))
        few = len(ranges) <= 6
        out.check(few, "the capture differs from the rehearsal in a few fields only",
                  "%d ranges" % len(ranges))
        if not few:
            out.rule("too many differences: if the fire produces no panic you will not "
                     "know which change broke it. Converge the two artifacts first.")

    out.head("before you fire")
    out.rule("§15: bisect every plant against a parse test - overwriting one field may "
             "be harmless while its neighbour breaks the format, so the bug never runs.")
    out.rule("§15: verify planting survives the delivery validator. Planting into "
             "reserved/checksum fields can make a userspace validator reject the input.")
    out.rule("§2: name the exact function that produces the pointer your PoC parses, "
             "and read the mode/flags argument at YOUR call site - a sibling iterator "
             "with the same job has different geometry.")
    print()
    print("  rehearsal verdict: %s" % ("READY to stage a shot" if ok_all and not out.fails
                                       else "NOT READY - fix the failures above"))
    return out
