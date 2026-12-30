"""METHODOLOGY §12 - the duplicate check. Do it BEFORE submitting.

A duplicate costs the whole finding, and the check is cheap. The strongest
single argument is a VERSION argument: "it reproduces on a fully patched latest
build" rules out every already-published CVE at once, because those are fixed.

This tool collects the version evidence mechanically and then holds a table you
fill in yourself. It will not invent CVE numbers, components or fixed-in
versions - a fabricated advisory reference in a report is worse than none.
"""
import os
from . import util

FILE = "DUPLICATE-CHECK.md"


def run(finding_dir, component=None, check_updates=True, out=None):
    out = out or util.Out()
    os.makedirs(finding_dir, exist_ok=True)
    v = util.sw_vers()

    out.head("the version argument (§12)")
    out.kv("ProductVersion", v.get("ProductVersion", "?"))
    out.kv("BuildVersion", v.get("BuildVersion", "?"))
    upd = "(skipped)"
    if check_updates:
        rc, so, se = util.run(["softwareupdate", "-l"], timeout=300)
        upd = (so + se).strip()
        for line in upd.splitlines()[:8]:
            print("    | %s" % line)
    fully_patched = "No new software available" in upd
    out.check(fully_patched, "fully patched latest build",
              "" if fully_patched else "an update is available - install it and re-prove "
              "the bug, or the version argument does not hold")

    p = os.path.join(finding_dir, FILE)
    if not os.path.exists(p):
        with open(p, "w") as f:
            f.write(TEMPLATE % {
                "when": util.utc_now(),
                "product": v.get("ProductVersion", "?"),
                "build": v.get("BuildVersion", "?"),
                "patched": "yes - `softwareupdate -l` reports no new software"
                           if fully_patched else "NO - an update is pending",
                "component": component or "<Apple's published component name, e.g. "
                                          "\"Kernel\", \"ImageIO\", \"WebKit\">",
            })
        out.kv("template written", p)
    else:
        out.kv("existing record", p)

    out.head("what makes the check actually work (§12)")
    out.rule("map your kext to APPLE'S published component name first - advisories are "
             "organised by component, not by kext, and several different components "
             "share near-identical impact wording, so matching on impact text misleads.")
    out.rule("read the advisory for your EXACT build. If it fixed nothing in your area, "
             "that is worth a sentence in the report.")
    out.rule("declare the nearest neighbour yourself: name the entry in the same "
             "component in the preceding release and say precisely why it is not this "
             "bug. Do NOT claim 'incomplete fix' unless you know the other bug's root "
             "cause - Apple does not publish them.")
    out.rule("a concurrent PRIVATE report is invisible from outside. Treat activity in "
             "the area as a clock: several recent fixes in your component family with "
             "many credited researchers means other people are in the same code now. "
             "Submit promptly rather than polishing.")
    out.note("fill the table in %s by reading the real advisories. This tool does not "
             "guess CVE numbers." % p)
    return out


TEMPLATE = """# Duplicate check

Run %(when)s.

## Version argument

* Tested build: macOS %(product)s (%(build)s)
* Fully patched: %(patched)s
* Component (Apple's published name): %(component)s

"It reproduces on a fully patched latest build" rules out every already-published
CVE in this component at once, because those are fixed.

## Published CVEs in this component

Fill from the real advisories (support.apple.com). Do not guess.

| CVE | component | fixed in | at/before my build? | why it is not this bug |
|---|---|---|---|---|
|  |  |  |  |  |

## The advisory for my exact build

Build %(build)s fixed the following in this component area:

* (list, or "nothing in this area" - which is itself worth stating)

## Nearest neighbour, declared

* CVE / entry:
* Why it is not this bug (root cause, class, or impact classification):
* NOT claimed: "incomplete fix" (Apple does not publish the other bug's root cause).

## What cannot be checked

A concurrent private report is invisible from outside. Recent activity in this
component family: (how many fixes, how many credited researchers, which release).
Conclusion on timing:
"""
