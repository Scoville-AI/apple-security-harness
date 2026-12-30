"""METHODOLOGY §5 - ship ONE standalone file, and test it somewhere else.

Rule 1: the PoC re-reads the commpage and rebuilds at RUN TIME. The value it
must plant changes every boot, so a prebuilt artifact is dead on arrival.
Rule 2: run it from an EMPTY directory before calling it standalone. A
PoC worked in the project tree and died in a bare directory - it called
os.setxattr, which does not exist on macOS and had never been reached because
the project's image was prebuilt. One copy, one run, bug found.
"""
import os, re, shutil, tempfile
from . import util

LINUX_ONLY = [
    (r"\bos\.setxattr\b", "os.setxattr does not exist on macOS (Linux only)"),
    (r"\bos\.getxattr\b", "os.getxattr does not exist on macOS (Linux only)"),
    (r"\bos\.listxattr\b", "os.listxattr does not exist on macOS (Linux only)"),
    (r"/proc/", "/proc does not exist on macOS"),
    (r"\bos\.sendfile\b", "os.sendfile has a different signature on macOS"),
    (r"\bsubprocess\.run\(\s*\[['\"]setfattr", "setfattr is Linux"),
]
COMMPAGE_HINTS = [r"0x0*fffffc000", r"FFFFC000", r"0x320", r"0x330",
                  r"ASB_TARGET", r"COMM_PAGE"]


def check(poc, run_args="--no-fire", runner=None, out=None):
    out = out or util.Out()
    src = open(poc, errors="replace").read()

    out.head("§5 rule 1 - does it rebuild from the live commpage?")
    hit = [h for h in COMMPAGE_HINTS if re.search(h, src, re.I)]
    out.check(bool(hit), "reads the commpage at run time", ", ".join(hit) or
              "no commpage read found - a prebuilt artifact carries a DEAD value")

    out.head("static portability scan")
    bad = False
    for pat, why in LINUX_ONLY:
        if re.search(pat, src):
            out.check(False, "non-macOS API", why)
            bad = True
    for m in set(re.findall(r"['\"](/Users/[^'\"]+)['\"]", src)):
        out.check(False, "absolute local path baked in", m)
        bad = True
    for m in set(re.findall(r"['\"](\.\./[^'\"]+)['\"]", src)):
        out.check(False, "relative path out of the PoC's own directory", m)
        bad = True
    if not bad:
        out.check(True, "no obvious local-tree or Linux-only dependency", "")

    out.head("§5 rule 2 - run it from an empty directory")
    tmp = tempfile.mkdtemp(prefix="asb-standalone-")
    dst = os.path.join(tmp, os.path.basename(poc))
    shutil.copy2(poc, dst)
    cmd = (runner.split() if runner else
           (["python3", "-I", dst] if poc.endswith(".py") else [dst]))
    cmd += run_args.split() if run_args else []
    out.kv("empty dir", tmp)
    out.kv("command", " ".join(cmd))
    rc, so, se = util.run(cmd, timeout=600)
    out.check(rc == 0, "exits 0 in a bare directory", "rc=%d" % rc)
    tail = (so + se).strip().splitlines()
    for line in tail[-25:]:
        print("    | %s" % line)
    if rc != 0:
        out.rule("anything that only works next to your other files is not "
                 "standalone, and a triager who hits this has no way to tell a "
                 "broken PoC from a patched kernel (§5).")

    out.head("also build in, all cheap (§5)")
    for pat, label in ((r"--no-fire", "a --no-fire mode (build+verify, attach nothing)"),
                       (r"re-?read|verify", "verify by RE-READING the artifact, not your own buffer"),
                       (r"slide", "print the unslide arithmetic for the panic log"),
                       (r"predict", "print the predicted register state before firing")):
        out.check(bool(re.search(pat, src, re.I)), label, "")
    out.note("and: resolve structure dynamically, hardcode nothing - a block number "
             "that moves between runs looks exactly like the bug having stopped working.")
    return out
