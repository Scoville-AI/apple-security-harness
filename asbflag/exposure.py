"""METHODOLOGY §8 - exposure: a non-default path is not a mitigation, but check
who else walks it.

A reviewer's first move against a finding on an opt-in path is "that is not the
default". Pre-empt it with measurements, and report the negatives too - they are
what make the positives credible.

grep will NOT find entitlements: they live in the DER signature blob. Sweep with
codesign.
"""
import os
from . import util

DIRS = ["/usr/bin", "/usr/sbin", "/usr/libexec", "/sbin", "/bin",
        "/System/Library/PrivateFrameworks"]


def sweep(entitlement, dirs=None, out=None, max_files=4000):
    out = out or util.Out()
    dirs = dirs or DIRS
    out.head("entitlement sweep (§8)")
    out.kv("entitlement", entitlement)
    out.note("grep cannot find this - entitlements live in the DER signature blob, "
             "so every candidate binary is asked with codesign.")
    holders, scanned = [], 0
    for d in dirs:
        for root, _dirs, files in os.walk(d):
            for fn in files:
                p = os.path.join(root, fn)
                if not os.path.isfile(p) or os.path.islink(p):
                    continue
                if scanned >= max_files:
                    break
                scanned += 1
                rc, so, se = util.run(["codesign", "-d", "--entitlements", "-", p],
                                      timeout=20)
                if entitlement in (so + se):
                    holders.append(p)
                    print("  HOLDER  %s" % p)
            if scanned >= max_files:
                break
    out.head("result")
    out.kv("binaries examined", scanned)
    out.kv("holders", len(holders))
    if holders:
        out.rule("the set of binaries holding the entitlement IS the set of possible "
                 "callers. If any are root daemons that parse attacker-reachable input, "
                 "that turns an 'obscure legacy flag' into a maintained facility on a "
                 "root path - say so with the list.")
    out.rule("then kill your own escalation theory if it does not hold: check whether "
             "each holder enforces its own privilege check, and whether the input "
             "directories are attacker-writable. Writing those negatives down is worth "
             "more than implying an EoP you cannot demonstrate (§8).")
    out.rule("also establish the DEFAULT: show the ordinary path does NOT instantiate "
             "the vulnerable class, and note WHO chooses the non-default path - if the "
             "selector is a caller-supplied flag and the attacker is the caller, the "
             "non-default path is no mitigation against this attacker.")
    return holders
