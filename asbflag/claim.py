"""CLAIM.json - the machine-checkable statement of what you are claiming.

Everything downstream (checklist, package) reads this. Writing it down early is
what stops a report quoting the lucky maximum instead of the structural floor.
"""
import os
from . import util

NAME = "CLAIM.json"
FIELDS = ["criterion", "target_reg", "slot", "mask", "control_bits", "matched_bits",
          "forced_bits_reason", "primitive", "component", "delivery",
          "entry_point", "crash_type", "process", "client_uid", "not_claimed",
          "attachments"]


def path(finding_dir):
    return os.path.join(finding_dir, NAME)


def load(finding_dir):
    return util.load_json(path(finding_dir), {})


def write(finding_dir, out=None, **kw):
    out = out or util.Out()
    os.makedirs(finding_dir, exist_ok=True)
    d = load(finding_dir)
    for k, v in kw.items():
        if v is not None:
            d[k] = v
    d.setdefault("criterion", 1)
    userspace = bool(d.get("process"))
    d.setdefault("slot", "0x320" if userspace else "0x330")
    d.setdefault("not_claimed", [
        "no code execution", "no privilege escalation",
        "no information disclosure", "the faulting address is not controlled",
    ] if not userspace else [
        "no code execution in %s" % d["process"],
        "no privilege escalation: the boundary is crossed by the CRASH, not by control "
        "of the privileged process",
        "no information disclosure", "the faulting address is not controlled",
    ])
    d["updated"] = util.utc_now()
    util.save_json(path(finding_dir), d)

    out.head("CLAIM.json")
    for k in FIELDS:
        if k in d:
            out.kv(k, d[k])
    if d.get("control_bits") and d.get("matched_bits"):
        cb, mb = int(d["control_bits"]), int(d["matched_bits"])
        if mb > cb:
            out.rule("you matched %d and control %d: report %d, and say the other %d "
                     "bits were luck (§11). A number that does not reproduce is worse "
                     "than a smaller number that does." % (mb, cb, cb, mb - cb))
    if not d.get("forced_bits_reason") and int(d.get("control_bits") or 64) < 64:
        out.warn("a partial claim must say WHAT the missing bits are (a type tag the "
                 "dispatcher requires, a sign extension, a mask in the preamble) and "
                 "what would close the gap (§11).")
    out.kv("file", path(finding_dir))
    return d
