"""METHODOLOGY §1 - prove the DELIVERY PATH, not just the kernel path.

The most expensive lesson in the source document: every kernel-side precondition
proved live, the trigger built, and the shot died in userspace because the
vendor tool's own validator enforces exactly the invariant whose violation the
kernel code exists to absorb. Disassembling the kext shows every kernel-side
gate and NONE of the userspace ones.

So: take the MINIMAL malformed input and push it through the REAL delivery tool
FIRST, before any geometry, planting or capture design. One attempt costs
seconds. Then pin the validator's rule by experiment, which says which
malformations are worth building.

Note the gate may be an entitlement on the TOOL, not on you: if the delivery tool
holds a private entitlement, it is the entitled intermediary and the interface
cannot be opened directly as a normal user.
See `asbflag exposure` for enumerating who else holds it (§8).
"""
import json, os, re
from . import util

REJECT = r"corrupt|invalid|not recognized|failed|refus|malformed|bad |error"


def probe(inputs, probe_cmd, reject_re=REJECT, cleanup_cmd=None,
          record=None, dry_run=False, out=None):
    out = out or util.Out()
    out.head("delivery probe (§1)")
    out.kv("probe", probe_cmd)
    out.note("this must be the REAL delivery tool - the thing an attacker's input "
             "actually goes through - not a syscall you wish were the entry point.")
    rows = []
    rx = re.compile(reject_re, re.I)
    for path in inputs:
        cmd = probe_cmd.replace("{img}", path).replace("{in}", path)
        if dry_run:
            print("  would run: %s" % cmd)
            continue
        rc, so, se = util.run(cmd, shell=True, timeout=300)
        blob = (so + se).strip()
        verdict = "ACCEPTED" if rc == 0 else ("REJECTED" if rx.search(blob) else "FAILED")
        first = blob.splitlines()[0][:100] if blob else ""
        rows.append({"input": path, "rc": rc, "verdict": verdict, "msg": first,
                     "sha256": util.sha256(path), "size": os.path.getsize(path)})
        print("  %-9s rc=%-3d %-28s %s" % (verdict, rc, os.path.basename(path), first))
        if cleanup_cmd:
            util.run(cleanup_cmd.replace("{img}", path), shell=True, timeout=120)
    if dry_run:
        return out

    acc = [r for r in rows if r["verdict"] == "ACCEPTED"]
    rej = [r for r in rows if r["verdict"] == "REJECTED"]
    out.head("result")
    out.kv("accepted", "%d / %d" % (len(acc), len(rows)))
    out.kv("rejected by the delivery tool", len(rej))
    if rej:
        out.rule("a userspace rejection is NOT the end of the road (§1): ask whether "
                 "the validator and the kernel read the same attacker bytes TWICE. If "
                 "the kernel re-reads the file, the gate is a race, not a wall - and "
                 "`asbflag race` measures it without crashing.")
        out.rule("bisect: hold one field constant and vary one malformation at a time "
                 "until you can state the rule the validator enforces as a sentence.")
    if acc and not rej:
        out.rule("delivery is clear for every variant tried - the malformation you need "
                 "may be inside the accepted envelope. Minimise further: the smallest "
                 "input that still reaches the parser is the one to build geometry on.")

    if record:
        util.save_json(record, {"written": util.utc_now(), "probe": probe_cmd,
                                "rows": rows})
        out.kv("recorded", record)
    return out
