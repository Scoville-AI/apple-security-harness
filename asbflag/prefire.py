"""METHODOLOGY §6 - commit the prediction BEFORE the shot.

"The single cheapest credibility step in this whole document." A register match
against one of eight public constants is pattern matching; a register match
against a number you wrote into a timestamped file minutes earlier is a claim.

Two rules, both paid for:

  * per-shot TIMESTAMPED filename, never a fixed one, or after two shots you
    cannot tell which prediction belonged to which panic;
  * two independent records - the file, plus an append to a durable log that
    lives outside TMPDIR, because the reboot your own win causes will clear
    anything under a mktemp -d.
"""
import os
from . import commpage, pool, util

LOG = "fire-log.txt"


def write(finding_dir, target_reg=None, predict=None, control_bits=None,
          slot=None, notes=(), artifacts=(), fire_cmd=None, verify_cmd=None,
          title=None, expect=(), userspace=False, process=None, client_uid=None,
          out=None):
    """userspace=True: the crash is a process, not the kernel (§8). The target is
    then ASB_TARGET_VALUE (+0x320), the evidence is an .ips crash report, and
    nothing reboots - but the prediction discipline is identical."""
    out = out or util.Out()
    if slot is None:
        slot = 0x320 if userspace else 0x330
    from . import verify as _v
    exp = _v.parse_expect(expect)
    os.makedirs(finding_dir, exist_ok=True)

    snap = None
    if util.is_macos():
        try:
            snap = commpage.snapshot()
        except Exception as e:
            out.warn("commpage read failed (%s) - a prefire record without the live "
                     "values is nearly useless (§5 rule 1)" % e)

    stamp = util.utc_stamp()
    path = os.path.join(finding_dir, "prefire-%s.txt" % stamp)
    L = []
    L.append(title or "ASB target-flag capture - pre-fire record")
    L.append("=" * len(L[0]))
    L.append("")
    L.append("written : %s UTC, before firing" % util.utc_now())
    L.append("host    : %s" % util.host_line())
    L.append("")

    flag = None
    if snap:
        L.append("COMMPAGE, read immediately before this fire - THIS BOOT:")
        for off, name, _dom in commpage.SLOTS:
            s = snap["slots"]["+%#05x" % off]
            mark = "   <== THE TARGET (slot +%#05x, this boot)" % off if off == slot else ""
            L.append("  %-24s %s%s" % (name, s["value"], mark))
            if off == slot:
                flag = util.parse_u64(s["value"])
        kind, idx, ham = pool.classify(flag) if flag is not None else ("?", -1, 0)
        L.append("  (pool entry #%d, %s - the pool MIGRATES between slots across boots, "
                 "so quote the slot AND the boot. §15)" % (idx, kind))
        L.append("")

    L.append("TARGET: criterion 1, register control%s." % (
        ", USERSPACE process%s" % (" %s" % process if process else "") if userspace else ""))
    if userspace and client_uid is not None:
        L.append("  client uid : %s  (prove it from the unified log afterwards: "
                 "`asbflag attribute`)" % client_uid)
    if target_reg:
        L.append("  register : %s" % target_reg)
    if predict is not None:
        L.append("  PREDICTED VALUE : %s" % util.h64(predict))
    if flag is not None and predict is not None:
        bits = util.match_bits(predict, flag)
        low = 0
        while low < 64 and ((predict ^ flag) >> low) & 1 == 0:
            low += 1
        L.append("  flag this boot  : %s" % util.h64(flag))
        L.append("  predicted match : %d/64 bits, low %d bits equal" % (bits, low))
    if control_bits is not None:
        L.append("  BITS CONTROLLED : %d   <- quote this, not the measured match (§11)"
                 % control_bits)
    if exp:
        L.append("  PREDICTED REGISTERS (the flag AND the derived ones - they prove the "
                 "path, §8):")
        for reg, ex in exp:
            L.append("    %-4s == %s" % (reg, ex))
    L.append("")

    if notes:
        L.append("GEOMETRY / REASONING (why this register, why this width):")
        for n in notes:
            L.append("  " + n)
        L.append("")

    if artifacts:
        L.append("ARTIFACTS (sha256, so the thing fired is the thing attached):")
        for a in artifacts:
            L.append("  %s  %s" % (util.sha256(a), a))
        L.append("")

    if fire_cmd:
        L.append("FIRE: %s" % fire_cmd)
        L.append("")
    vexp = "".join(" --expect %s=%s" % (r, e) for r, e in exp)
    if userspace:
        pn = process or "<process>"
        L.append("AFTER THE SHOT (no reboot - the client usually returns an error)")
        L.append("  1. ls -lt /Library/Logs/DiagnosticReports/%s*.ips "
                 "~/Library/Logs/DiagnosticReports/%s*.ips 2>/dev/null | head" % (pn, pn))
        L.append("     (root crash reports are root:_analyticsusers 0660 - readable by an "
                 "admin; expect TWO per shot when launchd relaunches and the client retries)")
        L.append("  2. %s" % (verify_cmd or
                 "asbflag verify <report.ips> --prefire %s%s%s%s"
                 % (path, " --control-bits %d" % control_bits if control_bits else "",
                    vexp, " --client-uid %s" % client_uid if client_uid is not None else "")))
        L.append("     asbflag attribute --finding %s --since '<fire time>' --client <cli> "
                 "--daemon %s" % (finding_dir, pn))
    else:
        L.append("AFTER THE REBOOT")
        L.append("  1. ls -lt /Library/Logs/DiagnosticReports/*.panic "
                 "/Library/Logs/DiagnosticReports/Retired/*.panic 2>/dev/null | head")
        L.append("  2. %s" % (verify_cmd or
                 "asbflag verify <panic> --flag %s --prefire %s%s%s"
                 % (util.h64(flag) if flag else "0x...", path,
                    " --control-bits %d" % control_bits if control_bits else "", vexp)))
    L.append("  3. The claim stands or falls on ONE comparison. If the register differs, "
             "the geometry was wrong - say so.")
    L.append("  4. Reproduce on a SECOND BOOT with a different pool value before claiming "
             "anything. One capture can be coincidence or a stale read (§15).")
    L.append("")

    text = "\n".join(L) + "\n"
    with open(path, "w") as f:
        f.write(text)

    # two independent durable records (§6)
    line = "%s  prefire=%s reg=%s predict=%s flag=%s control_bits=%s%s%s" % (
        util.utc_now(), os.path.basename(path), target_reg or "?",
        util.h64(predict) if predict is not None else "?",
        util.h64(flag) if flag is not None else "?", control_bits,
        " expect=%s" % ",".join("%s=%s" % x for x in exp) if exp else "",
        " userspace=%s" % (process or "1") if userspace else "")
    for logpath in (os.path.join(finding_dir, LOG), util.state_path(LOG)):
        with open(logpath, "a") as f:
            f.write(line + "\n")

    out.head("pre-fire record written")
    out.kv("file", path)
    out.kv("durable logs", "%s  and  %s" % (os.path.join(finding_dir, LOG),
                                            util.state_path(LOG)))
    print()
    print(text)
    out.rule("do the non-destructive work NOW, before the shot - exploration after a "
             "fire wastes the session the panic ends (§6). Fire last.")
    return path
