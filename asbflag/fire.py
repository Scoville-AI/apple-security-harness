"""The only destructive subcommand - and it is gated on the discipline that
makes a capture defensible.

Refusals, each from a paid-for lesson:

  * ASBFLAG_NO_FIRE=1 in the environment  -> set it for every AI agent session.
    Agents stage, rehearse, predict and verify; a human fires.
  * stdin is not an interactive terminal  -> an agent, a script or a CI job, most
    likely. Needs no setup, so it holds for agents that never set the variable.
  * no pre-fire record in the finding dir -> §6.
  * the newest pre-fire record does not name THIS boot's commpage value -> the
    artifact carries a dead value and the shot would look like a failed claim
    (§5 rule 1).
"""
import glob, os, re, subprocess, sys, time
from . import commpage, util


def newest_prefire(finding_dir):
    c = sorted(glob.glob(os.path.join(finding_dir, "prefire-*.txt")),
               key=os.path.getmtime)
    return c[-1] if c else None


def at_terminal(stream=None):
    """Is a person plausibly typing? An agent that allocates a pseudo-terminal passes."""
    stream = stream or sys.stdin
    try:
        return stream.isatty()
    except (AttributeError, ValueError):     # stdin closed
        return False


USER_REPORT_DIRS = ["/Library/Logs/DiagnosticReports",
                    os.path.expanduser("~/Library/Logs/DiagnosticReports")]


def _ips_snapshot():
    seen = {}
    for d in USER_REPORT_DIRS:
        for p in glob.glob(os.path.join(d, "*.ips")):
            try:
                seen[p] = os.path.getmtime(p)
            except OSError:
                pass
    return seen


def fire(command, finding_dir, confirm=False, slot=None, max_age_min=60,
         userspace=False, out=None):
    out = out or util.Out()
    if slot is None:
        slot = 0x320 if userspace else 0x330
    out.head("pre-fire gate%s" % (" (userspace shot, §8)" if userspace else ""))

    if os.environ.get("ASBFLAG_NO_FIRE"):
        out.check(False, "ASBFLAG_NO_FIRE is set in this environment",
                  "refusing - this context is not allowed to crash the machine")
        out.rule("hand the staged shot to a human: the prefire record, the fire "
                 "command, and what to verify after the reboot.")
        return 2

    if not at_terminal():
        out.check(False, "run from an interactive terminal",
                  "refusing - a person fires, from their own shell")
        return 2

    pre = newest_prefire(finding_dir)
    if not out.check(bool(pre), "pre-fire record present in %s" % finding_dir,
                     os.path.basename(pre) if pre else "none - run `asbflag prefire` first"):
        return 2

    text = open(pre).read()
    age = (time.time() - os.path.getmtime(pre)) / 60.0
    out.check(age <= max_age_min, "pre-fire record is recent (%.1f min, limit %d)"
              % (age, max_age_min), os.path.basename(pre))

    if util.is_macos():
        try:
            live = commpage.read_slots()[slot]
            named = ("%016x" % live) in text.lower()
            out.check(named, "the record names THIS boot's +%#05x value" % slot,
                      util.h64(live))
            if not named:
                out.rule("the machine rebooted or the record is stale. The values "
                         "migrate between slots per boot - rebuild from a fresh read "
                         "and write a new pre-fire record (§5 rule 1).")
                return 2
        except Exception as e:
            out.warn("could not read the commpage: %s" % e)

    if not confirm:
        out.check(False, "explicit confirmation", "pass --confirm-lose-boot")
        if userspace:
            out.rule("a userspace shot does not reboot, but it crashes a real (often "
                     "root) process and may leave its work half-done. Confirm anyway.")
            return 2
        out.rule("this command is expected to panic the machine. Everything "
                 "non-destructive should already be done (§6): staged artifacts, "
                 "rehearsal passed, prediction written, analysis finished.")
        return 2

    log = os.path.join(finding_dir, "fire-log.txt")
    with open(log, "a") as f:
        f.write("%s  FIRING: %s\n" % (util.utc_now(), command))
        f.flush()
    out.head("firing")
    print("  %s" % command)
    print("  (tee -> %s)" % log)
    sys.stdout.flush()

    before = _ips_snapshot() if userspace else None
    with open(log, "a") as f:
        p = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        for line in p.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            f.write(line)
            f.flush()
        rc = p.wait()
        if userspace:
            time.sleep(5)  # ReportCrash writes the .ips a few seconds after the fault
            after = _ips_snapshot()
            new = sorted(k for k, t in after.items() if before.get(k) != t)
            f.write("%s  exit=%d  new crash reports: %s\n"
                    % (util.utc_now(), rc, ", ".join(new) or "none"))
        else:
            f.write("%s  exit=%d (no panic - the shot did not land)\n" % (util.utc_now(), rc))
    if userspace:
        out.head("the shot returned - a userspace shot ALWAYS returns")
        if new:
            for n in new:
                print("  NEW REPORT  %s" % n)
            out.rule("copy them into the finding verbatim (cp -p), then `asbflag verify "
                     "<report.ips> --prefire <record> --expect ...` and `asbflag "
                     "attribute` for the client uid (§8).")
        else:
            out.rule("no new .ips: the shot did not crash, or ReportCrash throttled this "
                     "process name. A clean client exit is NOT evidence the parser never "
                     "ran - check the unified log before re-firing.")
        return rc
    out.head("the shot returned - so it did NOT panic")
    out.rule("a shot that completes is a silent failure. Re-check delivery "
             "(§1), then size the overflow more generously (§15).")
    return rc
