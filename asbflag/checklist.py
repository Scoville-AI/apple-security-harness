"""METHODOLOGY §15 - the checklist, computed over a finding directory instead of
remembered.

Every item here is a line in §15 or a lesson that cost a session. This is the
gate before a submission: it reads the artifacts and tells you what is missing.
"""
import glob, os, re
from . import claim as claimmod, panic as panicmod, pool, util


def audit(finding_dir, out=None):
    out = out or util.Out()
    out.head("finding %s" % finding_dir)
    if not os.path.isdir(finding_dir):
        out.note("no such directory")
        return out

    prefires = sorted(glob.glob(os.path.join(finding_dir, "prefire-*.txt")))
    fixed = [p for p in glob.glob(os.path.join(finding_dir, "*prefire*"))
             if not re.search(r"prefire-\d{4}-\d{2}-\d{2}T\d{6}Z\.txt$", os.path.basename(p))]
    panics = sorted(glob.glob(os.path.join(finding_dir, "**", "*.panic"), recursive=True) +
                    glob.glob(os.path.join(finding_dir, "**", "*.panic.json"), recursive=True) +
                    glob.glob(os.path.join(finding_dir, "**", "*.ips"), recursive=True))
    pocs = [p for p in glob.glob(os.path.join(finding_dir, "**", "*.py"), recursive=True)
            if "poc" in os.path.basename(p).lower()]
    c = claimmod.load(finding_dir)

    out.head("evidence present")
    out.check(bool(prefires), "timestamped pre-fire records (§6)",
              "%d found" % len(prefires))
    if fixed:
        out.warn("fixed-name pre-fire file(s): %s - after two shots you cannot tell "
                 "which prediction belonged to which panic (§6)"
                 % ", ".join(os.path.basename(p) for p in fixed[:4]))
    out.check(len(panics) >= 2, "two or more crash reports, .panic or .ips (§15: one "
              "capture can be coincidence or a stale read)", "%d found" % len(panics))
    userspace = any(p.endswith(".ips") for p in panics)
    if userspace:
        out.note("userspace capture: nothing reboots, so the durable fire log is optional; "
                 "the pre-fire records and the .ips are the record (§8).")
    else:
        out.check(any(os.path.exists(os.path.join(finding_dir, f))
                      for f in ("fire-log.txt",)),
                  "durable log that survives the reboot your own win causes (§6)", "")
    out.check(bool(pocs), "a PoC file", ", ".join(os.path.basename(p) for p in pocs[:3]))
    out.check(bool(c), "CLAIM.json", claimmod.path(finding_dir) if c else "run `asbflag claim`")

    # ---- two boots, two different flag values --------------------------
    out.head("reproduction across boots (§15)")
    cb = c.get("control_bits")
    if c.get("mask"):
        cmask = util.parse_u64(c["mask"])
        how = "under the claimed mask %s" % util.h64(cmask)
    elif cb is not None and int(cb) < 64:
        cmask = util.M64 >> (64 - int(cb))
        how = ("under low %s bits (no --mask in CLAIM.json, so the low bits are "
               "assumed - record the real mask)" % cb)
    else:
        cmask = util.M64
        how = "exactly (64/64)"
    out.kv("comparing", how)
    sessions, matched_entries, procs = set(), {}, []
    for p in panics:
        try:
            pk = panicmod.Panic(p)
        except OSError:
            continue
        if pk.userspace:
            procs.append((os.path.basename(p), pk.proc))
        s = pk.meta.get("boot_session")
        if s:
            sessions.add(s)
        regs = pk.gprs()
        for i, f in enumerate(pool.values()):
            hits = [n for n, v in regs.items() if (v & cmask) == (f & cmask)]
            if hits:
                matched_entries.setdefault(i, []).append(
                    (os.path.basename(p), ",".join(sorted(hits))))
    out.check(len(sessions) >= 2, "panics from two or more distinct boot sessions",
              "%d distinct" % len(sessions))
    if matched_entries:
        for i, where in sorted(matched_entries.items()):
            print("  pool entry #%d matched in: %s"
                  % (i, "; ".join("%s (%s)" % w for w in where)))
    out.check(len(matched_entries) >= 2,
              "matches against TWO DIFFERENT pool values",
              "%d distinct value(s)" % len(matched_entries))
    if len(matched_entries) < 2:
        out.rule("one value is not a reproduction: the pool migrates between slots, so "
                 "a value you saw before can reappear without any capture (§15). "
                 "Reproduce on a boot whose slot holds a different entry.")

    # ---- the privilege boundary (userspace only) -------------------------
    if userspace:
        out.head("privilege boundary (§8)")
        uids = sorted({str(P.get("userID")) for _n, P in procs})
        names = sorted({str(P.get("name")) for _n, P in procs})
        out.kv("crashed process(es)", "%s, userID %s" % (", ".join(names), ", ".join(uids)))
        attrib = glob.glob(os.path.join(finding_dir, "**", "attribution-*.txt"),
                           recursive=True) + \
            glob.glob(os.path.join(finding_dir, "**", "*route-log*"), recursive=True) + \
            glob.glob(os.path.join(finding_dir, "**", "*.ndjson"), recursive=True)
        cu = c.get("client_uid")
        out.check(cu is not None, "client uid recorded in CLAIM.json (--client-uid)",
                  str(cu) if cu is not None else "missing")
        if cu is not None:
            out.check(all(u != str(cu) for u in uids),
                      "client uid differs from the crashed process's uid",
                      "%s -> %s" % (cu, ",".join(uids)))
        out.check(bool(attrib), "client uid PROVED from the unified log, not asserted "
                  "(`asbflag attribute`)", ", ".join(os.path.basename(a) for a in attrib[:3]))
        ctrl = glob.glob(os.path.join(finding_dir, "**", "*control*"), recursive=True)
        out.check(bool(ctrl), "benign control: same command, stock input, exit 0, no "
                  "report (proves the route is ordinary and your bytes are the cause)",
                  ", ".join(os.path.basename(x) for x in ctrl[:3]) or "missing")

    # ---- the claim ------------------------------------------------------
    out.head("the claim (§11)")
    cb = c.get("control_bits")
    out.check(cb is not None, "bits CONTROLLED recorded, derived from mask/shift widths",
              cb if cb is not None else "missing")
    if cb is not None and c.get("matched_bits") is not None:
        out.check(int(c["matched_bits"]) >= int(cb),
                  "matched >= controlled (sanity)",
                  "%s matched, %s controlled" % (c["matched_bits"], cb))
        if int(c["matched_bits"]) > int(cb):
            out.note("quote %s, report %s separately as measured, and say which part "
                     "was luck." % (cb, c["matched_bits"]))
    out.check(bool(c.get("not_claimed")), "explicit list of what is NOT claimed (§11)",
              "; ".join(c.get("not_claimed", [])[:3]))
    out.check(bool(c.get("delivery")), "the delivery path is stated (§1)",
              c.get("delivery", "missing - prove the real tool accepts the input"))
    out.check(bool(c.get("entry_point")), "entry point named, for honest award mapping (§14)",
              c.get("entry_point", "missing"))

    # ---- duplicate check -------------------------------------------------
    out.head("duplicate check (§12)")
    dup = glob.glob(os.path.join(finding_dir, "*DUP*")) + \
        glob.glob(os.path.join(finding_dir, "*dup*check*"))
    out.check(bool(dup), "duplicate-check record", ", ".join(os.path.basename(d) for d in dup[:3])
              or "run `asbflag dupcheck`")

    out.head("verdict")
    if out.fails == 0:
        print("  READY to package. Run `asbflag package`.")
    else:
        print("  %d item(s) missing. Submit promptly rather than polishing - but these "
              "are the items a triager will use to close the report." % out.fails)
    return out
