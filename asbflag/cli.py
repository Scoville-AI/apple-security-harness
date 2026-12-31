"""asbflag - command line entry point."""
import argparse, os, sys
from . import util


def hexarg(s):
    return util.parse_u64(s)


def build_parser():
    p = argparse.ArgumentParser(
        prog="asbflag",
        description="Bug-hunting harness: find a defect, prove it, report it. "
                    "Every subcommand implements a section of METHODOLOGY.md. "
                    "commpage, pool, ceiling, prefire, rehearse, claim and fire "
                    "serve the optional target-flag workflow in \u00a715.")
    sub = p.add_subparsers(dest="subcmd")

    s = sub.add_parser("plan", help="the order of work, and the lessons that reordered it")

    s = sub.add_parser("doc", help="print a METHODOLOGY section by number")
    s.add_argument("section", nargs="*")

    s = sub.add_parser("commpage", help="[flag] read the live target slots (§15)")
    s.add_argument("--mask", type=hexarg, help="your controlled-bit mask")
    s.add_argument("--control-bits", type=int, help="width of a low-bits-only primitive")
    s.add_argument("--no-save", action="store_true", help="do not append to the boot log")

    s = sub.add_parser("pool", help="[flag] the 8-entry value table (§15)")
    s.add_argument("--harvest", metavar="KERNELCACHE",
                   help="recover the table from a kernel collection")
    s.add_argument("--save", action="store_true", help="adopt the harvested table")
    s.add_argument("--build", help="build string to record with it")

    s = sub.add_parser("ceiling", help="[flag] bits controlled, proved by exhaustion (§11, §15)")
    s.add_argument("--mask", type=hexarg, required=True, help="bits you control")
    s.add_argument("--forced", type=hexarg, default=0,
                   help="value of the bits you do NOT control (sign extension, type tag)")
    s.add_argument("--label", default="")
    s.add_argument("--no-live", action="store_true")

    s = sub.add_parser("plantscan", help="find planting spots in your input (§4)")
    s.add_argument("panic")
    s.add_argument("input", nargs="+", help="the crafted image/blob/packet (.gz ok)")
    s.add_argument("--deep", action="store_true", help="shift/mask grid on large inputs")
    s.add_argument("--deep-limit", type=int, default=256 * 1024)

    s = sub.add_parser("liveness", help="what is live at the fault (§4)")
    s.add_argument("disasm", help="disassembly listing: addr  mnemonic  operands")
    s.add_argument("--fault", type=hexarg, help="address of the faulting instruction")

    s = sub.add_parser("verify", help="verify a crash mechanically (§4, §11)")
    s.add_argument("panic")
    s.add_argument("--flag", type=hexarg)
    s.add_argument("--control-bits", type=int)
    s.add_argument("--mask", type=hexarg)
    s.add_argument("--prefire")
    s.add_argument("--expect-reg")
    s.add_argument("--expect-value", type=hexarg)
    s.add_argument("--expect", action="append", default=[], metavar="REG=VALUE|EXPR",
                   help="a predicted register, repeatable: x10=0x08ac..., far=x0+x8")
    s.add_argument("--client-uid", type=int,
                   help="uid of the client that triggered a userspace crash (§8)")

    s = sub.add_parser("prefire", help="commit the prediction before the shot (§6)")
    s.add_argument("--finding", required=True)
    s.add_argument("--reg", dest="target_reg")
    s.add_argument("--predict", type=hexarg)
    s.add_argument("--control-bits", type=int)
    s.add_argument("--slot", type=hexarg, default=None,
                   help="default +0x330 (kernel), +0x320 with --userspace")
    s.add_argument("--expect", action="append", default=[], metavar="REG=VALUE|EXPR",
                   help="predicted register, repeatable: the value AND the derived ones")
    s.add_argument("--userspace", action="store_true",
                   help="the crash is a process, evidence is an .ips (§8)")
    s.add_argument("--process", help="the process predicted to crash (userspace)")
    s.add_argument("--client-uid", type=int, help="uid the trigger runs as (userspace)")
    s.add_argument("--note", action="append", default=[])
    s.add_argument("--note-file")
    s.add_argument("--artifact", action="append", default=[])
    s.add_argument("--fire-cmd")
    s.add_argument("--verify-cmd")
    s.add_argument("--title")

    s = sub.add_parser("rehearse", help="dress-rehearse without firing (§5)")
    s.add_argument("--benign-build")
    s.add_argument("--observe")
    s.add_argument("--expect", help="regex that proves an observable SUCCESS")
    s.add_argument("--benign-artifact")
    s.add_argument("--capture-artifact")

    s = sub.add_parser("deliver", help="prove the delivery path (§1)")
    s.add_argument("input", nargs="+")
    s.add_argument("--probe", required=True, help="command template, {img} substituted")
    s.add_argument("--reject-re", default=None)
    s.add_argument("--cleanup", help="command template run after each probe")
    s.add_argument("--record", help="write results to this JSON file")
    s.add_argument("--dry-run", action="store_true")

    s = sub.add_parser("race", help="userspace validator TOCTOU (§1, §7)")
    rs = s.add_subparsers(dest="racecmd")
    r1 = rs.add_parser("preflight", help="are the two files safe to race?")
    r1.add_argument("a"); r1.add_argument("b")
    r1.add_argument("--header-bytes", type=int, default=0,
                    help="bytes at the START the parser reads first")
    r1.add_argument("--trailer-bytes", type=int, default=0,
                    help="bytes at the END the parser reads first (a footer or trailer)")
    r2 = rs.add_parser("measure", help="count wins with two BENIGN inputs")
    r2.add_argument("--a", required=True); r2.add_argument("--b", required=True)
    r2.add_argument("--target", required=True, help="the path being raced")
    r2.add_argument("--observe", required=True, help="command template, {img} substituted")
    r2.add_argument("--win-re", required=True, help="regex that means the race was won")
    r2.add_argument("--attempts", type=int, default=100)
    r2.add_argument("--benign-only", action="store_true",
                    help="confirm BOTH inputs are benign")
    r2.add_argument("--cleanup")
    r2.add_argument("--log")

    s = sub.add_parser("standalone", help="run the PoC from an empty directory (§5)")
    s.add_argument("poc")
    s.add_argument("--args", default="--no-fire")
    s.add_argument("--runner")

    s = sub.add_parser("exposure", help="who else holds the entitlement (§8)")
    s.add_argument("entitlement")
    s.add_argument("--dir", action="append", default=[])
    s.add_argument("--max-files", type=int, default=4000)

    s = sub.add_parser("consumers", help="which privileged processes import a function (§8)")
    s.add_argument("symbol", help="exported function, e.g. the vulnerable symbol")
    s.add_argument("--dir", action="append", default=[])
    s.add_argument("--max-files", type=int, default=20000)

    s = sub.add_parser("attribute", help="client and daemon uids from the system log (§8)")
    s.add_argument("--client", required=True, help="the CLI you ran, e.g. the stock client tool")
    s.add_argument("--daemon", required=True, help="the process that crashed")
    s.add_argument("--since", help="'YYYY-MM-DD HH:MM:SS', local time")
    s.add_argument("--until")
    s.add_argument("--grep", help="only sample lines containing this")
    s.add_argument("--from-file", help="parse a saved `log show --style ndjson` file")
    s.add_argument("--finding", help="write attribution-<stamp>.txt here")

    s = sub.add_parser("claim", help="write CLAIM.json - the machine-checkable claim")
    s.add_argument("--finding", required=True)
    s.add_argument("--reg", dest="target_reg")
    s.add_argument("--criterion", type=int)
    s.add_argument("--slot")
    s.add_argument("--mask", help="hex mask of the bits you control (used by checklist "
                                  "to judge a partial capture)")
    s.add_argument("--control-bits", type=int)
    s.add_argument("--matched-bits", type=int)
    s.add_argument("--forced-reason", dest="forced_bits_reason")
    s.add_argument("--primitive")
    s.add_argument("--component")
    s.add_argument("--delivery")
    s.add_argument("--entry-point", dest="entry_point")
    s.add_argument("--crash-type", dest="crash_type")
    s.add_argument("--client-uid", type=int, dest="client_uid",
                   help="userspace: uid of the client, proved by `asbflag attribute`")
    s.add_argument("--process", help="userspace: the process that crashes")
    s.add_argument("--not-claimed", action="append", dest="not_claimed")
    s.add_argument("--attach", action="append", dest="attachments")

    s = sub.add_parser("checklist", help="the §15 checklist, computed over a finding dir")
    s.add_argument("--finding", required=True)

    s = sub.add_parser("dupcheck", help="the duplicate check (§12)")
    s.add_argument("--finding", required=True)
    s.add_argument("--component")
    s.add_argument("--no-update-check", action="store_true")

    s = sub.add_parser("package", help="stage the submission (§13)")
    s.add_argument("--finding", required=True)
    s.add_argument("--dest")
    s.add_argument("--title")
    s.add_argument("--repro")
    s.add_argument("--include", action="append", default=[])

    s = sub.add_parser("fire", help="THE DESTRUCTIVE ONE - gated three ways (§6)")
    s.add_argument("--finding", required=True)
    s.add_argument("--cmd", required=True, dest="shot",
                   help="the shell command that fires the shot")
    s.add_argument("--confirm-lose-boot", action="store_true")
    s.add_argument("--slot", type=hexarg, default=None)
    s.add_argument("--max-age-min", type=int, default=60)
    s.add_argument("--userspace", action="store_true",
                   help="userspace shot: no reboot; collect new .ips reports (§8)")
    return p


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    p = build_parser()
    a = p.parse_args(argv)
    out = util.Out()

    if not a.subcmd:
        p.print_help()
        print()
        from . import plan
        plan.show(out)
        return 0

    if a.subcmd == "plan":
        from . import plan
        plan.show(out)
    elif a.subcmd == "doc":
        from . import doc
        doc.show(a.section, out)
    elif a.subcmd == "commpage":
        from . import commpage
        commpage.report(out, mask=a.mask, control_bits=a.control_bits,
                        save=not a.no_save)
    elif a.subcmd == "pool":
        from . import pool
        if a.harvest:
            h = pool.harvest(a.harvest, out)
            if h and a.save:
                pool.adopt(h, build=a.build)
                out.kv("adopted", "state/pool.json updated")
        else:
            d = pool.load()
            out.head("flag value pool (%s)" % d.get("source", "?"))
            for i, v in enumerate(pool.values(d)):
                out.kv("#%d" % i, util.h64(v))
            was, now, same = pool.drift(d)
            if same is False:
                out.kv("harvested on build", "%s   LIVE BUILD IS %s" % (was, now))
                out.rule("this table is UNVERIFIED on the build you are running - not known "
                         "wrong, not known right. `asbflag commpage` tells you whether the "
                         "live slots still land in it; `pool --harvest <kc> --save --build %s` "
                         "settles it (§15)." % now)
            elif same:
                out.kv("harvested on build", "%s   same as the live build" % was)
            out.note("8 public constants. A bare register match is weak evidence; a "
                     "pre-fire record naming the value is the claim (§15).")
    elif a.subcmd == "ceiling":
        from . import ceiling
        ceiling.analyse(a.mask, a.forced, out, a.label, live=not a.no_live)
    elif a.subcmd == "plantscan":
        from . import plantscan
        plantscan.scan(a.panic, a.input, deep_limit=a.deep_limit, deep=a.deep, out=out)
    elif a.subcmd == "liveness":
        from . import liveness
        liveness.analyse(a.disasm, a.fault, out)
    elif a.subcmd == "verify":
        from . import verify
        verify.verify(a.panic, flag=a.flag, control_bits=a.control_bits, mask=a.mask,
                      prefire=a.prefire, expect_reg=a.expect_reg,
                      expect_value=a.expect_value, expect=a.expect,
                      client_uid=a.client_uid, out=out)
    elif a.subcmd == "prefire":
        from . import prefire
        notes = list(a.note)
        if a.note_file:
            notes += [l.rstrip() for l in open(a.note_file)]
        prefire.write(a.finding, target_reg=a.target_reg, predict=a.predict,
                      control_bits=a.control_bits, slot=a.slot, notes=notes,
                      artifacts=a.artifact, fire_cmd=a.fire_cmd,
                      verify_cmd=a.verify_cmd, title=a.title, expect=a.expect,
                      userspace=a.userspace, process=a.process,
                      client_uid=a.client_uid, out=out)
    elif a.subcmd == "rehearse":
        from . import rehearse
        rehearse.run(a.benign_build, a.observe, a.expect, a.benign_artifact,
                     a.capture_artifact, out)
    elif a.subcmd == "deliver":
        from . import deliver
        kw = {}
        if a.reject_re:
            kw["reject_re"] = a.reject_re
        deliver.probe(a.input, a.probe, cleanup_cmd=a.cleanup, record=a.record,
                      dry_run=a.dry_run, out=out, **kw)
    elif a.subcmd == "race":
        from . import race
        if a.racecmd == "preflight":
            race.preflight(a.a, a.b, a.header_bytes, a.trailer_bytes, out)
        elif a.racecmd == "measure":
            race.measure(a.a, a.b, a.target, a.observe, a.win_re, a.attempts,
                         a.benign_only, a.cleanup, a.log, out)
        else:
            print("usage: asbflag race {preflight,measure} ...")
    elif a.subcmd == "standalone":
        from . import standalone
        standalone.check(a.poc, a.args, a.runner, out)
    elif a.subcmd == "exposure":
        from . import exposure
        exposure.sweep(a.entitlement, a.dir or None, out, a.max_files)
    elif a.subcmd == "consumers":
        from . import consumers
        consumers.scan(a.symbol, a.dir or None, a.max_files, out)
    elif a.subcmd == "attribute":
        from . import attribute
        attribute.run(a.client, a.daemon, a.since, a.until, a.grep, a.from_file,
                      a.finding, out)
    elif a.subcmd == "claim":
        from . import claim
        kw = {k: v for k, v in vars(a).items()
              if k not in ("subcmd", "finding") and v is not None}
        claim.write(a.finding, out, **kw)
    elif a.subcmd == "checklist":
        from . import checklist
        checklist.audit(a.finding, out)
    elif a.subcmd == "dupcheck":
        from . import dupcheck
        dupcheck.run(a.finding, a.component, not a.no_update_check, out)
    elif a.subcmd == "package":
        from . import package
        package.stage(a.finding, a.dest, a.title, a.repro, a.include, out)
    elif a.subcmd == "fire":
        from . import fire
        return fire.fire(a.shot, a.finding, a.confirm_lose_boot, a.slot,
                         a.max_age_min, userspace=a.userspace, out=out)
    # only the gate-style commands make a failing exit code meaningful
    GATES = {"verify", "checklist", "package", "standalone", "rehearse",
             "race", "deliver"}
    return 1 if (out.fails and a.subcmd in GATES) else 0
