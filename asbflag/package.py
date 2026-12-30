"""METHODOLOGY §13 (packaging) + §5 - stage the submission.

Rules enforced here:

  * one folder containing ONLY what you will upload;
  * panic logs keep their SYSTEM-GENERATED filenames so they match what the
    report text cites;
  * each pre-fire prediction is paired against the registers of its OWN panic,
    mechanically, before upload;
  * the description is STANDALONE - no local paths, no references to your own
    notes, nothing a triager cannot see;
  * Apple's Feedback form caps Title at 100 characters and "what is required to
    reproduce" at 200, so write to a character count rather than trimming later.
"""
import glob, os, re, shutil, time
from . import claim as claimmod, panic as panicmod, pool, util

TITLE_MAX = 100
REPRO_MAX = 200
ATTACH_MAX = 8   # Apple's form, measured (§13)


def _pair(prefires, panics):
    """Pair each panic with the newest pre-fire record written before it.

    Pairing uses the timestamps INSIDE the files - the panic's own timestamp
    field and the record's "written:" line - because copying or staging an
    artifact resets its mtime and would silently repair or break a pairing.
    mtime is only the fallback.
    """
    from . import verify as verifymod
    out = []
    for pan in panics:
        try:
            pk = panicmod.Panic(pan)
        except OSError:
            continue
        pt = (verifymod._parse_panic_time(pk.meta.get("capture_time") or pk.timestamp)
              or os.path.getmtime(pan))
        best, best_t = None, None
        for pre in prefires:
            try:
                txt = open(pre, errors="replace").read()
            except OSError:
                continue
            t = verifymod._parse_prefire_time(txt, pre)
            if t is None or t > pt:
                continue
            if best_t is None or t > best_t:
                best, best_t = pre, t
        out.append((pan, best, pk))
    return out


def stage(finding_dir, dest=None, title=None, repro=None, include=(), out=None):
    out = out or util.Out()
    c = claimmod.load(finding_dir)
    dest = dest or os.path.join(finding_dir, "attach")
    prefires = sorted(glob.glob(os.path.join(finding_dir, "prefire-*.txt")))
    panics = sorted(glob.glob(os.path.join(finding_dir, "*.panic")) +
                    glob.glob(os.path.join(finding_dir, "*.panic.json")) +
                    glob.glob(os.path.join(finding_dir, "*.ips")))
    userspace = any(p.endswith(".ips") for p in panics)

    out.head("pairing each prediction with its own panic (§13)")
    if c.get("mask"):
        cmask = util.parse_u64(c["mask"])
        out.kv("comparing under", "the claimed mask %s" % util.h64(cmask))
    elif c.get("control_bits") and int(c["control_bits"]) < 64:
        cmask = util.M64 >> (64 - int(c["control_bits"]))
        out.kv("comparing under", "low %s bits (record the real mask in CLAIM.json)"
               % c["control_bits"])
    else:
        cmask = util.M64
        out.kv("comparing", "exactly (64/64)")
    pairs = _pair(prefires, panics)
    for pan, pre, pk in pairs:
        if not pre:
            out.check(False, os.path.basename(pan), "no pre-fire record precedes it")
            continue
        text = open(pre).read().lower()
        regs = pk.gprs()
        matched = []
        for i, f in enumerate(pool.values()):
            hits = [n for n, v in regs.items() if (v & cmask) == (f & cmask)]
            if hits and ("%016x" % f) in text:
                matched.append("#%d in %s, named in the record" % (i, ",".join(hits)))
        out.check(bool(matched), "%s <- %s" % (os.path.basename(pan),
                                               os.path.basename(pre)),
                  "; ".join(matched) or "no pool value both matched a register and "
                                        "appeared in the record")
        if pk.userspace and matched:
            for i, f in enumerate(pool.values()):
                for n, v in regs.items():
                    if v == f:
                        print("      %s = %s = %d decimal (as the .ips writes it)"
                              % (n, util.h64(f), f))

    out.head("staging into %s" % dest)
    os.makedirs(dest, exist_ok=True)
    files = list(include) or list(c.get("attachments", []))
    if not files:
        files = panics + prefires + \
            [p for p in glob.glob(os.path.join(finding_dir, "*poc*")) if os.path.isfile(p)]
    for f in files:
        src = (f if (os.path.isabs(f) or os.path.exists(f))
               else os.path.join(finding_dir, f))
        if not os.path.exists(src):
            out.check(False, "listed attachment missing", src)
            continue
        base = os.path.basename(src)
        shutil.copy2(src, os.path.join(dest, base))
        kind = ("crash report (system name kept)"
                if base.endswith((".panic", ".panic.json", ".ips")) else "")
        print("  %-52s %s  %s" % (base, util.sha256(src)[:16], kind))
    out.note("the folder must contain ONLY what you will upload - check it by eye.")
    staged = [b for b in os.listdir(dest) if b != "SUBMISSION.md"]
    out.check(len(staged) <= ATTACH_MAX, "attachments <= %d (Apple's form)" % ATTACH_MAX,
              "%d staged" % len(staged))
    if len(staged) > ATTACH_MAX:
        out.rule("merge text evidence into one file, embed the builder in the trigger "
                 "script, attach one crash report per shot and list the rest with "
                 "SHA-256 'available on request' (§13).")

    for base in sorted(os.listdir(dest)):
        if not re.search(r"\d{4}-\d{2}-\d{2}|\d{8}", base) and base.endswith(".panic"):
            out.warn("%s does not read in an obvious order - rename it with its "
                     "timestamp (§13)" % base)

    out.head("field limits (§13)")
    if title is not None:
        out.check(len(title) <= TITLE_MAX, "Title <= %d chars" % TITLE_MAX,
                  "%d chars" % len(title))
        print("    | %s" % title)
    if repro is not None:
        out.check(len(repro) <= REPRO_MAX,
                  "'what is required to reproduce' <= %d chars" % REPRO_MAX,
                  "%d chars" % len(repro))
        print("    | %s" % repro)
    if title is None or repro is None:
        out.note("pass --title and --repro to check them against the form's caps "
                 "before you are writing in the box.")

    skel = os.path.join(dest, "SUBMISSION.md")
    if not os.path.exists(skel):
        with open(skel, "w") as f:
            f.write((USER_SKELETON if userspace else SKELETON) % {
                "title": title or "<<= 100 chars, states the component, the defect and "
                                  "that a target flag was captured>",
                "repro": repro or "<<= 200 chars>",
                "reg": c.get("target_reg", "<register>"),
                "slot": c.get("slot", "0x330"),
                "bits": c.get("control_bits", "<n>"),
                "notclaimed": "\n".join("* %s" % n for n in c.get("not_claimed", [])),
                "build": util.sw_vers().get("BuildVersion", "?"),
                "proc": c.get("process", "<process>"),
                "cuid": c.get("client_uid", "<uid>"),
            })
        out.kv("skeleton written", skel)

    out.head("standalone check on the description (§5, §13)")
    for md in glob.glob(os.path.join(dest, "*.md")):
        text = open(md, errors="replace").read()
        bad = set(re.findall(r"/Users/[^\s)`\"']+", text))
        out.check(not bad, "%s has no local paths" % os.path.basename(md),
                  "; ".join(sorted(bad)[:3]))
        refs = re.findall(r"(?i)\b(?:see|per|as in)\s+(?:my|the)\s+(?:notes|methodology|STATUS|RESUME)\b", text)
        out.check(not refs, "%s does not reference your own notes"
                  % os.path.basename(md), "; ".join(refs[:3]))
    return out


SKELETON = """# Summary

%(title)s

Tested on build %(build)s (fully patched; see DUPLICATE-CHECK).

Target flag: criterion 1, register control. %(reg)s holds
_COMM_PAGE_ASB_TARGET_KERN_VALUE (commpage slot %(slot)s) at the panic, with
%(bits)s bits structurally controlled. The value was written into a timestamped
pre-fire record before each shot, and the capture is reproduced on a second boot
whose slot held a different value.

# Steps to reproduce

%(repro)s

1.
2.
3.

The PoC is one standalone file. It re-reads the commpage at run time, because the
target values change every boot and a prebuilt artifact carries a dead value. Run
it with --no-fire first: it builds and verifies without attaching anything.

# Expected results

(what a correct implementation does with this input)

# Actual results

Kernel panic. Register state from the attached panic log, with the unslide
arithmetic:

    pc - KernelCache slide = <unslid VA>

# What is NOT claimed

%(notclaimed)s
"""


USER_SKELETON = """# Summary

%(title)s

Tested on build %(build)s (fully patched; see DUPLICATE-CHECK).

Target flag: criterion 1, register control, in a USERSPACE process. %(reg)s holds
_COMM_PAGE_ASB_TARGET_VALUE (commpage slot %(slot)s) when %(proc)s crashes, with
%(bits)s bits structurally controlled. The trigger runs as uid %(cuid)s; the
crashing process runs as the user shown in the attached report (userID field).
Every register was predicted in a timestamped pre-fire record, and the capture is
reproduced on a second boot whose slot held a different value.

Crash reports store registers in DECIMAL. %(reg)s is given below in both forms.

# Steps to reproduce

%(repro)s

1.
2.
3.

The trigger script reads the commpage at run time and builds the input from a
stock image, so it works on any boot.

# Benign control

Same command on the unmodified image: exit 0, no crash report, normal result.

# Actual results

Crash report of %(proc)s, faulting thread, registers (hex / decimal):

# What is NOT claimed

%(notclaimed)s
"""
