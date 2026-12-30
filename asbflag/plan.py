"""The order of work - the phases, plus the lessons that reordered them.

Printed by `asbflag plan`. The order is the expensive part: a rehearsal that proved
five sink-side preconditions and then died in a userspace validator is why delivery
comes first, and §6 says do all non-destructive work before the shot because
exploration after a destructive step wastes the session that step ends.
"""
PHASES = [
    ("0. REACHABILITY", [
        "Does the defect still exist on the CURRENT build? Run a probe first - but do "
        "not call it dead from one probe: one route being gated is not the defect "
        "being fixed, and a mitigation that depends on userspace cooperating is not "
        "a fix.",
        "Re-derive the one or two facts your plan rests on, from the disassembly, "
        "every time. Inherited notes in a handoff were wrong three times (§2).",
        "Ask who reaches it unprivileged. An interface whose every entry point needs "
        "a privilege you cannot get is not surface (§10).",
    ]),
    ("1. DELIVERY  <- before any geometry (§1)", [
        "Push the MINIMAL malformed input through the REAL delivery tool. "
        "`asbflag deliver`.",
        "If the validator rejects it: does the consumer re-read the same bytes? Then "
        "the gate is a race, not a wall (§1). `asbflag race preflight`.",
        "Pin the validator's rule by experiment, not by guessing - it tells you "
        "which malformations are worth building.",
        "Look for the route that does not have the gate at all before engineering "
        "around it (§1).",
    ]),
    ("2. READ THE CODE  (§2)", [
        "Diff the function against its sibling: the guard one has and the other does "
        "not IS the finding, and the contrast is the evidence.",
        "Build a callers-of-the-check map rather than scanning bodies for a check - a "
        "gate can live in a helper, a block, a shared second-level method or a caller.",
        "Resolve every call target before naming anything; a bare branch to a copy, a "
        "string routine and a privilege check look identical.",
        "Enumerate EVERY dispatch mechanism before claiming the surface is covered.",
    ]),
    ("3. A RELIABLE CRASH, OR A MEASURED IMPACT", [
        "Get the crash first. Do not design the crash and the evidence together.",
        "Verify the caller selects the path your model assumes - find the mode/flags "
        "argument and read it at YOUR entry point (§2).",
        "Watch for competing crash paths: whichever fires first wins, and the wrong "
        "one may carry nothing.",
        "Validate every scanner and oracle against a known positive; compare content, "
        "not existence; match the window to the mechanism (§3).",
    ]),
    ("4. WHAT IS LIVE AT THE FAULT  (§4)", [
        "Fire one INFORMATION shot if you have no crash log yet - purely to see which "
        "registers survive to the fault (§6).",
        "`asbflag plantscan <crash> <your input>` - verbatim, truncated and "
        "shift/mask-derived matches, and the transformed-field warning when nothing "
        "matches.",
        "`asbflag liveness <disasm> --fault 0xVA` - what is live AT the fault, the "
        "single-scratch funnel, the prologue test, and the faulting load's "
        "destination register, which a data abort does not write.",
        "Confirm causally: change the input, re-run, see the register track it.",
    ]),
    ("5. THE CEILING  (§11)", [
        "Derive the width from the mask, shift or structural limit - not from the "
        "best number one run produced.",
        "`asbflag ceiling --mask <controlled> --forced <forced>` - prove it by "
        "exhaustion instead of arguing an inequality (§15).",
        "Name the alternative candidate and say why it is not better.",
    ]),
    ("6. REHEARSAL  <- nothing destroyed (§5)", [
        "Build the same artifact with a BENIGN record that produces an observable "
        "success. `asbflag rehearse`.",
        "Bisect every planted field against a parse test - a plant that breaks the "
        "format means the defect never runs.",
        "Verify the planted input still passes the delivery validator (§1).",
    ]),
    ("7. PREDICT, THEN FIRE  (§6)", [
        "`asbflag prefire --finding <dir> --reg xN --predict 0x... --control-bits N` "
        "- timestamped, never a fixed filename, plus a durable log.",
        "Finish all analysis BEFORE the shot. Then `asbflag fire`.",
        "Keep the log somewhere the event cannot clear, and reproduce (§15).",
    ]),
    ("8. VERIFY", [
        "`asbflag verify <crash> --prefire <record> --control-bits N` - mechanical, "
        "first-match parsing, bits matched separated from bits controlled (§4, §11).",
    ]),
    ("8b. PROVE THE BOUNDARY  (§8)", [
        "A crash in a process running as your own user crosses nothing. "
        "`asbflag consumers <symbol>` - which ROOT daemon imports the same function; "
        "then `asbflag exposure` for the stock tool holding its client entitlement.",
        "Attribute the path by the daemon's own log line, not by the on-disk result: "
        "two code paths can leave the same effect.",
        "Trigger from a throwaway STANDARD account and prove its uid from the system "
        "log: `asbflag attribute`. Predict the derived registers too.",
        "`asbflag prefire --userspace ...`, `asbflag verify <x.ips> --client-uid N`. "
        "Registers in .ips are DECIMAL - quote both forms. Attach a benign control.",
    ]),
    ("9. MEASURE RELIABILITY WITHOUT DESTROYING ANYTHING  (§7)", [
        "Race two BENIGN inputs that differ only in an observable property: "
        "`asbflag race measure --benign-only`.",
        "Derive the exploit rate from the measured rate and SAY which part is derived.",
    ]),
    ("10. PACKAGE  (§12, §13)", [
        "`asbflag standalone <poc.py>` - run it from an empty directory (§5).",
        "`asbflag dupcheck --finding <dir>` - the version argument first.",
        "`asbflag checklist --finding <dir>`, then `asbflag package`.",
        "State the ceiling, not the lucky maximum, and write down what you do NOT "
        "claim (§11).",
        "Set expectations honestly on the award: the entry point decides the row "
        "(§14).",
    ]),
]


def show(out=None):
    from . import util
    out = out or util.Out()
    print("\nBug hunting - order of work")
    print("=" * 40)
    for name, items in PHASES:
        print("\n%s" % name)
        for it in items:
            print("  - %s" % it)
    print("\nThe two rules that reordered everything else: prove the delivery path")
    print("before any geometry (§1), and ask what is LIVE at the fault rather than")
    print("what the code reads (§4) - including the destination register of the")
    print("faulting load, which on AArch64 keeps its old value.")
    return out
