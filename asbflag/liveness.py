"""METHODOLOGY §4 - register liveness at the fault site.

"Is my field read?" is the wrong question. Three concrete tests decide
plantability before you spend a reboot:

  1. Which scratch register do the field copies route through? Sixteen fields
     lifted through one reused x8 are READ but never HELD.
  2. Does the faulting callee have a prologue? A function that faults on its
     first load preserves the caller's whole callee-saved set.
  3. Prefer a fault that happens BEFORE the damaging operation - a read fault on
     a wild pointer with your value already loaded.

And the §4 correction that overturned test 1 as originally written: on AArch64 a
synchronous data abort DOES NOT WRITE the destination register. So the faulting
load's destination is a first-class planting spot - the capture landed in
x8, the scratch register test 1 dismisses.

Input is a disassembly listing: `addr  mnemonic  operands` per line, which is
what tools/dis.py and `otool -tv` / objdump produce.
"""
import re
from . import util

LINE = re.compile(r"^\s*(?:0x)?([0-9a-fA-F]{4,16})\s*[:\s]\s*"
                  r"(?:[0-9a-fA-F]{8}\s+)?([a-z][a-z0-9.]*)\s*(.*?)\s*$")
REG = re.compile(r"\b([wx](?:\d{1,2}|zr))\b")

LOADS = ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb",
         "ldurh", "ldursw", "ldp", "ldnp", "ldar", "ldaxr", "ldxr")
STORES = ("str", "strb", "strh", "stur", "sturb", "sturh", "stp", "stnp",
          "stlr", "stxr", "stlxr")
NODEST = ("b", "bl", "br", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz", "cmp",
          "cmn", "tst", "brk", "nop", "bti", "pacibsp", "retab", "svc", "dmb",
          "dsb", "isb")
EXTRACT = ("and", "lsr", "lsl", "ubfx", "ubfiz", "sbfx", "sbfiz", "bfxil",
           "ror", "extr", "rev", "rev16", "rev32", "sxtw", "sxth", "sxtb",
           "uxtw", "uxth", "uxtb", "asr")
CALLER_SAVED = {"x%d" % i for i in range(0, 19)} | {"lr", "x30"}
CSR_ORDER = ["x%d" % i for i in range(19, 29)]          # x19-x28, callee-saved
CSR = set(CSR_ORDER)


def norm(r):
    if r is None:
        return None
    r = r.lower()
    if r in ("wzr", "xzr"):
        return None
    if r.startswith("w"):
        return "x" + r[1:]
    return r


def parse(path):
    rows = []
    for line in open(path, errors="replace"):
        m = LINE.match(line.rstrip("\n"))
        if not m:
            continue
        addr, mn, ops = m.group(1), m.group(2).lower(), m.group(3)
        rows.append({"addr": int(addr, 16), "mn": mn, "ops": ops, "raw": line.rstrip()})
    return rows


def dests(row):
    """Registers this instruction writes."""
    mn, ops = row["mn"], row["ops"]
    if mn in STORES or mn in NODEST:
        return []
    regs = [norm(r) for r in REG.findall(ops)]
    regs = [r for r in regs if r]
    if not regs:
        return []
    if mn in ("ldp", "ldnp"):
        return regs[:2]
    return regs[:1]


def width_of(row):
    """Bits of attacker data this instruction can carry into its destination."""
    mn, ops = row["mn"], row["ops"]
    m = re.search(r"#(0x[0-9a-fA-F]+|\d+)", ops)
    imm = util.parse_u64(m.group(1)) if m else None
    first = REG.search(ops)
    is_w = bool(first and first.group(1).startswith("w"))
    base = 32 if is_w else 64
    if mn == "and" and imm is not None:
        return util.popcount(imm)
    if mn in ("lsr", "asr") and imm is not None:
        return max(0, base - imm)
    if mn == "lsl" and imm is not None:
        return max(0, base - imm)
    if mn in ("ubfx", "sbfx"):
        ws = re.findall(r"#(\d+)", ops)
        if len(ws) >= 2:
            return int(ws[1])
    if mn in ("ldrb", "ldurb", "strb"):
        return 8
    if mn in ("ldrh", "ldurh"):
        return 16
    if mn in ("ldrsw", "ldursw"):
        return 32
    if mn.startswith("ldr") or mn.startswith("ldur"):
        return base
    return base


def analyse(path, fault_addr=None, out=None):
    out = out or util.Out()
    rows = parse(path)
    if not rows:
        out.note("no instructions parsed from %s" % path)
        return out

    if fault_addr is None:
        fi = len(rows) - 1
        out.warn("no --fault given; assuming the LAST line is the faulting instruction")
    else:
        cands = [i for i, r in enumerate(rows) if r["addr"] == fault_addr]
        if not cands:
            out.note("fault address %s not in this listing (range %s..%s)"
                     % (util.h64(fault_addr), hex(rows[0]["addr"]), hex(rows[-1]["addr"])))
            return out
        fi = cands[0]

    f = rows[fi]
    out.head("fault site")
    print("  %s" % f["raw"].strip())
    fdest = dests(f)
    is_load = f["mn"] in LOADS

    out.head("§4 - the faulting load's destination register")
    if is_load and fdest:
        d = fdest[0]
        out.check(True, "%s is the destination of the faulting load" % d,
                  "a data abort does not write it - whatever it held SURVIVES")
        out.rule("PRIME planting spot. Find what wrote %s last (below) and check "
                 "nothing between there and the fault overwrites it." % d)
    elif f["mn"] in STORES:
        out.note("the fault is a STORE. Its source register is unchanged too, but "
                 "prefer a read fault: you get the flag and the kernel writes nothing (§4).")
    else:
        out.note("faulting instruction is not a load/store - §4 does not apply here.")

    # ---- last writer of every register, walking backwards ---------------
    out.head("last writer before the fault, per register")
    last = {}
    calls = []
    for i in range(fi - 1, -1, -1):
        r = rows[i]
        if r["mn"] in ("bl", "blr"):
            calls.append(i)
        for d in dests(r):
            last.setdefault(d, i)
    order = sorted(last.items(), key=lambda kv: -kv[1])
    for reg, i in order:
        r = rows[i]
        w = width_of(r)
        kind = ("LOAD" if r["mn"] in LOADS else
                "EXTRACT" if r["mn"] in EXTRACT else "compute")
        clobber = [c for c in calls if c > i]
        risk = ""
        if clobber and reg in CALLER_SAVED:
            risk = ("  CALL BETWEEN: %d call(s) after the write and %s is "
                    "caller-saved - read the callee(s) and see whether they touch "
                    "it; this is a risk, not a verdict (the capture survived "
                    "one)" % (len(clobber), reg))
        star = "  <== faulting dest (§4)" if reg in fdest else ""
        print("  %-4s %-8s %-7s %2d bits  @%#x  %s%s%s"
              % (reg, kind, r["mn"], w, r["addr"], r["ops"][:40], risk, star))

    # ---- test 1: the single-scratch funnel ------------------------------
    out.head("§4 test 1 - is one scratch register carrying every field?")
    counts = {}
    for i in range(max(0, fi - 80), fi):
        r = rows[i]
        if r["mn"] in LOADS:
            for d in dests(r):
                counts[d] = counts.get(d, 0) + 1
    hot = sorted(counts.items(), key=lambda kv: -kv[1])[:3]
    for reg, c in hot:
        if c >= 4:
            out.warn("%s is the destination of %d loads in the preceding block - "
                     "fields are READ but not HELD; nothing survives unless %s is "
                     "the faulting destination (§4)." % (reg, c, reg))
    if not any(c >= 4 for _r, c in hot):
        out.note("no single-register funnel in the preceding block (%s)"
                 % ", ".join("%s x%d" % (r, c) for r, c in hot) if hot else "no loads")

    # ---- test 2: prologue ------------------------------------------------
    out.head("§4 test 2 - does the faulting function have a prologue?")
    pro = None
    for i in range(fi, max(0, fi - 40), -1):
        r = rows[i]
        if r["mn"] in ("stp",) and ("x29" in r["ops"] or "x30" in r["ops"]):
            pro = r
            break
        if r["mn"] == "pacibsp":
            pro = r
            break
        if r["mn"] == "sub" and re.match(r"sp,\s*sp", r["ops"]):
            pro = r
            break
    if pro:
        out.warn("prologue at %#x (%s %s) - this function may spill and reuse the very "
                 "register you are counting on. Check the caller's live set instead."
                 % (pro["addr"], pro["mn"], pro["ops"][:30]))
    else:
        out.check(True, "no prologue found before the fault",
                  "the caller's callee-saved set is intact at the fault - that is "
                  "where a planted value is still live")

    # ---- test 2b: which callee-saved registers are never written ---------
    # The right question is not "is it callee-saved?" but "does anything between the
    # plant and the fault write it?" (§4). A caller's value survives in a register
    # this frame never touches, however many frames deep the fault is.
    out.head("§4 test 2b - callee-saved registers UNWRITTEN between entry and the fault")
    entry = pro["addr"] if pro else rows[0]["addr"]
    written, spilled = set(), set()
    for i in range(fi + 1):
        r = rows[i]
        if r["addr"] < entry:
            continue
        for d in dests(r):
            written.add(d)
        if r["mn"] in ("stp", "str", "stur"):
            for g in (norm(x) for x in REG.findall(r["ops"])):
                if g in CSR:
                    spilled.add(g)
        if r["mn"] in ("bl", "blr", "blraa", "blrab"):
            # a call may reuse any callee-saved register and restore it before returning,
            # which preserves the caller's value: a spill is not a loss
            pass
    intact = [r for r in CSR_ORDER if r not in written]
    if intact:
        out.check(True, "%d callee-saved register(s) never written in this frame"
                        % len(intact), ", ".join(intact))
        out.rule("a value a CALLER left in one of these is still live at the fault - that is "
                 "the cheapest plant there is, because it costs no geometry (§4).")
    else:
        out.note("every callee-saved register is written between entry and the fault; "
                 "nothing a caller planted survives in this frame.")
    if spilled:
        out.note("spilled and therefore restorable: %s - a spill preserves the caller's "
                 "value, it does not destroy it." % ", ".join(sorted(spilled)))
    out.note("this frame only. A TAIL CALL destroys the frame before the branch, so a value "
             "that survives to a tail call does NOT survive past it - read the exit, not just "
             "the calls (§4).")

    # ---- test 3 ----------------------------------------------------------
    out.head("§4 test 3 - fault before the damaging operation?")
    if is_load:
        out.check(True, "the fault is a READ", "best geometry: flag live, nothing written")
    else:
        out.note("not a read fault. Chasing the write itself is riskier and later in "
                 "the sequence than faulting on a wild pointer with your value loaded.")

    out.head("what to do with this")
    out.rule("widest attacker-controlled register that survives < 33 bits => no credit "
             "to win; do not spend a reboot (§4).")
    out.rule("prefer a sibling record/message type that loads an UNTAGGED 64-bit field "
             "and then faults - the shape is: ldr xN,[field] / nothing writes xN / "
             "ldr xN,[faulting] (§4).")
    return out
