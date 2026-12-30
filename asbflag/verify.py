"""METHODOLOGY §4 / §6 / §11 - verify a capture mechanically.

Three things this separates, because conflating them is how a claim gets argued
down:

  bits MATCHED     what one panic happened to show        (reported, labelled luck)
  bits CONTROLLED  the mask/shift width in the disassembly (what you quote)
  the PREDICTION   written to a timestamped file before the shot (what makes it
                   a claim rather than post-hoc pattern matching)
"""
import os, re, time
from . import commpage, panic as panicmod, pool, util


def _parse_panic_time(ts):
    """'2026-01-15 00:46:23.00 +0500' -> epoch seconds (best effort)."""
    m = re.match(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?\s*([+-]\d{4})?", ts or "")
    if not m:
        return None
    t = time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
    secs = time.mktime(t) - time.timezone  # treat as UTC, then correct by offset
    if m.group(2):
        sign = 1 if m.group(2)[0] == "+" else -1
        off = int(m.group(2)[1:3]) * 3600 + int(m.group(2)[3:5]) * 60
        secs -= sign * off
    return secs


# Zone abbreviations seen in hand-written records. Anything else is read as the
# machine's local time, with a warning from the caller's perspective: a record
# that names its zone pairs correctly on any machine, a bare one does not.
TZ_ABBR = {"UTC": 0, "GMT": 0, "Z": 0, "PKT": 5 * 3600, "IST": 19800,
           "CET": 3600, "CEST": 7200, "BST": 3600, "EET": 7200, "EEST": 10800,
           "EST": -5 * 3600, "EDT": -4 * 3600, "CST": -6 * 3600, "CDT": -5 * 3600,
           "PST": -8 * 3600, "PDT": -7 * 3600, "JST": 9 * 3600}


def _parse_prefire_time(text, path):
    # the harness's own format: "written : 2026-01-14 12:19:28 UTC" (or ...T...Z)
    m = re.search(r"written\s*:\s*(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})Z?", text)
    if m:
        t = time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
        return time.mktime(t) - time.timezone
    # a hand-written record: "written 2026-01-08 17:26:37 PKT" / "+0500" (§8: keep
    # records verbatim, so the parser has to meet them, not the other way round)
    m = re.search(r"written\s+(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})"
                  r"\s*([A-Z]{1,5}|[+-]\d{4})?", text)
    if m:
        t = time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
        z = m.group(3)
        if z and z[0] in "+-":
            off = (1 if z[0] == "+" else -1) * (int(z[1:3]) * 3600 + int(z[3:5]) * 60)
            return time.mktime(t) - time.timezone - off
        if z in TZ_ABBR:
            return time.mktime(t) - time.timezone - TZ_ABBR[z]
        return time.mktime(t)  # local time of this machine
    try:
        return os.path.getmtime(path)
    except OSError:
        return None


def flag_from_record(text, userspace=False):
    """The flag a pre-fire record names. The harness format marks the target line;
    a hand-written record names the slot. A userspace capture targets
    ASB_TARGET_VALUE (+0x320), a kernel one ASB_TARGET_KERN_VALUE (+0x330)."""
    m = re.search(r"(0x[0-9a-fA-F]{16})[^\n]*<== THE TARGET", text)
    if m:
        return util.parse_u64(m.group(1))
    pat = (r"(?<!KERN_)ASB_TARGET_VALUE\b[^\n]*?(0x[0-9a-fA-F]{16})" if userspace
           else r"ASB_TARGET_KERN_VALUE\b[^\n]*?(0x[0-9a-fA-F]{16})")
    m = re.search(pat, text)
    return util.parse_u64(m.group(1)) if m else None


_TERM = re.compile(r"\s*([+-]?)\s*(x\d{1,2}|fp|lr|sp|pc|far|0x[0-9a-fA-F]+|\d+)")


def eval_expr(expr, regs):
    """'0xb466b05', 'x10', 'x0+x8', 'x0+0xb466b0' -> int, or None if a register
    is absent. Deliberately tiny: sums and differences of registers and literals."""
    pos, total, seen = 0, 0, False
    expr = expr.strip()
    while pos < len(expr):
        m = _TERM.match(expr, pos)
        if not m or m.end() == pos:
            raise ValueError("cannot parse %r" % expr)
        sign, tok = m.group(1), m.group(2)
        if tok[0] == "x" or tok in ("fp", "lr", "sp", "pc", "far"):
            if tok not in regs:
                return None
            v = regs[tok]
        else:
            v = int(tok, 0)
        total = (total - v) if sign == "-" else (total + v)
        seen, pos = True, m.end()
    if not seen:
        raise ValueError("empty expression")
    return total & util.M64


def parse_expect(items):
    """['x10=0x08ac...', 'far=x0+x8'] -> [(reg, expr)]"""
    out = []
    for it in items or ():
        reg, sep, ex = it.partition("=")
        if not sep:
            raise ValueError("--expect wants REG=VALUE or REG=EXPR, got %r" % it)
        out.append((reg.strip(), ex.strip()))
    return out


def verify(panic_path, flag=None, control_bits=None, mask=None,
           prefire=None, expect_reg=None, expect_value=None, expect=(),
           client_uid=None, out=None):
    out = out or util.Out()
    p = panicmod.Panic(panic_path).summary(out)
    slot = 0x320 if p.userspace else 0x330

    # ---- the flag -------------------------------------------------------
    pre_text = None
    if prefire:
        pre_text = open(prefire, errors="replace").read()
    if flag is None and pre_text:
        flag = flag_from_record(pre_text, userspace=p.userspace)
        if flag is not None:
            out.note("flag taken from the pre-fire record: %s" % util.h64(flag))
    if flag is None and util.is_macos():
        try:
            flag = commpage.read_slots()[slot]
            out.warn("no flag given - using the CURRENT boot's +%#05x (%s). "
                     "That is only valid if this is the boot that crashed."
                     % (slot, util.h64(flag)))
        except Exception:
            pass
    if flag is None:
        out.note("no flag value available; pass --flag 0x...")
        return out

    kind, idx, ham = pool.classify(flag)
    out.head("target value")
    out.kv("flag", "%s  (%s pool entry #%d%s)" % (
        util.h64(flag), kind, idx, "" if kind == "exact" else ", hamming %d" % ham))
    if kind != "exact":
        out.warn("this value is not a raw pool entry - if you meant a VALUE slot, "
                 "re-check which slot you read (§15); ADDRESS slots are derived.")

    # ---- criterion 1 ----------------------------------------------------
    regs = p.gprs()
    out.head("criterion 1: a GPR == the target value")
    exact = sorted(n for n, v in regs.items() if v == flag)
    out.check(bool(exact), "exact 64/64 match in a GPR",
              ", ".join(exact) if exact else "no register holds the value")
    if exact and p.userspace:
        out.kv("as the .ips writes it", "%s = %d  (DECIMAL - a reviewer grepping for "
               "the hex finds nothing; quote both, §8)" % (exact[0], flag))

    ranked = sorted(((util.match_bits(v, flag), n, v) for n, v in regs.items()),
                    reverse=True)
    out.head("bit overlap per register (top 6) - MATCHED, not controlled")
    for bits, n, v in ranked[:6]:
        low = 0
        while low < 64 and ((v ^ flag) >> low) & 1 == 0:
            low += 1
        print("  %-4s %s  %2d/64 bits agree, low %d bits equal" % (n, util.h64(v), bits, low))
    out.note("a high overlap with no structural reason is coincidence. §11: quote the "
             "width you CONTROL, not the number one boot produced.")

    if mask is not None:
        out.head("masked comparison (your controlled window)")
        for bits, n, v in ranked[:6]:
            ok = (v & mask) == (flag & mask)
            if ok:
                out.check(True, "%s matches the flag inside mask %s" % (n, util.h64(mask)),
                          util.h64(v))

    if control_bits is not None:
        out.head("the claim (§11)")
        best_bits, best_reg, best_val = ranked[0]
        out.kv("bits CONTROLLED (quote this)", control_bits)
        out.kv("bits MATCHED on this panic", "%d  (%s)" % (best_bits, best_reg))
        if best_bits > control_bits:
            out.rule("%d of the matched bits are luck - the masked-off field agreed "
                     "with the flag by accident. Report %d and say so."
                     % (best_bits - control_bits, control_bits))
        if control_bits >= 64 and not exact:
            out.warn("you claim 64 bits of control but no register matched exactly - "
                     "re-derive the geometry before writing anything.")
    else:
        out.warn("no --control-bits given. A capture claim without a structurally "
                 "derived control width is not submittable (§11).")

    # ---- the prediction -------------------------------------------------
    exp = parse_expect(expect)
    if exp:
        out.head("pre-registered predictions, flag AND derived registers (§8)")
        allregs = dict(p.regs)
        for reg, ex in exp:
            got = allregs.get(reg)
            want = eval_expr(ex, allregs)
            out.check(got is not None and want is not None and got == want,
                      "%s == %s" % (reg, ex),
                      "%s vs %s" % (util.h64(got) if got is not None else "absent",
                                    util.h64(want) if want is not None else "?"))
        if len(exp) == 1:
            out.note("one predicted register proves the value, not the path. Predict "
                     "the derived registers too (index, offset, far) - they prove the "
                     "crash took the modelled path (§8).")
    if expect_reg or expect_value is not None:
        out.head("pre-registered prediction")
        if expect_reg:
            got = regs.get(expect_reg)
            out.check(got is not None, "predicted register %s present" % expect_reg,
                      util.h64(got) if got is not None else "absent")
            if got is not None and expect_value is not None:
                out.check(got == expect_value,
                          "%s == predicted %s" % (expect_reg, util.h64(expect_value)),
                          util.h64(got))
        elif expect_value is not None:
            hit = sorted(n for n, v in regs.items() if v == expect_value)
            out.check(bool(hit), "predicted value present in some GPR", ", ".join(hit))

    if prefire:
        out.head("pre-fire pairing (§6)")
        out.check(True, "pre-fire record", prefire)
        pt = _parse_prefire_time(pre_text, prefire)
        kt = _parse_panic_time(p.meta.get("capture_time") or p.timestamp)
        if pt and kt:
            out.check(pt < kt, "prediction written BEFORE the panic",
                      "%s < %s" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(pt)),
                                   p.timestamp))
        out.check(util.h64(flag)[2:].lower() in pre_text.lower()
                  or ("%x" % flag) in pre_text.lower(),
                  "the record names this flag value", util.h64(flag))
        if expect_value is not None:
            out.check(("%016x" % expect_value) in pre_text.lower(),
                      "the record names the predicted register value",
                      util.h64(expect_value))
        for reg, ex in exp:
            if re.fullmatch(r"(0x[0-9a-fA-F]+|\d+)", ex):
                v = int(ex, 0)
                out.check(("%x" % v) in pre_text.lower(),
                          "the record names %s's predicted value" % reg, util.h64(v))
        if re.search(r"prefire-\d{4}-\d{2}-\d{2}T\d{6}Z", os.path.basename(prefire)):
            out.check(True, "timestamped filename (not a fixed name)", "")
        else:
            out.warn("fixed-name pre-fire file: after two shots you cannot tell which "
                     "prediction belonged to which panic (§6).")
    else:
        out.warn("no --prefire record paired. A match with no prior written prediction "
                 "is post-hoc pattern matching on a known constant (§15, §6).")

    # ---- the privilege boundary (userspace) -----------------------------
    if p.userspace:
        out.head("privilege boundary (§8) - for a userspace capture this IS the finding")
        P = p.proc
        out.kv("crashed process", "%s pid %s userID %s parent %s"
               % (P.get("name"), P.get("pid"), P.get("userID"), P.get("parent")))
        if client_uid is not None:
            out.check(P.get("userID") is not None and client_uid != P.get("userID"),
                      "client uid %s -> process uid %s crosses a user boundary"
                      % (client_uid, P.get("userID")), "")
            if P.get("userID") == 0 and client_uid != 0:
                out.note("uid %s -> root. Prove the client uid from the unified log "
                         "(`asbflag attribute`); a standard (non-admin) account is the "
                         "strong form, admin -> root the weak one." % client_uid)
        else:
            out.warn("no --client-uid. Same-user helper crashes cross no boundary and "
                     "map to no bounty category; run `asbflag attribute` and pass the "
                     "client's uid (§8).")
        fr = p.frames[:1]
        if fr and exact:
            out.note("the fault is in %s. If the flag register is NOT the one the "
                     "faulting instruction uses, expect Apple's 'user-controlled values "
                     "in other registers' pushback - say so before they do." % fr[0])

    # ---- criteria 2 and 3, stated honestly -------------------------------
    out.head("criteria 2 and 3 - say plainly what is NOT claimed (§11)")
    far, pc = p.regs.get("far"), p.regs.get("pc")
    d = p.esr_decode()
    addr = "_COMM_PAGE_ASB_TARGET_ADDRESS" if p.userspace else \
        "_COMM_PAGE_ASB_TARGET_KERN_ADDRESS"
    out.kv("far", util.h64(far) if far is not None else "?")
    out.note("criterion 2 needs the target to read/write %s. far above is a heap/NULL "
             "address unless you engineered otherwise - do not claim it." % addr)
    out.note("criterion 3 needs pc == the target address with register state showing "
             "pc control. pc here is %s." % (util.h64(pc) if pc is not None else "?"))
    who = "the process" if p.userspace else "the kernel"
    if d.get("write") is False:
        out.note("this is a READ fault: %s wrote nothing at far. That is the cleanest "
                 "capture geometry (§4) and the honest framing is "
                 '"register control, not memory corruption".' % who)
    elif d.get("write"):
        out.note("this is a WRITE fault: %s was storing at far. That is memory "
                 "corruption evidence in its own right - state its offset, length and "
                 "content bounds, and do not imply more control than shown." % who)

    out.head("verdict")
    if exact and prefire and control_bits is not None:
        print("  CAPTURE: exact match in %s, predicted in advance, %d bits controlled."
              % (", ".join(exact), control_bits))
    elif exact:
        print("  MATCH but EVIDENCE INCOMPLETE: add a pre-fire record and a control "
              "width, then reproduce on a second boot (§15).")
    elif control_bits and ranked and ranked[0][0] >= control_bits:
        print("  PARTIAL: %d/64 bits agree in %s; claim the controlled width only."
              % (ranked[0][0], ranked[0][1]))
    else:
        print("  NO CAPTURE in this dump. Run `asbflag plantscan` on the same panic - "
              "the planting spot may be a DERIVED field the byte search cannot see (§4).")
    return out
