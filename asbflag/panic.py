"""Panic-log parsing, done the way §6 says to do it.

Two traps this avoids, both paid for in the source research:

  * a dict comprehension over the whole file takes the LAST match for a register
    name, picking up an `lr:` from a later backtrace frame. Use first-match
    (setdefault) and anchor on the faulting frame, not the file.
  * .panic files are two concatenated JSON objects with the register dump inside
    a single escaped "panicString". Parse the string, then the registers.

USERSPACE crash reports (.ips, bug_type 309) are read by the same class (§8):
a header JSON line, then a JSON body whose crashed thread carries
threadState.x[0..28] as DECIMAL integers. A reviewer grepping the report for the
hex flag finds nothing, so state both forms. The process's userID, parent and
crashed frames are kept: for a userspace capture the privilege boundary IS the
finding.
"""
import json, re
from . import util

REG_RE = re.compile(
    r"\b(x\d{1,2}|fp|lr|sp|pc|far|esr|cpsr)\s*:\s*0x([0-9a-fA-F]+)")
GPRS = ["x%d" % i for i in range(29)] + ["fp", "lr", "sp"]

DFSC = {
    0x04: "translation fault L0", 0x05: "translation fault L1",
    0x06: "translation fault L2", 0x07: "translation fault L3",
    0x09: "access flag fault L1", 0x0a: "access flag fault L2",
    0x0b: "access flag fault L3", 0x0d: "permission fault L1",
    0x0e: "permission fault L2", 0x0f: "permission fault L3",
    0x10: "external abort", 0x21: "alignment fault",
}
EC = {0x20: "instruction abort (lower EL)", 0x21: "instruction abort",
      0x24: "data abort (lower EL)", 0x25: "data abort",
      0x3c: "BRK"}


class Panic:
    def __init__(self, path):
        self.path = path
        raw = open(path, "rb").read().decode("utf-8", "replace")
        self.raw = raw
        self.meta = {}
        self.userspace = False
        self.proc = {}
        self.frames = []
        if self._try_ips(raw):
            return

        # header line of a .panic file is a standalone JSON object
        first = raw.split("\n", 1)[0].strip()
        if first.startswith("{"):
            try:
                self.meta.update(json.loads(first))
            except ValueError:
                pass

        m = re.search(r'"panicString"\s*:\s*"(.*?)"\s*,?\n', raw, re.S)
        s = m.group(1) if m else raw
        self.panic_string = s.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')

        # the faulting frame only: from the panic() line to the debugger message
        body = self.panic_string
        start = body.find("panic(")
        if start < 0:
            start = 0
        end = body.find("Debugger message:")
        if end < 0:
            end = body.find("Backtrace")
        self.frame = body[start:end if end > start else len(body)]

        self.regs = {}
        for name, val in REG_RE.findall(self.frame):
            self.regs.setdefault(name, int(val, 16) & util.M64)

        for key, pat in (
            ("os_version", r"OS version:\s*(\S+)"),
            ("kernel", r"(Darwin Kernel Version [^\n\\]+)"),
            ("slide", r"KernelCache slide:\s*(0x[0-9a-fA-F]+)"),
            ("boot_session", r"Boot session UUID:\s*(\S+)"),
            ("kernel_uuid", r"Kernel UUID:\s*(\S+)"),
            ("panic_line", r"(panic\(cpu[^\n\\]*)"),
        ):
            mm = re.search(pat, self.panic_string)
            if mm:
                self.meta.setdefault(key, mm.group(1).strip())

    # ---- userspace crash reports (.ips) ---------------------------------
    def _try_ips(self, raw):
        """A userspace .ips: header object on line 1, body object after it."""
        first, _, rest = raw.partition("\n")
        try:
            head = json.loads(first)
            body = json.loads(rest)
        except ValueError:
            return False
        if not isinstance(body, dict) or "threads" not in body:
            return False
        self.userspace = True
        self.meta.update(head)
        ft = body.get("faultingThread", 0)
        th = body["threads"][ft] if ft < len(body["threads"]) else {}
        st = th.get("threadState", {})
        self.regs = {}
        for i, r in enumerate(st.get("x", [])):
            if isinstance(r, dict) and "value" in r:
                self.regs["x%d" % i] = int(r["value"]) & util.M64
        for k in ("fp", "lr", "sp", "pc", "far", "esr", "cpsr"):
            if isinstance(st.get(k), dict) and "value" in st[k]:
                self.regs[k] = int(st[k]["value"]) & util.M64
        self.esr_text = (st.get("esr") or {}).get("description", "")
        imgs = body.get("usedImages", [])
        for f in th.get("frames", []):
            ii = f.get("imageIndex")
            img = imgs[ii].get("name", "?") if isinstance(ii, int) and ii < len(imgs) else "?"
            sym = f.get("symbol")
            self.frames.append("%s`%s" % (img, "%s+%d" % (sym, f.get("symbolLocation", 0))
                                          if sym else "+%#x" % f.get("imageOffset", 0)))
        exc = body.get("exception", {})
        osv = body.get("osVersion", {})
        self.proc = {
            "name": body.get("procName", head.get("name", "?")),
            "pid": body.get("pid"),
            "userID": body.get("userID"),
            "parent": body.get("parentProc"),
            "path": body.get("procPath"),
            "responsible": body.get("responsibleProc"),
            "exception": "%s %s %s" % (exc.get("type", ""), exc.get("signal", ""),
                                       exc.get("subtype", "")),
        }
        self.meta["timestamp"] = head.get("timestamp", "")
        self.meta["capture_time"] = body.get("captureTime", "")
        self.meta["os_version"] = osv.get("build") or head.get("os_version", "")
        self.meta["boot_session"] = body.get("bootSessionUUID", "")
        self.panic_string, self.frame = "", ""
        return True

    # ---- derived views -------------------------------------------------
    @property
    def timestamp(self):
        return self.meta.get("timestamp", "")

    @property
    def build(self):
        return self.meta.get("os_version") or self.meta.get("os_version", "")

    @property
    def slide(self):
        s = self.meta.get("slide")
        return util.parse_u64(s) if s else None

    def unslide(self, va):
        sl = self.slide
        return None if sl is None else (va - sl) & util.M64

    def gprs(self):
        return {k: v for k, v in self.regs.items() if k in GPRS}

    def esr_decode(self):
        esr = self.regs.get("esr")
        if esr is None:
            return {}
        ec = (esr >> 26) & 0x3F
        return {
            "esr": util.h64(esr),
            "class": EC.get(ec, "EC %#x" % ec),
            "write": bool((esr >> 6) & 1) if ec in (0x24, 0x25) else None,
            "fault": DFSC.get(esr & 0x3F, "DFSC %#x" % (esr & 0x3F)),
        }

    def summary(self, out=None):
        out = out or util.Out()
        if self.userspace:
            return self._ips_summary(out)
        out.head("panic %s" % self.path.split("/")[-1])
        out.kv("timestamp", self.timestamp)
        out.kv("build", self.meta.get("os_version", "?"))
        out.kv("boot session", self.meta.get("boot_session", "?"))
        out.kv("registers recovered", len(self.regs))
        if self.meta.get("panic_line"):
            out.kv("panic", self.meta["panic_line"][:120])
        d = self.esr_decode()
        if d:
            out.kv("esr", "%s  %s, %s%s" % (
                d["esr"], d["class"], d["fault"],
                "" if d["write"] is None else (", WRITE" if d["write"] else ", READ")))
        for r in ("pc", "lr", "far", "sp"):
            if r in self.regs:
                u = self.unslide(self.regs[r])
                out.kv(r, "%s%s" % (util.h64(self.regs[r]),
                                    "   unslid %s" % util.h64(u) if u is not None and r in ("pc", "lr") else ""))
        if self.slide is not None:
            out.note("unslide arithmetic: VA - KernelCache slide %s = unslid VA"
                     % util.h64(self.slide))
        return self

    def _ips_summary(self, out):
        P = self.proc
        out.head("userspace crash report %s" % self.path.split("/")[-1])
        out.kv("timestamp", "%s  (captureTime %s)" % (self.timestamp,
                                                    self.meta.get("capture_time", "?")))
        out.kv("build", self.meta.get("os_version", "?"))
        out.kv("boot session", self.meta.get("boot_session", "?"))
        out.kv("process", "%s pid %s  userID %s  parent %s" % (
            P.get("name"), P.get("pid"), P.get("userID"), P.get("parent")))
        out.kv("path", P.get("path"))
        out.kv("exception", P.get("exception", "").strip())
        out.kv("registers recovered", len(self.regs))
        d = self.esr_decode()
        if d:
            out.kv("esr", "%s  %s, %s%s   [report: %s]" % (
                d["esr"], d["class"], d["fault"],
                "" if d["write"] is None else (", WRITE" if d["write"] else ", READ"),
                self.esr_text or "-"))
        for r in ("pc", "lr", "far", "sp"):
            if r in self.regs:
                out.kv(r, util.h64(self.regs[r]))
        for i, f in enumerate(self.frames[:6]):
            print("  frame %d  %s" % (i, f))
        if P.get("userID") == 0:
            out.note("the crashed process runs as ROOT (userID 0). The finding is the "
                     "boundary: prove the CLIENT's uid from the unified log, not from "
                     "how you launched it (`asbflag attribute`, §8).")
        out.note(".ips registers are stored in DECIMAL; quote hex AND decimal in the "
                 "report (§8).")
        return self
