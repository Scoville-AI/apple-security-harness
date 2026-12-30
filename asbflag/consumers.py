"""METHODOLOGY §8 - find the PRIVILEGED consumer of a userspace parser.

A framework bug is mapped into every process that links the framework. A crash in
your own process crosses no boundary; the same crash in a root daemon that runs
the same function on bytes you control does. So: list the executables on disk that
IMPORT the vulnerable function, then classify each by launchd domain.

Frameworks live in the dyld shared cache, not on disk, but the executables that
call into them are ordinary files whose import table names the symbol - so a byte
search finds candidates and `nm -u` confirms them.

For each hit the daemon's own strings name the private entitlements it checks on
its clients (com.apple.private.<daemon>.*). Whoever HOLDS those entitlements is
the stock tool that can drive the daemon for you - a confused deputy by
construction. `asbflag exposure <entitlement>` finds the holders.
"""
import glob, os, plistlib, re
from . import util

DIRS = ["/usr/libexec", "/usr/sbin", "/usr/bin", "/sbin",
        "/System/Library/CoreServices", "/System/Library/PrivateFrameworks",
        "/System/Library/Frameworks"]
PLIST_DIRS = [("/System/Library/LaunchDaemons", "daemon"),
              ("/Library/LaunchDaemons", "daemon"),
              ("/System/Library/LaunchAgents", "agent"),
              ("/Library/LaunchAgents", "agent")]
MACHO = (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
ENT_RE = re.compile(rb"com\.apple\.private\.[A-Za-z0-9_.\-]{3,80}")


def _launchd_index():
    idx = {}
    for d, kind in PLIST_DIRS:
        for p in glob.glob(os.path.join(d, "*.plist")):
            try:
                with open(p, "rb") as f:
                    pl = plistlib.load(f)
            except Exception:
                continue
            prog = pl.get("Program") or (pl.get("ProgramArguments") or [None])[0]
            if prog:
                idx.setdefault(prog, []).append((p, kind, pl))
    return idx


def domain(path, idx):
    """(label, runs_as) for an executable path."""
    if ".xpc/" in path:
        return "XPC service", "usually the CALLER's uid - check its Info.plist ServiceType"
    hits = idx.get(path, [])
    for plist, kind, pl in hits:
        if kind == "daemon":
            return ("LaunchDaemon %s" % pl.get("Label", os.path.basename(plist)),
                    "user %s" % pl["UserName"] if pl.get("UserName") else "ROOT")
    for plist, kind, pl in hits:
        return ("LaunchAgent %s" % pl.get("Label", os.path.basename(plist)),
                "the logged-in user")
    return "no launchd plist", "whoever runs it (a CLI or helper)"


def scan(symbol, dirs=None, max_files=20000, out=None):
    out = out or util.Out()
    sym = symbol if symbol.startswith("_") else "_" + symbol
    needle = sym.encode()
    out.head("executables importing %s (§8)" % sym)
    idx = _launchd_index()
    scanned, hits = 0, []
    for d in dirs or DIRS:
        for root, _ds, files in os.walk(d):
            for fn in files:
                p = os.path.join(root, fn)
                if scanned >= max_files or os.path.islink(p) or not os.access(p, os.X_OK):
                    continue
                try:
                    with open(p, "rb") as f:
                        if f.read(4) not in MACHO:
                            continue
                        f.seek(0)
                        data = f.read()
                except OSError:
                    continue
                scanned += 1
                if needle not in data:
                    continue
                rc, so, _se = util.run(["nm", "-u", p], timeout=30)
                if not re.search(r"(^|\s)%s$" % re.escape(sym), so, re.M):
                    continue  # the name is a string, not an import
                me = os.path.basename(p).lower()
                ents = sorted(set(m.decode() for m in ENT_RE.findall(data)),
                              key=lambda e: (me not in e.lower(), e))
                hits.append((p, ents))
    for p, ents in hits:
        label, runs = domain(p, idx)
        print("  %-58s %s -> runs as %s" % (p, label, runs))
        for e in ents[:8]:
            print("      checks/holds  %s" % e)
        if len(ents) > 8:
            print("      ... %d more private entitlement strings" % (len(ents) - 8))
    out.kv("Mach-O executables scanned", scanned)
    out.kv("importers", len(hits))
    if any(domain(p, idx)[1] == "ROOT" for p, _ in hits):
        out.rule("a ROOT daemon runs this function. Next: (1) which XPC method reaches "
                 "the call site - read the caller in the daemon; (2) which stock CLI "
                 "holds the daemon's client entitlement - `asbflag exposure "
                 "<entitlement>`; (3) is there an OFFLINE route that skips the online "
                 "validation gates (§8); (4) prove the client uid from the log "
                 "(`asbflag attribute`, §8).")
    elif hits:
        out.note("no root daemon among the importers - a same-user crash maps to no "
                 "bounty category (§14). Check XPC services' ServiceType and any "
                 "setuid/entitled CLIs before giving up.")
    else:
        out.note("no importer on disk. The function may be reached only through "
                 "another framework - repeat with its exported caller.")
    if scanned >= max_files:
        out.warn("stopped at --max-files %d; raise it for a complete sweep" % max_files)
    return hits
