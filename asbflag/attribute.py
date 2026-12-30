"""METHODOLOGY §8 - attribute a userspace crash by the unified log.

Two things only the log can prove:

  * WHICH code path ran. Two paths can leave the same on-disk effect (one in
    the kernel, one in a userspace library); the daemon's own log line names the
    method that ran.
  * WHO asked. `log show --style ndjson` carries a `userID` per line. The client's
    uid is the evidence for the privilege boundary - not the shell you typed the
    command into, and not `sudo -u` in your notes.

Use /usr/bin/log by full path: zsh has a builtin `log` that shadows it.
"""
import json, os, pwd
from . import util


def _rows(lines):
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            e = json.loads(line)
        except ValueError:
            continue
        path = e.get("processImagePath") or ""
        yield {
            "ts": e.get("timestamp", ""),
            "proc": os.path.basename(path), "path": path,
            "pid": e.get("processID"), "uid": e.get("userID"),
            "boot": e.get("bootUUID", ""),
            "msg": (e.get("eventMessage") or "").replace("\n", " "),
        }


def _who(uid):
    try:
        name = pwd.getpwuid(uid).pw_name
    except (KeyError, TypeError):
        return "uid %s (no local account now)" % uid
    rc, so, _ = util.run(["dsmemberutil", "checkmembership", "-U", name, "-G", "admin"],
                         timeout=10)
    adm = "ADMIN" if "is a member" in so else ("standard" if "not a member" in so else "?")
    return "uid %s %s (%s)" % (uid, name, adm)


def run(client, daemon, since=None, until=None, grep=None, from_file=None,
        finding=None, out=None):
    out = out or util.Out()
    procs = [p for p in (client, daemon) if p]
    if from_file:
        src = open(from_file, errors="replace").read().splitlines()
        origin = from_file
    else:
        if not since:
            out.note("pass --since 'YYYY-MM-DD HH:MM:SS' (local time of the shot)")
            return out
        pred = " OR ".join('process == "%s"' % p for p in procs)
        # --grep only selects the SAMPLE lines shown; it must not filter the log,
        # or the client's lines (which rarely contain the daemon's word) vanish
        # and the boundary check fails on missing data.
        cmd = ["/usr/bin/log", "show", "--style", "ndjson", "--start", since]
        if until:
            cmd += ["--end", until]
        cmd += ["--predicate", pred]
        rc, so, se = util.run(cmd, timeout=300)
        src = so.splitlines()
        origin = " ".join(cmd)
    rows = [r for r in _rows(src) if not procs or r["proc"] in procs]

    out.head("unified-log attribution (§8)")
    out.kv("source", origin[:110])
    out.kv("lines", len(rows))
    per = {}
    for r in rows:
        k = (r["proc"], r["pid"])
        d = per.setdefault(k, {"uid": r["uid"], "first": r["ts"], "last": r["ts"],
                               "n": 0, "boot": r["boot"], "sample": []})
        d["last"], d["n"] = r["ts"], d["n"] + 1
        if len(d["sample"]) < 2 and (not grep or grep.lower() in r["msg"].lower()):
            d["sample"].append(r["msg"][:110])
    for (proc, pid), d in sorted(per.items(), key=lambda kv: kv[1]["first"]):
        print("  %-14s pid %-6s userID %-4s %s .. %s  (%d lines)"
              % (proc, pid, d["uid"], d["first"][11:23], d["last"][11:23], d["n"]))
        for s in d["sample"]:
            print("      | %s" % s)

    cu = sorted({d["uid"] for (p, _), d in per.items() if p == client})
    du = sorted({d["uid"] for (p, _), d in per.items() if p == daemon})
    out.head("the boundary")
    out.kv("client %s" % client, ", ".join(_who(u) for u in cu) or "not in the log")
    out.kv("daemon %s" % daemon, ", ".join("uid %s" % u for u in du) or "not in the log")
    crossed = bool(cu and du and set(cu).isdisjoint(du))
    out.check(crossed, "client and daemon run as different users",
              "%s -> %s" % (cu, du))
    if crossed and 0 in du and 0 not in cu:
        out.note("non-root client -> ROOT daemon. If the client account is a STANDARD "
                 "user, that is the strong form; admin -> root is weak (admins can sudo).")
    boots = sorted({d["boot"] for d in per.values() if d["boot"]})
    if boots:
        out.kv("boot UUID(s)", ", ".join(boots))
        out.note("match these against the .ips bootSessionUUID - it ties the log to the "
                 "crash report of the same boot.")

    if finding:
        os.makedirs(finding, exist_ok=True)
        path = os.path.join(finding, "attribution-%s.txt" % util.utc_stamp())
        with open(path, "w") as f:
            f.write("unified-log attribution, %s\nsource: %s\n\n" % (util.utc_now(), origin))
            for r in rows:
                f.write("%s %s pid %s userID %s | %s\n"
                        % (r["ts"], r["path"], r["pid"], r["uid"], r["msg"][:200]))
            f.write("\nclient uids %s  daemon uids %s  boundary crossed: %s\n"
                    % (cu, du, crossed))
        out.kv("written", path)
    return out
