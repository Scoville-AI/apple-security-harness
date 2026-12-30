"""Serve METHODOLOGY.md by section number, so a session can pull the exact
lesson it needs instead of re-reading all of it.
"""
import os, re
from . import util


def path():
    return os.path.join(util.home(), "METHODOLOGY.md")


def sections():
    text = open(path(), errors="replace").read()
    out, cur, buf = [], None, []
    for line in text.split("\n"):
        m = re.match(r"^##\s+(\d+[a-z]?)\.\s*(.*)$", line)
        if m:
            if cur:
                out.append((cur[0], cur[1], "\n".join(buf)))
            cur, buf = (m.group(1), m.group(2)), [line]
        elif cur:
            buf.append(line)
    if cur:
        out.append((cur[0], cur[1], "\n".join(buf)))
    return out


def show(which=None, out=None):
    out = out or util.Out()
    secs = sections()
    if not which:
        out.head("METHODOLOGY.md sections")
        for num, title, body in secs:
            print("  §%-4s %s" % (num, title))
        out.note("asbflag doc 4        - print one section")
        out.note("asbflag doc 1 4 11   - print several")
        return out
    want = [w.lstrip("§").rstrip(".") for w in which]
    for num, title, body in secs:
        if num in want:
            print(body)
            print()
    missing = [w for w in want if w not in [s[0] for s in secs]]
    for m in missing:
        out.note("no section §%s" % m)
    return out
