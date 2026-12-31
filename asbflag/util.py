"""Shared helpers for the ASB flag-capture harness.

Stdlib only. Everything here is non-destructive.
"""
import hashlib, json, os, platform, re, subprocess, sys, time, gzip

M64 = (1 << 64) - 1


def home():
    """Kit root directory (the folder containing asbflag/ and tools/)."""
    return os.environ.get("ASB_HOME") or os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))


def state_dir():
    """Where the durable records live.

    ASB_STATE moves them without moving the kit, which is what a test run or a
    throwaway experiment must do: the pre-fire log in here is evidence (§6), and
    a synthetic record written beside the real ones cannot be told from them
    afterwards.
    """
    d = os.environ.get("ASB_STATE") or os.path.join(home(), "state")
    os.makedirs(d, exist_ok=True)
    return d


def state_path(name):
    return os.path.join(state_dir(), name)


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def append_jsonl(path, obj):
    with open(path, "a") as f:
        f.write(json.dumps(obj) + "\n")


def read_jsonl(path):
    out = []
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
    except OSError:
        pass
    return out


def h64(v):
    return "0x%016x" % (v & M64)


def parse_u64(s):
    """Accept 0x..., bare hex, or decimal."""
    s = str(s).strip().replace("_", "")
    if s.lower().startswith("0x"):
        return int(s, 16) & M64
    if re.fullmatch(r"[0-9]+", s):
        return int(s, 10) & M64
    return int(s, 16) & M64


def popcount(v):
    return bin(v & M64).count("1")


def match_bits(a, b):
    """How many of the 64 bits agree."""
    return 64 - popcount((a ^ b) & M64)


def s64(v):
    v &= M64
    return v - (1 << 64) if v >> 63 else v


def sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError as e:
        return "unreadable: %s" % e
    return h.hexdigest()


def read_maybe_gz(path, max_bytes=None):
    """Read a file, transparently gunzipping .gz. Returns bytes."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as f:
        return f.read() if max_bytes is None else f.read(max_bytes)


def run(cmd, timeout=120, shell=False):
    """Run a command, never raise. Returns (rc, stdout, stderr)."""
    try:
        p = subprocess.run(cmd, shell=shell, capture_output=True, text=True,
                           timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ss" % timeout
    except OSError as e:
        return 127, "", str(e)


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def utc_stamp():
    return time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime())


def sw_vers():
    rc, out, _ = run(["sw_vers"])
    d = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            d[k.strip()] = v.strip()
    return d


def boot_time():
    rc, out, _ = run(["sysctl", "-n", "kern.boottime"])
    return out.strip()


def host_line():
    v = sw_vers()
    return "%s %s/%s, boot %s" % (
        platform.node(), v.get("ProductVersion", "?"),
        v.get("BuildVersion", "?"), boot_time())


def is_macos():
    return sys.platform == "darwin"


class Out:
    """Tiny printer so every subcommand reports the same way."""

    def __init__(self):
        self.fails = 0

    def head(self, s):
        print("\n=== %s ===" % s)

    def kv(self, k, v):
        print("  %-28s %s" % (k, v))

    def check(self, ok, label, detail=""):
        print("  [%s] %-50s %s" % ("PASS" if ok else "FAIL", label, detail))
        if not ok:
            self.fails += 1
        return ok

    def warn(self, s):
        print("  [warn] %s" % s)

    def note(self, s):
        print("  %s" % s)

    def rule(self, s):
        print("  -> %s" % s)
