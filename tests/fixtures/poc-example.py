#!/usr/bin/env python3
"""Minimal shape of a target-flag PoC (§5). Builds nothing real - it exists to
show the required properties and to be checked by `asbflag standalone`.
"""
import argparse, ctypes, os, sys

COMM_PAGE = 0x0000000FFFFFC000
KERN_VALUE_OFF = 0x330


def read_flag():
    return ctypes.c_uint64.from_address(COMM_PAGE + KERN_VALUE_OFF).value


def build(flag, path):
    with open(path, "wb") as f:
        f.write(b"EXAMPLE" + flag.to_bytes(8, "little") * 8)
    return path


def verify(path, flag):
    # re-read what was written; never trust your own buffer (§5)
    data = open(path, "rb").read()
    return flag.to_bytes(8, "little") in data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-fire", action="store_true",
                    help="build and verify, attach nothing")
    a = ap.parse_args()
    flag = read_flag()
    print("flag (commpage +%#x, this boot): 0x%016x" % (KERN_VALUE_OFF, flag))
    print("predicted register state: x8..x15 == 0x%016x" % flag)
    print("unslide arithmetic for the panic log: pc - KernelCache slide = unslid VA")
    art = build(flag, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "poc-artifact.bin"))
    ok = verify(art, flag)
    print("artifact %s re-read and verified: %s" % (art, ok))
    if a.no_fire:
        print("--no-fire: nothing attached, nothing fired")
        return 0
    print("would fire here")
    return 0


if __name__ == "__main__":
    sys.exit(main())
