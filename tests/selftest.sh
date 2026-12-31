#!/bin/sh
# Self-test for the harness. Nothing here fires anything.
#
# Every assertion runs against the synthetic fixtures in tests/fixtures, so a
# failure means the harness no longer reproduces a known-good analysis of a
# known input - not just that a string changed.
set -u
K=$(cd "$(dirname "$0")/.." && pwd)
F="$K/tests/fixtures"
# The harness appends every prediction to a durable log (§6), and that log is
# evidence.  Point the whole run at a throwaway state directory so no synthetic
# record is ever written beside the real ones - a fixture prediction names this
# boot's live value and would be indistinguishable from a real one afterwards.
T=$(mktemp -d "${TMPDIR:-/tmp}/asb-selftest.XXXXXX")
export ASB_STATE="$T/state"
A="python3 -I $K/bin/asbflag"
mkdir -p "$T" "$ASB_STATE"
real_log="$K/state/fire-log.txt"
log_before=$(cksum "$real_log" 2>/dev/null || echo absent)
pass=0; fail=0

t() { # t <name> <expected-substring> <command...>
  name=$1; want=$2; shift 2
  outp=$("$@" 2>&1)
  if printf '%s' "$outp" | grep -qF -- "$want"; then
    pass=$((pass+1)); printf '  PASS  %s\n' "$name"
  else
    fail=$((fail+1)); printf '  FAIL  %s\n        wanted: %s\n' "$name" "$want"
    printf '%s\n' "$outp" | tail -5 | sed 's/^/        | /'
  fi
}

logcheck() { # the durable log must be byte-identical after a whole test run
  now=$(cksum "$real_log" 2>/dev/null || echo absent)
  if [ "$now" = "$log_before" ]; then echo UNTOUCHED
  else echo "CHANGED  $log_before -> $now"; fi
}

echo "=== the value pool ==="
t "pool lists 8 constants" "#7                           0xc7df4666456a598b" \
  $A pool
if [ "$(uname)" = Darwin ]; then
  t "pool names the build it was harvested on" "harvested on build" $A pool
fi

echo "=== verify: prediction, control bits, and the record that precedes the crash ==="
t "x9 holds the predicted value" "x9 == predicted 0xffffbbd12c4a594e" \
  $A verify "$F/kernel-capture.panic" --flag 0x67dfbbd12c4a594e \
  --control-bits 53 --mask 0x001fffffffffffff --prefire "$F/prefire-kernel.txt" \
  --expect-reg x9 --expect-value 0xffffbbd12c4a594e
t "60 matched vs 53 controlled is separated" "7 of the matched bits are luck" \
  $A verify "$F/kernel-capture.panic" --flag 0x67dfbbd12c4a594e \
  --control-bits 53 --prefire "$F/prefire-kernel.txt"
t "prediction precedes the panic" "prediction written BEFORE the panic" \
  $A verify "$F/kernel-capture.panic" --flag 0x67dfbbd12c4a594e \
  --prefire "$F/prefire-kernel.txt"
t "a missing prefire record is called out" "post-hoc pattern matching" \
  $A verify "$F/kernel-capture.panic" --flag 0x67dfbbd12c4a594e

echo "=== plantscan ==="
t "verbatim plant found" "VERBATIM  x13  0x93e78adcded4d3d5" \
  $A plantscan "$F/planted.panic" "$F/planted-input.bin"
t "60-bit masked plant found" "60-BIT PLANTING SPOT" \
  $A plantscan "$F/planted.panic" "$F/planted-input.bin"
t "no hits gives the WARNING, not a verdict" "this is the transformed-field case" \
  $A plantscan "$F/kernel-capture.panic" "$F/delivery-evil.bin"
t "base64 plist payloads are decoded" "the parsed table may live only here" \
  $A plantscan "$F/kernel-capture.panic" "$F/delivery-evil.bin"

echo "=== liveness ==="
t "faulting load destination identified" "x8 is the destination of the faulting load" \
  $A liveness "$F/fault-s8.txt" --fault 0x10007fc
t "mask width measured as 60 bits" "and     60 bits" \
  $A liveness "$F/fault-s8.txt" --fault 0x10007fc
t "single-scratch funnel detected" "destination of 6 loads" \
  $A liveness "$F/fault-funnel.txt" --fault 0x1000764
t "prologue warning" "this function may spill and reuse" \
  $A liveness "$F/fault-funnel.txt" --fault 0x1000764
t "callee-saved registers unwritten in the frame" "callee-saved register(s) never written" \
  $A liveness "$F/fault-s8.txt" --fault 0x10007fc
t "a tail call is called out as ending survival" "A TAIL CALL destroys the frame" \
  $A liveness "$F/fault-s8.txt" --fault 0x10007fc

echo "=== ceiling by exhaustion ==="
t "53-bit sign-extended route is impossible" "NONE of the 8 entries" \
  $A ceiling --mask 0x001fffffffffffff --forced 0xffe0000000000000 --no-live
t "60-bit route is cooperative on entry #6" "64/64 reachable on entries   #6" \
  $A ceiling --mask 0x0fffffffffffffff --no-live

echo "=== race preflight ==="
t "identical trailer confirmed" "last 512 bytes identical" \
  $A race preflight "$F/delivery-valid.bin" "$F/delivery-evil.bin" --trailer-bytes 512
t "race measure refuses without --benign-only" "pass --benign-only" \
  $A race measure --a "$F/delivery-valid.bin" --b "$F/delivery-evil.bin" --target /tmp/x \
  --observe "true" --win-re x

echo "=== standalone ==="
t "commpage read at run time" "reads the commpage at run time" \
  $A standalone "$F/poc-example.py"
t "runs from an empty directory" "exits 0 in a bare directory" \
  $A standalone "$F/poc-example.py"

echo "=== prefire and the fire gate ==="
t "prefire record is timestamped" "prefire-" \
  $A prefire --finding "$T/f" --reg x9 --predict 0xffffbbd12c4a594e --control-bits 53
# The guards answer in order: the variable, then the terminal, then the confirmation.
if [ -n "${ASBFLAG_NO_FIRE:-}" ]; then want="ASBFLAG_NO_FIRE is set"
elif [ ! -t 0 ]; then want="[FAIL] run from an interactive terminal"
else want="pass --confirm-lose-boot"; fi
t "fire refuses without confirmation" "$want" \
  $A fire --finding "$T/f" --cmd "true"
# the terminal test on its own: nothing is fired, so it runs in any environment
tty_probe='import os, pty, sys; sys.path.insert(0, sys.argv[1])
from asbflag.fire import at_terminal
print("null", at_terminal(open(os.devnull)), "pipe", at_terminal(os.fdopen(os.pipe()[0])))
print("pty", at_terminal(os.fdopen(pty.openpty()[1])))'
t "the fire gate rejects a non-terminal" "null False pipe False" python3 -I -c "$tty_probe" "$K"
t "the fire gate accepts a terminal" "pty True" python3 -I -c "$tty_probe" "$K"
t "fire refuses in an agent context" "ASBFLAG_NO_FIRE is set" \
  env ASBFLAG_NO_FIRE=1 $A fire --finding "$T/f" --cmd "true" --confirm-lose-boot

echo "=== gate and packaging ==="
cp "$F/kernel-capture.panic" "$T/f/"
cp "$F/prefire-kernel.txt" "$T/f/prefire-2026-01-14T121928Z.txt"
touch -t 202601141219 "$T/f/prefire-2026-01-14T121928Z.txt"
$A claim --finding "$T/f" --reg x9 --mask 0x001fffffffffffff --control-bits 53 \
  --matched-bits 60 --delivery "example attach" --entry-point "local user" >/dev/null
t "checklist demands a second boot" "matches against TWO DIFFERENT pool values" \
  $A checklist --finding "$T/f"
t "packaging pairs prediction with its own panic" "named in the record" \
  $A package --finding "$T/f"
t "title cap enforced" "Title <= 100 chars" \
  $A package --finding "$T/f" --title "x" --repro "y"

echo "=== userspace capture: decimal registers, derived registers, client boundary ==="
t ".ips registers parsed from DECIMAL" "x10 = 625143970569546501" \
  $A verify "$F/exampled-2026-01-08-172718.ips" --control-bits 64 \
  --prefire "$F/prefire-userspace-2.txt"
t "user slot flag taken from a hand-written record" "flag taken from the pre-fire record: 0x08acf5210b466b05" \
  $A verify "$F/exampled-2026-01-08-172718.ips" --prefire "$F/prefire-userspace-2.txt"
t "hand-written 'written ... PKT' pairs before the crash" "prediction written BEFORE the panic" \
  $A verify "$F/exampled-2026-01-08-172718.ips" --prefire "$F/prefire-userspace-2.txt"
t "derived register far == x0+x8" "[PASS] far == x0+x8" \
  $A verify "$F/exampled-2026-01-08-172718.ips" --prefire "$F/prefire-userspace-2.txt" \
  --expect x10=0x08acf5210b466b05 --expect x1=0xb466b05 --expect x8=0xb466b0 --expect far=x0+x8
t "a wrong derived prediction fails" "[FAIL] x8 == 0xb466b1" \
  $A verify "$F/exampled-2026-01-08-172718.ips" --flag 0x08acf5210b466b05 --expect x8=0xb466b1
t "root process and the client boundary" "client uid 501 -> process uid 0 crosses a user boundary" \
  $A verify "$F/exampled-2026-01-08-172718.ips" --flag 0x08acf5210b466b05 --client-uid 501
t "READ fault decoded from esr" "data abort (lower EL), translation fault L2, READ" \
  $A verify "$F/exampled-2026-01-08-172718.ips" --flag 0x08acf5210b466b05
t "unified log proves client uid 501 -> daemon uid 0" "[501] -> [0]" \
  $A attribute --client examplectl --daemon exampled --from-file "$F/userspace-log.ndjson"
t "log boot UUID matches the .ips boot session" "CCCCCCCC-0000-1111-2222-DDDDDDDDDDDD" \
  $A attribute --client examplectl --daemon exampled --from-file "$F/userspace-log.ndjson"
mkdir -p "$T/u"; cp -p "$F"/exampled-*.ips "$F"/prefire-userspace-*.txt "$F/route-log.txt" "$T/u/"
$A claim --finding "$T/u" --reg x10 --control-bits 64 --matched-bits 64 --process exampled \
  --client-uid 501 --delivery "examplectl operate" --entry-point "local standard user" >/dev/null
t "two boots, two pool values across .ips" "[PASS] matches against TWO DIFFERENT pool values" \
  $A checklist --finding "$T/u"
t "a userspace finding without a benign control fails" "[FAIL] benign control" \
  $A checklist --finding "$T/u"
t "each .ips pairs with its own hand-written record" "exampled-2026-01-08-171257.ips <- prefire-userspace-1.txt" \
  $A package --finding "$T/u"
t "attachment cap enforced" "attachments <= 8" \
  $A package --finding "$T/u"
t "a userspace prefire targets the user slot" "slot +0x320" \
  $A prefire --finding "$T/u2" --userspace --process exampled --expect x10=0x1
if [ "$(uname)" = Darwin ] && [ -d /usr/libexec ]; then
  t "consumers classifies a daemon by launch domain" "runs as ROOT" \
    $A consumers CFRelease --dir /usr/libexec
fi
t "fire --userspace still refuses in an agent context" "ASBFLAG_NO_FIRE is set" \
  env ASBFLAG_NO_FIRE=1 $A fire --finding "$T/u" --cmd "true" --userspace --confirm-lose-boot

echo "=== §9b disclosure sweep, and the planted positive that validates it ==="
V="python3 -I $K/tools/vascan.py"
t "a leaked address in hex text is found" "0xfffffe00abcdef00" \
  $V "$F/property-dump.bin" --lo 0xfffffe0000000000 --hi 0xffffffffffffffff
t "a leaked address inside a binary blob is found" "0xfffffe0007004000" \
  $V "$F/property-dump.bin" --lo 0xfffffe0000000000 --hi 0xffffffffffffffff
t "a sign-extended 32-bit value is NOT reported as a leak" "SIGNEXT32=1" \
  $V "$F/property-dump.bin" --lo 0xfffffe0000000000 --hi 0xffffffffffffffff --quiet
t "the canary proves the scanner can see" "scanner is validated against a known positive" \
  $V "$F/property-dump.bin" --canary 0xfffffe00abcdef00 --quiet \
  --lo 0xfffffe0000000000 --hi 0xffffffffffffffff
t "a canary it cannot see voids every negative" "every negative above is void" \
  $V "$F/property-dump.bin" --canary 0xfffffe0099999999 --quiet \
  --lo 0xfffffe0000000000 --hi 0xffffffffffffffff
t "a byte-shifted view of one pointer is collapsed" "OVERLAP=1" \
  $V "$F/property-dump.bin" --quiet --lo 0xfffffe0000000000 --hi 0xffffffffffffffff
t "an empty dump is a broken read, not a clean result" "not a clean result" \
  $V /dev/null

echo "=== §3 poison: who wrote what ==="
P="python3 -I $K/tools/poison.py"
$P fill "$T/buf.bin" --size 256 >/dev/null
python3 -I -c "import sys;p=sys.argv[1];d=bytearray(open(p,'rb').read());d[0:64]=b'H'*64;open(p,'wb').write(bytes(d))" "$T/buf.bin"
t "the written span is measured, not guessed" "expect 0x000000-0x000040 written: PASS" \
  $P diff "$T/buf.bin" --expect 0x0-0x40
t "uninitialised bytes are named as the disclosure" "still the poison: never written" \
  $P diff "$T/buf.bin"
t "a wrong expectation fails" "written span is" $P diff "$T/buf.bin" --expect 0x0-0x80

echo "=== evidence hygiene: a test run must not write into the real records ==="
t "the durable pre-fire log is untouched" "UNTOUCHED" logcheck

echo "=== docs ==="
t "methodology sections served" "Analysing a crash" $A doc
t "section body printed" "does not write the destination register" $A doc 4
t "optional flag section served" "Apple Security Bounty target flags" $A doc 15

echo "=== scanners, against planted bugs and their safe twins ==="
skipped=
scan=$(python3 -I "$K/tests/scanners.py" 2>&1); rc=$?
printf '%s\n' "$scan"
if [ "$rc" -eq 3 ]; then
  skipped=", scanners SKIPPED"
else
  p=$(printf '%s\n' "$scan" | grep -c '^  PASS')
  f=$(printf '%s\n' "$scan" | grep -c '^  FAIL')
  # a crash of the runner itself prints no FAIL line, and must not look like a pass
  [ "$rc" -ne 0 ] && [ "$f" -eq 0 ] && f=1
  pass=$((pass+p)); fail=$((fail+f))
fi

printf '\n%d passed, %d failed%s\n' "$pass" "$fail" "$skipped"
rm -rf "$T"
[ "$fail" -eq 0 ]
