---
name: asb-authz-seam
description: Hunt the authorization seam and the disclosure seam — an exported interprocess method that skips the caller check its siblings perform, or a diagnostic channel that hands a privileged address to an unprivileged reader. No corruption, no crash, no reboot; the whole loop runs as an ordinary user in seconds. Use when memory-corruption work has stalled, when the target is a daemon or service rather than a parser, when asked what a restricted or sandboxed process can reach, or when a finding needs an impact ladder rather than a register dump.
---

# The two cheap seams (§9, §9b)

Everything in §1–§8 hunts memory corruption through parsers: expensive, destructive, and
it ends the session when it fires. These two seams cost a read and a message. Reach for
them when the corruption queue is thin, and read §9 and §9b before starting:

```
asbflag doc 9 9b
```

## A. The authorization seam (§9)

**The shape:** an interprocess service, reachable from a restricted context, where one
*exported* method skips the caller check its siblings perform.

1. **Enumerate what a restricted process can reach at all.** A service nobody constrained
   can talk to is not the finding; the reachable set is.
2. **Dump the exported interface**, using the runtime's own type encodings. A guessed
   reply signature fails at the boundary or crashes in the reply handler, and that looks
   exactly like the method being unreachable — so a wrong signature reads as a negative.
3. **Map each selector to its implementation, then invert the question.** Do not scan
   bodies for a check: find the gate and map everything that reaches it.

   ```
   python3 -I tools/authzscan.py <binary> --gate <checkFn> [--gate <other>] \
       --entries exported.txt --bounds <fnbounds.txt> --protected
   ```

   `--entries` must be the **exported** interface (§9 step 4): a private method with no
   check is not reachable surface. Every `UNGATED` row is a candidate; every `PROTECTED`
   row is the contrast that proves the check was expected — which is the evidence.
4. **Two things the tool states and cannot answer.** An indirect or virtual call to a gate
   is invisible: resolve it with `vtresolve.py` / `pacdisc.py` and pass the target as
   another `--gate`. And a call site proves the check **ran**, not that it **gated** —
   confirm by hand that a branch consumes the result (§2).
5. **Build the impact ladder before claiming anything.** For a service that acts on
   objects for callers: who receives the message, what do they do with it, what do they
   write, where, and **with whose privileges**. A write that carries the victim's
   privileges gives victim-level impact however privileged the relaying daemon is.
6. **Measure the interaction floor.** If the impact needs a click or a keystroke,
   establish the exact minimum — and whether zero is possible — by measurement, then put
   that limit in the report. A triager who follows your steps without the interaction
   sees nothing happen and closes it as non-reproducible.

## B. The disclosure seam (§9b)

**The shape:** a channel readable without privilege that reports a privileged address.
Not corruption, but it defeats address randomisation, so it stands alone and it enables
somebody else's chain.

1. **Dump every channel a restricted process can read** — object registries and property
   trees, counters and statistics, process and thread introspection, descriptor listings,
   whatever the log exposes to a non-privileged reader.
2. **Scan each dump for the shape**, in all three forms a channel reports values in:

   ```
   python3 -I tools/vascan.py <dump>... --lo 0x... --hi 0x... --canary 0x<planted>
   ```

   Derive `--lo`/`--hi` on the machine under test; the built-in default over-reports.
   `RAW` and `TAGGED` are findings, `SIGNEXT32` and `ASCII` are the standing false
   positives, and an unaligned `word~` row is usually one pointer seen several ways.
3. **Always pass `--canary`.** This seam's expected answer is "nothing", so a clean sweep
   and a broken scanner are indistinguishable without a planted positive (§3). Without it
   the tool's negative means nothing and you should not quote it.
4. **Widen past the serialised view.** A property interface answers keys it does not
   serialise. Harvest candidate key names from the binaries and ask for each by name.
5. **Hold state open and re-dump:** with a client connected, a device attached, a session
   running. Some values exist only then.
6. **State the coverage with the negative** — which channels, which shapes, under which
   conditions, and what you did not reach. That is what makes a clean result usable.

## What a finding here is worth

Neither seam produces a register dump, so the flag workflow in §15 does not apply. Grade
it on the boundary crossed and the ladder you measured, and say plainly what you did not
show (§11). An authorization defect that demonstrably escapes a sandbox maps to a
published category; a disclosure usually maps to a CVE and credit (§14).
