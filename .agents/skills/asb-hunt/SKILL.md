---
name: asb-hunt
description: Master router for finding, proving and reporting an operating-system security defect. Use at the START of any hunting session, when deciding whether a bug can be evidenced at all, when a crash has just landed, or when unsure which step comes next. Routes to asb-kernel-surface, asb-kc-ground-truth, asb-delivery-path, asb-planting-spots, asb-bit-ceiling, asb-evidence, asb-privileged-consumer, asb-authz-seam and asb-submission, and drives the asbflag harness.
---

# Bug hunting — router

The harness lives beside this skill. Run it as `python3 -I <kit>/bin/asbflag <cmd>`
(or put `<kit>/bin` on PATH). `asbflag plan` prints the order of work;
`asbflag doc <n>` prints any section of METHODOLOGY.md verbatim.

## The two rules that reorder everything else

**Prove the delivery path before any geometry (§1).** A completely correct analysis of
a sink is worth nothing if the input is rejected upstream, in code you never looked at.
Minimal malformed input through the real tool, first, every time.

**Ask what is LIVE at the fault, not what the code reads (§4).** Whether the parser
reads your field is the wrong question. The question is what is still in a register
when the fault happens — including the destination register of the faulting load,
which on AArch64 keeps its old value. So "my bug is only an out-of-bounds read" and
"there is no out-of-bounds write" do **not** mean there is no evidence to collect.

## Where am I? — route from here

| situation | go to |
|---|---|
| no target yet, looking for something worth attacking | **asb-kernel-surface** |
| the corruption queue is thin, or the target is a service rather than a parser | **asb-authz-seam** (no crash, no reboot) |
| have an address/symbol but not sure it is current | **asb-kc-ground-truth** |
| bug exists; nothing has been delivered through the real tool yet | **asb-delivery-path** |
| a crash exists; need to know where attacker data can live | **asb-planting-spots** |
| candidate register known; need to know how many bits | **asb-bit-ceiling** |
| geometry designed; about to fire | **asb-evidence** (prefire first, always) |
| the crash is in a USERSPACE process (an `.ips`, a same-user helper) | **asb-privileged-consumer** |
| reproduced; want to submit | **asb-submission** |
| an exported interprocess method with no caller check | **§9** (`asbflag doc 9`) — no crash, no reboot, and a different impact ladder |

## The order, and why it is this order

1. **Reachability on the current build** — run a probe, but do not call a bug dead
   from one probe: a gated route is not a fixed defect.
2. **Delivery** — push the *minimal* malformed input through the *real* tool
   (`asbflag deliver`). First, because this is where a fully correct sink-side
   analysis has died in a userspace validator (§1).
3. **Read the code properly** — diff the function against its sibling, and build a
   callers-of-the-check map rather than scanning bodies for a gate (§2).
4. **A reliable crash**, before designing any evidence (§3).
5. **Planting spots** — `asbflag plantscan`, then `asbflag liveness` (§4).
6. **Ceiling** — `asbflag ceiling`, derived from the mask and proved by exhaustion
   (§11).
7. **Rehearsal** — `asbflag rehearse`: validate the reachability chain with a benign
   record that produces an observable success. Nothing destroyed (§5).
8. **Predict, then fire** — `asbflag prefire`, finish all analysis, then fire. Do the
   non-destructive work first; exploration after a fire wastes the session the crash
   ends (§6).
9. **Verify** — `asbflag verify`, mechanically, bits matched separated from bits
   controlled (§4, §11).
10. **Reproduce**, and for a userspace crash promote it into a privileged process and
    prove the client's uid from the system log (`asbflag consumers`,
    `asbflag attribute`, §8).
11. **Package** — `asbflag checklist`, then `asbflag dupcheck` and `asbflag package`
    (§11, §12, §13).

## Hard rules

* **Never fire from an agent or an automated loop.** `asbflag fire` refuses
  outside an interactive terminal and when `ASBFLAG_NO_FIRE` is set. `deliver`,
  `race measure`, `rehearse` and `standalone` run what they are given with no such gate:
  never pass them a command that fires the bug. Stage the shot,
  write the prediction, hand it to the human.
* **Validate every scanner and oracle against a known positive** before believing a
  clean result, and compare content rather than existence (§3).
* **Quote bits CONTROLLED, not bits matched** (§11), and write down what you do not
  claim.
* **Invent nothing about the vendor's advisories** (§12).

## The optional target-flag workflow (§15)

If you are evidencing a finding with an Apple Security Bounty target flag, §15 holds
the criteria, the commpage layout, the value pool and the method —
`asbflag doc 15`, plus the `commpage`, `pool` and `ceiling` commands. Two extra rules
apply there: rebuild from a fresh read of the live values immediately before firing,
because a prebuilt artifact carries a dead value and looks like a failed claim; and
always quote the slot **and** the boot, because the same constant is the user value on
one boot and the kernel value on the next.

## Award expectations (§14), stated honestly

Published rows are organised by **entry point**, and most memory-safety work does not
land on one. A bug whose entry point is "a local user opens crafted input" maps to no
published row: expect a CVE and credit, with payment discretionary. Sandbox escape is
a published category, so an authorization defect found with §9 does map to a real row
— the row your chain actually reaches. Beta and optional-hardening bonuses exist, and
testing on a beta is cheap.
