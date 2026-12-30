---
name: asb-privileged-consumer
description: Promote a userspace crash into a privileged process — find the root daemon that runs the same library parser on bytes you control, the stock entitled tool that drives it, the offline route that skips the online gates, and prove the standard-user to root boundary from the system log. Use when a crash lands in your own process or a same-user helper, when a crash report is an .ips rather than a .panic, or when grading whether a userspace finding crosses any boundary.
---

# Promote a userspace capture into a privileged process (§8)

A crash in your own process, or a helper running as you, crosses **no boundary** and
maps to no bounty category. The same crash in a root daemon that runs the same parser
on bytes you control does. `tests/fixtures/` holds a synthetic example: two reports from
a root daemon, triggered by a standard user, across two boots.

## 1. Who else runs this function, and as whom

```
asbflag consumers <ExportedFunction>          # executables importing it + launchd domain
asbflag exposure  com.apple.private.<daemon>.<x>   # which stock CLI holds the client entitlement
```

Frameworks live in the dyld shared cache; their callers are files on disk whose import
table names the symbol. A root LaunchDaemon in the list is the lead. Its own strings name
the private entitlements it checks on clients; whoever holds them is the
confused deputy you drive it through.

## 2. Which code path actually ran — attribute by log, not by result

Two code paths can leave the same on-disk effect, one in the kernel and one in a daemon.
Read the daemon's own log line to learn which ran:

```
asbflag attribute --client <cli> --daemon <daemon> --since 'YYYY-MM-DD HH:MM:SS' --grep <word>
```

Or build an oracle only one path can produce (a flag bit one implementation sets and the
other never does). Grep the daemon for the ioctl constant before believing it "runs the parser".

## 3. Prefer the route without the gate

An online route often passes the input through extra validators first; an offline variant of
the same operation may not. **Look for the route that does not have the gate before
engineering around it.** If you must pass a gate, compare which fields each consumer reads:
a field one ignores and the other trusts is worth a closer look (§8).

## 4. Prove the boundary

* Create a throwaway **standard** account (`sysadminctl -addUser NAME -password -`, no
  `-admin`) and fire as it. Admin → root is weak (admins can sudo).
* Prove the client uid from the log (`asbflag attribute` — it names the account and checks
  admin membership), and match the log's boot UUID to the `.ips` `bootSessionUUID`.
* Delete the account afterwards.

## 5. Predict, verify, package — the userspace flags

```
asbflag prefire --finding F --userspace --process <daemon> --client-uid N \
    --expect x10=0x<flag> --expect x1=0x<start> --expect far=x0+x8     # flag AND derived
asbflag verify <report.ips> --prefire <record> --control-bits 64 --client-uid N --expect ...
asbflag claim  --finding F --process <daemon> --client-uid N ...
asbflag checklist --finding F      # wants .ips from 2 boots, 2 values, log proof, a benign control
asbflag package   --finding F      # <= 8 attachments, decimal + hex
```

* Target slot is **+0x320 `ASB_TARGET_VALUE`** (userspace), not +0x330.
* `.ips` registers are **decimal**: quote both forms.
* A userspace shot **returns** (the client prints an error); `fire --userspace` lists the
  new `.ips`. Expect two reports per shot (launchd relaunch + client retry); the second is
  sometimes not written.
* Attach a **benign control**: same command, stock input, exit 0, no report.

## Honest grading (§14)

Standard user → root daemon via a stock CLI: real boundary, likely CVE, still **no
published bounty row** (local entry point). If the flag register is not the faulting
instruction's operand, expect "values in other registers" pushback — say so first. Do not
call a root crash privilege escalation: the boundary is crossed by the crash, not by control.

## Never

* Fire from an agent. Stage the input, write the prediction, hand the one-line command to a human.
* Edit a pre-fire record after the fact, even for style. Keep it verbatim (`cp -p`).
