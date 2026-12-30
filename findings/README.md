# findings/

One directory per finding. The harness reads and writes here:

```
<finding>/
  prefire-<ISO8601>.txt     one per shot, never a fixed name (§6)
  fire-log.txt              durable log that survives whatever the shot causes (§6)
  CLAIM.json                the machine-checkable claim (asbflag claim)
  DUPLICATE-CHECK.md        the version argument + CVE table (asbflag dupcheck)
  *.panic / *.panic.json    keep the system-generated filenames (§13)
  poc.py                    one standalone file that resolves everything at run time (§5)
  attach/                   staged for upload, only what you will upload (asbflag package)
```

`asbflag checklist --finding <dir>` tells you what is missing.

Not every finding has a crash. A userspace authorization defect found with §9 has no
`CLAIM.json`, no crash log and no prefire record, because nothing is ever fired: its
record is a single `FINDING.md` that separates what was measured from what was not,
and its PoC ships with the submission.
