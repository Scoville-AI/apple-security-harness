---
name: asb-submission
description: Takes a proved finding to a submitted report — the duplicate check and its version argument, honest award mapping by entry point, the pre-submission checklist, attachment staging with mechanical prediction-to-crash pairing, and Apple Feedback field limits. Use when a result is reproduced and you are preparing to submit, when estimating what a finding is worth, or when deciding whether a draft is ready.
---

# Submission (§12, §13, §14, §15)

## Gate first

```
asbflag checklist --finding <dir>      # the §15 checklist, computed over the artifacts
asbflag standalone <poc.py>            # §5 rule 2
asbflag dupcheck  --finding <dir>      # §12, writes DUPLICATE-CHECK.md
asbflag package   --finding <dir> --title '<=100 chars>' --repro '<=200 chars>'
```

## The duplicate check — before submitting, not after (§12)

A duplicate costs the whole finding, and the check is cheap.

**The strongest single argument is a version argument.** "It reproduces on a fully
patched latest build" rules out every already-published CVE at once, because those
are fixed:

```
sw_vers                      -> the build you tested
softwareupdate -l            -> "No new software available"
```

Then build the table anyway: for each published CVE in your component area, the
release that fixed it, showing every one is at or before your build.

Three things that make the check actually work:

* **Map your kext to Apple's published component name first.** Advisories are
  organised by component ("Kernel", "ImageIO", "WebKit"), not by
  kext. Several *different* components share near-identical impact wording, so matching on
  impact text alone misleads.
* **Read the advisory for your exact build.** If it fixed nothing in your area, that
  is worth a sentence in the report.
* **Declare the nearest neighbour yourself.** Name the entry in the same component in
  the immediately preceding release and say precisely why it is not this bug — far
  better than letting a triager find it and wonder. Do **not** claim "incomplete
  fix" unless you know the other bug's root cause; Apple does not publish them.

**What cannot be checked:** a concurrent *private* report is invisible from outside.
Treat activity in the area as a clock — if recent advisories show several fixes in
your component family with many credited researchers, other people are in the same
code right now. **Submit promptly rather than polishing.**

Never invent a CVE number, component name or fixed-in version to fill the table. A
fabricated advisory reference is worse than an empty row.

## Award mapping — set expectations honestly (§14)

The **only** published kernel rows:

| entry point | end point | max |
|---|---|---|
| Network attack, no user interaction | Kernel | $2,000,000 |
| Network attack, with user interaction | Kernel | $1,000,000 |
| Browser attack (malicious page in Safari) | Kernel | $1,000,000 |
| App sandbox escape (wording says **iPhone**) | Kernel | $500,000 |

The macOS-specific section has **no kernel row** (Gatekeeper $100k/$10k, TCC flag
$5k/$10k, TCC data $1k, macOS-only sandbox escape $5k).

So a bug whose entry point is "a local user mounts a crafted image" maps to **no
published row**. Apple's stated rule is "rewards are determined by the outcomes
you're able to demonstrate", and the program targets exploit chains similar to
real-world attacks. **Realistic expectation for a local/crafted-media kernel
memory-safety bug with a flag: a CVE and credit, with payment discretionary.**
Capturing the flag genuinely helps — Apple says flag-based research gets accelerated
awards — but it does not move a bug into an entry-point row it does not belong to.

Bonuses: beta software **+50%**, Lockdown Mode bypass **+100%**, both **+150%**.
Testing on a developer beta is cheap and can be worth half again.

## The §15 checklist

- [ ] Bug reproduces on the **current** build (reachability probe first)
- [ ] Crash is reliable and you know which code path produces it
- [ ] Planting spots identified from a real panic
- [ ] **Transformed** spots also considered — masked/shifted/extracted fields; small
      odd register values treated as suspects, not noise
- [ ] **Destination register of the faulting instruction** checked
- [ ] The **path-selecting argument** read at your own call site, not assumed
- [ ] Flag planted in **several** 64-bit fields
- [ ] Each plant bisected against a parse/mount test
- [ ] PoC re-reads the commpage and rebuilds at run time
- [ ] Captured, then **reproduced on a second boot** with a different value
- [ ] Match verified mechanically, with the matching bit count recorded
- [ ] **Bits of control** recorded *separately* from bits matched, and the claim
      quotes the control figure
- [ ] Any "fire until the flag is convenient" plan checked against the pool
- [ ] Failure modes documented honestly, including any competing path that yields no
      flag

## Packaging (§13)

* Stage the attachments in **one folder containing only what you will upload**, and
  verify the pairing mechanically before you do — each pre-fire prediction against
  the registers of its own panic log. `asbflag package` does the pairing using the
  timestamps *inside* the files, because staging resets mtimes.
* Keep panic logs under their **system-generated filenames** so they match what the
  report text cites, and rename anything whose name does not read in an obvious
  order.
* Apple's Feedback form caps **Title at 100 characters** and "what is required to
  reproduce" at **200** — write to a character count rather than trimming later.
* The detailed description takes Markdown and wants `# Summary` /
  `# Steps to reproduce` / `# Expected results` / `# Actual results`. Write it
  **standalone**: no local paths, no references to your own notes, nothing a triager
  cannot see.
* Include a **what is NOT claimed** section. A NULL-deref capture is register
  control, not memory corruption.

## Userspace findings (§13)

* Apple's form takes **8 attachments**; `asbflag package` counts them. Merge text
  evidence into one file, embed the builder in the trigger script, attach one `.ips` per
  shot and list the rest by SHA-256.
* `.ips` registers are **decimal**. State the flag in hex and decimal in the report.
* Attach a **benign control** (same command, stock input, exit 0, no report) and the
  unified-log lines proving the client's uid. `asbflag checklist` fails without both.
* Award: standard user → root daemon via a stock CLI is a real boundary and a likely CVE,
  but no published row (local entry point). Do not call a root crash privilege escalation.

