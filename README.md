<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg">
    <img alt="Apple logo" src="docs/assets/logo-light.svg" width="64" height="64">
  </picture>
</p>

<h1 align="center">apple-security-harness</h1>

**A working harness for operating-system bug hunting: finding a defect, proving it, and
reporting it so the claim survives review.**

This harness is built out of the methods that actually suited me — the ones that found
bugs, rather than the ones that sounded right. Most of what is in here was learned the
expensive way: by burning reboots on assumptions that turned out to be wrong, and then
writing down what the mistake actually was. `METHODOLOGY.md` is that record, 17
sections of it, and every command in the harness implements a piece of it.

**If you look at this and think something can be done better — open a PR.** I will
look at it properly and you will be credited. If a lesson here is wrong, or
incomplete, or you have a cleaner way to prove the same thing, that is exactly the
contribution I want. Corrections are worth more than additions: there are places in
`METHODOLOGY.md` where I state a rule and then state the correction that overturned
it, because the correction is the useful part. Let's help the community properly —
this surface is big, the published write-ups are few, and nobody benefits from each of
us paying for the same lesson separately.

Issues are welcome too, especially "this failed on my build / my hardware / my kernel
layout" — portability across builds is the thing most likely to be broken here, since
I have been testing on one Mac.

---

## What this is for

The hard part is rarely finding something suspicious. The hard part is everything
between "I have a crash, or a missing check" and "I have a defensible, reproducible
claim a triager will accept":

* Does my input even reach the code I analysed, or does a validator upstream eat it first?
* Which register can carry attacker data, and will it still hold it at the moment of the fault?
* How many bits do I actually *control*, as opposed to how many happened to match once?
* Is the maximum claim even possible on this primitive, and can I *prove* it is not?
* Did I predict this before I fired, or am I pattern-matching after the fact?
* Is this a reproduction, or did the environment just hand me the same result twice?
* Who else runs this code, and can I prove the boundary rather than assert it?
* Is my measurement real, or is my oracle silently answering "no" for everything?

This harness answers those mechanically. It is the difference between a report that
survives review and a report that gets argued down to nothing.

## What it helps with, concretely

| you have | the harness gives you |
|---|---|
| a kext and no idea where to look | surface enumeration and ranking, selector tables, the variable-size-structure selectors where the bugs live |
| a crash and a crafted input | every planting spot in that input, including masked, shifted, byte-swapped, ASCII and base64-wrapped forms a plain byte search cannot see |
| a fault address and a disassembly | which registers are live there, what wrote them, how wide the transform is, and whether a call between can clobber them |
| a candidate register | the bit ceiling, and a possibility or **impossibility** proof by exhausting the value space |
| a vendor tool rejecting your input | the validator's rule by bisection, and a TOCTOU race measured for reliability **without crashing anything** |
| a shot ready to fire | a timestamped pre-fire prediction, two durable logs, and a gate that refuses if the artifact carries a stale value |
| a crash log | a mechanical verdict: exact match, bits matched, bits controlled, prediction pairing, and what is *not* claimed |
| a crash in a userspace process | which ROOT daemon imports the same parser and runs as whom, the stock CLI that drives it, the client's uid proved from the system log, and `.ips` verification with decimal registers and derived-register predictions |
| a reproduced result | the checklist as a gate, a duplicate check scaffold, a standalone-PoC test, and a staged submission inside the vendor's field limits |
| a daemon or service rather than a parser | the authorization seam: the gate question inverted, so you get the **exported** methods that reach no check, next to the siblings that do |
| a target you are about to fuzz for a week | the measurement that ranks it in minutes, and the three ways a campaign measures nothing |
| an introspection channel and a hunch | every privileged address shape in its output, separated from the two standing false positives, with a planted canary proving the sweep works |

It does **not** find bugs for you, and it does not fire shots for you. It removes the
ways a real finding gets wasted.

## The two ideas worth taking away

**Prove the delivery path before anything else.** A completely correct analysis of a
sink is worth nothing if the input is rejected upstream in code you never looked at.
Minimal malformed input through the real tool, first, every time (§1).

**What matters at a crash is what is live, not what is read.** Whether the code reads
your field is the wrong question; the question is what is still in a register at the
moment of the fault — including the destination register of the faulting load, which
on AArch64 keeps its old value (§4).

---

## Quick start

```sh
git clone https://github.com/iabdullah215/apple-security-harness.git
cd apple-security-harness
./tests/selftest.sh                 # 107 assertions, nothing destructive

python3 -I bin/asbflag plan          # the order of work, and why it is that order
python3 -I bin/asbflag doc           # list the methodology sections
python3 -I bin/asbflag doc 1         # print one
```

Requirements: macOS, `python3` (standard library only). Most of the
disassembling scanners in `tools/` additionally want `capstone`. No install step, no `PYTHONPATH`:
`bin/asbflag` locates the kit from its own path. Put `bin/` on `PATH` if you want a
bare `asbflag`.

Optional environment:

| variable | meaning |
|---|---|
| `ASB_KC` | path to an extracted kernel collection, used by the `tools/` scripts |
| `ASB_HOME` | kit root, if you relocate the parts |
| `ASB_SYMS` | symbol cache path (default `<kit>/state/.syms.cache`) |
| `ASB_STATE` | where the durable records live (default `<kit>/state`) — point it elsewhere for a test or a throwaway experiment, so no synthetic prediction is ever written beside the real ones |
| `ASBFLAG_NO_FIRE` | set to `1` to make `asbflag fire` refuse — set it for every AI agent session |

**New here? Read `docs/WALKTHROUGH.md`** — the whole loop driven through every command
against the bundled synthetic fixtures, with the harness's actual output.

---

## The 21 commands

Most apply to any finding. Seven exist for the optional Apple Security Bounty
target-flag workflow in §15 and are marked **(flag)**.

| command | §  | what it does |
|---|---|---|
| `plan` | — | the order of work, with the lessons that reordered it |
| `doc [n…]` | all | serve `METHODOLOGY.md` by section number |
| `deliver inputs --probe` | 1 | push minimal malformed input through the **real** vendor tool |
| `race preflight \| measure` | 1, 7 | `RENAME_SWAP` TOCTOU: safety checks, then a win rate measured with two benign inputs so nothing crashes |
| `plantscan crash input…` | 4 | planting spots: verbatim, byte-aligned truncation, shift × width grid, ASCII decimal/hex, and base64 plist payloads |
| `liveness disasm --fault` | 4 | what is live at the fault, the single-scratch funnel, the prologue test, and the faulting load's destination register |
| `verify crash\|ips` | 4, 11 | mechanical match, bits matched separated from bits controlled, pre-fire pairing, esr decode, unslide arithmetic; `.ips` crash reports (decimal registers, process userID), `--expect REG=EXPR` for derived registers, `--client-uid` for the boundary |
| `standalone poc.py` | 5 | run the PoC from an empty directory; check it resolves everything at run time |
| `consumers symbol` | 8 | executables on disk that import a library function, each with its launchd domain (ROOT daemon / agent / CLI) and the private entitlements it names |
| `attribute --client --daemon` | 8 | per-pid uids from the system log: proves the client's uid, names the account, checks admin membership, prints the boot UUID to match the `.ips` |
| `exposure entitlement` | 8 | who else holds it — entitlements live in the DER signature blob, so `grep` cannot find them |
| `checklist --finding` | 11 | the checklist, computed over the artifacts instead of remembered |
| `dupcheck --finding` | 12 | the version argument, plus a CVE table you fill from real advisories |
| `package --finding` | 13 | pair predictions to crashes, stage attachments, enforce the 100/200-character caps |
| `prefire --finding` | 6 | timestamped prediction plus two durable logs; `--userspace` records the value AND the derived registers |
| `commpage` | 15 | **(flag)** read the four live slots, classify each against the pool, log the boot, and say whether this boot's value is cooperative for your mask |
| `pool [--harvest kc]` | 15 | **(flag)** the eight-constant value table; recover it from the **shipping** kernel, because the public source drop disagrees on one entry |
| `ceiling --mask --forced` | 11, 15 | **(flag)** bits controlled, and the maximum proved possible or **impossible by exhaustion** over the whole pool |
| `rehearse` | 5 | dress-rehearse the reachability chain with a benign artifact — no reboot spent |
| `claim --finding` | 11 | `CLAIM.json`, the machine-checkable claim everything downstream reads |
| `fire --finding --cmd` | 6 | **the destructive one** — gated three ways; `--userspace` lists the new `.ips` instead of calling a returned shot a miss |

### The three gates on `fire`

1. It refuses when `ASBFLAG_NO_FIRE` is set. Set it in the environment of any AI agent.
2. It refuses unless stdin is an interactive terminal. This needs no setup, so it applies
   to every agent, script and CI job.
3. It refuses unless a pre-fire record exists, is recent, and **names this boot's live
   value** — which catches the failure where a prebuilt artifact carries a dead value
   and the shot looks like a failed claim.

These gates stop accidents. They are not a sandbox: an agent that gives commands a
pseudo-terminal passes the second one, and `deliver`, `race measure`, `rehearse` and
`standalone` run whatever command or PoC you give them, with none of these gates. Make
your agent ask before it runs those four, read what it asks for, and use a disposable
machine for destructive work. Everything in `tools/` only reads, with one exception:
`poison.py fill` writes the file you name it, so it is behind the same approval.

A human fires, from their own shell, after staging is finished. A fire can cost a
reboot and ends the session's analysis, so everything non-destructive goes first.

---

## Directory breakdown

```
apple-security-harness/
├── METHODOLOGY.md          the source of truth — 17 numbered sections
├── README.md               this file
├── CONTRIBUTING.md         setup, rules for a change, how to add a test
├── SECURITY.md             what not to post here, and how to report privately
├── AGENTS.md               rules for any AI agent working in the kit
├── CLAUDE.md, GEMINI.md    one line each, importing AGENTS.md
├── .agents/                skills, roles and commands, in plain Markdown
├── .claude/                Claude Code settings, and links into .agents/
├── bin/asbflag             CLI entry point, self-locating
├── asbflag/                the harness (25 modules, ~3.5k lines)
├── tools/                  41 analysis scripts and probes
│   └── build-specific/     worked examples bound to one build — read, do not run
├── docs/                   walkthrough, crash-log reference, finding template
├── tests/                  synthetic fixtures + selftest.sh (107 assertions)
├── findings/               one directory per finding (the harness reads/writes here)
├── scan/                   working output from the tools/ scanners
└── state/                  pool, boot log, durable fire log, symbol caches
```

### `asbflag/` — one module per methodology area

| file | § | purpose |
|---|---|---|
| `cli.py` | — | argument parsing and dispatch for all 21 subcommands |
| `util.py` | — | shared helpers: 64-bit math, bit counting, sha256, gz-transparent reads, host/build info, the uniform PASS/FAIL printer |
| `commpage.py` | 15 | read the four live slots by plain dereference, classify exact vs derived against the pool, record boot observations, judge cooperativity |
| `pool.py` | 15 | the eight-constant table; harvest it from a kernel collection by anchoring on a known entry and reading the neighbouring qwords, and say when the stored table was harvested on a different build from the one running |
| `ceiling.py` | 11, 15 | the constraint model (controlled mask + forced bits) and the exhaustion over the pool |
| `panic.py` | 4, 8 | crash parsing done safely: parse `panicString` first, anchor on the faulting frame, **first-match** registers, esr decode, unslide; also userspace `.ips` (decimal `threadState`, process userID/parent, symbolicated frames) |
| `plantscan.py` | 4 | the five search passes over your crafted input, with low-entropy noise filtered and the transformed-field warning stated when nothing matches |
| `liveness.py` | 4 | backwards dataflow from the fault: last writer per register, extract widths, call-clobber risk, funnel and prologue tests, and the callee-saved registers this frame never writes — where a *caller's* planted value is still live |
| `verify.py` | 4, 11 | the verdict: exact match, per-register bit overlap, controlled vs matched, prefire pairing, and what the stronger criteria do *not* claim |
| `prefire.py` | 6 | the timestamped pre-fire record and the two durable logs |
| `rehearse.py` | 5 | benign-variant rehearsal, with a required positive observation and a one-field-flipped diff check |
| `deliver.py` | 1 | run candidate inputs through the real delivery tool and tabulate accepted/rejected |
| `race.py` | 1, 7 | `renameatx_np(RENAME_SWAP)` via ctypes; preflight checks and benign-only win-rate measurement |
| `standalone.py` | 5 | copy the PoC to an empty directory and run it; scan for Linux-only APIs, baked-in paths, and missing run-time resolution |
| `exposure.py` | 8 | `codesign` sweep for an entitlement's holders |
| `consumers.py` | 8 | importers of a library function on disk, classified by launchd domain |
| `attribute.py` | 8 | `log show --style ndjson` → client and daemon uids, admin check, boot UUID |
| `claim.py` | 11 | `CLAIM.json` reader/writer, with the controlled-vs-matched warning |
| `checklist.py` | 11 | the gate: evidence present, two boots, two different values, the claim fields, the duplicate check |
| `dupcheck.py` | 12 | version argument, update state, and the CVE table template it refuses to fill in for you |
| `package.py` | 13 | prediction-to-crash pairing by in-file timestamps, attachment staging, field caps, submission skeleton, standalone-text scan |
| `fire.py` | 6 | the gated shot, with tee'd output into the finding directory |
| `plan.py` | — | the phase list, printed |
| `doc.py` | all | `METHODOLOGY.md` section server |

### `tools/` — binary analysis and userspace probes

**Disassembly and layout**

| file | purpose |
|---|---|
| `dis.py` | disassemble a VA range or symbol out of an `MH_FILESET` kernel collection; builds a symbol cache on first run and annotates branch/adrp targets |
| `dis2.py` | disassemble any Mach-O with no cache and no write access needed beside the file (capstone) |
| `kexts.py` | list `LC_FILESET_ENTRY` kexts and their `__TEXT_EXEC` ranges |
| `fnbounds.py` | recover **real** function boundaries from prologues, call targets and code pointers — because "nearest preceding symbol" is a lie in a kernel with 6k text symbols for 2.5M instructions |
| `kcextract.c` | `IMG4` → `IM4P(krnl)` → LZFSE (`bvx2`) → Mach-O fileset |

**Reachability**

| file | purpose |
|---|---|
| `callgraph.py` | forward direct-call reachability inside one kext, including tail calls and virtual calls resolved by PAC discriminator |
| `rcallgraph.py` | the reverse question: given a dangerous sink, which entry point drives it |
| `calleelist.py` | every callee of a function, resolving GOT stubs and naming virtual calls by discriminator |
| `entryscan.py` | recover the kernel's userspace **entry tables** — the shipping kernel is stripped of local symbols for syscalls and mach traps, so reachability cannot be seeded by name |
| `ptrfind.py` | reverse data-pointer lookup: which `__DATA_CONST` slot points at this function? — the way a function with zero `bl` callers turns out to be an ops-table slot |
| `vtresolve.py` | resolve arm64e `blraa` virtual calls by PAC discriminator; `--build` writes the discriminator cache |
| `pacdisc.py` | enumerate **every** function signed with a given discriminator — finds callbacks reachable only through pass-through wrappers |
| `taintparams.py` | every function taking a given type by pointer/reference, with the register that parameter arrives in |
| `matchscan.py` | the kexts a **user-client sweep never looks at** — no user client, still reachable by driver matching, and the omission reads like coverage |

**IOKit / user-client surface**

| file | purpose |
|---|---|
| `dispscan.py` | `IOExternalMethodDispatch2022` arrays across the collection |
| `emscan.py` | the dispatch `dispscan` cannot see: hand-rolled `externalMethod` overrides — switches, if/else chains, inline dispatch structs, command-gate trampolines |
| `uchandlers.py` | handler VAs of every recovered table that live in a given kext |
| `uckexts.py` | map each handler to its owning kext and print that kext's `__TEXT_EXEC` range |
| `ucmeta.py` | per-selector call shape — `scalarInputCount` / `structureInputSize` — so a dynamic harness is not rejected at the dispatch layer |
| `descscan.py` | dispatch handlers that take the **descriptor** path for caller input, and the worker handed the live mapping |
| `propscan.py` | `setProperties` type-confusion triage over a caller-built `OSDictionary` |
| `ucprobe.c` | open and immediately close every matching user client, per type — no external method is ever called |
| `ucsurf.c` | surface summary per class |

**Bug-shape scanners**

| file | purpose |
|---|---|
| `guardscan.py` | register-indexed memory accesses with no bounds compare on the index within a window |
| `boundcheck.py` | classify an unguarded index by **which non-compare mechanism** bounds it — eleven kinds a compare-scanner cannot see, each found the hard way |
| `lencheck.py` | an untrusted length with a **one-sided** bound used as a copy size |
| `allocscan.py` | `alloc(count * size)` where the product is computed in 32-bit and can **wrap**, after which a loop writes `count` elements |
| `inoutlen.py` | the in/out length-passed-by-address shape |
| `argsize.py` | a caller-supplied size used with no compare, and fixed-offset reads of the caller's struct with no size check |
| `uafscan.py` | a lock dropped, or a blocking/allocating/copyout call made, **inside** an iteration over a kernel object list |
| `copysites.py` | copy sinks — the planting medium for a deliberate over-copy |
| `idxscan.py` | a user-origin field feeding an array index or pointer arithmetic |
| `cppscan.py` | IOKit shapes where a user-controlled selector or index reaches a dispatch table |
| `cmpwrap.py` | a bounds check the arithmetic **wraps past** — a narrow add under a wide compare. The check is real, dominates the use, and is defeated by two values whose sum wraps |
| `dstalloc.py` | what **allocates the destination**, asked before the length is traced: a destination sized *from* the length cannot be overflowed by it, which closes most candidates in one question |
| `dblfetch.py` | the same attacker field **read twice** with a call, branch or store between the reads |
| `bsafescan.py` | compiler-inserted bounds traps, attributed per function — and what their **absence** does not mean |

**The two cheap seams (§9, §9b)**

| file | purpose |
|---|---|
| `authzscan.py` | inverts the gate question: find the authorization check, map everything that reaches it, and name the **exported** entry points missing from that map |
| `vascan.py` | privileged addresses in a dump an unprivileged process can read, classified by shape — with `--canary`, because this seam's expected answer is "nothing" |

**Userspace**

| file | purpose |
|---|---|
| `poison.py` | poison a destination, then show which bytes the code wrote and which it left — "partially initialised" is not a finding until that is a map |
| `flags.c` | print the four live slots and `vm_min_kernel_address` — the 20-line version of `asbflag commpage` |

### `docs/`

| file | purpose |
|---|---|
| `WALKTHROUGH.md` | the whole loop through every command, on the bundled fixtures, with actual harness output |
| `PANIC-ANATOMY.md` | how to read a crash log: file shape, ESR decode tables, unsliding, which fields matter, and the two parsing traps that each produced a wrong verdict once; plus the userspace `.ips` shape |
| `FINDING-TEMPLATE.md` | the `CLAIM.json` field reference with why each field is checked, plus a copyable `FINDING.md` skeleton organised around proved-vs-assumed |

### `tests/`

`selftest.sh` runs 107 assertions. 48 of them come from `scanners.py`, which runs the
tools in `tools/` over a tiny synthetic kernel collection built by `mkcollection.py`: each
planted bug must be reported and its safe twin must not. Those need `capstone` and the
Xcode command line tools, and are reported as SKIPPED without them. **If you change a
scanner, or add one, plant its shape there.**

The other 59 run against the synthetic fixtures in `tests/fixtures`, so
a failure means the harness stopped reproducing a known-good analysis of a known input,
not that a string changed. The fixtures cover a verbatim plant, a masked plant, the
faulting-destination shape, the single-scratch funnel, a minimal PoC, a kernel crash
log with its pre-fire record, two userspace `.ips` reports with derived registers, a
system log proving a client's uid, two delivery blobs with an identical trailer, and a
benign control.

### `state/`

`pool.json` (the eight constants and where they came from), `boots.jsonl` (every
observation, which is how slot migration becomes visible), `fire-log.txt` (the durable
log that survives whatever the shot causes), and the symbol and discriminator caches.

---

## Two worked results, straight out of the self-test

A **partial** result, reported honestly — 60 bits matched, 53 controlled:

```
$ asbflag verify tests/fixtures/kernel-capture.panic \
    --flag 0x67dfbbd12c4a594e --control-bits 53 --mask 0x001fffffffffffff \
    --prefire tests/fixtures/prefire-kernel.txt \
    --expect-reg x9 --expect-value 0xffffbbd12c4a594e

  x9   0xffffbbd12c4a594e  60/64 bits agree, low 53 bits equal
  [PASS] x9 == predicted 0xffffbbd12c4a594e
  [PASS] prediction written BEFORE the panic
  bits CONTROLLED (quote this) 53
  bits MATCHED on this panic   60  (x9)
  -> 7 of the matched bits are luck ... Report 53 and say so.
```

And the ceiling for that route, against the entire value space — an impossibility
proof rather than an inequality:

```
$ asbflag ceiling --mask 0x001fffffffffffff --forced 0xffe0000000000000
  64/64 reachable              NONE of the 8 entries
  -> 64/64 is STRUCTURALLY IMPOSSIBLE on this primitive, proved by exhaustion ...
```

And a **userspace** crash in a root daemon, verified from the `.ips` with every derived
register predicted and the boundary checked (§8):

```
$ asbflag verify tests/fixtures/exampled-2026-01-08-172718.ips \
    --prefire tests/fixtures/prefire-userspace-2.txt \
    --control-bits 64 --client-uid 501 --expect x10=0x08acf5210b466b05 \
    --expect x1=0xb466b05 --expect x8=0xb466b0 --expect far=x0+x8

  process                      exampled pid 536  userID 0  parent launchd
  [PASS] exact 64/64 match in a GPR                         x10
  as the .ips writes it        x10 = 625143970569546501  (DECIMAL ...)
  [PASS] far == x0+x8
  [PASS] prediction written BEFORE the panic
  [PASS] client uid 501 -> process uid 0 crosses a user boundary
```

---

## Using it with an AI agent

The kit is not tied to one provider. The instructions are plain Markdown and the harness
is a CLI, so any agent that can read files and run commands can use it.

| path | what it holds |
|---|---|
| `AGENTS.md` | the rules. Many agents read it by themselves; `CLAUDE.md` and `GEMINI.md` import it for tools that look for those names |
| `.agents/skills/` | **10 skills**, one `SKILL.md` each, starting with `asb-hunt` |
| `.agents/roles/` | **7 roles** for subagents: surface scout, fault analyst, capture engineer, delivery prover, seam prober, duplicate checker, report packager |
| `.agents/commands/` | **6 prompts**: `hunt-plan`, `hunt-analyze`, `hunt-stage`, `hunt-gate`, `hunt-package` and `flag-status` |

If yours does not pick these up, start with:

> Read AGENTS.md and .agents/skills/asb-hunt/SKILL.md, then follow them.

**Set up the safety side before you start:**

```
export ASBFLAG_NO_FIRE=1      # in the shell you start the agent from
```

Then use your agent's own approval settings so that it asks before `asbflag deliver`,
`race`, `rehearse` and `standalone`. For Claude Code this is already done, in
`.claude/settings.json`. For any other agent you have to do it yourself. See
[the three gates](#the-three-gates-on-fire) for what is and is not protected.

The kit is useful without any of that — everything is a CLI.

---

## Scope, honesty, and what this will not do

* **It will not fire a shot for you.** By design, in three places.
* **It will not state a bit count, reliability figure or register match it has not
  computed** from an artifact in front of it.
* **It will not invent an advisory.** `dupcheck` writes an empty CVE table and leaves
  it to you, because a fabricated CVE reference in a report is worse than a blank row.
* **It sets expectations honestly on money.** Published bounty rows are organised by
  entry point, and most memory-safety work does not land on one. A bug whose entry
  point is "a local user opens crafted input" maps to **no published row**: expect a
  CVE and credit, with payment discretionary. The same holds for a standard-user →
  root-daemon crash through a stock CLI: a real boundary, still a local entry point.
  **Sandbox escape is the exception** — it is a published category, so an
  authorization defect found with §9 maps to a real row, but the row the vendor pays
  against is the one your chain actually reaches, not the headline figure.

Everything here assumes **authorized research on hardware you own**, aimed at
reporting through the vendor's bounty programme.

## License

MIT — see `LICENSE`. Use it, fork it, fold it into your own tooling.

## Contributing

Pull requests and issues are welcome, especially portability fixes and corrected lessons.
[CONTRIBUTING.md](CONTRIBUTING.md) covers setup, the rules for a change and how to add a
test.

**Do not post an unfixed vulnerability here.** [SECURITY.md](SECURITY.md) says where it
should go, and how to report a problem in the harness itself.
