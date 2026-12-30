# Starting a new finding

```
mkdir -p findings/<short-name>
```

The harness writes most of the directory for you. What you write by hand is
`FINDING.md` — the running record of what is **proved** versus what is assumed.

## CLAIM.json — the machine-checkable claim

`asbflag claim --finding <dir> ...` writes it; `checklist` and `package` read it.

| field | meaning | why it is checked |
|---|---|---|
| `criterion` | 1 register control, 2 arbitrary R/W, 3 code execution | 1 is almost always the practical target (§15) |
| `target_reg` | the register that holds the value | pairs against the panic dump |
| `slot` | `0x320` user / `0x330` kernel | the pool migrates between slots; a value alone is not a claim (§15) |
| `mask` | hex mask of the bits you control | lets `checklist` judge a **partial** capture across two boots |
| `control_bits` | popcount of that mask, derived from the disassembly | **this is the number you quote** (§11) |
| `matched_bits` | what one panic happened to show | reported separately, with the luck identified |
| `forced_bits_reason` | what the missing bits *are* | a partial claim without this gets argued down (§11) |
| `primitive` | the defect in one line | — |
| `component` | **Apple's** published component name | advisories are organised by component, not by kext (§12) |
| `delivery` | the real path the input travels | sink-side analysis does not establish reachability (§1) |
| `entry_point` | who does what, physically | decides the award row, honestly (§14) |
| `crash_type` | e.g. "data abort, read" | a read fault means nothing was written |
| `process` | userspace only: the process that crashes | sets the slot to `0x320` and the userspace negatives (§8) |
| `client_uid` | userspace only: uid of the trigger, proved by `asbflag attribute` | the privilege boundary IS the finding; `checklist` compares it to the `.ips` userID |
| `not_claimed` | the explicit negatives | one line, and it decides credibility (§11) |
| `attachments` | what `package` stages | the upload folder holds only these |

## FINDING.md skeleton

```markdown
# <component>: <defect in one line>

## Status
Reproduces on: <build>, <date>.   Capture: <criterion N>, <n> bits controlled, <k> boots.

## The defect
<what the code does wrong, with unslid addresses and the instructions read>
Sibling that gets it right: <function> at <VA> — the asymmetry is the bug.

## Reachability
Entry point: <who does what>
Delivery path: <tool / framework / daemon>, proved by: <asbflag deliver output>
Path-selecting argument read at OUR call site: <flag/mode, value, VA>

## The capture
Register: <xN>.  Planted or geometric: <which>.
Relation: <algebra>, verified against a real dump: <numbers>
Bits controlled: <n>  (mask <hex>, from <instruction> at <VA>)
Bits matched: <m> on <panic> — the extra <m-n> are <why>.
Pool exhaustion: 64/64 <reachable on #x / impossible on all 8>
Alternative register considered: <xM> — not better because <reason>

## Evidence
| shot | prefire record | panic | boot session | slot value | result |
|---|---|---|---|---|---|

## Reliability
<measured number, how measured>; exploit rate <derived number>, derived because <why>

## Exposure
Default path: <does it instantiate the vulnerable class?>
Who selects the non-default path: <the attacker, or not>
Other entitlement holders: <list>, and the negatives: <what does NOT escalate>

## NOT claimed
- no code execution / no privilege escalation / no information disclosure
- <the faulting address is not controlled, if that is the case>

## Open questions
<the one path you could not explain — chase it; a whole second finding came from one>
```

## A finding with no crash

An authorization defect found with §9 has no `CLAIM.json`, no crash log and no
pre-fire record, because nothing is fired. Keep the same `FINDING.md`, drop *The
capture* and *Reliability*, and make *Reachability*, *Exposure* and *NOT claimed* carry
the weight: who can reach the method, which sibling performs the check it skips, what
the measured impact ladder was, and the exact minimum of user interaction it needs.

## The loop

```
asbflag plan                                  # where am I
asbflag deliver ...                           # does the input arrive          §1
asbflag plantscan / liveness ...              # what is live at the fault      §4
asbflag ceiling --mask ... --forced ...       # how many bits                  §11
asbflag rehearse ...                          # reachability, without a reboot §5
asbflag prefire --finding ...                 # commit the prediction          §6
  < a human fires >
asbflag verify <crash> --prefire ...          # mechanical check               §4
  < reproduce on a second boot >              #                               §15
asbflag claim / checklist / dupcheck / standalone / package
```

## Two habits that cost sessions when skipped

* **Do all non-destructive work before the shot.** Exploration after a fire wastes the
  session the crash ends (§6).
* **Re-derive the one or two facts the plan rests on**, from the disassembly, every
  time. Three claims inherited from a previous session's notes were wrong, and each
  one cost a build (§2).
