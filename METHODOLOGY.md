# Bug-hunting methodology

A working record of techniques and corrections for finding, proving and reporting security defects
in a large closed-source operating system. Every rule here replaced a wrong assumption that cost
real time; several sections state a rule and then state the correction that overturned it, because
the correction is usually the more valuable half.

Nothing here is specific to one bug class. The sections are ordered roughly by when you need them:
reachability, then reading code, then measurement, then proof, then reporting. §15 covers Apple
Security Bounty target flags, which are optional and apply only to that programme.

---

## 1. Prove the delivery path before anything else

The most expensive mistake in this document: reading an in-kernel or in-library defect correctly,
proving every precondition at the sink, building the trigger — and having the input rejected
upstream, in code you never looked at.

A tool, framework or daemon that sits between you and the parser often validates the input first,
and enforces exactly the invariant whose violation the sink exists to absorb. Disassembling the
sink shows you every gate it has and **none of the ones in front of it**.

So: take the **minimal** malformed input and push it through the real delivery tool before you
design any geometry. It usually costs seconds. Then pin the rule by experiment rather than guessing
it — a handful of attempts establishes what the upstream validator actually enforces, which tells
you which malformations are worth building.

Note also that the gate may be an **entitlement on the tool** rather than a check on you. If the
intermediary holds a private entitlement and you cannot open the interface directly, the tool is
the confused deputy and the attack has to go through it.

### A userspace validator is not a gate if the sink re-reads the input

Rejection upstream is not the end. Ask whether the validator and the sink read the same
attacker-controlled bytes **twice**. Two independent reads of the same file are a TOCTOU window.

Two things make such a race practical:

* **Swap atomically; do not hammer content.** Alternating which of two prebuilt files lives at a
  path (`renameatx_np` with `RENAME_SWAP`) means every open sees one complete, self-consistent
  file. Rewriting a file in a loop produces torn reads whose outcome you cannot attribute.
* **Make the two files identical in length and in every header read first**, so even a
  desynchronised sequence of reads yields a consistent result. Files of different lengths let the
  consumer pair one file's trailer with the other's metadata and produce something that is neither.

A failed race costs nothing, so the loop can retry freely. Pick an observable that **only** the
malicious input can produce, so attribution is unambiguous.

### Look for the route that does not have the gate

Before engineering around a gate, check whether another entry point reaches the same code without
it. An offline or unmounted variant of an operation often skips a validation step that the online
one performs, simply because no component that enforces the check is involved on that path. Finding
that route is cheaper than defeating the check.

---

## 2. Reading code: where the defect and the gate actually are

### Diff a function against its sibling

When two functions compute the same thing, the guards are the interesting part. One validates a
bound before the arithmetic; its sibling performs the identical arithmetic with no guard. That
asymmetry *is* the bug, and comparison finds it where scanning does not.

The same applies to authorization: a method with no caller check is only meaningful next to a
sibling method, on the same interface, that has one. **The contrast is the evidence** — it shows
the check was expected, not merely absent, and it tells the vendor what the fix must restore.

### Gates hide where a body scan cannot see them

A scan of a function's own body produces false "no check" results, because the gate may live in:

* a C helper called from the body,
* a block, rather than the enclosing method,
* a second-level method shared by several handlers,
* a kernel primitive invoked later,
* or a caller that branches backwards from a later block.

Build a **callers-of-the-check** map instead: find the gate function and ask who calls it. That
inverts the question from "does this function contain a check?" (unanswerable by grep) to "is this
function on the list of things the check protects?" Then confirm by live test where possible.

Related trap: a privilege check whose **result is never read**. A call site proves the check ran,
not that it gated anything. Confirm the result is consumed by a branch.

### Enumerate dispatch completely before claiming coverage

A sweep seeded from one dispatch mechanism silently omits the others. Before saying "every entry
point is audited", enumerate how the component can be entered at all — direct exports, each
dispatch table, legacy paths, and any syscall-like side door — and show the sweep covered each.

Where callbacks are signed with pointer authentication, enumerating them by **discriminator** finds
functions that a caller trace misses, including ones reached only through pass-through wrappers.

### Re-derive the facts your plan rests on

Notes inherited from earlier work — your own included — are the most dangerous input you have,
because they read as established. Claims that have proved false in practice: "every recorded
address is stale after an update" (check per module), "this parser works in place and nothing
copies" (the initialising variant allocates and copies), "this validator only logs" (it logged
*and* returned an error *and* skipped initialisation).

Re-derive the one or two facts your plan actually depends on, from the disassembly, each time. It
is cheaper than the wrong build.

### Resolve the call target before naming anything

Disassemblers mislabel stubs. Several functions that look alike as a bare branch — a copy, a string
operation, a privilege check — are distinguishable only by resolving the target. Resolving a handful
of call targets routinely kills a batch of candidate findings; naming functions without resolving
them changes no verdict.

### A runtime bound may be clamped elsewhere

A comparison against a register reads as unbounded. Resolve the register to a structure field and
grep every store to that field: the value may be clamped at its only writer, which closes the
finding. Conversely, an invariant enforced at one writer is worth checking at *every* writer.

---

## 3. Measurement discipline

This section exists because most of the wrong conclusions in this document came from trusting a
measurement, not from misreading code.

### Validate every scanner against a known positive

A sweep that reports nothing is indistinguishable from a broken sweep. Before believing a clean
result, plant something the tool must find and re-run it.

Failures caught this way:

* A flow analysis reporting zero events everywhere — the tool was broken, not the code clean.
* A presence oracle that silently answers "no" for anything the caller cannot read, making a sweep
  of system paths meaningless.
* A process inspection that returns nothing for every privileged process, because the inspecting
  user cannot see them at all. The resulting "0 of 184" was pure artifact.

State coverage alongside any negative result, and read a tool's coverage line before its verdict.

### Compare content, not existence

A detector that checks whether a file exists reports success against a file that already existed.
Hash or diff the bytes. This produced a false "overwrite confirmed" that survived until the content
was actually read.

### An attacker usually cannot verify its own result

If the process under test could read back what it just caused to happen, it would not need the bug.
Verify from outside the restricted context, and have the PoC say so, otherwise whoever replays it
will mistake a real success for a failure.

### A zero result is meaningless until the window matches the mechanism

Timed mechanisms need a window derived from the mechanism, not from impatience. One measurement
here read 0 of 10 with a 12-second window and 9 of 9 at 45 seconds, for the same code, because the
underlying timer was about 30 seconds. Find the timer, then measure.

### Instrument intermediate counters

When a pipeline reports nothing, count at each stage. The stage where the count goes to zero is the
bug — usually in the tool.

### Poison buffers to learn who wrote what

Fill a destination with a recognisable pattern before the operation. "Partially initialised" is not
a finding until you can show which bytes the code wrote and which it left.

### A table has a length, and reading past it invents entries

A scanner that finds a table by its base address and then walks a fixed number of slots will read
whatever follows the table and report it as data. The results look exactly like real entries —
plausible addresses, plausible indices — and they are pure artifact. Every one of those phantom rows
then costs an audit.

Recover the **entry count** from wherever the code gets it and stop there. Where the count is not
available, bound the walk by something structural (the next symbol, the end of the section) and say
in the output which bound was used, so a reader can tell a measured table from a guessed one.

### Count idioms, not rows

A scanner's hundred results are often one inlined pattern repeated. Classify by shape at the anchor
before triaging, or you will audit the same construct a hundred times.

---

## 3b. Fuzzing campaigns: making a negative result mean something

A campaign's product is almost always a negative, and a negative is worth exactly as much as your
ability to say what it covered. Everything here exists because a campaign ran for a long time and
then turned out to have been measuring nothing.

### Measure the target's detection rate before investing in it

Hand-build the dozen or two inputs that are *supposed* to be rejected — the boundary cases a
competent parser catches — and count how many it catches. A target that detects all of them is a
target to leave alone, and you learn that in minutes instead of days. A target that mishandles one
of them has just told you where to spend the campaign.

Do **not** use the count of compiled-in hardening as the proxy for this. A target with no hardening
at all can still reject every boundary case, and a heavily hardened one can be soft; the only thing
that predicts a campaign's outcome is how the code answers inputs designed to break it. Measuring
the mitigations instead of the behaviour sends you at the wrong target twice over — once by
chasing the unhardened one, once by skipping the hardened one.

### Verify the guarded allocator actually loaded

Guarded allocation is usually what converts a silent overrun into a crash, so an unguarded campaign
can miss the very bug it was run to find. The environment variables that enable it are routinely
stripped when a process is started through a launcher or a helper, which means the campaign you
believe is guarded may be entirely unguarded.

Check that the library is mapped **in the running process**, once per campaign. Intent is not
evidence; a mapped region is.

### Count distinct cases, not iterations

A fork-per-case harness that mutates in the child and forgets to advance the generator in the
parent runs *one* input as many times as you let it, and reports the iteration count as coverage.
Dry-run the generator alone, hash each case and count the unique ones, before the harness is handed
anything. A campaign figure you cannot decompose into distinct inputs is not a figure.

### Re-deliver nothing you can mutate in place

Where the consumer reads from a store you can already write to, mutate the store and re-run the
consumer. Rebuilding and re-delivering the whole artifact for every case is usually most of the
cost of a campaign, and removing it is the difference between thousands of cases and millions.

### Know which bytes are dead before you mutate them

A container can hold regions that are structurally valid and never read: superseded copies left
behind by a copy-on-write update, free space that still parses, duplicated metadata only one of
which is live. A mutation landing there changes nothing.

This distorts a detection-rate measurement in the direction that looks like a finding: inputs that
produce no reaction read as "accepted without validation" when in truth they were never read.
Establish which regions are live first, and aim the campaign at those.

### Two more that pay for themselves

* **Populate the target before fuzzing it.** An empty container exercises almost none of the
  parser; the interesting paths need the structures to exist.
* **Use self-identifying structures to label coverage.** Where objects carry a type tag or their own
  checksum, record which structure each case actually hit. Coverage is then a table naming what was
  exercised, which is what makes the negative quotable, instead of one number.

State the coverage with the negative, and say plainly what the campaign did not reach (§3). Then
stop: when the hand-built boundary cases are all detected and a large random campaign adds nothing,
record the figure and choose another target (§10).

---

## 4. Analysing a crash

### Register lifetime decides what survives

Whether the code *reads* your field is the wrong question. The question is what is **live at the
fault**. Three fast checks, each a one-minute read:

* **Which scratch register do the field copies route through?** A parser that lifts sixteen fields
  into a structure may do every one through a single reused scratch register. The fields are read
  but never held, so nothing survives to a later fault.
* **Does the faulting callee have a prologue?** A function that faults on its first load, before
  saving anything, preserves the caller's whole callee-saved set — which is exactly where a value
  planted earlier is still live. A callee *with* a prologue may spill and reuse the register you
  are counting on.
* **Prefer a fault that happens before the damaging operation.** A read fault on a wild pointer,
  with your value already loaded, is better geometry than chasing the write itself.

The right question is never "is it callee-saved?" but **"what wrote this register last, and does
anything between there and the fault overwrite it?"** Stop a backwards walk at the first
redefinition, and remember a call clobbers the caller-saved set.

### The faulting load's destination keeps its old value

On AArch64 a synchronous data abort **does not write the destination register**. After a faulting
load, that register still holds what it held before. This makes the destination of the faulting
instruction a first-class place to look for surviving attacker data — often the best one, because
it does not depend on anything surviving a call boundary. A caller-saved scratch register can carry
the evidence for exactly this reason.

### Large copies have bad geometry

A bulk copy faults at the first unmapped page, so the registers then hold bytes from just *before*
that boundary — adjacent memory, not the controlled bytes at the start. A big out-of-bounds copy is
good evidence of a defect and usually poor geometry for showing control.

### A small overrun may not be able to fault at all

An allocator does not hand out the size you asked for; it hands out the size class that contains
it. A few bytes past the end of an object therefore land inside the same mapped region as the
object, and no fault is possible however many times you run it. This is not a reliability problem
to be retried — it is structural, and it decides whether a defect can ever produce a register dump.

So before designing any proof that needs a fault, resolve **the size class, not the object size**,
and check whether the overrun can leave it. A bug can be entirely real, with the out-of-bounds
write demonstrated by other means, and still be unable to produce the crash a register-state claim
requires. Say that in the report rather than firing at it repeatedly.

The counterpart is a bound that silently caps the overrun: a capacity field clamped somewhere
upstream can hold the write inside the allocation even where the arithmetic looks unbounded, so
resolve both the clamp and the size class before concluding either way (§2, §10).

### Search your input for every register value — then go further

After any crash, search your own crafted input for each 64-bit register value in the dump.
Registers whose contents appear verbatim in your input are the places the parser put your bytes.
Confirm causally: change the input, re-run, and see which registers track the change.

**This search is blind to transformed fields.** It misses every register holding a masked, shifted,
bitfield-extracted, byte-swapped or sign-extended view of your data. Those are still
attacker-controlled. A dump that yields zero verbatim hits may still contain two registers holding
halves of one field you wrote. So: treat **small or odd-looking values as suspects**, disassemble
backwards from the fault listing every instruction that writes a register from attacker-derived
data, and measure the **width** of each transform, because that width is your ceiling.

### Divide-by-zero and other non-events

On AArch64, division by zero returns zero and does not trap. An attacker-controlled zero divisor is
not a fault. Check the architecture before building on an assumed trap.

---

## 5. Building a PoC

### Rehearse without firing

A destructive PoC is two independent things bolted together: a **reachability chain** and a
**crash**. Only the second needs the destructive step. Validate the first offline, every time, by
building the same input with the dangerous record replaced by a benign one that produces an
**observable success**. One such rehearsal can confirm several independent guesses at once —
guesses that a crash log would not distinguish between.

Build the rehearsal first, then flip one field. If the real attempt then fails, the failure is in
the one thing you changed rather than the forty you assumed.

Pick probes whose outcomes are **distinguishable**: two operations that fail differently tell you
which path ran, where two that both return "not found" tell you nothing.

### Ship one standalone file, and run it from an empty directory

Whoever replays your PoC has none of your build tree, helper binaries or scratch files. Anything
that only works next to your other files is not standalone, and a triager who hits that cannot tell
a broken PoC from a patched target.

Copy it to a bare directory and run it there before calling it done. This finds something almost
every time.

Also worth building in:

* **A no-op mode** that builds and verifies but performs nothing destructive. It is what the person
  replaying runs first.
* **Verification by re-reading**, not by trusting your own buffer. Re-open what you just wrote and
  re-walk it. This catches real bugs, such as writing a stale snapshot back over a field you had
  just patched.
* **Dynamic structure resolution; hardcode nothing.** A block number or offset that differs between
  your tree and a fresh run makes a working PoC look like a dead one.
* **A printed prediction** of what the replayer should observe, including any arithmetic they need
  to relate an address to a symbol.
* **A plain statement of what is not claimed.** One line distinguishing what you demonstrated from
  what you did not is the difference between a credible report and one that gets argued down.

### Restore anything you overwrite

If the proof overwrites a real file, the script must back it up, restore it on exit **and on
interrupt**, and verify the restored hash. A PoC that leaves a triager's machine altered will not
be run twice.

Build any required manifest or entitlement file inside the build script so the attachment is
self-contained, and test the **attachment copy** from its own directory rather than the tree it was
copied from.

### Build a simulator of the parser — and know what calibration misses

Transcribing a format's table builder and lookup into a script, instruction by instruction, turns
guesswork into arithmetic: it finds the minimal malformed layout in seconds and maps exactly which
parts of the input are safe to touch.

Calibrate it on known-good data — but note that **calibration only validates the paths the
calibration data exercises**. A simulator can model a clamp incorrectly and still pass a
well-formed calibration, because well-formed input never takes the clamp. If a path matters to your
attack, calibrate something that exercises *that* path.

### Recovering an undocumented checksum: search the variant space

When a format embeds a checksum you must forge, do not read specifications. Harvest ground-truth
pairs from a real artifact and search the parameter space: polynomial, initial value, final xor,
reflection in and out, input encodings, and the final extraction. A few thousand combinations
resolve in seconds, where hand-trying the eight "obvious" variants yields the true and useless
conclusion "it is not the standard algorithm".

Three notes that generalise:

* **Length fields and hash inputs often disagree** — one includes a terminator the other excludes.
  That off-by-one accounts for most failed guesses.
* **Probe edge behaviours separately**, each with its own ground-truth sample.
* **Then exploit the algebra.** CRCs are affine over GF(2), so a target value is *solved*, not
  searched, by meet-in-the-middle over byte tables. That is the difference between a usable tool
  and a flaky one when a PoC must solve for a checksum at run time.

---

## 6. Evidence that survives what you are about to do

* **Write a per-shot, timestamped record before each attempt**, and append the same lines to a
  long-lived log. Never write a prediction to a fixed filename: the next attempt overwrites it and
  you can no longer say which prediction belongs to which result.
* **Keep logs somewhere the event cannot clear.** A temporary directory does not survive a reboot,
  so a reliability figure logged there is gone exactly when you need to quote it.
* **Two independent records cost nothing**, and are what you want when a claim rests on "this was
  predicted beforehand".
* **Do the non-destructive work first.** Exploration after a destructive step wastes the session
  that step ends. Stage everything, finish the analysis, then act last.
* **Parse structured logs explicitly.** A register dictionary built by naive comprehension takes
  the *last* match in a file, picking up a later frame and turning a pass into a fail. Use
  first-match and anchor on the event you mean.

---

## 7. Measuring reliability without destroying anything

If delivery depends on a race or a timing window, a reviewer will ask how often it works, and the
obvious way to find out costs one destructive run per data point.

There is almost always a free way: race **two benign inputs that differ only in an observable
property**, so a win shows up as a changed observation instead of a crash. This yields a hard
number in one run, with no destructive events, and it doubles as independent proof that the window
exists — evidence that survives even if someone disputes the defect itself.

Then derive the real rate honestly and **say which part is derived**. If the malicious input would
be rejected by a validator on some fraction of attempts, the exploit's rate is the measured rate
times that fraction: an inference from measurement, not a measurement.

---

## 8. Privilege boundaries: find who else runs the code

A defect in a shared library is mapped into every process that links it. The boundary you can
demonstrate depends entirely on **which process you can make run it**.

* **Find the privileged consumer.** List executables that import the vulnerable symbol and classify
  each by launch domain and the user it runs as. The callers are files on disk whose import tables
  name the symbol, even when the library itself lives in a shared cache.
* **Find the stock tool that drives the daemon.** A daemon's strings name the private entitlements
  it requires of clients; whoever holds those entitlements is the set of possible callers. An
  entitled command-line tool is a confused deputy by construction, and anyone can run it.
* **Attribute by log, not by result.** Two different code paths can leave the same on-disk effect.
  Establish which one ran from the system log, or build a **discriminating oracle**: an observable
  that only one path can produce.
* **A shipped binary is not evidence that it runs.** A component can declare a helper, ship it, and
  never invoke it, because the work has moved to a newer mechanism that runs as a different user.
  Auditing the vestigial binary then proves nothing: the privileged path is whichever one the
  daemon's own log says it took. Read that first, and if the two mechanisms run as different users,
  the boundary you can claim differs with them — one of them may be the victim crashing their own
  process.
* **The same code behaves differently depending on who runs it.** A hardening check can abort the
  stock binary for an unprivileged user while the privileged runner executes the identical code to
  completion, and the privileged run may also be silent. So "it dies immediately when I run it" is
  not a dead end, and "nothing appears in the log" is not proof it did not run. Establish which of
  the two you are looking at before concluding anything from either.
* **Prove the boundary with a throwaway unprivileged account.** Create a standard user, run the
  trigger as that user, and prove the client's user id from the log rather than from how you
  launched it. This turns a weak "administrator to root" into "standard user to root". Delete the
  account afterwards.
* **Then kill your own escalation theory if it does not hold.** Writing down the negatives — the
  dedicated tool enforces its own check, the modern replacement is not entitled, the input
  directory is not attacker-writable — is worth more than implying an escalation you cannot
  demonstrate.
* **A non-default path is not a mitigation** when the attacker is the one who selects it. Say that
  plainly, but establish what the default actually does first.

---

## 9. The authorization seam: exported methods that skip the caller check

Everything above hunts memory corruption reached through parsers. This is a different seam
entirely, and it is cheap: an **interprocess service, reachable from a restricted context, where
one exported method skips the authorization check its siblings perform**. No corruption, no crash,
no reboot — the whole loop runs as an ordinary user in seconds.

Procedure:

1. Enumerate the services a restricted (for example, sandboxed) process can reach.
2. For each, dump the **exported** interface. Use the runtime's own type encodings to get exact
   signatures: a mismatched reply signature fails at the boundary or crashes in the reply handler,
   which looks like the method being unreachable.
3. Map each selector to its implementation and ask where the caller check is, remembering §2 on
   where gates hide.
4. Count a hit only when the selector is in the **exported** interface. A private method with no
   check is not reachable surface.

Then build the impact ladder before claiming anything. For a service that relays state about
objects on behalf of callers, the ladder runs: who receives the relayed message, what do they do
with it, what do they write, where, and with whose privileges. The write carries the **victim's**
privileges, not the daemon's and not yours — so a user-level victim gives user-level impact no
matter how privileged the relaying daemon is.

Measure the ceiling and report it. If an impact requires user interaction, establish the exact
minimum (and whether zero interaction is possible) by measurement, then state that limit in the
report. A triager who follows your steps without that interaction sees nothing happen and closes
the report as non-reproducible.

---

## 9b. The disclosure seam: privileged addresses handed to an unprivileged reader

The third cheap seam, next to §9. Diagnostic and introspection channels exist to report internal
state, they are readable without privilege by design, and some of what they report is a pointer. A
leaked kernel or daemon address is not corruption, but it defeats address-space randomisation, so
it is a real finding on its own and it is the enabling half of somebody else's exploit.

It costs no crash, no reboot and no reconstruction: every channel here is a read.

Procedure:

1. **Enumerate the channels a restricted process can read at all** — object registries and property
   trees, statistics and counter interfaces, process and thread introspection, descriptor listings,
   whatever the platform's log exposes to a non-privileged reader.
2. **Dump each one** and scan the values for the shape of a privileged address. Scan integers,
   strings, and aligned words inside opaque blobs: the same value can be reported in all three
   forms, and a scanner that reads only one of them under-reports.
3. **Separate the shapes.** A raw address, a signed or tagged pointer, and an obfuscated or
   truncated one all look different. A platform that obfuscates pointers before publishing them has
   mitigated the leak, so the shape you find decides whether you have a finding at all.
4. **Then widen past the serialised view.** A property interface typically serialises only part of
   what it will answer: keys fetched individually are not in the dump. Harvest candidate key names
   from the binaries and ask for each by name.
5. **Hold the state open.** Some values only appear once a client exists, a device is attached, or a
   session is running. Re-dump under each of those conditions.

Two disciplines carry the result, both from §3:

* **Validate the scanner with a planted value** of each shape it claims to find. A sweep over
  megabytes of properties that reports nothing is otherwise indistinguishable from a broken regex,
  and this is a seam where the expected answer *is* "nothing".
* **State the coverage.** Which channels, which shapes, under which conditions, and explicitly which
  ones you did not reach. A clean result stated with its coverage is a usable result; one stated
  without it is not evidence of anything.

Expect clean. Most of this class gets fixed once and stays fixed, so the value of the sweep is a
defensible negative for the areas you intend to claim are clean — and the occasional channel that
nobody re-checked after the original fix.

---

## 10. Choosing what to hunt

* **Prefer formats and interfaces with 64-bit attacker-controlled fields.** Thirty-two controlled
  bits wins little when you need to show control of a full value.
* **Ask what allocates the destination before tracing a length.** Many apparent overflows die on
  one question: a destination sized *from* the length field cannot be overflowed by that length.
* **Resolve both allocators before claiming an overflow.** If source and destination are the same
  size, "data in flight" and "destination out of bounds" are mutually exclusive.
* **A capacity check plus a zero-fill closes most candidates.** Their absence is where the real
  findings are.
* **Bounds checks can be bypassed rather than missing.** A narrow addition feeding a wide
  comparison wraps; model it rather than assuming the check holds.
* **Watch for invisible bounds.** A shift test, a lane width, a saturating conversion or a type
  narrowing all bound a value with no comparison instruction in sight.
* **Reachability beats novelty.** A seam that has produced findings before is usually worth
  re-visiting over an unexplored one that may have no attacker-reachable entry at all.
* **Let the target's own answers rank it.** Before committing to a parser, measure how it handles a
  handful of inputs built to break it. That figure predicts a campaign's outcome where the count of
  compiled-in hardening does not (§3b).
* **Ask whether a fault is reachable, not just whether the bug is real.** If the overrun cannot
  leave its allocation's size class, no amount of trying produces the crash a register-state claim
  needs (§4).
* **Check who reaches it unprivileged.** An interface whose every entry point requires a privilege
  you cannot obtain is not surface, however interesting the code is.

---

## 11. Reporting: the ceiling, not the lucky maximum

Quote what you **control**, derived from the structure of the code, not the best number a single
run happened to produce. A reviewer will re-run your PoC under different conditions, and **a number
that does not reproduce is worse than a smaller number that does**.

So:

* state the figure derived from the mask, shift, or structural limit;
* report any measured result separately, and say which part was luck;
* if the claim is partial, say what the missing part *is* and what would close it.

The ceiling may come from outside the defect entirely — an addressability limit, a signed
comparison upstream, a field width in a different component. Derive it, and check the alternative
candidates too, showing why each is not better. Writing both derivations down is what stops a
reviewer asking "why not more?".

Be equally explicit about what you did **not** show. One line — no code execution, no privilege
escalation, no information disclosure — costs nothing and protects everything else in the report.

---

## 12. The duplicate check

Do this **before** submitting. A duplicate costs the whole finding and the check is cheap.

**The strongest single argument is a version argument.** "It reproduces on a fully patched current
build" rules out every published fix at once. Establish it explicitly, with the tool output that
proves the build and that no update is pending.

Then build the table anyway: for each published advisory in your component area, the release that
fixed it, showing every one is at or before your build.

Three things that make the check work:

* **Map your component to the vendor's published component name first.** Advisories are organised
  by the vendor's names, not by the module names you have been reading. Several different
  components also share near-identical impact wording, so matching on impact text alone misleads.
* **Read the advisory for your exact build.** If it fixed nothing in your area, that is worth a
  sentence in the report.
* **Declare the nearest neighbour yourself**, and say precisely why it is not your bug. That is far
  better than letting a reviewer find it and wonder. Do not claim "incomplete fix" unless you know
  the other issue's root cause.

A concurrent **private** report is invisible from outside, so treat activity in the area as a clock:
several recent fixes in one component family with many credited researchers means other people are
in the same code now. **Submit promptly rather than polishing.**

---

## 13. Packaging the submission

Stage attachments in one folder containing *only* what you will upload, and verify any pairing
mechanically — each prediction against the evidence of its own run.

* Keep system-generated evidence under its **original filename** so it matches what the report
  cites, and rename anything whose name does not sort in an obvious order.
* Keep predictions **verbatim**, copied with timestamps preserved. Editing them, even for style,
  weakens the "written beforehand" claim. Record the time *inside* the file too: version control
  does not preserve modification times, so a record without an in-file timestamp stops pairing the
  moment it is cloned.
* **State values in every form a reviewer might search for.** Crash reports render registers in
  decimal; a reviewer searching for your hex value finds nothing.
* **Always attach a benign control**: the same command on unmodified input, succeeding, with the
  normal observable effect. It proves the route is ordinary and your change is the cause.
* Merge text evidence into one file rather than spending attachment slots, embed a builder in the
  trigger script, and list anything omitted with hashes.
* Quote the build from the tool that reports it, never a remembered marketing version.

Apple's Feedback form caps **Title at 100 characters**, "what is required to reproduce" at **200**,
and **8 attachments**. Write to the character count rather than trimming later. The detailed
description takes Markdown with `# Summary`, `# Steps to reproduce`, `# Expected results`,
`# Actual results`; write it **standalone** — no local paths, no references to your own notes,
nothing a triager cannot see.

---

## 14. Award mapping — set expectations honestly

Published bounty rows are organised by **entry point**, and most memory-safety work does not land
on one. A bug whose entry point is "a local user opens crafted media" maps to no published row,
however good the bug is; expect a CVE and credit, with payment discretionary.

A crash in a privileged daemon reached by an unprivileged user through a stock tool is a real
boundary and a likely CVE, but it is still local code as an entry point.

The exception worth knowing: **sandbox escape is itself a published category**. A finding that
demonstrably crosses that boundary maps to a real row — but to the row your chain actually reaches,
which is determined by what you demonstrate, not by the headline figure for the category.

Bonuses exist for beta software and for defeating optional hardening modes, and testing on a beta
is cheap.

---

## 15. Optional: Apple Security Bounty target flags

This section applies only to that programme. A "target flag" is a value the OS publishes so a
researcher can demonstrate control objectively. It is a way of **evidencing** a bug you already
have, not a bug class of its own.

### The central point

**The flag does not have to come from your bug's primitive.** It only has to be in some
general-purpose register at the moment of the crash. The opposite assumption — that the value must
be the data in flight inside the faulting operation — forces the fault into a narrow window and
turns the exercise into a lottery over guard-page placement, which you cannot influence.

Corollary: "my bug is only an out-of-bounds read" does **not** mean no capture is possible. Any
crash you can trigger reliably is a candidate, provided attacker-controlled 64-bit fields are live
in registers at that point. A published capture elsewhere was a plain NULL dereference, with the
value planted redundantly in five register positions.

### The criteria

| # | criterion | what must happen |
|---|---|---|
| 1 | register control | a general-purpose register holds the target value at the crash |
| 2 | arbitrary read/write | the target reads from or writes to the target address |
| 3 | code execution | the program counter equals the target address, with register state showing control |

Evidence is the crash report's register state. Full width earns the category maximum; a partial
width earns a partial award. Criterion 1 is almost always the practical target: criteria 2 and 3
need the corrupted state to survive and be *used*, and if the faulting operation is itself what
crashes, nothing downstream ever runs.

### The commpage

```c
#define COMM_PAGE64_BASE   0x0000000FFFFFC000ULL
  +0x320  _COMM_PAGE_ASB_TARGET_VALUE
  +0x328  _COMM_PAGE_ASB_TARGET_ADDRESS
  +0x330  _COMM_PAGE_ASB_TARGET_KERN_VALUE
  +0x338  _COMM_PAGE_ASB_TARGET_KERN_ADDRESS
```

Read them by plain dereference from any process; no API and no syscall is involved.

**The values are not random.** The kernel picks one random byte as a starting index into a small
hardcoded table and fills the four slots with consecutive entries. Three consequences:

1. **Take the table from the shipping kernel, not from a source drop** — they can disagree, and a
   value absent from the source table will look like a broken reader. Recover it by searching the
   kernel collection for one known entry and reading the neighbouring words.
2. **A matching register is weak evidence on its own**, because the value is a known constant that
   could appear by accident or by copying something you already knew. What carries the claim is a
   record naming the predicted value **before** the attempt, plus a reproduction on a boot where
   the slot holds a different entry.
3. **Always quote the slot and the boot.** The same constant can be the user value on one boot and
   the kernel value on the next, so a bare "a register held this value" is worthless.

Because the pool is enumerable, you can also prove a **ceiling by exhaustion** — showing a route
cannot produce any table entry is far stronger than an inequality argument.

### Method

1. Get a reliable crash first. Do not design the crash and the capture together.
2. Find the planting spots (§4).
3. Plant redundantly; registers get clobbered unpredictably and redundancy is free.
4. Act, then search the register dump for the value.
5. **Reproduce on a second boot** with a different value. One result can be coincidence or a stale
   read; two on different boots cannot.
6. Verify mechanically — parse the dump, compare each register as a 64-bit integer, count matching
   bits — and separate bits *matched* from bits *controlled* (§11).

### When arithmetic caps you, plant instead

A value that passes through the parser's own arithmetic inherits every bound that arithmetic
imposes. A value that is **copied** inherits none — it is whatever you put in the input. So when a
computed route is capped, find a sink that moves attacker bytes rather than computing a value, fill
the source with the target value repeated in little-endian order, and let a bulk copy run off the
end of its destination: the dump then shows several registers holding the value exactly.

Size such an overflow generously — a copy that completes without faulting is a silent failure — and
say plainly that the faulting **address** is not controlled, only the registers.

The inverse also holds: where planting can be screened out by a validator, prefer a value the
parser *computes*, which needs no spare fields and cannot be filtered.

### Waiting for a cooperative value is a legitimate strategy

If your primitive loses its top *n* bits to a fixed mask, it reaches full width for free on the
fraction of boots whose value has those bits already zero — and you were going to reproduce on a
second boot anyway, so the extra attempts cost nothing you were not already spending. Make the PoC
report the condition on each boot and keep going while you reproduce. Do not pad a claim down
because the first boot's value was inconvenient; equally, keep describing the primitive's
guaranteed width honestly.

### Specific pitfalls

* **Not every field is safe to overwrite.** Planting over the wrong field can break the format so
  the bug never runs. Bisect your plants and keep a parse test.
* **Competing crash paths.** If a defect is reachable two ways and only one carries the value,
  whichever fires first wins — so trigger the one you want directly.
* **Heap grooming does not help here**, where the allocator zeroes elements on free.
* **Guard-page placement is not controllable**, so any plan that depends on where the fault lands
  is a lottery. Redesign so the value is live regardless.
* **Planting can break delivery.** Verify the planted input still passes upstream validation (§1).
* **Predict every derived register**, not only the one holding the value. Matching the derived
  registers proves the crash took the path you modelled, which the value alone cannot.

### Checklist

- [ ] Bug reproduces on the **current** build
- [ ] Crash is reliable and you know which path produces it
- [ ] Planting spots identified from a real dump, **including transformed fields** (§4)
- [ ] Destination register of the faulting instruction considered (§4)
- [ ] The path-selecting argument read at **your** call site, not assumed (§2)
- [ ] Value planted in several 64-bit fields, each bisected against a parse test
- [ ] PoC re-reads the live values and rebuilds at run time
- [ ] Reproduced on a second boot with a different value
- [ ] Match verified mechanically, bits controlled recorded separately from bits matched
- [ ] Failure modes documented, including any competing path that yields nothing
