# Bug-hunting harness

This directory is a **standalone** harness for finding, proving and reporting security
defects in a large closed-source operating system. It depends on nothing outside
itself: `METHODOLOGY.md` is the source of truth, `bin/asbflag` is the harness,
`tools/` holds the binary-analysis scripts, and `.agents/` holds the skills, roles and
commands. It works with any AI agent, or with none.

## Start here

```
python3 -I bin/asbflag plan        # the order of work
python3 -I bin/asbflag doc         # list METHODOLOGY sections; `doc 4` prints one
./tests/selftest.sh                # 107 assertions, all non-destructive
```

`docs/WALKTHROUGH.md` shows the whole loop end to end on the bundled synthetic
fixtures, `docs/PANIC-ANATOMY.md` is the crash-log reference, and
`docs/FINDING-TEMPLATE.md` is the skeleton for a new finding.

The commands divide into two groups. Most of them apply to any finding. A smaller
group — `commpage`, `pool`, `ceiling`, `prefire`, `rehearse`, `claim`, `fire` — exists
for the optional Apple Security Bounty target-flag workflow in METHODOLOGY §15.

## Non-negotiable rules in this workspace

1. **Never fire a destructive shot.** `asbflag fire` refuses unless it is run from an
   interactive terminal, and whenever `ASBFLAG_NO_FIRE` is set. Never work around
   either: do not unset the variable and do not give the command a pseudo-terminal. Agents and automated loops stage shots and write
   predictions; a human fires from their own terminal. `deliver`, `race measure`,
   `rehearse` and `standalone` run the command they are given with no such gate: never
   pass them a command that fires the bug. A fire can cost a reboot and ends the
   session's analysis (§6).
2. **No number without a source.** Bit counts come from mask or shift widths in the
   disassembly; register matches come from `asbflag verify`; reliability figures come
   from `asbflag race measure`. Never state one the harness has not produced in this
   session.
3. **Bits controlled ≠ bits matched.** Quote the controlled width. Report the match
   separately and say which part was luck. A number that does not reproduce is worse
   than a smaller number that does (§11).
4. **A prediction before every shot.** `asbflag prefire` writes a timestamped record
   and two durable logs. A register match against a known public constant with no
   prior written prediction is post-hoc pattern matching (§6).
5. **Validate every tool against a known positive.** A sweep that reports nothing is
   indistinguishable from a broken sweep, and several conclusions here were artifacts
   of an oracle that silently answered "no" (§3).
6. **Compare content, not existence**, and verify from outside the restricted context
   the attacker runs in (§3).
7. **Prove delivery before geometry.** Push the minimal malformed input through the
   real vendor tool first. A fully correct sink-side analysis can die in a validator
   upstream that you never looked at (§1).
8. **Re-derive the facts a plan rests on**, from the disassembly, every time.
   Inherited handoff notes are the most dangerous input you have (§2).
9. **A privileged-process crash needs a boundary, proved.** A crash in a process
   running as the trigger's own user crosses nothing. Promote it into a privileged
   consumer, fire from a standard account, and prove the client's uid from the system
   log (`asbflag attribute`), never from how you launched it (§8).
10. **Never write a synthetic record into the real log.** The pre-fire log in `state/`
    is evidence. Point `ASB_STATE` at a throwaway directory for anything exploratory -
    a test prediction names this boot's live value and cannot be told from a real one
    afterwards (§6).
11. **On the §9/§9b seams, every negative needs a planted positive.** Those sweeps are
    expected to come back empty, so an unvalidated clean sweep and a broken scanner are
    the same result. Pass `vascan --canary`, and say which channels you covered (§3).
12. **Invent nothing about the vendor's advisories.** No CVE number, component name or
    fixed-in version that was not read in a real advisory. An empty row beats a
    fabricated one (§12).

## Layout

```
METHODOLOGY.md        the 17-section source of truth; the harness implements it
bin/asbflag           the CLI (stdlib only, macOS)
asbflag/              its modules, one per methodology area
tools/                binary-analysis scripts + userspace probes
docs/                 WALKTHROUGH.md (every command, on the fixtures),
                      PANIC-ANATOMY.md, FINDING-TEMPLATE.md
tests/                synthetic fixtures, selftest.sh, scanners.py (planted-bug tests)
findings/             one directory per finding; the harness reads and writes here
state/                value pool, boot observations, durable log, symbol cache
.agents/skills/       one directory per skill, each with a SKILL.md
.agents/roles/        focused roles, to run as a subagent or to adopt yourself
.agents/commands/     prompts for the common steps
.claude/              Claude Code settings, and links into .agents/
```

Set `ASB_KC` to an extracted kernel collection for the `tools/` scripts.

## Skills, roles and commands

Start with `.agents/skills/asb-hunt/SKILL.md`, which routes to the others. If your agent
does not load `.agents/` by itself, read the file you need and follow it.

* A **skill** is named in the text by its directory, for example **asb-evidence**.
* A **role** is written for a subagent. Without subagents, do the work yourself under
  that role's rules.
* In a **command**, `$ARGUMENTS` stands for whatever the user typed after its name.
