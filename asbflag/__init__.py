"""asb-flag-harness - a working harness for Apple Security Bounty target-flag
capture and the bug hunting around it.

Every subcommand implements a numbered section of METHODOLOGY.md, which is the
source of truth and ships alongside. Nothing here crashes a machine except
`asbflag fire`, and that refuses to run when ASBFLAG_NO_FIRE is set.
"""
__version__ = "1.0.0"
