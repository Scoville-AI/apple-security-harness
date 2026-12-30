# scan/

Working output from the `tools/` scanners — dispatch tables, handler lists, function
bounds, stub maps, selector gates. Regenerate it rather than trust it: a scan is only
valid for the exact kernel collection it was built from, and an OS update can relocate
what you recorded even when the version string and byte size do not change.

Record the collection's `shasum -a 256` next to anything you keep.
