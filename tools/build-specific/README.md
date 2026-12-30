# Build-specific scripts — read, do not run

These four are **not portable**. Each is bound to a specific kernelcache build, a
specific kext layout, or a specific Mac's system kernel path, with VAs and table
geometry written in as literals. They are kept because the *technique* in each one is
worth copying, and because a worked example beats a description.

Edit the literals at the top before running any of them.

| script | hardcoded to | the technique worth reusing |
|---|---|---|
| `gatescan.py` | `AppleAPFSUserClient`, a dispatch table VA, `N=81`, `STRIDE=0x18`, a kext `BASE` | for every selector, resolve the handler and report every privilege/entitlement call it makes, resolving `__auth_stubs` through the GOT — so **stub-dispatched gates are not missed** |
| `stubmap.py` | the same kernelcache and the apfs `__auth_stubs` range | decode `adrp/add/ldr/braa` thunks and resolve each GOT slot's chained fixup to build a stub-VA → symbol map |
| `migscan.py` | `/System/Library/Kernels/kernel.release.t8132` and a kext `BASE` | locate MIG subsystem tables in a standalone kernel |
| `xref.py` | the same standalone kernel path and `BASE` | cross-reference a VA across segments without a disassembler |

Everything in `tools/` proper takes its target as an argument or from `ASB_KC`, and
writes caches to `<kit>/state/` and scan output to `<kit>/scan/`.
