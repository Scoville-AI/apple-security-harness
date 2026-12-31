#!/usr/bin/env python3
"""Run the scanners in tools/ over a synthetic collection with planted bugs.

usage: python3 -I tests/scanners.py [--tools DIR]
  --tools DIR   test another copy of tools/, e.g. an older checkout

Each check wants the planted bug reported AND its safe twin left alone, so neither a blind
scanner nor one that flags everything can pass.  The fixture is tests/mkcollection.py.
Needs capstone and the Xcode command line tools (nm, otool); exits 3 if either is missing.
"""
import concurrent.futures, importlib.util, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.abspath(sys.argv[sys.argv.index('--tools') + 1] if '--tools' in sys.argv
                        else os.path.join(HERE, '..', 'tools'))
missing = [x for x in ('nm', 'otool', 'c++filt') if not shutil.which(x)]
if not importlib.util.find_spec('capstone'): missing.append('capstone')
if missing:
    print('  SKIP  scanners NOT tested, missing: ' + ', '.join(missing))
    sys.exit(3)

spec = importlib.util.spec_from_file_location('mkcollection', os.path.join(HERE, 'mkcollection.py'))
mk = importlib.util.module_from_spec(spec); sys.dont_write_bytecode = True
spec.loader.exec_module(mk)

T = tempfile.mkdtemp(prefix='asb-scanners-')
f = lambda n: os.path.join(T, n)
KC, NOTABLES = f('kc'), f('notables')
blob, VA, INFO = mk.build()
open(KC, 'wb').write(blob)
open(NOTABLES, 'wb').write(mk.build(tables=False)[0])
os.mkdir(f('home'))
ENV = dict(os.environ, ASB_HOME=f('home'), ASB_SYMS=f('syms'), ASB_KC=KC)
LO, HI = '%#x' % INFO['lo'], '%#x' % INFO['hi']
x = lambda n: '%#x' % VA[n]
OKC, BUGC, LOGC = '__ZN8OkClient', '__ZN9BugClient', '__ZN9LogClient'


def run(tool, *args, save=None):
    p = subprocess.run([sys.executable, '-I', os.path.join(TOOLS, tool + '.py'), *args],
                       capture_output=True, text=True, env=ENV, timeout=120)
    if save: open(f(save), 'w').write(p.stdout)
    return p.returncode, p.stdout + p.stderr


def names(out, pattern):
    """the function named on every line matching pattern, without any +0x offset"""
    return sorted({re.sub(r'\+0x\w+', '', m) for l in out.splitlines()
                   for m in re.findall(pattern, l)})


# --- inputs the other scanners read; the symbol cache must exist before anything else
run('dis', KC, LO, '0x1000', save='kext.dis')
run('vtresolve', KC, '--build')
run('dispscan', KC, save='tables')
run('fnbounds', KC, LO, HI, save='bounds')
run('fnbounds', KC, '%#x' % INFO['text'], HI, save='bounds.all')
run('dis', KC, '%#x' % INFO['text'], '0x2000', save='all.dis')
open(f('roots'), 'w').write('%s _bug_argsize\n%s _ok_argsize\n' % (x('_bug_argsize'), x('_ok_argsize')))
open(f('not-a-listing'), 'w').write('hello\n')
# the EXPORTED interface, as §9 step 4 requires: a private method is not reachable surface
open(f('entries'), 'w').write(''.join('%s %s\n' % (x(n), n) for n in
                                      ('_svc_gated', '_svc_wrapped', '_svc_ungated')))
run('dispscan', NOTABLES, save='tables.none')

CHECKS = []
def check(name, tool, args, want, rc=0):
    """want(output) must be true; rc: 0, or 'bad' for any non-zero exit"""
    CHECKS.append((name, tool, args, want, rc))
def loud(name, tool, *args):
    """must exit non-zero with a message of its own, not a traceback"""
    check(name, tool, args, lambda o: o.strip() and 'Traceback' not in o, 'bad')

check('dis lists past an undecodable word', 'dis', (KC, LO, '0x1000'),
      lambda o: 'mul      w0, w0, w1' in o)
check('kexts lists the kext range', 'kexts', (KC,), lambda o: 'com.example.fixture' in o and LO in o)
check('allocscan flags the 32-bit product, not the widening one', 'allocscan', (KC, LO, HI),
      lambda o: names(o, r'^  0x.*\s(\S+)$') == ['_bug_alloc_wrap', '_ok_alloc_capped']
      and o.count('no compare on the count') == 1 and o.count('GUARD cmp') == 1)
check('guardscan flags the unchecked index only', 'guardscan', (KC, LO, HI),
      lambda o: names(o, r'^UNGUARDED.*idx=\S+\s+(\S+)') == ['_bug_index']
      and names(o, r'^GUARDED.*idx=\S+\s+(\S+)') == ['_ok_index'])
check('lencheck flags the one-sided bound only', 'lencheck', (KC, LO, HI, '--bounds', f('bounds')),
      lambda o: names(o, r'^ONESIDED.*fn=(\S+)') == ['_bug_argsize', '_bug_double_fetch',
                                                     '_bug_len_onesided', '_ok_argsize'])
check('inoutlen flags the trusted write-back only', 'inoutlen', (KC, LO, HI, '--bounds', f('bounds')),
      lambda o: names(o, r'^HIT.* in (\S+)') == ['_bug_inout'])
check('argsize flags the uncompared input size only', 'argsize', (KC, f('roots')),
      lambda o: re.search(x('_bug_argsize') + r'\s+SIZE-NOCMP', o)
      and not re.search(x('_ok_argsize') + r'\s+SIZE-NOCMP', o))
check('copysites resolves kext stubs and the length', 'copysites', (f('kext.dis'), KC),
      lambda o: re.search(r'copyin +1 +_ioctl_copy', o) and '#0x20' in o)
check('pacdisc finds the one matching callback', 'pacdisc', ('0x1234', LO, HI, KC),
      lambda o: 'in range: 1' in o and '_callback_a' in o and '_callback_b' not in o)
check('propscan flags a virtual getObject without a cast', 'propscan', (KC, x(BUGC + '13setPropertiesEP8OSObject')),
      lambda o: 'WITHOUT any OSDynamicCast' in o)
check('propscan accepts getObject with a cast', 'propscan', (KC, x(OKC + '13setPropertiesEP8OSObject')),
      lambda o: 'calls : 1' in o and 'WITHOUT any' not in o)
check('calleelist names the virtual call', 'calleelist', (KC, x(BUGC + '13setPropertiesEP8OSObject')),
      lambda o: re.search(r'OSDictionary::getObject.*\[virt\]', o) and 'safeMetaCast' not in o)
check('vtresolve finds the slot for a discriminator', 'vtresolve', (KC, '0xd1c7'),
      lambda o: '1 vtable slot' in o and mk.GETOBJECT in o)
check('ptrfind finds the slot for a function', 'ptrfind', (KC, x(mk.GETOBJECT)),
      lambda o: '%#x' % INFO['getobject_slot'] in o and '1 data pointer' in o)
check('entryscan finds both entry tables', 'entryscan', (KC,),
      lambda o: 'sysent @%#x  25 entries' % INFO['sysent'] in o
      and 'mach_trap_table @%#x  128 entries' % INFO['traps'] in o)
check('dispscan finds the one dispatch table', 'dispscan', (KC,),
      lambda o: 'tables: 1\n' in o and x('tbl') in o)
check('ucmeta reads each selector shape', 'ucmeta', (KC, f('tables')),
      lambda o: re.search(r'OkClient \S+ 0 \S+ 0 VAR ', o) and re.search(r' \S+ 1 \S+ 1 8 ', o))
check('uckexts maps handlers to their kext', 'uckexts', (KC, f('tables')),
      lambda o: re.search(r'com\.example\.fixture.*handlers=2', o))
check('uchandlers lists only handlers in range', 'uchandlers', (KC, f('tables'), LO, HI),
      lambda o: x(OKC + '8s_mappedEv') in o and x('_helper') not in o)
check('descscan follows a mapped descriptor', 'descscan', (KC, f('tables')),
      lambda o: 'MAPPED' in o and names(o, r'^=== table.*\s(\S+)$') == [OKC + '8s_mappedEv'])
check('emscan tells a method table from a log string', 'emscan', (KC,),
      lambda o: re.search(r'^OkClient +INLINE ', o, re.M) and re.search(r'^LogClient +INLINE-SW ', o, re.M))
check('emscan --handlers emits only code', 'emscan', (KC, '--handlers'),
      lambda o: len(o.split()) and all(int(l.split()[0], 16) >= INFO['text'] for l in o.splitlines()))
check('fnbounds recovers a stripped function', 'fnbounds', (KC, LO, HI),
      lambda o: re.search(r'^%s \d+ P' % x('stripped'), o, re.M))
check('callgraph reaches a callee from its root', 'callgraph', (KC, '%#x' % INFO['text'], HI, '_bug_inout', '--list'),
      lambda o: '_helper' in o and '_callback_a' not in o)
check('rcallgraph walks back to the callers', 'rcallgraph',
      (f('all.dis'), '--bounds', f('bounds.all'), x('_helper'), '--all'),
      lambda o: '_bug_inout' in o and '_bug_index' not in o)
check('taintparams lists functions taking a type', 'taintparams', ('IOExternalMethodArguments',),
      lambda o: x(OKC + mk.EXTM) in o and x('_bug_index') not in o)
check('cmpwrap flags the narrow add under a wide compare', 'cmpwrap',
      (KC, LO, HI, '--bounds', f('bounds'), '--all'),
      lambda o: names(o, r'^WRAPS.*fn=(\S+)') == ['_bug_cmp_narrow']
      and names(o, r'^safe.*fn=(\S+)') == ['_ok_cmp_wide'])
check('dstalloc closes the self-sized destination', 'dstalloc',
      (KC, LO, HI, '--bounds', f('bounds'), '--all'),
      lambda o: names(o, r'^SELF-SIZED.*fn=(\S+)') == ['_ok_dst_selfsized']
      and names(o, r'^FIXED-DST.*fn=(\S+)') == ['_bug_dst_fixed'])
check('dblfetch flags the field read twice', 'dblfetch', (KC, LO, HI, '--bounds', f('bounds')),
      lambda o: names(o, r'^DOUBLE.*fn=(\S+)') == ['_bug_double_fetch'])
check('bsafescan attributes the trap to its function', 'bsafescan',
      (KC, LO, HI, '--bounds', f('bounds'), '--all-imms'),
      lambda o: names(o, r'^TRAP.*#0x5500\s+(\S+)') == ['_bug_bounds_trap'] and '#0x5500  x1' in o)
check('bsafescan says what a zero does NOT mean', 'bsafescan',
      (KC, LO, HI, '--imm', '0x7700-0x77ff'),
      lambda o: "NOT 'no bounds checks'" in o and '0 trap(s)' in o)
check('matchscan calls a kext with handlers swept', 'matchscan', (KC, f('tables')),
      lambda o: re.search(r'^SWEPT\s+com\.example\.fixture', o, re.M))
check('matchscan flags a kext no user-client sweep reaches', 'matchscan',
      (NOTABLES, f('tables.none')),
      lambda o: re.search(r'^UNSWEPT\s+com\.example\.fixture', o, re.M))
check('authzscan names the sibling that skips the gate', 'authzscan',
      (KC, '--gate', '_check_authz', '--entries', f('entries'), '--bounds', f('bounds'),
       '--lo', LO, '--hi', HI, '--protected'),
      lambda o: names(o, r'^UNGATED\s+0x\S+\s+(\S+)') == ['_svc_ungated']
      and names(o, r'^PROTECTED\s+0x\S+\s+(\S+)') == ['_svc_gated', '_svc_wrapped']
      and 'at depth 2' in o)
loud('entryscan fails when no table exists', 'entryscan', NOTABLES)
loud('dispscan fails when no table exists', 'dispscan', NOTABLES)
loud('pacdisc fails on an unmapped range', 'pacdisc', '0x1234', '0x1000', '0x2000', KC)
loud('guardscan fails on an unmapped range', 'guardscan', KC, '0x1000', '0x2000')
loud('copysites fails on a file that is not a listing', 'copysites', f('not-a-listing'), KC)
KTEXT = ('%#x' % INFO['text'], '%#x' % (INFO['text'] + 0x40))      # code with no copy call in it
loud('lencheck fails when it sees no copy call', 'lencheck', KC, *KTEXT)
loud('inoutlen fails when it sees no copy call', 'inoutlen', KC, *KTEXT, '--bounds', f('bounds.all'))
loud('dstalloc fails when it sees no copy call', 'dstalloc', KC, *KTEXT)
loud('cmpwrap fails when it sees no compare', 'cmpwrap', KC, *KTEXT)
loud('matchscan fails on a file with no fileset entry', 'matchscan', f('not-a-listing'))
loud('authzscan fails on a gate it cannot resolve', 'authzscan', KC, '--gate', '_no_such_gate')
for t in ('cppscan', 'idxscan', 'uafscan'):
    loud('%s fails on an unreadable file' % t, t, f('absent.c'))


def one(c):
    name, tool, args, want, rc = c
    try: got, out = run(tool, *args)
    except subprocess.TimeoutExpired: return name, False, 'timed out'
    return name, bool((got == 0 if rc == 0 else got != 0) and want(out)), 'exit %d\n%s' % (got, out)


bad = 0
with concurrent.futures.ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
    for name, ok, out in pool.map(one, CHECKS):
        print('  %s  %s' % ('PASS' if ok else 'FAIL', name))
        if not ok:
            bad += 1
            print('\n'.join('        | ' + l[:150] for l in out.strip().splitlines()[-6:]))
shutil.rmtree(T)
print('scanners: %d passed, %d failed' % (len(CHECKS) - bad, bad))
sys.exit(1 if bad else 0)
