#!/usr/bin/env python3
"""Check the umull instructions of wolfSSL's ML-KEM ciphertext compression in a linked Cortex-M ELF.

The rule is specific to wolfSSL's code (its compression constant and reductions), not to ML-KEM in general.

See wolfssl-mlkem-umull.md. For each umull of the ELF it checks that:
- rm always holds the constant 0x680bb000 (low word of MLKEM_V54 << 10, equal to MLKEM_V53 << 11):
  it is loaded from a literal pool, is not written again before the umull, including through loop
  back edges, and no branch enters that region from elsewhere;
- rn is a signed 16-bit coefficient: it comes from an ldrsh, directly or through a stack spill,
  in straight-line code.
It also lists every long multiply and divide by function, and checks exhaustively that the reductions
applied to the coefficients before compression output values in [0, 3328].

Each umull is reported with its address and, when the ELF has line information (a build with -g, see
wolfssl-mlkem-umull.md, Reproducing), its source file and line. --verbose adds the functions it was inlined into.
Its status is:
- known: both operand checks hold, so this is the analyzed compression site and the note's analysis applies to it.
  It does not mean constant time: on Cortex-M3 these umull leak zero coefficients.
- CHECK: a check failed (another umull, an unrecognized code pattern, or indirect branches): check it by hand.

Usage: check_wolfssl_mlkem_umull.py [--verbose] [--self-test] <elf>...
Only the Python standard library and arm-none-eabi-objdump/addr2line are needed.
"""
import argparse
import os
import re
import shutil
import subprocess
from collections import Counter

OBJDUMP_DEFAULT = '/opt/toolchains/arm-none-eabi-gcc/xpack-arm-none-eabi-gcc-14.2.1-1.1/bin/arm-none-eabi-objdump'
CONSTANT = ((0x4ebedda02ec << 10) & 0xffffffff)  # MLKEM_V54 << 10
assert CONSTANT == ((0x275f6ed0176 << 11) & 0xffffffff)  # MLKEM_V53 << 11
LONG_MUL_DIV = ('umull', 'smull', 'umlal', 'smlal', 'umaal', 'sdiv', 'udiv')
COND = r'(eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?'
REG = r'\b(r1[0-5]|r[0-9]|sl|fp|ip|sp|lr|pc)\b'

# -- exhaustive range check of the reductions (wolfcrypt/src/wc_mlkem_poly.c) --------------------
Q = 3329
V = ((1 << 26) + Q // 2) // Q  # MLKEM_V


def s16(x):
    x &= 0xffff
    return x - 0x10000 if x & 0x8000 else x


def barrett(a):  # MLKEM_BARRETT_RED
    a = s16(a)
    t = (V * a) >> 26
    return s16(a - s16(s16(t) * Q))


def csubq(p):  # mlkem_csubq_c
    t = s16(p - Q)
    return s16(((-((t & 0xffff) >> 15)) & Q) + (t & 0xffff))


def check_ranges():
    outs = {barrett(a) for a in range(-32768, 32768)}
    after = {csubq(x) for x in outs}
    return (min(outs), max(outs)), (min(after), max(after))


# -- disassembly ----------------------------------------------------------------------------------
class Insn:
    def __init__(self, fn, addr, mnemonic, ops, comment):
        self.fn, self.addr, self.mnemonic, self.ops, self.comment = fn, addr, mnemonic, ops, comment
        self.base = re.sub(r'\.(w|n)$', '', mnemonic)

    def __str__(self):
        return f'{self.addr:x}: {self.mnemonic} {self.ops}'


def disassemble(objdump, elf):
    out = subprocess.run([objdump, '-d', elf], capture_output=True, text=True, check=True).stdout
    fn = None
    insns = []
    words = {}
    for line in out.splitlines():
        m = re.match(r'^([0-9a-f]+) <(.*)>:$', line)
        if m:
            fn = m.group(2)
            continue
        m = re.match(r'^\s+([0-9a-f]+):\t([0-9a-f ]+)\t(\S+)\t?(.*)$', line)
        if not m or fn is None:
            continue
        addr = int(m.group(1), 16)
        mnemonic = m.group(3)
        rest = m.group(4)
        comment = ''
        for sep in ('@', ';'):
            if sep in rest:
                rest, c = rest.split(sep, 1)
                comment += c
        if mnemonic == '.word':
            words[addr] = int(rest.strip(), 16)
            continue
        insns.append(Insn(fn, addr, mnemonic, rest.strip(), comment))
    return insns, words


def tool_path(objdump, name):
    """The binutils tool `name` next to objdump (same directory and prefix), else arm-none-eabi-<name> on PATH."""
    d, base = os.path.split(objdump)
    if 'objdump' in base:
        candidate = os.path.join(d, base.replace('objdump', name))
        if os.path.isfile(candidate) or shutil.which(candidate):
            return candidate
    return 'arm-none-eabi-' + name


def has_line_info(objdump, elf):
    out = subprocess.run([objdump, '-h', elf], capture_output=True, text=True, check=True).stdout
    return '.debug_line' in out


def locate(objdump, elf, addrs):
    """Source location of each address: {addr: [(function, 'file:line'), ...]}, innermost first, i.e. the code the
    instruction belongs to, then each function it was inlined into, with the line of the inlined call."""
    if not addrs:
        return {}
    cmd = [tool_path(objdump, 'addr2line'), '-a', '-f', '-i', '-e', elf] + [f'{a:x}' for a in sorted(addrs)]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.splitlines()
    locs = {}
    chain = None
    k = 0
    while k < len(out):
        if re.match(r'^0x[0-9a-f]+$', out[k]):
            chain = locs.setdefault(int(out[k], 16), [])
            k += 1
            continue
        where = re.sub(r' \(discriminator \d+\)$', '', out[k + 1] if k + 1 < len(out) else '??:0')
        chain.append((out[k], clean_location(where)))
        k += 2
    return locs


def clean_location(where):
    """LTO records paths relative to the firmware build directory (build/<cpu>/<algo>/<pset>/../../..): resolve them."""
    path, sep, line = where.rpartition(':')
    if not sep or path == '??':
        return where
    path = os.path.realpath(path) if os.path.exists(path) else os.path.normpath(path)
    return f'{path}:{line}'


def is_branch(i):
    return bool(re.match(r'^b' + COND + r'$', i.base)) or i.base in ('cbz', 'cbnz')


def is_indirect(i):
    return i.base in ('tbb', 'tbh') or (i.base.startswith(('bx', 'blx')) and 'lr' not in i.ops) \
        or re.match(r'^(mov|add|ldr)' + COND + r'$', i.base) and re.match(r'^pc\b', i.ops)


def branch_target(i):
    m = re.search(r'\b([0-9a-f]+) <', i.ops)
    return int(m.group(1), 16) if m else None


def dests(i):
    """Registers written by an instruction (conservative: conditional writes count as writes)."""
    b = re.sub(COND + r'$', '', i.base) if not i.base.startswith(('b', 'it')) else i.base
    regs = re.findall(REG, i.ops)
    out = []
    if b.startswith(('str', 'stm', 'push', 'cmp', 'cmn', 'tst', 'teq', 'it', 'nop', 'dmb', 'dsb', 'isb',
                     'cps', 'wfi', 'wfe', 'svc', 'bkpt')) or is_branch(i) or b in ('bl', 'bx', 'blx', 'tbb', 'tbh'):
        pass
    elif b in ('umull', 'smull', 'umlal', 'smlal', 'umaal', 'ldrd', 'ldrexd'):
        out = regs[:2]
    elif b.startswith(('ldm', 'pop')):
        out = re.findall(REG, i.ops.split('{', 1)[1]) if '{' in i.ops else []
    else:
        out = regs[:1]
    if b == 'bl':
        out = ['r0', 'r1', 'r2', 'r3', 'ip', 'lr']  # caller-saved registers are clobbered by calls
    # base register writeback: [rX, #n]! or [rX], #n or ldm/stm rX!
    m = re.search(r'\[' + REG + r'[^\]]*\]!', i.ops) or re.search(r'\[' + REG + r'\],', i.ops) \
        or re.match(REG + r'!', i.ops)
    if m:
        out.append(m.group(1))
    if b.startswith(('push', 'pop')):
        out.append('sp')
    return out


def straight_line(fins, lo, hi):
    """True when the code between addresses lo (excluded) and hi (included) is entered only by
    falling through from lo: no branch in [lo, hi) and no branch target in (lo, hi]."""
    for x in fins:
        if lo <= x.addr < hi and (is_branch(x) or x.base in ('bl',)):
            return False
        t = branch_target(x) if is_branch(x) else None
        if t is not None and lo < t <= hi:
            return False
    return True


def last_writer(fins, idx, reg):
    for j in range(idx - 1, -1, -1):
        if reg in dests(fins[j]):
            return j
    return None


def check_constant(fins, idx, reg, words):
    u = fins[idx]
    w = last_writer(fins, idx, reg)
    if w is None:
        return None, 'no writer'
    ld = fins[w]
    m = re.search(r'\(?([0-9a-f]+) <', ld.comment)
    if not (ld.base.startswith('ldr') and '[pc' in ld.ops and m):
        return None, f'{reg} is not loaded from a literal pool ({ld})'
    value = words.get(int(m.group(1), 16))
    if value is None:
        return None, f'literal of {ld} not found'
    # loops containing the umull and entered after the literal load
    loops = []
    for x in fins:
        t = branch_target(x) if is_branch(x) else None
        if t is not None and t <= u.addr < x.addr and t > ld.addr:
            loops.append((t, x.addr))
    hi = max([e for _, e in loops], default=u.addr)
    problems = [f'written at {x}' for x in fins if ld.addr < x.addr <= hi and reg in dests(x)]
    for x in fins:
        t = branch_target(x) if is_branch(x) else None
        if t is not None and ld.addr < t <= hi and not (ld.addr <= x.addr <= hi):
            problems.append(f'region entered from {x}')
    if problems:
        return value, '; '.join(problems)
    return value, None


def check_coefficient(fins, idx, reg):
    u = fins[idx]
    w = last_writer(fins, idx, reg)
    if w is None:
        return None, 'no writer'
    x = fins[w]
    if not straight_line(fins, x.addr, u.addr):
        return None, f'{x} does not reach the umull in straight-line code'
    if x.base.startswith('ldrsh'):
        return 'ldrsh', None
    m = re.match(REG + r', \[sp(, #(\d+))?\]$', x.ops)
    if x.base.startswith('ldr') and m:
        slot = int(m.group(3) or 0)
        # last store to the same stack slot, and what was stored
        for j in range(w - 1, -1, -1):
            s = fins[j]
            ms = re.match(REG + r', \[sp(, #(\d+))?\]$', s.ops)
            if s.base.startswith('str') and ms and int(ms.group(3) or 0) == slot:
                break
            if 'sp' in dests(s):
                return None, f'sp changes at {s}'
        else:
            return None, f'no store to [sp, #{slot}]'
        if not straight_line(fins, s.addr, x.addr):
            return None, f'{s} does not reach {x} in straight-line code'
        k = last_writer(fins, j, ms.group(1))
        if k is None or not fins[k].base.startswith('ldrsh') or not straight_line(fins, fins[k].addr, s.addr):
            return None, f'the value stored at {s} is not an ldrsh in straight-line code'
        return 'ldrsh via stack', None
    return None, f'{reg} comes from {x}'


def self_test(objdump, elf):
    """The checker must flag each of these faults, injected in the listing of a real ELF."""
    insns, words = disassemble(objdump, elf)
    fn = next(i.fn for i in insns if i.base == 'umull')
    fins = [i for i in insns if i.fn == fn]
    idx = next(k for k, i in enumerate(fins) if i.base == 'umull')
    rn, rm = re.findall(REG, fins[idx].ops)[2:4]
    assert check_constant(fins, idx, rm, words)[1] is None and check_coefficient(fins, idx, rn)[1] is None
    ld = fins[last_writer(fins, idx, rm)]
    lit = int(re.search(r'\(?([0-9a-f]+) <', ld.comment).group(1), 16)
    wv = last_writer(fins, idx, rn)
    results = {}
    # 1. wrong literal value
    results['wrong constant'] = check_constant(fins, idx, rm, {**words, lit: CONSTANT ^ 1})[0] != CONSTANT
    # 2. rm written between the literal load and the umull
    fake = Insn(fn, fins[idx].addr - 1, 'mov', f'{rm}, r0', '')
    f2 = fins[:idx] + [fake] + fins[idx:]
    results['rm overwritten'] = check_constant(f2, idx + 1, rm, words)[1] is not None
    # 3. rn loaded with a 32-bit load instead of ldrsh
    f3 = list(fins)
    f3[wv] = Insn(fn, fins[wv].addr, 'ldr.w', fins[wv].ops, '')
    results['rn not ldrsh'] = check_coefficient(f3, idx, rn)[1] is not None
    # 4. a branch from elsewhere lands between the ldrsh and the umull
    jump = Insn(fn, fins[-1].addr + 2, 'b.n', f'{fins[idx].addr:x} <{fn}>', '')
    results['rn path entered by a branch'] = check_coefficient(fins + [jump], idx, rn)[1] is not None
    for name, flagged in results.items():
        print(f'  self test, {name}: {"flagged" if flagged else "NOT FLAGGED"}')
    return all(results.values())


def check_elf(objdump, elf, verbose):
    insns, words = disassemble(objdump, elf)
    by_fn = {}
    for i in insns:
        by_fn.setdefault(i.fn, []).append(i)
    print(f'== {elf}')
    line_info = has_line_info(objdump, elf)
    if not line_info:
        print(f'no line information in {elf}: addresses only, rebuild with debug info '
              '(see wolfssl-mlkem-umull.md, Reproducing)')
    inventory = Counter((i.fn, re.sub(COND + r'$', '', i.base)) for i in insns
                        if re.match(r'^(' + '|'.join(LONG_MUL_DIV) + ')' + COND + r'$', i.base))
    print('long multiplies and divides, by function:')
    for (fn, mn), n in sorted(inventory.items()):
        print(f'  {n:3} {mn:6} in {fn}')
    known = Counter()
    results = []  # (instruction, 'known' or 'CHECK', detail)
    for fn, fins in by_fn.items():
        indirect = [x for x in fins if is_indirect(x)]
        for idx, u in enumerate(fins):
            if re.sub(COND + r'$', '', u.base) != 'umull':
                continue
            rn, rm = re.findall(REG, u.ops)[2:4]
            if indirect:
                results.append((u, 'CHECK', f'function has indirect branches ({indirect[0]}), check manually'))
                continue
            value, err_c = check_constant(fins, idx, rm, words)
            kind, err_v = check_coefficient(fins, idx, rn)
            if err_c is None and value == CONSTANT and err_v is None:
                known[kind] += 1
                results.append((u, 'known', f'rm={value:#010x}, rn from {kind}'))
            else:
                rm_found = err_c or (f'{value:#010x}' + (f', not {CONSTANT:#010x}' if value != CONSTANT else ''))
                results.append((u, 'CHECK', f'rm: {rm_found}, rn: {err_v or "from " + kind}'))
    locs = locate(objdump, elf, [u.addr for u, _, _ in results]) if line_info else {}
    print('umull, by address:')
    for u, status, detail in sorted(results, key=lambda r: r[0].addr):
        chain = locs.get(u.addr, [])
        where = f'  {chain[0][1]}' if chain else ''
        print(f'  {status:5} {u.addr:#07x}{where}  {u.fn}: {u.mnemonic} {u.ops}  {detail}')
        if verbose and chain and (len(chain) > 1 or chain[0][0] != u.fn):
            print(f'          in {chain[0][0]}' + ''.join(f', inlined into {f} at {w}' for f, w in chain[1:]))
    bad = [r for r in results if r[1] != 'known']
    print(f'umull: {len(results)}, rm = {CONSTANT:#010x} and rn = signed 16-bit coefficient: {sum(known.values())} '
          f'({", ".join(f"{n} {k}" for k, n in sorted(known.items()))}), to check manually: {len(bad)}')
    return not bad


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--objdump', default=OBJDUMP_DEFAULT if shutil.which(OBJDUMP_DEFAULT) else 'arm-none-eabi-objdump')
    parser.add_argument('--verbose', action='store_true')
    parser.add_argument('--self-test', action='store_true', help='inject faults in the first ELF, they must be flagged')
    parser.add_argument('elf', nargs='+')
    args = parser.parse_args()
    (b_lo, b_hi), (c_lo, c_hi) = check_ranges()
    print(f'MLKEM_BARRETT_RED over all 65536 sword16 inputs: [{b_lo}, {b_hi}], then mlkem_csubq_c: [{c_lo}, {c_hi}]')
    all_ok = True
    if args.self_test:
        all_ok &= self_test(args.objdump, args.elf[0])
    for elf in args.elf:
        all_ok &= check_elf(args.objdump, elf, args.verbose)
    raise SystemExit(0 if all_ok else 1)
