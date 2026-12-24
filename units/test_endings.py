#!/usr/bin/env python3
"""How a call of a verifier can end, read in its code: for every verifier of src/, whatever the input is, a call that
succeeds has returned the word 1, and nothing else makes it succeed.

Proved here on the bytes of src/*/geas/*.hex, not tested on inputs:

  - the code that can run has no STOP and does not run off its end (either would be a success with no data), no
    instruction that the EVM does not define, none that writes storage or logs, creates, or calls otherwise than by
    STATICCALL;
  - each RETURN is `push 1, push 0, mstore, push 32, push 0, return` with no JUMPDEST inside: the word 1;
  - each REVERT is `push 0, push 0, mstore, push 32, push 0, revert` (the word 0: not a signature) or
    `push 0, push 0, revert` (no data: no answer), with no JUMPDEST inside.

"The code that can run" is computed in one of two ways. (1) Every JUMPDEST that the EVM accepts as one (a linear reading
that skips what PUSH pushes) is taken as an entry, with any stack: that covers every jump, computed or not, and it is
enough when no such JUMPDEST lies in the tables after the code. (2) Where bytes of a table are JUMPDESTs, the stack is
followed exactly as to the addresses that PUSH puts on it (no two cases merged): the program must then have no jump
whose target is computed, so that the tables cannot be reached.

    python3 units/test_endings.py"""
import collections, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import layout

NAMES = {0x00: "STOP", 0x20: "KECCAK256", 0x50: "POP", 0x51: "MLOAD", 0x52: "MSTORE", 0x53: "MSTORE8", 0x54: "SLOAD", 0x55: "SSTORE", 0x56: "JUMP",
         0x57: "JUMPI", 0x58: "PC", 0x59: "MSIZE", 0x5a: "GAS", 0x5b: "JUMPDEST", 0x5c: "TLOAD", 0x5d: "TSTORE", 0x5e: "MCOPY", 0x5f: "PUSH0",
         0xf0: "CREATE", 0xf1: "CALL", 0xf2: "CALLCODE", 0xf3: "RETURN", 0xf4: "DELEGATECALL", 0xf5: "CREATE2", 0xfa: "STATICCALL", 0xfd: "REVERT",
         0xfe: "INVALID", 0xff: "SELFDESTRUCT"}
EFFECT = {}                                                                  # name: (words taken, words left)
for names, effect in (("ADD MUL SUB DIV SDIV MOD SMOD EXP SIGNEXTEND", (2, 1)), ("ADDMOD MULMOD", (3, 1)), ("LT GT SLT SGT EQ", (2, 1)), ("ISZERO", (1, 1)),
                      ("AND OR XOR", (2, 1)), ("NOT", (1, 1)), ("BYTE SHL SHR SAR", (2, 1)), ("KECCAK256", (2, 1)),
                      ("ADDRESS", (0, 1)), ("BALANCE", (1, 1)), ("ORIGIN CALLER CALLVALUE", (0, 1)), ("CALLDATALOAD", (1, 1)), ("CALLDATASIZE", (0, 1)),
                      ("CALLDATACOPY", (3, 0)), ("CODESIZE", (0, 1)), ("CODECOPY", (3, 0)), ("GASPRICE", (0, 1)), ("EXTCODESIZE", (1, 1)), ("EXTCODECOPY", (4, 0)),
                      ("RETURNDATASIZE", (0, 1)), ("RETURNDATACOPY", (3, 0)), ("EXTCODEHASH BLOCKHASH", (1, 1)),
                      ("COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT CHAINID SELFBALANCE BASEFEE", (0, 1)), ("BLOBHASH", (1, 1)), ("BLOBBASEFEE", (0, 1)),
                      ("POP", (1, 0)), ("MLOAD", (1, 1)), ("MSTORE MSTORE8", (2, 0)), ("SLOAD", (1, 1)), ("SSTORE", (2, 0)), ("PC MSIZE GAS PUSH0", (0, 1)),
                      ("JUMPDEST", (0, 0)), ("TLOAD", (1, 1)), ("TSTORE", (2, 0)), ("MCOPY", (3, 0)), ("CREATE", (3, 1)), ("CALL CALLCODE", (7, 1)),
                      ("DELEGATECALL STATICCALL", (6, 1)), ("CREATE2", (4, 1)), ("RETURN REVERT", (2, 0)), ("STOP INVALID", (0, 0)), ("SELFDESTRUCT", (1, 0))):
    for name in names.split():
        EFFECT[name] = effect
ORDER = ("ADD MUL SUB DIV SDIV MOD SMOD ADDMOD MULMOD EXP SIGNEXTEND", 0x01), ("LT GT SLT SGT EQ ISZERO AND OR XOR NOT BYTE SHL SHR SAR", 0x10), \
        ("ADDRESS BALANCE ORIGIN CALLER CALLVALUE CALLDATALOAD CALLDATASIZE CALLDATACOPY CODESIZE CODECOPY GASPRICE EXTCODESIZE EXTCODECOPY "
         "RETURNDATASIZE RETURNDATACOPY EXTCODEHASH BLOCKHASH COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT CHAINID SELFBALANCE BASEFEE BLOBHASH BLOBBASEFEE", 0x30)
for names, first in ORDER:
    for i, name in enumerate(names.split()):
        NAMES[first + i] = name
for i in range(16):
    NAMES[0x80 + i], NAMES[0x90 + i] = "DUP", "SWAP"
FORBIDDEN = {"STOP", "SSTORE", "TSTORE", "CREATE", "CREATE2", "CALL", "CALLCODE", "DELEGATECALL", "SELFDESTRUCT", "LOG"}
ONE, ZERO, EMPTY = bytes.fromhex("60015f5260205ff3"), bytes.fromhex("5f5f5260205ffd"), bytes.fromhex("5f5ffd")
CODES = {os.path.basename(p)[:-4]: p for p in layout.files("geas", ".hex")}
NOT_VERIFIERS = re.compile(r"Matrix|Forward|KeccakF2|Expand|Register")        # kernels, and what makes a key


def name_of(op):
    return "PUSH" if 0x60 <= op <= 0x7f else "LOG" if 0xa0 <= op <= 0xa4 else NAMES.get(op)


def jumpdests(code):
    """The JUMPDESTs as the EVM takes them: a linear reading from 0 that skips what a PUSH pushes."""
    found, pc = set(), 0
    while pc < len(code):
        if code[pc] == 0x5b:
            found.add(pc)
        pc += 1 + (code[pc] - 0x5f if 0x60 <= code[pc] <= 0x7f else 0)
    return found


def from_every_jumpdest(code, dests):
    """(1): the instructions that run from pc 0 and from every JUMPDEST, by fall-through. A jump is followed by its
    JUMPDESTs being entries already. Returns (reached, complaints)."""
    reached, bad = set(), []
    for start in sorted({0} | dests):
        pc = start
        while pc not in reached:
            if pc >= len(code):
                bad.append("runs off the end from %d" % start)
                break
            reached.add(pc)
            name = name_of(code[pc])
            if name is None:
                bad.append("an undefined instruction at %d" % pc)
                break
            if name in ("JUMP", "RETURN", "REVERT", "INVALID", "STOP", "SELFDESTRUCT"):
                break
            pc += 1 + (code[pc] - 0x5f if name == "PUSH" else 0)
    return reached, bad


def exactly(code, dests):
    """(2): the instructions that run from pc 0, a word of the stack being the address of a JUMPDEST that a PUSH put
    there, or anything (None). Returns (reached, complaints); a computed jump is a complaint."""
    seen, work, reached, bad = set(), [(0, ())], set(), set()
    while work:
        pc, stack = work.pop()
        stack = list(stack)
        while True:
            if pc >= len(code):
                bad.add("runs off the end")
                break
            reached.add(pc)
            op, name = code[pc], name_of(code[pc])
            if name is None:
                bad.add("an undefined instruction at %d" % pc)
                break
            if name == "PUSH":
                value = int.from_bytes(code[pc + 1:pc + 1 + op - 0x5f], "big")
                stack.insert(0, value if value in dests else None)
                pc += 1 + op - 0x5f
                continue
            taken, left = (op - 0x7f, 0) if name == "DUP" else (op - 0x8e, 0) if name == "SWAP" else (1 + (name == "JUMPI"), 0) if name in ("JUMP", "JUMPI") \
                else (op - 0xa0 + 2, 0) if name == "LOG" else EFFECT[name]
            if len(stack) < taken:
                bad.add("a stack too short at %d" % pc)
                break
            if name == "DUP":
                stack.insert(0, stack[op - 0x80])
            elif name == "SWAP":
                stack[0], stack[op - 0x8f] = stack[op - 0x8f], stack[0]
            elif name in ("JUMP", "JUMPI"):
                target = stack[0]
                del stack[:taken]
                if target is None:
                    bad.add("a computed jump at %d" % pc)
                elif (target, tuple(stack)) not in seen:
                    seen.add((target, tuple(stack)))
                    work.append((target, tuple(stack)))
                if name == "JUMP":
                    break
            else:
                del stack[:taken]
                stack[:0] = [None] * left
                if name in ("RETURN", "REVERT", "STOP", "INVALID", "SELFDESTRUCT"):
                    break
            pc += 1
            if pc in dests:
                if (pc, tuple(stack)) in seen:
                    break
                seen.add((pc, tuple(stack)))
                assert len(seen) < 2_000_000, "too many cases"
    return reached, sorted(bad)


def check(name):
    code = bytes.fromhex(open(CODES[name]).read().strip())
    dests = jumpdests(code)
    reached, bad = from_every_jumpdest(code, dests)
    # the code region ends at the last instruction that runs from pc 0 by pushed targets and the JUMPDESTs before it;
    # a JUMPDEST after the last RETURN, REVERT or JUMP of that region is a byte of a table
    ends = [pc for pc in reached if name_of(code[pc]) in ("RETURN", "REVERT", "INVALID", "JUMP")]
    how = "every JUMPDEST an entry"
    used = collections.Counter(name_of(code[pc]) for pc in reached)
    if bad or FORBIDDEN & set(used):
        # some JUMPDEST leads somewhere bad: it must be a byte of a table that no jump reaches
        reached, bad = exactly(code, dests)
        used = collections.Counter(name_of(code[pc]) for pc in reached)
        how = "no computed jump"
    bad += ["%s can run" % op for op in sorted(FORBIDDEN & set(used))]
    kinds = collections.Counter()
    for pc in sorted(reached):
        op = name_of(code[pc])
        inside = lambda n: any(d in dests for d in range(pc - n + 1, pc + 1))
        if op == "RETURN":
            if code[pc - 7:pc + 1] == ONE and not inside(7): kinds["return 1"] += 1
            else: bad.append("a RETURN at %d that is not of the word 1" % pc)
        elif op == "REVERT":
            if code[pc - 6:pc + 1] == ZERO and not inside(6): kinds["revert 0"] += 1
            elif code[pc - 2:pc + 1] == EMPTY and not inside(2): kinds["revert, no data"] += 1
            else: bad.append("a REVERT at %d that is neither of the word 0 nor of nothing" % pc)
        elif op == "INVALID": kinds["invalid"] += 1
    if not kinds["return 1"]:
        bad.append("no RETURN can run")
    return name, how, kinds, bad


if __name__ == "__main__":
    names = sorted(CODES)
    done = [check(name) for name in names if not NOT_VERIFIERS.search(name)]
    failed = [(name, bad) for name, _, _, bad in done if bad]
    for name, bad in failed:
        print("%s: %s" % (name, "; ".join(bad[:6])))
    by = collections.Counter(how for _, how, _, _ in done)
    total = sum((kinds for _, _, kinds, _ in done), collections.Counter())
    print("%d verifiers (%s): %d returns of the word 1, %d reverts with the word 0, %d with no data, %d INVALID; %s" % (
        len(done), ", ".join("%d by %s" % (n, how) for how, n in sorted(by.items())), total["return 1"], total["revert 0"], total["revert, no data"],
        total["invalid"], "nothing else ends a call" if not failed else "%d FAIL" % len(failed)))
    sys.exit(1 if failed else 0)
