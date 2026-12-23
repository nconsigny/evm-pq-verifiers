#!/usr/bin/env python3
"""Writes the Yul of the programs whose geas is one computation without a choice: the kernels of ML-DSA, which do not
jump, and the Keccak permutations, which are an entry, a loop of rounds and an exit.

    python3 tools/yul_lift.py           writes yul/MLDSAForward2.yul, .. and yul/lib/Keccak*.yul
    python3 tools/yul_lift.py --check   fails if one is not what this writes

These programs are thousands of instructions, most of them written by generators in the first place: a second one by
hand would be another algorithm, and the comparison would be of the two algorithms. So the code of the geas program
is run on symbols. A `dup`, a `swap` or a `pop` leaves nothing: what is left is which operation takes which results,
and that is written as Yul, in the same order, a result that is used once being nested in the expression that takes
it, and a constant being a literal where it is used. All that geas's author decided about the stack is gone, and solc
decides it again. `hoist` constants, those that take the most bytes, are variables in place of literals, where the
code would be above 24,576 bytes otherwise.
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pq

ROOT = pq.ROOT
OPS = {0x01: ("add", 2), 0x02: ("mul", 2), 0x03: ("sub", 2), 0x04: ("div", 2), 0x06: ("mod", 2), 0x08: ("addmod", 3), 0x09: ("mulmod", 3),
       0x10: ("lt", 2), 0x11: ("gt", 2), 0x14: ("eq", 2), 0x15: ("iszero", 1), 0x16: ("and", 2), 0x17: ("or", 2), 0x18: ("xor", 2),
       0x19: ("not", 1), 0x1a: ("byte", 2), 0x1b: ("shl", 2), 0x1c: ("shr", 2), 0x1d: ("sar", 2), 0x35: ("calldataload", 1), 0x51: ("mload", 1), 0x36: ("calldatasize", 0)}
STATEMENTS = {0x52: ("mstore", 2), 0x53: ("mstore8", 2), 0x37: ("calldatacopy", 3), 0x5e: ("mcopy", 3), 0xf3: ("return", 2)}


class Size(int):
    """The size of the calldata, where a program that takes one size alone has it for the number that it is."""


class Block:
    """The instructions of code[start:] up to a jump, a `jumpdest` or a `return`, run on symbols. `stack` is what is
    left, top last; an item is a number, ("in", i) for the i-th word that was there before, or ("n", i) for the result
    of the operation i of `nodes`."""

    def __init__(self, code, start, size=None):
        self.nodes, self.stack, self.taken, pc = [], [], 0, start
        while True:
            op = code[pc]
            if op in (0x56, 0x57) or op == 0x5b and pc != start:
                break
            if 0x5f <= op <= 0x7f:
                self.stack.append(int.from_bytes(code[pc + 1:pc + 1 + op - 0x5f], "big"))
                pc += op - 0x5f
            elif 0x80 <= op <= 0x8f:
                self.need(op - 0x7f)
                self.stack.append(self.stack[-(op - 0x7f)])
            elif 0x90 <= op <= 0x9f:
                self.need(op - 0x8e)
                self.stack[-1], self.stack[-1 - (op - 0x8f)] = self.stack[-1 - (op - 0x8f)], self.stack[-1]
            elif op == 0x36 and size:
                self.stack.append(Size(size))
            elif op == 0x58:                        # `pc` and `msize` are geas's short pushes of their numbers; Yul has no `pc`
                self.stack.append(pc)
            elif op == 0x59:
                self.stack.append(-(-max(t[2] for t in map(touches, self.nodes) if t) // 32) * 32)
            elif op == 0x50:
                self.need(1)
                self.stack.pop()
            elif op in OPS or op in STATEMENTS:
                name, count = (OPS.get(op) or STATEMENTS[op])
                self.need(count)
                self.nodes.append((name, [self.stack.pop() for _ in range(count)]))
                if op in OPS:
                    self.stack.append(("n", len(self.nodes) - 1))
                if op == 0xf3:
                    break
            else:
                assert op == 0x5b, "the opcode %#x" % op
            pc += 1
        self.pc, self.end = pc, code[pc]

    def need(self, count):
        while len(self.stack) < count:
            self.stack.insert(0, ("in", self.taken))
            self.taken += 1


def touches(node):
    """The bytes of memory that an operation reads or writes, None if it is none: (reads, from, to)."""
    name, args = node
    if name in ("mload", "mstore", "mstore8") and isinstance(args[0], tuple):
        assert name == "mload", node            # the table of constants, which nothing writes
        return None
    if name in ("mload", "mstore"):
        return name == "mload", args[0], args[0] + 32
    if name == "mstore8":
        return False, args[0], args[0] + 1
    if name == "calldatacopy":
        return False, args[0], args[0] + args[2]
    if name == "mcopy":                         # a store to anywhere: no load is moved over it
        return False, 0, 1 << 256
    return None


def written(block, names, outs=(), base=None, hoist=(), prefix="v", drop=(), nest="near", cut=None, late=(), ends=(), again=(), moved=()):
    """The statements of a block. `names` are those of the words that were there before; `outs` the items that are
    used after it; `base` lists (name, from, at, to): an address
    between `from` and `to` is written from the name, which is that of the address `at`; `hoist` the names of
    the constants that are variables; `drop` the indices of the operations that are not written; `nest` is "near" or
    "full", every result that is used once in the expression that takes it, which is less gas where few are waiting. From
    the operation `cut` the constants are literals again, or what `late` says of them. `ends`
    says how a number is written that is an address and is compared, not read at. `again`
    are loads that are read at each use in place of being a variable, and `moved` lists (operations, i): the statements
    of these operations are written before that of the operation i. `in_order` fails if any of this changes what a load
    reads or what a store leaves."""
    nodes, users = block.nodes, collections.defaultdict(list)
    for i, (_, args) in enumerate(nodes):
        for a in args:
            if isinstance(a, tuple) and a[0] == "n":
                users[a[1]].append(i)
    for a in outs:
        if isinstance(a, tuple) and a[0] == "n":
            users[a[1]] += [len(nodes), len(nodes)]
    alone = {i for i, node in enumerate(nodes) if node[0] in ("mstore", "mstore8", "calldatacopy", "mcopy", "return") or len(users[i]) != 1}
    # An operation is nested in the one that takes its result where that keeps no other result waiting: it takes no
    # variable, or nothing is computed between the two that is not in the same expression. A sum that goes on, a term
    # after the other, is so a variable at each term, as it is a word of the stack in geas, and its terms are gone.
    alone -= set(again)
    leaves = {}
    for i, (name, args) in enumerate(nodes):
        leaves[i] = any(isinstance(a, tuple) and (a[0] == "in" or a[1] in alone or leaves[a[1]]) for a in args)
        if nest == "near" and i not in alone and leaves[i] and i not in again:
            user, inside, grew = users[i][0], {i}, True
            while user < len(nodes) and grew:           # the operations from i to its user, those that lead to the user alone
                grew = False
                for j in range(i + 1, user):
                    if j not in inside and j not in alone and (users[j][0] == user or users[j][0] in inside):
                        inside.add(j)
                        grew = True
            if user >= len(nodes) or any(j not in inside and (j in alone or leaves.get(j, True)) for j in range(i + 1, user)):
                alone.add(i)
                leaves[i] = True
    for i in range(len(nodes) - 1, -1, -1):         # a load is nested only if no store to its bytes is between it and where it would be
        if nodes[i][0] == "mload" and i not in alone and i not in again:
            at = i
            while at not in alone:
                at = users[at][0]
            if touches(nodes[i]) is None:
                continue
            low, high = touches(nodes[i])[1:]
            for between in range(i + 1, at):
                t = touches(nodes[between])
                if t and not t[0] and t[1] < high and low < t[2]:
                    alone.add(i)
                    break

    def number(a, address, at):
        if isinstance(a, Size):
            return "calldatasize()"
        if a in ends and not address:
            return ends[a]
        for name, low, at_, high in (base or ()) if address else ():
            if low <= a < high:
                return name if a == at_ else "add(%s, %d)" % (name, a - at_) if a > at_ else "sub(%s, %d)" % (name, at_ - a)
        assert not (address and base), "the address %d is of no place that the program names" % a
        if a in hoist and (cut is None or at < cut):
            return hoist[a]
        if a in late and cut is not None and at >= cut:
            return late[a]
        return str(a) if a < 1 << 16 else "not(0)" if a == (1 << 256) - 1 else hex(a)

    def item(a, address=False, at=0):
        if not isinstance(a, tuple):
            return number(a, address, at)
        if a[0] == "in":
            return names[a[1]]
        return "%s%d" % (prefix, a[1]) if a[1] in alone else expression(a[1])

    def expression(i):
        name, args = nodes[i]
        where = {"mload": (0,), "mstore": (0,), "mstore8": (0,), "calldatacopy": (0,), "mcopy": (0, 1), "return": (0,)}.get(name, ())
        return "%s(%s)" % (name, ", ".join(item(a, k in where, i) for k, a in enumerate(args)))

    order = sorted(alone)
    for some, before in moved:
        assert set(some) <= alone and before in alone, "no statement for one of %s" % (some,)
        order = [i for i in order if i not in some]
        order[order.index(before):order.index(before)] = some
    in_order(nodes, alone, order)
    lines = []
    for i in order:
        if i in drop:
            continue
        if nodes[i][0] in ("mstore", "mstore8", "calldatacopy", "mcopy", "return"):
            lines.append(expression(i))
        elif users[i]:
            lines.append("let %s%d := %s" % (prefix, i, expression(i)))
    return lines, item


def in_order(nodes, alone, order):
    """Fails unless the statements in this order do what the operations do in theirs: a result is computed before it is
    used, and of two operations on the same byte of memory, one of them a store, the first is still the first."""
    place, accesses = {i: k for k, i in enumerate(order)}, []

    def visit(i, at):
        for a in nodes[i][1]:
            if isinstance(a, tuple) and a[0] == "n":
                if a[1] in alone:
                    assert place[a[1]] < at, "v%d is used before it is computed" % a[1]
                else:
                    visit(a[1], at)
        t = touches(nodes[i])
        if t:
            accesses.append((at, i, t))

    for k, i in enumerate(order):
        visit(i, k)
    for at, i, (reads, low, high) in accesses:
        for at2, j, (reads2, low2, high2) in accesses:
            if i < j and not (reads and reads2) and low < high2 and low2 < high:
                assert at < at2 or at == at2 and reads, "the operations %d and %d on the same bytes changed places" % (i, j)


def constants_of(blocks, count):
    """The `count` constants whose literals take the most bytes."""
    seen = collections.Counter()
    for b in blocks:
        for name, args in b.nodes:
            for a in args:
                if not isinstance(a, tuple) and a >= 1 << 16:
                    seen[a] += (a.bit_length() + 7) // 8
    return {a: "K%d" % i for i, (a, _) in enumerate(seen.most_common(count))}


HEAD = """//@solc %s
// SPDX-License-Identifier: %s
// %s
// Written by tools/yul_lift.py from the operations of %s, whose header says what is computed, why, and
// whose work it is (its notices hold here): do not edit.
"""


def kernel(name, licence, what, settings, hoist, nest="near", guard=False, deep=None, held=0, size=None):
    code = bytes.fromhex(pq.code_of(name))
    block = Block(code, 0, size)
    assert block.end == 0xf3 and block.taken == 0, name
    names = constants_of([block], hoist)
    cut = None
    if deep:            # the first operation that more than `deep` results wait for: no room for constants from there
        last = {a[1]: i for i, (_, args) in enumerate(block.nodes) for a in args if isinstance(a, tuple)}
        ends, waiting = collections.Counter(last.values()), 0
        for i in range(len(block.nodes)):
            waiting += (i in last) - ends[i]
            if waiting > deep:
                cut = i
                break
    top = -(-max(t[2] for t in map(touches, block.nodes) if t) // 32) * 32
    tail = Block(code, 0, size)
    tail.nodes = tail.nodes[cut:] if held else []
    late = {a: "mload(%d)" % (top + 32 * i) for i, a in enumerate(constants_of([tail], held))}
    lines, _ = written(block, [], hoist=names, nest=nest, cut=cut, late=late)
    if guard:           # solc may keep variables in the memory above what the kernel uses
        lines.insert(0, "pop(memoryguard(%d))" % (top + 32 * held))
    body = ["let %s := %s" % (n, "not(0)" if a == (1 << 256) - 1 else hex(a)) for a, n in names.items()] + [
        "mstore(%s, %s)" % (where[6:-1], names.get(a, hex(a))) for a, where in late.items()] + lines
    return HEAD % (settings, licence, what, "src/%s.eas" % name) + """object "%s" {
    code {
        datacopy(0, dataoffset("%s_deployed"), datasize("%s_deployed"))
        return(0, datasize("%s_deployed"))
    }
    object "%s_deployed" {
        code {
%s
        }
    }
}
""" % ((name,) * 5 + ("\n".join("            " + line for line in body),))


def permutation(name, unit, function, bases, licence, what, settings, table, hoist=0, nest="near", fixed=(), again=(), moved=()):
    """The library of a permutation, from the routine of units/`unit`.hex: an entry, a loop, an exit. geas has the
    constants of the rounds on the stack, under the words of the state, and drops them as they are used; a variable
    of Yul cannot be at such a depth, so they are in memory, at `table`, where the program copies them once from the
    data of the same name. (Keccak1x has them there in geas too.)"""
    code = bytes.fromhex(pq.code_of("units/" + unit))
    start = code.index(0xf3) + 1                    # after the `return` of the program around it
    entry = Block(code, start)
    loop = Block(code, entry.pc)
    exit_ = Block(code, loop.pc + 1)
    assert (code[start], entry.end, loop.end, exit_.end) == (0x5b, 0x5b, 0x57, 0x56), unit
    for name_, args in entry.nodes:             # an address that the geas has as a number, where it is one of the state's
        if name_ == "calldatacopy" and args[0] in fixed:
            args[0] = fixed[args[0]]
    before = entry.stack[::-1]
    state = next((i for i, a in enumerate(before) if isinstance(a, int)), None)     # the words of the state are above the constants
    constants = []
    if before[-1] != 0:                         # no constants under the state: one of its words is an address in their table
        state = len(before)
    else:
        constants = [a for a in before[state:] if isinstance(a, int)]
        assert constants.pop() == 0                 # the one that ends the loop
    after = loop.stack[::-1][2:]                    # less the place of the jump and its condition
    names = ["s%d" % i for i in range(state)]
    each = after[state][1] - state if constants else 0      # the constants that a turn takes
    known = constants_of([entry, loop, exit_], hoist)
    # The loop that reads its constants at an address ends when that address is the end of their table: a number of the
    # code that is no operand of a load, and that must follow the table where the program places it.
    ends = {} if constants else {high: "add(%s, %d)" % (n, high - at) for n, low, at, high in bases if n == table}
    if ends:
        assert sum(a in ends for b in (entry, loop, exit_) for _, args in b.nodes for a in args if isinstance(a, int)) == 1, unit
    said = lambda b, outs, ins, prefix: written(b, ins, outs, bases, known, prefix, nest=nest, ends=ends, **(dict(again=again, moved=moved) if b is entry else {}))
    lines = ["let %s := %s" % (n, "not(0)" if a == (1 << 256) - 1 else hex(a)) for a, n in known.items()]
    lines += ["let %s" % ", ".join(names), "{"]
    more, item = said(entry, before[:state], [], "e")
    lines += ["    " + x for x in more] + ["    %s := %s" % (n, item(a, True)) for n, a in zip(names, before)] + ["}"]
    ins = names + ["mload(add(%d, p))" % (32 * i) if i else "mload(p)" for i in range(each)]
    condition = loop.stack[-2]
    more, item = said(loop, after[:state] + ([] if constants else [condition]), ins, "v")
    assert all(a[0] == "n" or a == ("in", i) for i, a in enumerate(after[:state])), unit
    body = more + ["%s := %s" % (n, item(a)) for n, a in zip(names, after) if a[0] == "n"]
    if constants:
        lines += ["let end := add(%s, %d)" % (table, 32 * len(constants)), "for { let p := %s } lt(p, end) { p := add(%d, p) } {" % (table, 32 * each)]
    else:
        lines += ["for { } 1 { } {"]
        body += ["if iszero(%s) { break }" % item(condition)]
    lines += ["    " + x for x in body] + ["}"]
    lines += said(exit_, [], names + ["0"] * 2, "x")[0]
    out = {"yul/lib/%s.yul" % name: HEAD % (settings, licence, what, "src/lib/%s.eas" % unit) + "function %s() {\n%s\n}\n" % (function, "\n".join("    " + x for x in lines))}
    out["yul/lib/%s.yul" % name] = out["yul/lib/%s.yul" % name].split("\n", 1)[1]      # the settings are the program's to give
    if not constants:                           # the table of the geas program, which ends with it
        constants = [int.from_bytes(code[i:i + 32], "big") for i in range(len(code) - 32 * 23, len(code), 32)]
    if constants:
        out["yul/lib/%s.data.yul" % name] = "// The constants of the rounds for lib/%s.yul, %d bytes. Written by tools/yul_lift.py: do not edit.\ndata \"%s\" hex\"%s\"\n" % (
            name, 32 * len(constants), name, "".join("%064x" % a for a in constants))
    return out


KERNELS = {
    # licence, what, settings, hoist, nest, guard, deep, held: the least gas found under 24,576 bytes (for
    # MLDSAForward2, the least that is not above the geas program in bytes either; 2 constants give 10,524 gas and 14,322 bytes)
    "MLDSAForward2": ("MIT", "The first six layers of ML-DSA's forward transform, in Yul.", "steps=:", 4, "full"),
    "MLDSA44Matrix3": ("MIT", "A row of ML-DSA-44's verification, in Yul.", "steps=:", 9, "full"),
    "MLDSA65Matrix2": ("MIT", "A row of ML-DSA-65's verification, in Yul.", "steps=:", 6, "near", False, 14, 3),
    "KeccakF2": ("MIT OR Apache-2.0", "Keccak-f[1600] of one state, a program of its own, in Yul.", "steps=:", 0, "near", False, None, 0, 800),
    "MLDSA87Matrix3": ("MIT", "A row of ML-DSA-87's verification, in Yul.", "steps=:", 14, "near"),
}


A1Y, A4Y = 0x298, 0x240          # where the units have the state
# Keccak1x: src/lib/Keccak1x.eas writes zeros at the numbers 88 and 504 wherever the state is; here they are places of the
# state's 864 bytes, those that the numbers are when it is at 0. And one lane is read twice in its entry in place of
# waiting on the stack: solc then finds no variable too deep (22,630 gas for the unit in geas; 23,053, for 23,567).
PERMUTATIONS = {
    "Keccak1x": ("Keccak1x", "keccak1x", [("KECCAK_A()", 0x60, 0x60, 0x3c0), ("KECCAK_RC()", 0x3c0, 0x3c0, 0x6a0)], "MIT", "Keccak-f[1600] of one state, in Yul: the 25 words at KECCAK_A(), which works in 864 bytes from there.", "", "KECCAK_RC()", 0, "near",
                 {88: 0x60 + 88, 504: 0x60 + 504},
                 (13,), (((106, 108, 117, 120), 81),)),
    "Keccak1y": ("Keccak1y", "keccak1y", [("KECCAK_A()", A1Y - 88, A1Y, A1Y + 808)], "MIT OR Apache-2.0", "Keccak-f[1600] of one state, in Yul: the 25 words at KECCAK_A(), which works in 896 bytes from KECCAK_A() - 88.", "", "KECCAK1_RC()"),
    "Keccak4y": ("Keccak4y", "keccak4y", [("KECCAK_A()", A4Y, A4Y, A4Y + 864), ("KECCAK_B()", A4Y + 864, A4Y + 864, A4Y + 864 + 800)], "MIT OR Apache-2.0", "Keccak-f[1600] of four states, in Yul: the 25 words at KECCAK_A(), a lane of each state in each; it works at KECCAK_B() too.", "", "KECCAK4_RC()"),
}


def files():
    out = {}
    for name, how in KERNELS.items():
        out["yul/%s.yul" % name] = kernel(name, *how)
    for name, how in PERMUTATIONS.items():
        out.update(permutation(name, *how))
    return out


if __name__ == "__main__":
    stale = []
    for path, text in files().items():
        full = os.path.join(ROOT, path)
        if sys.argv[1:] == ["--check"]:
            if not os.path.exists(full) or open(full).read() != text:
                stale.append(path)
        else:
            open(full, "w").write(text)
    if stale:
        sys.exit("not what tools/yul_lift.py writes: " + ", ".join(stale))
