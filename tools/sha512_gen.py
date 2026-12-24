#!/usr/bin/env python3
"""Writes the rounds of src/slhdsa/geas/lib/Sha512.eas, the macros %round0 to %round6, and the part of %Sha512Routine that runs
them: from the state read from memory to the state written back.

    python3 tools/sha512_gen.py            writes src/slhdsa/geas/lib/Sha512.eas
    python3 tools/sha512_gen.py --check    fails if the file is not what this script writes

The rest of the file (its header, %Sha512Init, the schedule, the start of the routine) is taken from it as it is.

A round. h is the sum that T1 is added up in: a round brings it to the top, adds S1(e), Ch(e, f, g), k and the word to
it, and leaves the next a on the top, where h was used up; the next e goes where d was. Maj(a, b, c) is
b ^ ((a ^ b) & (b ^ c)), and the a ^ b of a round is the b ^ c of the next, which keeps it under the working variables.
The places of the variables then turn with a period of 7 rounds, so that there are seven macros, round t being
%round(t mod 7). This is the arrangement of src/slhdsa/yul/lib/Sha512.yul; it saves a DUP and a POP a round, and two of the
instructions of Maj.
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILE = os.path.join(ROOT, "src", "slhdsa", "geas", "lib", "Sha512.eas")
COL = 40
NAMES = "abcdefgh"
PERIOD = 7
# what the variables that a round leaves are called in the next: a is b, .., g is h, the next e (e', where d was)
# is e, and a ^ b is b ^ c
RENAME = {**dict(zip("abcdefg", "bcdefgh")), "e'": "e", "a ^ b": "b ^ c"}


class Asm:
    """Instructions and the stack each leaves, top first; names follow DUP and SWAP, as geas checks them."""

    def __init__(self, stack):
        self.st, self.lines, self.gas = list(stack), [], 0

    def emit(self, ins, gas):
        self.gas += gas
        self.lines.append(("    " + ins).ljust(COL) + "; [" + ", ".join(self.st) + "]")

    def note(self, text):
        self.lines.append("    ;; " + text)

    def dup(self, name):
        k = self.st.index(name) + 1
        assert k <= 16, (name, self.st)
        self.st.insert(0, name)
        self.emit("dup%d" % k, 3)

    def dupk(self, k):
        self.st.insert(0, self.st[k - 1])
        self.emit("dup%d" % k, 3)

    def swap(self, k):
        assert 1 <= k <= 16
        self.st[0], self.st[k] = self.st[k], self.st[0]
        self.emit("swap%d" % k, 3)

    def push(self, expr, name):
        self.st.insert(0, name)
        self.emit("push " + expr, 3)

    def op(self, ins, n, name, gas=3):
        del self.st[:n]
        self.st.insert(0, name)
        self.emit(ins, gas)


def sigma(a, v, s1, s2, s3, out):
    """S0 or S1 of the variable v: rot s3 ^ rot (s3 + s2) ^ rot (s3 + s2 + s1), of the product of its 64 bits and C."""
    a.dup(v)
    a.dup("M")
    a.op("and", 2, v + "64")
    a.dup("C")
    a.op("mul", 2, "X", 5)
    a.dupk(1)
    a.push(str(s1), str(s1))
    a.op("shr", 2, "X >> %d" % s1)
    a.dupk(2)
    a.op("xor", 2, "y")
    a.push(str(s2), str(s2))
    a.op("shr", 2, "y >> %d" % s2)
    a.op("xor", 2, "z")
    a.push(str(s3), str(s3))
    a.op("shr", 2, out)


def layouts():
    """The stack at the start of each of the seven rounds: the next a on the top, h somewhere under it."""
    st = ["a", "h"] + list("bcdefg") + ["b ^ c", "M", "C", "back"]
    out = []
    for r in range(PERIOD + 1):
        out.append(list(st))
        a = Asm(st)
        round_code(a)
        st = ["a"] + [RENAME.get(x, x) for x in a.st[1:]]
    assert out[PERIOD] == out[0], "the places do not come back after %d rounds" % PERIOD
    return out[:PERIOD]


def round_code(a):
    a.note("T1 = h + S1(e) + Ch(e, f, g) + k + w, added up in h")
    if a.st.index("h"):
        a.swap(a.st.index("h"))
    sigma(a, "e", 23, 4, 14, "S1")
    a.op("add", 2, "sum")
    a.dup("f")
    a.dup("g")
    a.op("xor", 2, "f ^ g")
    a.dup("e")
    a.op("and", 2, "e & (f ^ g)")
    a.dup("g")
    a.op("xor", 2, "ch")
    a.op("add", 2, "sum")
    a.push("$k", "k")
    a.op("add", 2, "sum")
    a.push("SHA_W + 16 * $t - 16", "at")
    a.op("mload", 1, "w")
    a.op("add", 2, "T1")
    a.note("d + T1 where d was: the next e")
    i = a.st.index("d")
    a.swap(i)
    a.dupk(i + 1)
    a.op("add", 2, "e'")
    a.swap(i)
    a.note("T1 + S0(a) + Maj(a, b, c) on the top: the next a. Maj is b ^ ((a ^ b) & (b ^ c)); a ^ b stays for the next")
    sigma(a, "a", 5, 6, 28, "S0")
    a.op("add", 2, "sum")
    a.dup("a")
    a.dup("b")
    a.op("xor", 2, "a ^ b")
    a.dupk(1)
    a.swap(a.st.index("b ^ c"))
    a.op("and", 2, "(a ^ b) & (b ^ c)")
    a.dup("b")
    a.op("xor", 2, "maj")
    a.op("add", 2, "a'")


def macros():
    """The text of the seven round macros, and the stack each leaves (in its own names)."""
    text, after = [], []
    lays = layouts()
    for r, lay in enumerate(lays):
        a = Asm(lay)
        round_code(a)
        text.append(("#define %%round%d(k, t) {" % r).ljust(COL) + "; [" + ", ".join(lay) + "]")
        text += a.lines
        text.append("}")
        text.append("")
        after.append(a.st)
    return "\n".join(text), lays, after


def value(role, t):
    """The name, in the routine, of what is called `role` in round t (or, for a', e', a ^ b, what round t computes):
    a{j} and e{j} are the a and the e of round j, x{j} its b ^ c; those of round 0 are the state's a to h, b ^ c."""
    kind, j = {"a": ("a", 0), "b": ("a", -1), "c": ("a", -2), "d": ("a", -3), "e": ("e", 0), "f": ("e", -1), "g": ("e", -2),
               "h": ("e", -3), "b ^ c": ("x", 0), "a'": ("a", 1), "e'": ("e", 1), "a ^ b": ("x", 1)}.get(role, (None, 0))
    if kind is None:
        return role
    j += t
    if j >= 1:
        return "%s%d" % (kind, j)
    return {"a": "abcd", "e": "efgh"}[kind][-j] if kind != "x" else "b ^ c"


def routine_rest(lays, after):
    """From the stack [M, C, back]: the state read, b ^ c, the 80 rounds, the state written back."""
    K = re.findall(r"%round\d\((0x[0-9a-f]{16}), (\d+)\)", open(FILE).read())
    assert [int(t) for _, t in K] == list(range(80)), "the constants of the 80 rounds are not in the file"
    first = lays[0]
    a = Asm(["M", "C", "back"])
    a.push("0", "b ^ c")
    for name in reversed(first[:8]):
        a.push("SHA_ST + 32*%d" % NAMES.index(name), "at")
        a.op("mload", 1, name)
    a.note("b ^ c, for Maj")
    a.dup("b")
    a.dup("c")
    a.op("xor", 2, "b ^ c")
    a.swap(a.st[1:].index("b ^ c") + 1)
    del a.st[0]
    a.emit("pop", 2)
    a.note("the 80 rounds. Here a value has one name: what round t computes is a{t+1}, e{t+1} and x{t+1} (its a ^ b),")
    a.note("and a round's b, c, d are the a of the rounds before, its f, g, h their e")
    lines = a.lines
    st = list(a.st)
    for t, (k, _) in enumerate(K):
        r = t % PERIOD
        assert [x for x in st] == [value(x, t) for x in lays[r]], (t, st, lays[r])
        nxt = [value(x, t) for x in after[r]]
        lines.append(("    %%round%d(%s, %d)" % (r, k, t)).ljust(COL) + "; [" + ", ".join(nxt) + "]")
        st = nxt
    a = Asm(st)
    a.note("each word of the state, plus what it was")
    for x in list(a.st):
        if x in ("M", "C", "back"):
            break
        if x == value("b ^ c", 80):
            del a.st[0]
            a.emit("pop", 2)
            continue
        i = next(i for i, role in enumerate(NAMES) if value(role, 80) == x)
        a.push("SHA_ST + 32*%d" % i, "at")
        a.op("mload", 1, "was")
        a.op("add", 2, "sum")
        a.dup("M")
        a.op("and", 2, "word")
        a.push("SHA_ST + 32*%d" % i, "at")
        del a.st[:2]
        a.emit("mstore", 3)
    return "\n".join(lines + a.lines)


def text():
    old = open(FILE).read()
    i = old.index(";;; The rounds. Round t, with the constant k:")
    j = old.index(";;; The compression of the block at p into the state.")
    k = old.index("    push M                              ; [M, C, back]\n") + len("    push M                              ; [M, C, back]\n")
    m = old.index("    pop                                 ; [C, back]\n", k)
    body, lays, after = macros()
    head = """;;; The rounds. Round t, with the constant k: T1 = h + S1(e) + Ch(e, f, g) + k + w[t], the next e is d + T1 and the
;;; next a is T1 + S0(a) + Maj(a, b, c); the others are renamed. S1 is rot 14 ^ rot 18 ^ rot 41 and S0 is
;;; rot 28 ^ rot 34 ^ rot 39; Ch(e, f, g) = g ^ (e & (f ^ g)), and Maj(a, b, c) = b ^ ((a ^ b) & (b ^ c)), the
;;; b ^ c of a round being the a ^ b of the round before, kept under the variables. h is what T1 is added up in, and
;;; the next a is left where it was used up, on the top: the places of the variables then turn with a period of 7
;;; rounds, and %roundr is the round for t = r mod 7. These macros are written by tools/sha512_gen.py.
"""
    return old[:i] + head + body + "\n" + old[j:k] + routine_rest(lays, after) + "\n" + old[m:]


def gas():
    body, lays, after = macros()
    return [Asm(lay) for lay in lays]


if __name__ == "__main__":
    new = text()
    if "--check" in sys.argv:
        assert open(FILE).read() == new, "src/slhdsa/geas/lib/Sha512.eas is not what tools/sha512_gen.py writes"
        print("src/slhdsa/geas/lib/Sha512.eas is what tools/sha512_gen.py writes")
        sys.exit()
    open(FILE, "w").write(new)
    a = Asm(layouts()[0])
    round_code(a)
    print("wrote", FILE, "- a round:", a.gas, "gas")
