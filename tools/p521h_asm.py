"""What tools/p521h_gen.py writes geas with: instructions, each followed by the stack that it leaves, and for every
word of that stack the interval of the integers that it can be.

The names are those of the stack comments, which geas checks. The intervals are what the arithmetic of
src/p521/geas/lib/P521HField.eas rests on: a word is an integer in two's complement, a sum, a difference or a product must
stay between -2^255 and 2^255 (the script stops if one can leave it), a shift right must be of a word that is not
negative, and what is stored in an element of memory must be within the bounds that are declared for it.
"""

WORD = 1 << 256
SMIN, SMAX = -(1 << 255), (1 << 255) - 1


class Item:
    __slots__ = ("name", "lo", "hi")

    def __init__(self, name, lo=None, hi=None):
        self.name, self.lo, self.hi = name, lo, hi

    def known(self):
        return self.lo is not None

    def const(self):
        return self.lo is not None and self.lo == self.hi

    def copy(self):
        return Item(self.name, self.lo, self.hi)

    def __repr__(self):
        return "%s[%s,%s]" % (self.name, self.lo, self.hi)


class Asm:
    def __init__(self, stack=(), col=40):
        self.stack = [i.copy() if isinstance(i, Item) else Item(i) for i in stack]
        self.lines, self.col = [], col
        self.at = {}                    # label -> the stacks of the jumps to it
        self.dead = False               # after a jump: no stack until a label
        self.defined = {}               # label -> its stack
        self.peak = 0                   # the most bits of a sum, a difference or a product

    # ---- text
    def say(self):
        return "[" + ", ".join(i.name for i in self.stack) + "]"

    def emit(self, text):
        assert not self.dead, "code after a jump, before a label: " + text
        self.lines.append(("    " + text).ljust(self.col - 1) + " ; " + self.say())

    def raw(self, text=""):
        self.lines.append(text)

    def note(self, text):
        self.lines.append("    ;; " + text)

    def text(self):
        return "\n".join(self.lines) + "\n"

    # ---- the stack
    def depth(self, name):
        for n, i in enumerate(self.stack):
            if i.name == name:
                return n + 1
        raise KeyError("%s is not on the stack %s" % (name, self.say()))

    def top(self, n=0):
        return self.stack[n]

    def push(self, expr, value=None, name=None):
        """push of an expression; `value` is its integer value, if it is a number."""
        self.stack.insert(0, Item(name if name is not None else str(expr), value, value))
        self.emit("push %s" % expr)

    def num(self, n, name=None):
        self.push(n, n, name)

    def label_ref(self, label):
        self.stack.insert(0, Item("@" + label))
        self.emit("push @%s" % label)

    def dup(self, what):
        n = what if isinstance(what, int) else self.depth(what)
        assert 1 <= n <= 16 and n <= len(self.stack), "dup%d of %s: %s" % (n, what, self.say())
        self.stack.insert(0, self.stack[n - 1].copy())
        self.emit("dup%d" % n)

    def swap(self, n):
        assert 1 <= n <= 16 and n < len(self.stack), "swap%d: %s" % (n, self.say())
        self.stack[0], self.stack[n] = self.stack[n], self.stack[0]
        self.emit("swap%d" % n)

    def pop(self, count=1):
        for _ in range(count):
            self.stack.pop(0)
            self.emit("pop")

    def rename(self, name, n=0):
        """The name of a word that the last instruction made (geas lets a new word take any name)."""
        self.stack[n].name = name
        self.lines[-1] = self.lines[-1].rsplit(" ; ", 1)[0] + " ; " + self.say()

    # ---- arithmetic: each pops its operands, the first being the top of the stack
    def _take(self, n):
        assert len(self.stack) >= n, "underflow: " + self.say()
        taken, self.stack = self.stack[:n], self.stack[n:]
        return taken

    def _put(self, op, name, lo, hi, signed=True):
        if lo is not None:
            assert lo <= hi, (op, name, lo, hi)
            if signed:
                assert SMIN <= lo and hi <= SMAX, "%s %s can leave the words: 2^%d" % (op, name, max(abs(lo), abs(hi)).bit_length())
                if op in ("add", "sub", "mul"):
                    self.peak = max(self.peak, max(abs(lo), abs(hi)).bit_length())
        self.stack.insert(0, Item(name, lo, hi))
        self.emit(op)

    def add(self, name):
        a, b = self._take(2)
        assert a.known() and b.known(), ("add", a, b)
        self._put("add", name, a.lo + b.lo, a.hi + b.hi)

    def sub(self, name):
        a, b = self._take(2)
        assert a.known() and b.known(), ("sub", a, b)
        self._put("sub", name, a.lo - b.hi, a.hi - b.lo)

    def mul(self, name):
        a, b = self._take(2)
        assert a.known() and b.known(), ("mul", a, b)
        v = [a.lo * b.lo, a.lo * b.hi, a.hi * b.lo, a.hi * b.hi]
        self._put("mul", name, min(v), max(v))

    def and_(self, name):
        a, b = self._take(2)
        his = [i.hi for i in (a, b) if i.known() and i.lo >= 0]
        assert his, ("and of two words that may be negative", a, b)
        self._put("and", name, 0, min(his))

    def or_(self, name):
        a, b = self._take(2)
        if a.known() and b.known() and a.lo >= 0 and b.lo >= 0:
            self._put("or", name, 0, (1 << max(a.hi.bit_length(), b.hi.bit_length())) - 1)
        else:
            self._put("or", name, SMIN, SMAX)

    def xor(self, name):
        a, b = self._take(2)
        if a.known() and b.known() and a.lo >= 0 and b.lo >= 0:
            self._put("xor", name, 0, (1 << max(a.hi.bit_length(), b.hi.bit_length())) - 1)
        else:
            self._put("xor", name, SMIN, SMAX)

    def shl(self, name):
        n, v = self._take(2)
        assert n.const() and v.known(), ("shl", n, v)
        self._put("shl", name, v.lo << n.lo, v.hi << n.lo)

    def shr(self, name):
        n, v = self._take(2)
        assert n.const() and v.known() and v.lo >= 0, ("shr of a word that may be negative", n, v)
        self._put("shr", name, v.lo >> n.lo, v.hi >> n.lo, signed=False)

    def sar(self, name):
        n, v = self._take(2)
        assert n.const() and v.known() and SMIN <= v.lo and v.hi <= SMAX, ("sar", n, v)
        self._put("sar", name, v.lo >> n.lo, v.hi >> n.lo)

    def cmp(self, op, name):
        """lt, gt, eq, slt, sgt: a flag."""
        self._take(2)
        self._put(op, name, 0, 1)

    def iszero(self, name):
        self._take(1)
        self._put("iszero", name, 0, 1)

    def byte(self, name):
        self._take(2)
        self._put("byte", name, 0, 255)

    def op(self, opname, pops, name=None, lo=None, hi=None, arg=""):
        """Any other instruction: what it pops, and the word it leaves if it leaves one."""
        self._take(pops)
        if name is not None:
            self.stack.insert(0, Item(name, lo, hi))
        self.emit((opname + " " + arg).strip())

    # ---- sequences
    def shl_by(self, n, name):
        self.num(n)
        self.shl(name)

    def shr_by(self, n, name):
        self.num(n)
        self.shr(name)

    def sar_by(self, n, name):
        self.num(n)
        self.sar(name)

    def mask(self, expr, value, name):
        """and with a constant that is all ones below a bit."""
        self.push(expr, value)
        self.and_(name)

    def mload(self, addr, name, lo, hi):
        self.push(addr, None, "at")
        self._take(1)
        self.stack.insert(0, Item(name, lo, hi))
        self.emit("mload")

    def mstore(self, addr, lo=None, hi=None):
        """Stores the top of the stack, which must be within [lo, hi] if they are given."""
        v = self.stack[0]
        if lo is not None:
            assert v.known() and lo <= v.lo and v.hi <= hi, "%s is stored in %s outside its bounds: [%s, %s] not in [%s, %s]" % (v.name, addr, v.lo, v.hi, lo, hi)
        self.push(addr, None, "at")
        self._take(2)
        self.emit("mstore")

    # ---- jumps and labels
    def _snap(self, label):
        if label in self.defined:       # a jump back: the label has its stack already
            there = self.defined[label]
            assert len(there) == len(self.stack), "%s: a jump back with %s to %s" % (label, self.say(), [i.name for i in there])
            for t, i in zip(there, self.stack):
                assert not t.known() or (i.known() and t.lo <= i.lo and i.hi <= t.hi), "%s: %s arrives where %s is" % (label, i, t)
            return
        self.at.setdefault(label, []).append([i.copy() for i in self.stack])

    def jumpi(self, label):
        self._take(1)
        self._snap(label)
        self.emit("jumpi @%s" % label)

    def jump(self, label):
        self._snap(label)
        self.emit("jump @%s" % label)
        self.dead = True

    def jump_out(self, label, cond=True):
        """A jump to a label of another document (a routine, Reject): its stack is not followed."""
        if cond:
            self._take(1)
            self.emit("jumpi @%s" % label)
        else:
            self.emit("jump @%s" % label)
            self.dead = True

    def ret(self):
        """The jump to the place that is on the top of the stack."""
        self._take(1)
        self.emit("jump")
        self.dead = True

    def stop(self, opname="stop", pops=0):
        self._take(pops)
        self.emit(opname)
        self.dead = True

    def label(self, name, stack=None):
        """A label. Its stack is the one given, or that of the jumps to it and of the code before it, which must
        agree in depth; an interval is the hull of theirs."""
        came = list(self.at.get(name, []))
        if not self.dead:
            came.insert(0, [i.copy() for i in self.stack])
        if stack is not None:
            self.stack = [i.copy() if isinstance(i, Item) else Item(i) for i in stack]
            for other in came:
                assert len(other) == len(self.stack), "%s: %s arrives at %s" % (name, [i.name for i in other], self.say())
        else:
            assert came, "the label %s is not reached" % name
            merged = [i.copy() for i in came[0]]
            for other in came[1:]:
                assert len(other) == len(merged), "%s: stacks of %d and %d words" % (name, len(other), len(merged))
                for m, o in zip(merged, other):
                    if m.known() and o.known():
                        m.lo, m.hi = min(m.lo, o.lo), max(m.hi, o.hi)
                    else:
                        m.lo = m.hi = None
            self.stack = merged
        self.dead = False
        assert name not in self.defined, "the label %s twice" % name
        self.defined[name] = [i.copy() for i in self.stack]
        self.lines.append((name + ":").ljust(self.col - 1) + " ; " + self.say())
