"""Has geas check every stack comment of the SLH-DSA verifiers, of SHRINCS's, and of what they include.

geas's stack checker does not follow a jump whose way back it does not see: a jump into the ladder or into the
routine Sha512Block comes back by a jump to a place that was pushed, the label of the next line. Past such a jump
it checks nothing, and it reads none of a program's own code, which is reached by `push2 @main`, `jump`. Here each
of these jumps is replaced, in a copy of the sources, by what it does to the stack: the words that the jump and the
routine take are popped (a `jump` with no label takes the place it jumps to, which its comment no longer has). geas must then have nothing to say of the copy but that the routine is no longer jumped
to and that the ladder is no longer reached. The copy is not code to run.

    python3 units/slhdsa_comments.py        (GEAS is the assembler, as for tools/pq.py)
"""

import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pq

SOURCES = ["src/slhdsa/geas/lib/SLHDSACore.eas", "src/slhdsa/geas/lib/Sha512.eas", "src/slhdsa/geas/SLHDSA128s.eas", "src/slhdsa/geas/SLHDSA192s.eas", "src/shrincs/geas/SHRINCS.eas"]
PROGRAMS = ["src/slhdsa/geas/SLHDSA128s.eas", "src/slhdsa/geas/SLHDSA192s.eas", "src/shrincs/geas/SHRINCS.eas"]
CALLS = {"src/slhdsa/geas/lib/SLHDSACore.eas": 1, "src/slhdsa/geas/lib/Sha512.eas": 0, "src/slhdsa/geas/SLHDSA128s.eas": 0, "src/slhdsa/geas/SLHDSA192s.eas": 6, "src/shrincs/geas/SHRINCS.eas": 1}


def linear(text):
    """`text` with each jump that comes back replaced by pops, and how many there were. Such a jump is a `jump`
    whose next line is a label: its comment is the stack that the routine is entered with, without the place
    jumped to, and the label's is that stack without what the routine takes."""
    calls = 0

    def call(match):
        nonlocal calls
        before = [item.strip() for item in match["stack"].split(",")]
        after = [item.strip() for item in match["after"].split(",")] if match["after"].strip() else []
        taken = len(before) - len(after)
        assert taken > 0 and before[taken:] == after, "a jump that does not come back to the stack below it: %s" % match[0]
        calls += 1
        pops = "".join("    pop ; [%s]\n" % ", ".join(before[n:]) for n in range(0 if match["to"] is None else 1, taken + 1))
        return pops + "%s: ; [%s]\n" % (match["back"], match["after"])

    text = re.sub(r"^    jump(?P<to> @\w+)? +; \[(?P<stack>[^\]\n]*)\]\n(?P<back>[a-z]\w*): +; \[(?P<after>[^\]\n]*)\]\n", call, text, flags=re.M)
    text, mains = re.subn(r"^    push2 @main +;.*\n    jump +;.*\n", "    jump @main\n", text, flags=re.M)
    text = re.sub(r"^0x[0-9a-f]{4}:\n", "", text, flags=re.M)
    return text, calls, mains


def main():
    with tempfile.TemporaryDirectory() as copy:
        for path in SOURCES:
            text, calls, mains = linear(open(os.path.join(ROOT, path)).read())
            assert calls == CALLS[path] and mains == (path in PROGRAMS), "%s: %d jumps that come back, %d jumps to main" % (path, calls, mains)
            os.makedirs(os.path.dirname(os.path.join(copy, path)), exist_ok=True)
            open(os.path.join(copy, path), "w").write(text)
        for path in PROGRAMS:
            run = subprocess.run([pq.GEAS, "-a", path], capture_output=True, text=True, cwd=copy)
            said = [line for line in run.stderr.split("\n") if line
                    and not re.search(r": warning: label @Sha512Block unused in program$", line)
                    and not re.search(r": warning: unreachable code \(previous instruction is JUMP ", line)]
            assert run.returncode == 0 and not said, "\n".join(said) or run.stdout[:2000] + run.stderr
            print("%s: every stack comment is as geas computes the stack" % path)


if __name__ == "__main__":
    main()
