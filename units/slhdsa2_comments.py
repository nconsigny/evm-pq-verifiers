"""Has geas check every stack comment of src/slhdsa/geas/lib/SLHDSA2Core.eas, for the two programs that place it.

geas's stack checker does not follow the jump into a ladder, PC ADD JUMP, whose place is computed: past the first
chain of a layer it checks nothing. Here that jump is replaced, in a copy of the sources, by what it does to the
stack when the digit is 0: the entry is popped, and the 15 steps follow. geas must then have nothing to say of the
copy. The copy is not code to run.

    python3 units/slhdsa2_comments.py        (GEAS is the assembler, as for tools/pq.py)
"""

import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pq

CORE = "src/slhdsa/geas/lib/SLHDSA2Core.eas"
PROGRAMS = ["src/slhdsa/geas/SLHDSA128s2.eas", "src/slhdsa/geas/SLHDSA128s2I.eas"]


def linear(text):
    """`text` with the jump into a ladder replaced by a pop of the entry, and how many there were."""
    return re.subn(r"^    pc +; \[pc, entry, (?P<rest>[^\]\n]*)\]\n    add +; .*\n    jump +; \[(?P=rest)\]\n",
                   lambda m: "    pop ; [%s]\n" % m["rest"], text, flags=re.M)


def main():
    with tempfile.TemporaryDirectory() as copy:
        text, jumps = linear(open(os.path.join(ROOT, CORE)).read())
        assert jumps == 1, "%d jumps into a ladder in the core, and not one" % jumps
        os.makedirs(os.path.dirname(os.path.join(copy, CORE)))
        open(os.path.join(copy, CORE), "w").write(text)
        for path in PROGRAMS:
            open(os.path.join(copy, path), "w").write(open(os.path.join(ROOT, path)).read())
            run = subprocess.run([pq.GEAS, "-a", path], capture_output=True, text=True, cwd=copy)
            assert run.returncode == 0 and not run.stderr, run.stderr or run.stdout[:2000]
            print("%s: every stack comment is as geas computes the stack" % path)


if __name__ == "__main__":
    main()
