"""Has geas check every stack comment of src/p521/geas/P521H.eas and of the routines that it places, those of
src/p521/geas/lib/P521HField.eas and those of src/p521/geas/lib/P521Field.eas (Double, AddMixed, IsZero, Multiply).

geas's stack checker follows `jump @Label` inside one document and nothing else. It does not follow a routine: a
routine is entered by a jump from another document (a macro of a library is a document of its own), and it comes
back by a jump to a place that was pushed, the label after the call or, for a load of a point, the routine that
uses the point, which comes back in its turn. Of the program it reads the code before the first call; of a
library, the first routine. Here the sources are made one document in which nothing of that is left:

  - the macros that the program places are put where it places them, so that every label is in one document;
  - a call, `jump @Routine` with the place to come back to in its stack comment, becomes what the routine does to
    the stack, as its label and its returns say it: the words it takes are popped, those it leaves are pushed, and
    a jump goes to the place to come back to (or the same is done again for the routine that is there);
  - a return, `jump` with no label, becomes a jump to a label that declares the stack the return's comment has: a
    label's comment must be the whole stack, so a word left under what a routine returns is an error;
  - every routine is reached, from the start of the document, with the stack that its label declares.

geas must then have nothing to say of the copy. The script also counts, for every instruction, the words that it
takes and leaves, and compares with the number of words of its comment: a comment may not leave out the bottom of
the stack. The copy is not code to run.

    python3 units/p521h_comments.py        (GEAS is the assembler, as for tools/pq.py)
"""

import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pq

PROGRAM, FIELD, HFIELD = "src/p521/geas/P521H.eas", "src/p521/geas/lib/P521Field.eas", "src/p521/geas/lib/P521HField.eas"
PLACED = [("P521HParts", PROGRAM), ("P521Mixed", FIELD), ("P521Core", FIELD), ("P521Zero", FIELD), ("P521HRoutines", HFIELD),
          ("P521Table", FIELD), ("P521HTable", HFIELD)]

# A routine: the words that its label declares, the last being the place it comes back to, and how many it leaves.
ROUTINES = {"ADouble": (["ptr", "ret"], 1), "APlus": (["ptr", "ret"], 1), "AAdd": (["ptr", "ret"], 1), "ADoubleAdd": (["ptr", "ret"], 1),
            "LoadG1": (["u", "ret"], 0), "LoadG0": (["u", "ret"], 0), "LoadQ": (["u", "ret"], 0),
            "Table": (["fwd", "ptr", "ret"], 1), "OnCurve": (["ret"], 0),
            "Double": (["ret"], 0), "AddMixed": (["ret"], 0), "IsZero": (["ret"], 1), "Multiply": (["ret"], 0)}

# What an instruction takes and leaves, for the count of words.
EFFECT = {"add": (2, 1), "sub": (2, 1), "mul": (2, 1), "and": (2, 1), "or": (2, 1), "xor": (2, 1), "shl": (2, 1), "shr": (2, 1),
          "sar": (2, 1), "lt": (2, 1), "gt": (2, 1), "eq": (2, 1), "byte": (2, 1), "iszero": (1, 1), "not": (1, 1), "mload": (1, 1),
          "calldataload": (1, 1), "mstore": (2, 0), "mstore8": (2, 0), "pop": (1, 0), "mcopy": (3, 0), "calldatacopy": (3, 0),
          "codecopy": (3, 0), "calldatasize": (0, 1), "revert": (2, 0), "return": (2, 0), "stop": (0, 0), "push": (0, 1)}
LINE = re.compile(r"^    (?P<op>[a-z0-9]+)(?P<arg> [^;]*?)? *; \[(?P<stack>.*)\]$")
LABEL = re.compile(r"^(?P<name>\w+): *; \[(?P<stack>.*)\]$")


def items(text):
    """The words of a stack comment: split at the commas that are not inside brackets."""
    out, depth, word = [], 0, ""
    for ch in text:
        if ch == "," and depth == 0:
            out.append(word.strip())
            word = ""
        else:
            depth += ch in "([" and 1 or ch in ")]" and -1 or 0
            word += ch
    if word.strip():
        out.append(word.strip())
    return out


def body(text, macro):
    found = re.search(r"^#define %" + macro + r" \{[^\n]*\n(.*?)^\}", text, re.M | re.S)
    assert found, "no macro %" + macro
    return found.group(1)


def flat():
    """The program and what it places, as one document, before the calls and the returns are changed."""
    sources = {path: open(os.path.join(ROOT, path)).read() for path in (PROGRAM, FIELD, HFIELD)}
    program = sources[PROGRAM]
    out = ['#pragma target "cancun"', ""]
    for path in (FIELD, HFIELD, PROGRAM):
        out += re.findall(r"^#define \w+ = [^\n]*$", sources[path], re.M)
    end = program.index("\n}\n", program.index("#define %P521HParts")) + 3
    main = program[end:]
    placed = re.findall(r"^    %(\w+)$", main, re.M)
    assert placed == [name for name, path in PLACED], placed
    out.append(main[:main.index("    %" + placed[0])])
    for name, path in PLACED:
        out.append(body(sources[path], name))
    return "\n".join(out)


def linear(text):
    """`text` with each call, each return and each routine's entry changed, and the number of each."""
    lines, out, calls, returns, exits = text.split("\n"), [], 0, 0, []
    current = None
    for line in lines:
        label = LABEL.match(line)
        if label and label["name"] in ROUTINES:
            current = label["name"]
            assert items(label["stack"]) == ROUTINES[current][0], "%s declares %s" % (current, label["stack"])
        found = LINE.match(line)
        if not found or found["op"] != "jump":
            out.append(line)
            continue
        stack, target = items(found["stack"]), (found["arg"] or "").strip()
        if not target:                                  # a return: the place was popped, the comment is what is left
            assert current, line
            assert len(stack) == ROUTINES[current][1], "%s returns %s" % (current, found["stack"])
            returns += 1
            name = "Exit%d" % returns
            exits.append((name, stack))
            out.append("    pop ; [%s]" % ", ".join(stack))     # the place to come back to, which the jump took
            out.append("    jump @%s ; [%s]" % (name, ", ".join(stack)))
            continue
        name = target.lstrip("@")
        if name not in ROUTINES or not stack[len(ROUTINES[name][0]) - 1].startswith("@"):
            out.append(line)                            # a jump inside a routine, or to a routine that comes back for this one
            continue
        calls += 1
        while name in ROUTINES:                         # the routine, and the one that it comes back in, if it is one
            taken, left = ROUTINES[name]
            back = stack[len(taken) - 1]
            assert back.startswith("@"), "%s is not called with a place to come back to: %s" % (name, line)
            for _ in taken:
                stack = stack[1:]
                out.append("    pop ; [%s]" % ", ".join(stack))
            for n in range(left):
                stack = ["out%d" % n] + stack if left > 1 else [result_name(name)] + stack
                out.append("    push 0 ; [%s]" % ", ".join(stack))
            name = back[1:]
        out.append("    jump @%s ; [%s]" % (name, ", ".join(stack)))
    return "\n".join(out), calls, returns, exits


def result_name(routine):
    return "zero" if routine == "IsZero" else "ptr"


def reached(text, exits):
    """The document with, at its start, a jump to each routine through a stub that pushes what its label declares,
    and at its end the stubs and the labels of the returns."""
    head, stubs = [], []
    for name, (taken, left) in ROUTINES.items():
        head += ["    push 0 ; [0]", "    jumpi @Stub%s ; []" % name]
        stubs.append("Stub%s: ; []" % name)
        for n in range(len(taken) - 1, -1, -1):
            stubs.append("    push 0 ; [%s]" % ", ".join(taken[n:]))
        stubs.append("    jump @%s ; [%s]" % (name, ", ".join(taken)))
    for name, stack in exits:
        stubs += ["%s: ; [%s]" % (name, ", ".join(stack)), "    stop ; [%s]" % ", ".join(stack)]
    start = text.index("\n\n", text.rindex("#define ")) + 2
    return text[:start] + "\n".join(head) + "\n" + text[start:] + "\n" + "\n".join(stubs) + "\n"


def counted(text):
    """Every instruction's comment has as many words as the stack has after it: the stack before it is that of the
    comment of the line before, or of the label. Returns the number of instructions."""
    before, count = None, 0
    for number, line in enumerate(text.split("\n"), 1):
        label = LABEL.match(line)
        if label:
            before = None if ".." in label["stack"] else len(items(label["stack"]))
            continue
        found = LINE.match(line)
        if not found:
            assert not line.startswith("    ") or line.strip().startswith(";;") or not line.strip(), "line %d is not read: %s" % (number, line)
            continue
        op, arg, stack = found["op"], (found["arg"] or "").strip(), items(found["stack"])
        count += 1
        if op.startswith("dup"):
            taken, left = 0, 1
            assert before is None or before >= int(op[3:]), "line %d: %s" % (number, line)
        elif op.startswith("swap"):
            taken, left = 0, 0
            assert before is None or before > int(op[4:]), "line %d: %s" % (number, line)
        elif op in ("jump", "jumpi"):
            taken, left = (op == "jumpi") + (not arg), 0
        else:
            assert op in EFFECT, "line %d: the instruction %s is not known" % (number, op)
            taken, left = EFFECT[op]
        if ".." in found["stack"]:
            before = None
            continue
        if before is not None:
            assert before >= taken and before - taken + left == len(stack), "line %d: %d words before, %d after: %s" % (number, before, len(stack), line)
        before = len(stack)
        if op in ("jump", "return", "revert", "stop"):
            before = None
    return count


def main():
    text, calls, returns, exits = linear(flat())
    text = reached(text, exits)
    instructions = counted(text)
    with tempfile.TemporaryDirectory() as copy:
        path = os.path.join(copy, "P521H.eas")
        open(path, "w").write(text)
        if len(sys.argv) > 1:
            open(sys.argv[1], "w").write(text)
        run = subprocess.run([pq.GEAS, "-a", "P521H.eas"], capture_output=True, text=True, cwd=copy)
        assert run.returncode == 0 and not run.stderr, run.stderr[:3000] or run.stdout[:2000]
    print("src/p521/geas/P521H.eas and what it places: %d instructions, %d calls and %d returns made jumps that geas follows, %d routines reached"
          % (instructions, calls, returns, len(ROUTINES)))
    print("every stack comment is as geas computes the stack, and has every word of it")


if __name__ == "__main__":
    main()
