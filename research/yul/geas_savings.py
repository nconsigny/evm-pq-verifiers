"""What the Yul equivalents taught about the geas: changes to src/, each made on a copy, assembled, run on the vectors of
the programs it touches, with the gas that it saves. src/ itself is not written.

    python3 research/yul/geas_savings.py [keccak1x | fndsa | mldsa | sha512 ..]      all of them, at the same time, if none is named

  keccak1x   without the two writes of zeros at 88 and 504 in the entry of src/lib/Keccak1x.eas, on which nothing seems to
             depend (tested; and they are at those addresses wherever the state is, which its header does not say)
  fndsa      src/lib/FNDSACore.eas: a half block of the transforms ends by `a & hb` and not `a & (hb - 1)`; and a constant is
             subtracted by adding its opposite
  mldsa      the J2 programs: z written at `msize`; one shift for the checks of the junctions; w1's lanes turned four a turn
  sha512     src/lib/Sha512.eas: h kept on top of the stack and added to; and Maj from the xor kept from the round before

The edits find their place by the text of src/: they fail, and say so, if it has changed there."""
import concurrent.futures, os, re, shutil, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pq, yul


def built(name, edits):
    """The code of src/`name`.eas on a copy of src/ where each (file, change) of `edits` is made."""
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copytree(os.path.join(ROOT, "src"), os.path.join(tmp, "src"), ignore=shutil.ignore_patterns("*.hex"))
        for file, change in edits:
            path = os.path.join(tmp, "src", file)
            text = change(open(path).read())
            open(path, "w").write(text)
        run = subprocess.run([pq.GEAS, "-a", "src/" + name + ".eas"], capture_output=True, text=True, cwd=tmp)
        assert re.fullmatch("[0-9a-f]+", run.stdout.strip()), run.stderr[-800:]
        return run.stdout.strip()


def told(name, variants):
    """For each variant, {what: edits}: the bytes, the mean gas of the valid vectors, the wrong answers."""
    cases, lines, base = yul.cases_of(name), [], None
    for what, edits in {"as it is": [], **variants}.items():
        code = built(name, edits)
        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            runs = list(pool.map(lambda c: pq.run(code, c[1], accounts=c[2]), cases))
        gas = [g for (_, g), c in zip(runs, cases) if c[0]["valid"]]
        mean, wrong = sum(gas) / len(gas), sum(o != yul.wanted(c[0]) for (o, _), c in zip(runs, cases))
        base = base or mean
        lines.append("%-12s %-34s %6d bytes %10.0f gas %+8.0f  %d of %d vectors wrong" % (name, what, len(code) // 2, mean, mean - base, wrong, len(cases)))
    return lines


# ---------------------------------------------------------------------------------------------------------------------
# Keccak1x and FN-DSA.

def no_zeros(t):
    t, n = re.subn(r"    push (192|288) [^\n]*\n    calldatasize[^\n]*\n    push (88|504) [^\n]*\n    calldatacopy[^\n]*\n", "", t)
    assert n == 2, "the two writes are not there"
    return t


def fndsa(t):
    t = strip(t)
    t, n = re.subn(r"push ([^\n]+)\n\s*swap1\s*\n\s*sub\s*\n", lambda m: "push (1 << 256) - (%s)\n    add\n" % m.group(1), t)
    t, k = re.subn(r"dup4\s*\n\s*push \(1 << 256\) - \(1\)\s*\n\s*add\s*\n\s*and\s*\n(\s*)jumpi @pair", "dup4\n    and\n    iszero\n    jumpi @pair", t)
    assert (n, k) == (15, 2), (n, k)
    return t


# ---------------------------------------------------------------------------------------------------------------------
# ML-DSA, the J2 programs (edits found by the task that wrote their Yul).

def strip(t): return re.sub(r'[ \t]*;.*','',t)
def once(t,a,b,n=1):
    assert t.count(a)==n,(t.count(a),a); return t.replace(a,b)
def msize(t):
    i=t.index('#define %ZGroup('); j=t.index('#define %ZPoly('); u=strip(t[i:j])
    # the words of a window, and the last word: at the frontier
    u,n=re.subn(r'    dup4\n    push (?:96\*\$g(?: \+ \d+)?|32|64)\n    add\n    mstore\n','    msize\n    mstore\n',u); assert n==5,n
    u=once(u,'    dup4\n    mstore\n','    msize\n    mstore\n')
    # src is one place nearer
    u=once(u,'    dup3\n    calldataload\n','    dup2\n    calldataload\n')
    u=once(u,'    dup3\n    push Z_WINDOW*$g\n','    dup2\n    push Z_WINDOW*$g\n')
    u=once(u,'    dup4\n    push Z_WINDOW*$g + 2\n','    dup3\n    push Z_WINDOW*$g + 2\n')
    u=once(u,'    dup4\n    push 2\n','    dup3\n    push 2\n')
    a=u.index('ZDecode:'); b=u.index('ZChunk:')
    u=u[:a]+'ZDecode:\n    dup1\n    push Z_WINDOW * 21\n    add\n    swap2\n'+u[b:]
    a=u.index('%ZGroup(6)\n')+len('%ZGroup(6)\n'); b=u.index('    jumpi @ZChunk\n')
    u=u[:a]+'    swap1\n    push 7 * Z_WINDOW\n    add\n    swap1\n    dup3\n    dup3\n    xor\n'+u[b:]
    u=once(u,'    dup3\n    push Z_TAIL\n','    dup2\n    push Z_TAIL\n'); u=once(u,'    dup4\n    push Z_TAIL + 2\n','    dup3\n    push Z_TAIL + 2\n')
    a=u.index('    dup3\n    mstore\n    swap3\n    pop\n    pop\n    pop\n    swap1\n    jump\n'); 
    u=u[:a]+'    msize\n    mstore\n    swap2\n    pop\n    pop\n    swap1\n    jump\n}\n\n'
    t=t[:i]+u+t[j:]
    return re.sub(r'    push ZS \+ PLACE\*\$n \+ POLY_AT[^\n]*\n    jump @ZDecode[^\n]*\n','    jump @ZDecode\n',t,count=1)
def touch(t):
    t,n=re.subn(r'    push 0 +; \[bad\]\n    %ZPolys','    push ZS - 32\n    mload\n    pop\n    push 0\n    %ZPolys',t); assert n==1; return t
def shift3(t):
    t,n=re.subn(r'    push 192 [^\n]*\n    shl [^\n]*\n    or [^\n]*\n(?=})','    or\n',t); assert n==2,n
    return re.sub(r'(    %JCheckAOver\(24\))[^\n]*\n',r'\1\n    push 192\n    shl\n',t)
def turn4(t):
    a=t.index('    dup1',t.index('\nturn:')); b=t.index('    dup1',t.index('%JTurnStore',a)); u=strip(t[a:b]); return t[:a]+u*4+t[b:]
def shift(t):
    t,n=re.subn(r'    push 64 [^\n]*\n    shl [^\n]*\n    or [^\n]*; \[differ','    or                                   ; [differ',t); assert n==2,n
    return once(t,'    %JCheckOver(24)                      ; [differ, M0, M1, M2, ..]\n','    %JCheckOver(24)\n    push 64\n    shl\n')


# ---------------------------------------------------------------------------------------------------------------------
# SHA-512: the 80 rounds written again.

def sha512(cached):
    src = open(os.path.join(ROOT, "src", "lib", "Sha512.eas")).read()
    K=[re.search(r'%%round%d\((0x[0-9a-f]+), %d\)'%(t%8,t),src).group(1) for t in range(80)]
    def rounds(cached,first=True):
        st=(['h'] if first else [])+list('abcdefg')+([] if first else ['h'])+(['Y'] if cached else [])+['M','C','back']; o=[]
        def dup(n): i=st.index(n)+1; assert i<=16; o.append('dup%d'%i); st.insert(0,n if n in 'abcdefgh' else n)
        def op(name,n=2): o.append(name); del st[:n]; st.insert(0,'t')
        def push(x): o.append('push %s'%x); st.insert(0,'t')
        def swap(i): o.append('swap%d'%i); st[0],st[i]=st[i],st[0]
        def sig(v,s1,s2,s3):
            dup(v); st[0]='t'; dup('M'); st[0]='t'; op('and'); dup('C'); st[0]='t'; op('mul'); o.append('dup1'); st.insert(0,'t')
            push(s1); op('shr'); o.append('dup2'); st.insert(0,'t'); op('xor'); push(s2); op('shr'); op('xor'); push(s3); op('shr')
        def d(v): dup(v); st[0]='t'
        if cached: d('b'); d('c'); op('xor'); i=st.index('Y'); swap(i); st[i]='Y'; o.append('pop'); st.pop(0)
        for t in range(80):
            if first: st[0]='acc'
            sig('e',23,4,14)
            if first: op('add'); st[0]='acc'
            d('f'); d('g'); op('xor'); d('e'); op('and'); d('g'); op('xor'); op('add')
            push(K[t]); op('add'); push('SHA_W + 16 * %d - 16'%t); o.append('mload'); op('add')
            if not first: d('h'); op('add')
            st[0]='acc'
            i=st.index('d'); swap(i); o.append('dup%d'%(i+1)); st.insert(0,'t'); op('add'); swap(i); st[0]='acc'; st[i]='d'
            sig('a',5,6,28); op('add'); st[0]='acc'
            if cached:
                d('a'); d('b'); op('xor'); o.append('dup1'); st.insert(0,'t'); i=st.index('Y'); swap(i); st[i]='Y'; st[0]='t'; op('and'); d('b'); op('xor')
            else:
                d('a'); d('b'); op('and'); d('a'); d('b'); op('or'); d('c'); op('and'); op('or')
            op('add')
            ren=dict(zip('abcdefg','bcdefgh'))
            if first:
                st[:]=['a']+[ren.get(x,x) for x in st[1:]]
                if t<79: swap(st.index('h'))
            else:
                i=st.index('h'); swap(i); o.append('pop'); x=st.pop(0); st[i-1]='A'; st[:]=['a' if x=='A' else ren.get(x,x) for x in st]
        return o,st
    def lib(cached,first):
        o,st=rounds(cached,first)
        i=src.index('    push SHA_ST + 32*7                  ; [at, M, C, back]'); j=src.index('    ;; each word of the state, plus what it was')
        k=src.index('\n',src.index('mstore                              ; [M, C, back]',j)) if 'mstore                              ; [M, C, back]' in src[j:] else None
        tail=src[k:]
        start=(['h'] if first else [])+list('abcdefg')+([] if first else ['h'])
        load=(['push 0'] if cached else [])+sum([['push SHA_ST + 32*%d'%'abcdefgh'.index(x),'mload'] for x in reversed(start)],[])
        end=[]
        for n,x in enumerate(st[:-3]):
            if x=='Y': end.append('pop'); continue
            left=len(st)-3-n
            end+=['push SHA_ST + 32*%d'%'abcdefgh'.index(x),'mload','add','dup%d'%(left+1),'and','push SHA_ST + 32*%d'%'abcdefgh'.index(x),'mstore']
        return src[:i]+'\n'.join('    '+l for l in load+o+end)+tail
    return lambda t: strip(lib(cached, 1))


JOBS = {
    "keccak1x": lambda: [("FNDSA512", {"no writes of zeros": [("lib/Keccak1x.eas", no_zeros)]})],
    "fndsa": lambda: [(n, {"both": [("lib/FNDSACore.eas", fndsa)], "both, and no writes of zeros": [("lib/FNDSACore.eas", fndsa), ("lib/Keccak1x.eas", no_zeros)]}) for n in ("FNDSA512", "FNDSA1024")],
    "mldsa": lambda: [mldsa(n) for n in ("MLDSA44J2", "MLDSA65J2", "MLDSA87J2")],
    "sha512": lambda: [("SLHDSA192s", {"h on top": [("lib/Sha512.eas", sha512(0))], "h on top, and the xor kept": [("lib/Sha512.eas", sha512(1))]})],
}


def mldsa(name):
    plan, checks = ("lib/MLDSAJThree.eas", shift3) if "87" in name else ("lib/MLDSAJTwo.eas", shift)
    z, one, turn = [("lib/MLDSAKCore.eas", msize), (plan, touch)], [(plan, checks)], [("lib/MLDSAJCore.eas", turn4)]
    return name, {"z at msize": z, "one shift": one, "lanes by four": turn, "the three": z + one + turn}


if __name__ == "__main__":
    jobs = [job for name in sys.argv[1:] or JOBS for job in JOBS[name]()]
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        for lines in pool.map(lambda job: told(*job), jobs):
            print("\n".join(lines), flush=True)
