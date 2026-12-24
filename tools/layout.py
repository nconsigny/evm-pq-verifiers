"""Where the sources are.

    src/SCHEME/geas/Name.eas      a program in geas, and Name.hex, its runtime code
    src/SCHEME/geas/lib/*.eas     what several programs include
    src/SCHEME/yul/Name.yul       its equivalent in Yul, where there is one, and Name.hex
    src/SCHEME/yul/lib/*.yul      what several include
    units/Name.eas                a part run alone, in geas; units/yul/Name.yul in Yul

SCHEME is mldsa, fndsa, slhdsa, shrincs or p521, and keccak for the permutation, which two schemes use. ML-DSA has a
folder for each parameter set, with its own geas/ and yul/: src/mldsa/44/geas/MLDSA44K.eas, src/mldsa/87/yul/MLDSA87J2.yul.
What the three sets share is beside them, in src/mldsa/geas/ and src/mldsa/yul/: the kernels MLDSAForward and
MLDSAForward2, and lib/.

The names of the files are unique across the schemes, and the scheme and the set of a file are read in its name, so
that a program is named without its folder everywhere (`tools/pq.py test MLDSA44`).
"""
import glob
import os
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PREFIXES = (("MLDSA", "mldsa"), ("FNDSA", "fndsa"), ("SLHDSA", "slhdsa"), ("SLHChain", "slhdsa"), ("Sha512", "slhdsa"), ("SHRINCS", "shrincs"),
            ("P521", "p521"), ("Keccak", "keccak"))
SCHEMES = ("mldsa", "fndsa", "slhdsa", "shrincs", "p521", "keccak")
LEVELS = ("MLDSA44", "MLDSA65", "MLDSA87")


def scheme_of(name):
    """The scheme of a program or of a file of a lib/, by its name."""
    for prefix, scheme in PREFIXES:
        if os.path.basename(name).startswith(prefix):
            return scheme
    raise KeyError("no scheme for %s" % name)


def level_of(name):
    """The folder of a program under its scheme, above geas/ or yul/, with its `/`: the parameter set of an ML-DSA
    program, "44/", "65/" or "87/", and nothing for the other programs."""
    name = os.path.basename(name)
    return name[5:7] + "/" if name.startswith(LEVELS) else ""


def geas(name):
    """The path of a program in geas, from the root, without its extension."""
    return "src/%s/%sgeas/%s" % (scheme_of(name), level_of(name), name)


def geas_lib(name):
    """The path of a file that programs in geas include, from the root, without its extension."""
    return "src/%s/geas/lib/%s" % (scheme_of(name), name)


def yul(name):
    return "src/%s/%syul/%s" % (scheme_of(name), level_of(name), name)


def yul_lib(name):
    return "src/%s/yul/lib/%s" % (scheme_of(name), name)


def files(language, extension):
    """The paths of the programs of a language ("geas" or "yul"), or of their codes: every file with that extension
    in src/SCHEME/`language`/ and in that of each parameter set, src/SCHEME/NN/`language`/, not in lib/."""
    return sorted(glob.glob(os.path.join(ROOT, "src", "*", language, "*" + extension))
                  + glob.glob(os.path.join(ROOT, "src", "*", "[0-9]*", language, "*" + extension)))


def geas_programs():
    return sorted(os.path.basename(path)[:-4] for path in files("geas", ".eas"))


def yul_programs():
    return sorted(os.path.basename(path)[:-4] for path in files("yul", ".yul"))


def copy_geas(to, units=False):
    """A copy of the geas sources under `to`, in the same places (src/, and units/ if asked), for a test that changes
    one and assembles it there: geas takes no file outside the directory it runs in, and the includes are relative."""
    shutil.copytree(os.path.join(ROOT, "src"), os.path.join(to, "src"), ignore=lambda d, names: [n for n in names if n.endswith((".hex", ".yul")) or n == "yul"])
    if units:
        os.makedirs(os.path.join(to, "units"))
        for path in glob.glob(os.path.join(ROOT, "units", "*.eas")):
            shutil.copy(path, os.path.join(to, "units"))
