"""Where the sources are.

    src/SCHEME/geas/Name.eas      a program in geas, and Name.hex, its runtime code
    src/SCHEME/geas/lib/*.eas     what several programs include
    src/SCHEME/yul/Name.yul       its equivalent in Yul, where there is one, and Name.hex
    src/SCHEME/yul/lib/*.yul      what several include
    units/Name.eas                a part run alone, in geas; units/yul/Name.yul in Yul

SCHEME is mldsa, fndsa, slhdsa, shrincs or p521, and keccak for the permutation, which two schemes use. The names of
the files are unique across the schemes, and the scheme of a file is read in its name, so that a program is named
without its folder everywhere (`tools/pq.py test MLDSA44`).
"""
import glob
import os
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PREFIXES = (("MLDSA", "mldsa"), ("FNDSA", "fndsa"), ("SLHDSA", "slhdsa"), ("SLHChain", "slhdsa"), ("Sha512", "slhdsa"), ("SHRINCS", "shrincs"),
            ("P521", "p521"), ("Keccak", "keccak"))
SCHEMES = ("mldsa", "fndsa", "slhdsa", "shrincs", "p521", "keccak")


def scheme_of(name):
    """The scheme of a program or of a file of a lib/, by its name."""
    for prefix, scheme in PREFIXES:
        if os.path.basename(name).startswith(prefix):
            return scheme
    raise KeyError("no scheme for %s" % name)


def geas(name):
    """The path of a program in geas, from the root, without its extension."""
    return "src/%s/geas/%s" % (scheme_of(name), name)


def geas_lib(name):
    """The path of a file that programs in geas include, from the root, without its extension."""
    return "src/%s/geas/lib/%s" % (scheme_of(name), name)


def yul(name):
    return "src/%s/yul/%s" % (scheme_of(name), name)


def yul_lib(name):
    return "src/%s/yul/lib/%s" % (scheme_of(name), name)


def geas_programs():
    return sorted(os.path.basename(path)[:-4] for path in glob.glob(os.path.join(ROOT, "src", "*", "geas", "*.eas")))


def copy_geas(to, units=False):
    """A copy of the geas sources under `to`, in the same places (src/, and units/ if asked), for a test that changes
    one and assembles it there: geas takes no file outside the directory it runs in, and the includes are relative."""
    shutil.copytree(os.path.join(ROOT, "src"), os.path.join(to, "src"), ignore=lambda d, names: [n for n in names if n.endswith((".hex", ".yul")) or n == "yul"])
    if units:
        os.makedirs(os.path.join(to, "units"))
        for path in glob.glob(os.path.join(ROOT, "units", "*.eas")):
            shutil.copy(path, os.path.join(to, "units"))
