// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

interface Vm {
    function readFile(string calldata path) external view returns (string memory);
    function readLine(string calldata path) external view returns (string memory);
    function parseBytes(string calldata text) external pure returns (bytes memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function parseJsonBool(string calldata json, string calldata key) external pure returns (bool);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function keyExistsJson(string calldata json, string calldata key) external view returns (bool);
    function toString(uint256 value) external pure returns (string memory);
    function etch(address target, bytes calldata code) external;
}

/// Every verifier of src/, deployed as its code is in src/SCHEME/geas/Name.hex and called on each vector of
/// vectors/Name.json: it must return the word 1 for the valid ones, and revert with the word 0 for the others. The
/// gas logged is that of the call from this contract, the account being warm.
contract VerifiersTest {
    event log_named_uint(string key, uint256 val);

    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// The file of the code of a program, src/SCHEME/geas/Name.hex, and src/mldsa/44/geas/Name.hex for the ML-DSA
    /// programs of a parameter set: the scheme and the set are read in the name, as tools/layout.py reads them.
    function hexFile(string memory name) internal pure returns (string memory) {
        bytes memory n = bytes(name);
        string memory scheme = starts(n, "MLDSA") ? "mldsa" : starts(n, "FNDSA") ? "fndsa" : starts(n, "SLHDSA") ? "slhdsa"
            : starts(n, "SHRINCS") ? "shrincs" : starts(n, "P521") ? "p521" : "keccak";
        string memory level = starts(n, "MLDSA44") ? "44/" : starts(n, "MLDSA65") ? "65/" : starts(n, "MLDSA87") ? "87/" : "";
        return string.concat("src/", scheme, "/", level, "geas/", name, ".hex");
    }

    function starts(bytes memory name, bytes memory prefix) internal pure returns (bool) {
        if (name.length < prefix.length) return false;
        for (uint256 i = 0; i < prefix.length; i++) if (name[i] != prefix[i]) return false;
        return true;
    }

    function check(string memory name) internal {
        checkOn(name, name);
    }

    /// The verifier `name` on the vectors of vectors/`file`.json: those of another verifier that takes the same call.
    function checkOn(string memory name, string memory file) internal {
        address verifier = address(uint160(uint256(keccak256(bytes(name)))));
        vm.etch(verifier, vm.parseBytes(string.concat("0x", vm.readLine(hexFile(name)))));
        string memory json = vm.readFile(string.concat("vectors/", file, ".json"));
        uint256 most;
        uint256 least = type(uint256).max;
        uint256 count;
        for (; vm.keyExistsJson(json, at(count, "")); count++) {
            bytes memory input = vm.keyExistsJson(json, at(count, ".input"))
                ? hexOf(json, at(count, ".input"))
                : bytes.concat(keyOf(json, count), hexOf(json, at(count, ".sig")), hintOf(json, count), hexOf(json, at(count, ".msg")));
            bool valid = vm.parseJsonBool(json, at(count, ".valid"));
            uint256 before = gasleft();
            (bool ok, bytes memory out) = verifier.staticcall(input);
            uint256 used = before - gasleft();
            require(out.length == 32, string.concat(name, ": no answer to ", vm.parseJsonString(json, at(count, ".name"))));
            require(ok == valid && uint256(bytes32(out)) == (valid ? 1 : 0), string.concat(name, ": wrong answer to ", vm.parseJsonString(json, at(count, ".name"))));
            if (valid && used > most) most = used;
            if (valid && used < least) least = used;
        }
        require(count > 0 && most > 0, string.concat(name, ": no valid vector"));
        emit log_named_uint(string.concat(name, ": vectors"), count);
        emit log_named_uint(string.concat(name, ": least gas of a valid signature"), least);
        emit log_named_uint(string.concat(name, ": most gas of a valid signature"), most);
    }

    /// The key of a vector: its "pk", or that of the vector whose index is its "key".
    function keyOf(string memory json, uint256 i) internal view returns (bytes memory) {
        if (vm.keyExistsJson(json, at(i, ".pk"))) return hexOf(json, at(i, ".pk"));
        return hexOf(json, at(vm.parseJsonUint(json, at(i, ".key")), ".pk"));
    }

    /// The hint of a vector of a program that takes one, after the signature and before the message: its "hint".
    function hintOf(string memory json, uint256 i) internal view returns (bytes memory) {
        if (vm.keyExistsJson(json, at(i, ".hint"))) return hexOf(json, at(i, ".hint"));
        return "";
    }

    function hexOf(string memory json, string memory key) internal pure returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", vm.parseJsonString(json, key)));
    }

    function at(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat("[", vm.toString(i), "]", field);
    }

    /// A kernel of a verifier that has some: the code of its file (hexFile), at the address at which the deterministic
    /// deployer creates it by CREATE2 with the salt 0 (tools/kernels.py). The verifier names it by that address.
    function kernel(string memory name) internal {
        bytes memory code = vm.parseBytes(string.concat("0x", vm.readLine(hexFile(name))));
        bytes memory creation = bytes.concat(hex"61", bytes2(uint16(code.length)), hex"80600a5f395ff3", code);
        address deployer = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
        vm.etch(address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), deployer, bytes32(0), keccak256(creation)))))), code);
    }

    /// A verifier that calls kernels, on its vectors, the kernels being there.
    function checkWithKernels(string memory name, string memory matrix) internal {
        kernel("MLDSAForward");
        kernel(matrix);
        check(name);
    }

    /// A verifier that reads its key in the code of contracts (src/mldsa/geas/lib/MLDSAKeyCode.eas, tools/keyblob.py), on its
    /// vectors, its kernels being there. `cuts` is the bytes of each chunk of an expanded key of its set. An entry
    /// {"vectors": "Other"} of its list stands for the vectors of vectors/Other.json, each run on this verifier.
    function checkCodeKey(string memory name, string memory matrix, uint256[] memory cuts) internal {
        kernel("MLDSAForward");
        kernel(matrix);
        address verifier = address(uint160(uint256(keccak256(bytes(name)))));
        vm.etch(verifier, vm.parseBytes(string.concat("0x", vm.readLine(hexFile(name)))));
        string memory json = vm.readFile(string.concat("vectors/", name, ".json"));
        uint256[3] memory seen = [uint256(0), type(uint256).max, 0];      // the vectors run, the least and the most gas of a valid one
        for (uint256 i = 0; vm.keyExistsJson(json, at(i, "")); i++) {
            if (vm.keyExistsJson(json, at(i, ".vectors"))) {
                string memory other = vm.readFile(string.concat("vectors/", vm.parseJsonString(json, at(i, ".vectors")), ".json"));
                for (uint256 j = 0; vm.keyExistsJson(other, at(j, "")); j++) runCodeKey(verifier, name, other, j, cuts, seen);
            } else {
                runCodeKey(verifier, name, json, i, cuts, seen);
            }
        }
        require(seen[0] > 0 && seen[2] > 0, string.concat(name, ": no valid vector"));
        emit log_named_uint(string.concat(name, ": vectors"), seen[0]);
        emit log_named_uint(string.concat(name, ": least gas of a valid signature"), seen[1]);
        emit log_named_uint(string.concat(name, ": most gas of a valid signature"), seen[2]);
    }

    /// The vector i of a list, on a verifier whose key is in the code of contracts: the contracts of its key are
    /// put where the tests put them, and their addresses are the start of the input, in the place of the key.
    function runCodeKey(address verifier, string memory name, string memory json, uint256 i, uint256[] memory cuts, uint256[3] memory seen) internal {
        bytes memory addresses = place(json, i, cuts);
        bytes memory input = vm.keyExistsJson(json, at(i, ".input"))
            ? hexOf(json, at(i, ".input"))
            : bytes.concat(addresses, hexOf(json, at(i, ".sig")), hintOf(json, i), hexOf(json, at(i, ".msg")));
        bool valid = vm.parseJsonBool(json, at(i, ".valid"));
        uint256 before = gasleft();
        (bool ok, bytes memory out) = verifier.staticcall(input);
        uint256 used = before - gasleft();
        require(out.length == 32, string.concat(name, ": no answer to ", vm.parseJsonString(json, at(i, ".name"))));
        require(ok == valid && uint256(bytes32(out)) == (valid ? 1 : 0), string.concat(name, ": wrong answer to ", vm.parseJsonString(json, at(i, ".name"))));
        seen[0]++;
        if (valid && used < seen[1]) seen[1] = used;
        if (valid && used > seen[2]) seen[2] = used;
    }

    /// The contracts of the key of a vector, and their addresses, 20 bytes each, in order: those of the chunks of
    /// its key, or, if it has "codes", for each of them a contract of that code (none, if it is empty), or of the
    /// chunk i of its key if it is "#i". A vector with neither has none.
    function place(string memory json, uint256 i, uint256[] memory cuts) internal returns (bytes memory addresses) {
        bytes memory xpk = vm.keyExistsJson(json, at(i, ".pk")) || vm.keyExistsJson(json, at(i, ".key")) ? keyOf(json, i) : bytes("");
        if (vm.keyExistsJson(json, at(i, ".codes"))) {
            for (uint256 c = 0; vm.keyExistsJson(json, string.concat(at(i, ".codes["), vm.toString(c), "]")); c++) {
                string memory item = vm.parseJsonString(json, string.concat(at(i, ".codes["), vm.toString(c), "]"));
                bytes memory code = bytes(item).length > 0 && bytes(item)[0] == "#"
                    ? chunkCode(xpk, cuts, uint8(bytes(item)[1]) - 48)
                    : vm.parseBytes(string.concat("0x", item));
                addresses = bytes.concat(addresses, bytes20(put(code)));
            }
        } else if (xpk.length > 0) {
            for (uint256 c = 0; c < cuts.length; c++) addresses = bytes.concat(addresses, bytes20(put(chunkCode(xpk, cuts, c))));
        }
    }

    /// The code of the contract of the chunk c of an expanded key: the byte 0x00, then the chunk.
    function chunkCode(bytes memory xpk, uint256[] memory cuts, uint256 c) internal pure returns (bytes memory code) {
        uint256 from;
        for (uint256 j = 0; j < c; j++) from += cuts[j];
        require(from + cuts[c] <= xpk.length, "not an expanded key of the set");
        code = new bytes(1 + cuts[c]);
        uint256 size = cuts[c];
        assembly {
            mcopy(add(code, 33), add(add(xpk, 32), from), size)
        }
    }

    /// A contract of that code, where the tests put it: at the last 20 bytes of the Keccak-256 hash of the code.
    /// No contract, for no code.
    function put(bytes memory code) internal returns (address where) {
        where = address(uint160(uint256(keccak256(code))));
        if (code.length > 0) vm.etch(where, code);
    }

    function cut(uint256 a) internal pure returns (uint256[] memory cuts) {
        cuts = new uint256[](1);
        cuts[0] = a;
    }

    function cut(uint256 a, uint256 b) internal pure returns (uint256[] memory cuts) {
        cuts = new uint256[](2);
        (cuts[0], cuts[1]) = (a, b);
    }

    function cut(uint256 a, uint256 b, uint256 c) internal pure returns (uint256[] memory cuts) {
        cuts = new uint256[](3);
        (cuts[0], cuts[1], cuts[2]) = (a, b, c);
    }

    // ------------------------------------------------------------------------------------------------------------
    // The verifiers on the kernels MLDSAForward2 and MLDSA*Matrix2 (their names end with 2). Their expanded key
    // is another than that of the verifiers on the ported kernels (ref/mldsa_k2pk.py, ref/mldsa_kpk.py), and
    // their lists stand for those of the others: a vector that is written in a file of the other family has its
    // key made this family's before it is given (`rekey`, as ref/mldsa_rekey.py), and so has each of its codes
    // that is as long as a chunk and one byte. A vector can take its key in another file ("keyfile", "key") and
    // change bytes of it once it is this family's ("patch"): tools/pq.py says the same.

    /// What a run of such a verifier keeps: the verifier, the bytes of each chunk of a key if the key is in the
    /// code of contracts (none if it is in the input), the rows and columns of its matrix; the vectors run, the
    /// least and the most gas of a valid one; and the last file that a key was taken in.
    struct Two {
        address verifier;
        string name;
        uint256[] cuts;
        uint256 k;
        uint256 l;
        uint256 count;
        uint256 least;
        uint256 most;
        string keyfile;
        string keys;
        address made;
    }

    uint256 constant Q = 8380417;
    uint256 constant QUARTER = 6285313;     // 1/4 modulo Q

    function checkTwo(string memory name, string memory matrix, uint256[] memory cuts, uint256 k, uint256 l) internal {
        kernel("MLDSAForward2");
        kernel(matrix);
        Two memory t;
        (t.verifier, t.name, t.cuts, t.k, t.l, t.least) = (address(uint160(uint256(keccak256(bytes(name))))), name, cuts, k, l, type(uint256).max);
        vm.etch(t.verifier, vm.parseBytes(string.concat("0x", vm.readLine(hexFile(name)))));
        runFile(t, name);
        require(t.count > 0 && t.most > 0, string.concat(name, ": no valid vector"));
        emit log_named_uint(string.concat(name, ": vectors"), t.count);
        emit log_named_uint(string.concat(name, ": least gas of a valid signature"), t.least);
        emit log_named_uint(string.concat(name, ": most gas of a valid signature"), t.most);
    }

    /// Whether a file, or a program, is of the family whose names end with 2.
    function isTwo(string memory name) internal pure returns (bool) {
        bytes memory b = bytes(name);
        bytes1 last = b[b.length - 1];
        return last == "2" || ((last == "I" || last == "M") && b[b.length - 2] == "2");     // J2I, J2M: M' or mu given
    }

    /// The vectors of vectors/`file`.json on the verifier, and those of the files that its list stands for.
    function runFile(Two memory t, string memory file) internal {
        string memory json = vm.readFile(string.concat("vectors/", file, ".json"));
        for (uint256 i = 0; vm.keyExistsJson(json, at(i, "")); i++) {
            if (vm.keyExistsJson(json, at(i, ".vectors"))) runFile(t, vm.parseJsonString(json, at(i, ".vectors")));
            else runTwo(t, json, file, i);
        }
    }

    /// The vector i of a list, which is that of `file`.
    function runTwo(Two memory t, string memory json, string memory file, uint256 i) internal {
        bytes memory start;
        if (vm.keyExistsJson(json, at(i, ".spk"))) {
            start = fromStandard(t, hexOf(json, at(i, ".spk")));
        } else {
            bytes memory key = keyTwo(t, json, file, i);
            start = t.cuts.length == 0 ? key : placeTwo(t, json, i, key, !isTwo(file));
        }
        bytes memory input = vm.keyExistsJson(json, at(i, ".input"))
            ? hexOf(json, at(i, ".input"))
            : bytes.concat(start, hexOf(json, at(i, ".sig")), hintOf(json, i), hexOf(json, at(i, ".msg")));
        bool valid = vm.parseJsonBool(json, at(i, ".valid"));
        uint256 before = gasleft();
        (bool ok, bytes memory out) = t.verifier.staticcall(input);
        uint256 used = before - gasleft();
        require(out.length == 32, string.concat(t.name, ": no answer to ", vm.parseJsonString(json, at(i, ".name"))));
        require(ok == valid && uint256(bytes32(out)) == (valid ? 1 : 0), string.concat(t.name, ": wrong answer to ", vm.parseJsonString(json, at(i, ".name"))));
        t.count++;
        if (valid && used < t.least) t.least = used;
        if (valid && used > t.most) t.most = used;
    }

    /// What a verifier is given for a vector that has a standard public key ("spk"), made of it by the programs
    /// of this repository: the whole expanded key that MLDSA*Expand returns, for a verifier whose key is in its
    /// input; the addresses of the contracts that MLDSA*Register creates, one a chunk, for one whose key is in
    /// code. The kernel of the transforms, which both call, is there.
    function fromStandard(Two memory t, bytes memory spk) internal returns (bytes memory start) {
        uint256 chunks = t.k / 2 - 1;       // 1, 2, 3 for 4, 6, 8 rows
        if (t.made == address(0)) {
            bytes memory set = new bytes(7);
            for (uint256 j = 0; j < 7; j++) set[j] = bytes(t.name)[j];
            string memory program = string.concat(string(set), t.cuts.length == 0 ? "Expand" : "Register");
            t.made = address(uint160(uint256(keccak256(bytes(program)))));
            vm.etch(t.made, vm.parseBytes(string.concat("0x", vm.readLine(hexFile(program)))));
        }
        if (t.cuts.length == 0) {
            (bool ok, bytes memory out) = t.made.staticcall(bytes.concat(spk, bytes1(uint8(chunks))));
            require(ok && out.length == 1056 * (t.k * t.l + t.k) + 96, string.concat(t.name, ": no key from the expansion"));
            return out;
        }
        for (uint256 c = 0; c < chunks; c++) {
            (bool ok, bytes memory out) = t.made.call(bytes.concat(spk, bytes1(uint8(c))));
            require(ok && out.length == 20, string.concat(t.name, ": a chunk of a key is not registered"));
            start = bytes.concat(start, out);
        }
    }

    /// The key of a vector as the verifier is given it: its "pk", or that of the vector "key" of its list, or of
    /// the list "keyfile"; made this family's if it is written in a file of the other; its "patch" applied. No
    /// bytes, for a vector that has no key.
    function keyTwo(Two memory t, string memory json, string memory file, uint256 i) internal view returns (bytes memory key) {
        bool other = !isTwo(file);
        if (vm.keyExistsJson(json, at(i, ".keyfile"))) {
            string memory keyfile = vm.parseJsonString(json, at(i, ".keyfile"));
            if (keccak256(bytes(keyfile)) != keccak256(bytes(t.keyfile))) (t.keyfile, t.keys) = (keyfile, vm.readFile(string.concat("vectors/", keyfile, ".json")));
            key = keyOf(t.keys, vm.parseJsonUint(json, at(i, ".key")));
            other = !isTwo(keyfile);
        } else if (vm.keyExistsJson(json, at(i, ".pk")) || vm.keyExistsJson(json, at(i, ".key"))) {
            key = keyOf(json, i);
        }
        if (other && key.length == 1056 * (t.k * t.l + t.k) + 96) rekey(key, 0, t.k * t.l + t.k, 0, t.k * t.l);
        for (uint256 j = 0; vm.keyExistsJson(json, string.concat(at(i, ".patch["), vm.toString(j), "]")); j++) {
            uint256 where = vm.parseJsonUint(json, string.concat(at(i, ".patch["), vm.toString(j), "].at"));
            bytes memory data = hexOf(json, string.concat(at(i, ".patch["), vm.toString(j), "].bytes"));
            require(where + data.length <= key.length, "a patch past the end of the key");
            for (uint256 b = 0; b < data.length; b++) key[where + b] = data[b];
        }
    }

    /// The contracts of the key of a vector, and their addresses, as `place` has them. `other`: the vector is
    /// written for the other family, and a code of it that is as long as a chunk and one byte is made a chunk of
    /// this family's key (the codes "#i" are chunks of `key`, which is this family's already).
    function placeTwo(Two memory t, string memory json, uint256 i, bytes memory key, bool other) internal returns (bytes memory addresses) {
        if (vm.keyExistsJson(json, at(i, ".codes"))) {
            for (uint256 c = 0; vm.keyExistsJson(json, string.concat(at(i, ".codes["), vm.toString(c), "]")); c++) {
                string memory item = vm.parseJsonString(json, string.concat(at(i, ".codes["), vm.toString(c), "]"));
                bytes memory code;
                if (bytes(item).length > 0 && bytes(item)[0] == "#") {
                    code = chunkCode(key, t.cuts, uint8(bytes(item)[1]) - 48);
                } else {
                    code = vm.parseBytes(string.concat("0x", item));
                    if (other && c < t.cuts.length && code.length == 1 + t.cuts[c]) {
                        uint256 first;
                        for (uint256 j = 0; j < c; j++) first += t.cuts[j] / 1056;
                        rekey(code, 1, (t.cuts[c] - (c + 1 == t.cuts.length ? 96 : 0)) / 1056, first, t.k * t.l);
                    }
                }
                addresses = bytes.concat(addresses, bytes20(put(code)));
            }
        } else if (key.length > 0) {
            for (uint256 c = 0; c < t.cuts.length; c++) addresses = bytes.concat(addresses, bytes20(put(chunkCode(key, t.cuts, c))));
        }
    }

    /// zetas[m] of FIPS 204: 1753 to the power of the 8 bits of m reversed, modulo Q.
    function zeta(uint256 m) internal pure returns (uint256 z) {
        uint256 e;
        for (uint256 b = 0; b < 8; b++) if ((m >> b) & 1 == 1) e |= 1 << (7 - b);
        z = 1;
        for (uint256 x = 1753; e > 0; e >>= 1) {
            if (e & 1 == 1) z = mulmod(z, x, Q);
            x = mulmod(x, x, Q);
        }
    }

    /// `polys` polynomials of an expanded key of the ported kernels, at `from` of `data`, made those of the key
    /// of the other kernels, in place (ref/mldsa_rekey.py): `first` is the index in the key of the first of
    /// them, and those from the index kl on are of t1. A polynomial is a word that is kept and 32 words of 8
    /// coefficients of 32 bits, in the NTT domain; its element b, the polynomial modulo X^4 - g_b, is made of the
    /// coefficients 4 b to 4 b + 3: the two first layers of the inverse transform (Algorithm 42 of FIPS 204)
    /// and a quarter. The coefficient j of the element 2 m + h goes to the 32 bits from 64 j + 32 h of the word
    /// m. The elements of a polynomial of t1 are replaced by their opposites.
    function rekey(bytes memory data, uint256 from, uint256 polys, uint256 first, uint256 kl) internal pure {
        uint256[256] memory zetas;
        for (uint256 m = 64; m < 256; m++) zetas[m] = Q - zeta(m);      // the opposites, which Algorithm 42 multiplies by
        for (uint256 p = 0; p < polys; p++) {
            for (uint256 m = 0; m < 32; m++) {
                uint256 where = from + 1056 * p + 64 + 32 * m;         // of the word, from the length of `data`
                uint256 w;
                assembly {
                    w := mload(add(data, where))
                }
                uint256 made;
                for (uint256 h = 0; h < 2; h++) {
                    uint256[4] memory e = element(zetas, 2 * m + h, w >> (128 * h));
                    for (uint256 j = 0; j < 4; j++) made |= (first + p >= kl ? (Q - e[j]) % Q : e[j]) << (64 * j + 32 * h);
                }
                assembly {
                    mstore(add(data, where), made)
                }
            }
        }
    }

    /// The element b of a polynomial, of its coefficients 4 b to 4 b + 3 in the NTT domain, which are the four
    /// low fields of 32 bits of `cells`.
    function element(uint256[256] memory zetas, uint256 b, uint256 cells) internal pure returns (uint256[4] memory e) {
        uint256 a0 = (cells & 0xffffffff) % Q;
        uint256 a1 = ((cells >> 32) & 0xffffffff) % Q;
        uint256 a2 = ((cells >> 64) & 0xffffffff) % Q;
        uint256 a3 = ((cells >> 96) & 0xffffffff) % Q;
        uint256 u0 = addmod(a0, a1, Q);
        uint256 u1 = mulmod(zetas[255 - 2 * b], addmod(a0, Q - a1, Q), Q);
        uint256 u2 = addmod(a2, a3, Q);
        uint256 u3 = mulmod(zetas[254 - 2 * b], addmod(a2, Q - a3, Q), Q);
        uint256 z = zetas[127 - b];
        e[0] = mulmod(QUARTER, addmod(u0, u2, Q), Q);
        e[1] = mulmod(QUARTER, addmod(u1, u3, Q), Q);
        e[2] = mulmod(QUARTER, mulmod(z, addmod(u0, Q - u2, Q), Q), Q);
        e[3] = mulmod(QUARTER, mulmod(z, addmod(u1, Q - u3, Q), Q), Q);
    }

    // ------------------------------------------------------------------------------------------------------------
    // The expansion and the registration of a standard public key (src/mldsa/*/geas/MLDSA*Expand.eas, src/mldsa/*/geas/MLDSA*ExpandP.eas,
    // src/mldsa/*/geas/MLDSA*Register.eas; ref/mldsa_register.py). A vector of vectors/MLDSA44Register.json is {"name", "vector",
    // "hint"}: the vector "vector" of vectors/MLDSA44.json, which has a standard public key, and the junctions
    // that MLDSA44JC2 takes for it. Its key is registered by the program, here, and the verifiers that take an
    // expanded key are given what the programs made of it and nothing else: MLDSA*KC2 and MLDSA*JC2 the addresses
    // that the registration returned, MLDSA*K2 and MLDSA*J2 the bytes that MLDSA*Expand returned for the whole
    // key, MLDSA*KP those of MLDSA*ExpandP. Each must answer as the vector says, which is ML-DSA.Verify's answer
    // for that public key.

    /// What a run of the registration of a set keeps: the programs, the number of chunks of a key, the most gas
    /// that the registration of a key took (all its chunks) and the keys registered; the verifiers KC2, JC2, K2
    /// and J2; the list of the set and the list of the registration.
    struct Registry {
        string set;
        address register;
        address expand;
        uint256 chunks;
        uint256 most;
        uint256 keys;
        address[4] verifiers;
        string standard;
        string json;
    }

    mapping(bytes32 => bytes) registered;      // by the hash of a public key: the addresses that its registration returned
    mapping(bytes32 => bytes) expanded;        // and the whole expanded key that the expansion returned for it

    /// The program Name where the deterministic deployer creates it by CREATE2 with the salt 0
    /// (tools/kernels.py): its address.
    function deployed(string memory name) internal returns (address where) {
        bytes memory code = vm.parseBytes(string.concat("0x", vm.readLine(hexFile(name))));
        bytes memory creation = bytes.concat(hex"61", bytes2(uint16(code.length)), hex"80600a5f395ff3", code);
        address deployer = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
        where = address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), deployer, bytes32(0), keccak256(creation))))));
        vm.etch(where, code);
    }

    /// A verifier, as `check` puts it: the code of its file at the last 20 bytes of the hash of its name.
    function verifierAt(string memory name) internal returns (address verifier) {
        verifier = address(uint160(uint256(keccak256(bytes(name)))));
        vm.etch(verifier, vm.parseBytes(string.concat("0x", vm.readLine(hexFile(name)))));
    }

    /// The registration of the public key pk, which is not registered yet: each of its chunks (`registerChunk`),
    /// which, one after the other, must be what the expansion returns for the whole key.
    function register(Registry memory r, bytes memory pk) internal {
        bytes memory addresses;
        bytes memory whole;
        uint256 used;
        for (uint256 c = 0; c < r.chunks; c++) {
            (bytes memory out, bytes memory chunk, uint256 gas) = registerChunk(r, bytes.concat(pk, bytes1(uint8(c))));
            (addresses, whole, used) = (bytes.concat(addresses, out), bytes.concat(whole, chunk), used + gas);
        }
        (bool all, bytes memory key) = r.expand.staticcall(bytes.concat(pk, bytes1(uint8(r.chunks))));
        require(all && keccak256(key) == keccak256(whole), string.concat(r.set, ": the whole key is not its chunks"));
        if (used > r.most) r.most = used;
        registered[keccak256(pk)] = addresses;
        expanded[keccak256(pk)] = key;
    }

    /// The registration of a chunk: the program must return 20 bytes, the address at which CREATE2 puts the
    /// contract of tools/keyblob.py for the chunk that src/mldsa/*/geas/MLDSA*Expand.eas returns, and that code must be there.
    /// Before it, if the contract is not there, a call that cannot change the state fails, and one with too little
    /// gas for the code returns nothing and creates nothing; after it, the same call returns the same address
    /// where nothing can be created.
    function registerChunk(Registry memory r, bytes memory input) internal returns (bytes memory out, bytes memory chunk, uint256 used) {
        bool ok;
        (ok, chunk) = r.expand.staticcall(input);
        require(ok && chunk.length > 0, string.concat(r.set, ": no chunk"));
        address a = chunkAddress(r.register, chunk);
        if (a.code.length == 0) {       // not there yet: a chunk that has no t1 is that of every key of the same rho
            (ok, out) = r.register.staticcall{gas: 30000000}(input);     // which takes all the gas that it is given
            require(!ok, string.concat(r.set, ": a registration where nothing can be created"));
            (ok, out) = r.register.call{gas: 3000000}(input);
            require(ok && out.length == 0 && a.code.length == 0, string.concat(r.set, ": an address without the gas of its code"));
        }
        used = gasleft();
        (ok, out) = r.register.call(input);
        used -= gasleft();
        require(ok && out.length == 20 && address(bytes20(out)) == a, string.concat(r.set, ": not the address of the chunk"));
        require(keccak256(a.code) == keccak256(bytes.concat(hex"00", chunk)), string.concat(r.set, ": not the code of the chunk"));
        bytes memory again;
        (ok, again) = r.register.staticcall(input);
        require(ok && keccak256(again) == keccak256(out), string.concat(r.set, ": another answer to a second registration"));
    }

    /// Where the program at `program` creates the contract of a chunk: CREATE2, the salt 0, the creation code of
    /// tools/keyblob.py (10 bytes that return what follows them, then 0x00 and the chunk).
    function chunkAddress(address program, bytes memory chunk) internal pure returns (address) {
        bytes memory creation = bytes.concat(hex"61", bytes2(uint16(chunk.length + 1)), hex"80600a5f395ff300", chunk);
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), program, bytes32(0), keccak256(creation))))));
    }

    /// The inputs that the two programs refuse: another length, another number of chunk. No bytes, and no failure.
    function refused(Registry memory r, bytes memory pk) internal view {
        bytes[4] memory inputs = [pk, bytes.concat(pk, hex"0000"), bytes.concat(pk, bytes1(uint8(r.chunks + 1))), bytes.concat(pk, hex"ff")];
        for (uint256 i = 0; i < 4; i++) {
            (bool ok, bytes memory out) = r.expand.staticcall(inputs[i]);
            require(ok && out.length == 0, string.concat(r.set, ": an expansion of an input that is refused"));
            (ok, out) = r.register.staticcall(inputs[i]);
            require(ok && out.length == 0, string.concat(r.set, ": a registration of an input that is refused"));
        }
        (bool whole, bytes memory none) = r.register.staticcall(bytes.concat(pk, bytes1(uint8(r.chunks))));
        require(whole && none.length == 0, string.concat(r.set, ": a registration of the whole key"));
    }

    /// One verifier on one input: it must return the word 1 if `valid`, and revert with the word 0 if not.
    function answers(address verifier, bytes memory input, bool valid, string memory what) internal view {
        (bool ok, bytes memory out) = verifier.staticcall(input);
        require(ok == valid && out.length == 32 && uint256(bytes32(out)) == (valid ? 1 : 0), what);
    }

    function checkRegistered(string memory set, string memory matrix, uint256 chunks) internal {
        kernel("MLDSAForward2");
        kernel(matrix);
        Registry memory r;
        (r.set, r.chunks) = (set, chunks);
        (r.register, r.expand) = (deployed(string.concat(set, "Register")), deployed(string.concat(set, "Expand")));
        r.verifiers = [verifierAt(string.concat(set, "KC2")), verifierAt(string.concat(set, "JC2")),
                       verifierAt(string.concat(set, "K2")), verifierAt(string.concat(set, "J2"))];
        r.standard = vm.readFile(string.concat("vectors/", set, ".json"));
        r.json = vm.readFile(string.concat("vectors/", set, "Register.json"));
        uint256 count;
        for (; vm.keyExistsJson(r.json, at(count, "")); count++) runRegistered(r, count);
        require(count > 0 && r.keys > 0, string.concat(set, ": no vector"));
        emit log_named_uint(string.concat(set, "Register: vectors, each on KC2, JC2, K2 and J2"), count);
        emit log_named_uint(string.concat(set, "Register: keys registered"), r.keys);
        emit log_named_uint(string.concat(set, "Register: most gas of the registration of a key"), r.most);
    }

    /// The vector i of the list of a registration: its key is registered if it is not, and the four verifiers are
    /// given what the programs made of it.
    function runRegistered(Registry memory r, uint256 i) internal {
        uint256 n = vm.parseJsonUint(r.json, at(i, ".vector"));
        bytes memory pk = hexOf(r.standard, at(n, ".pk"));
        if (registered[keccak256(pk)].length == 0) {
            if (r.keys == 0) refused(r, pk);
            register(r, pk);
            r.keys++;
        }
        bytes memory sig = hexOf(r.standard, at(n, ".sig"));
        bytes memory message = hexOf(r.standard, at(n, ".msg"));
        bytes memory hinted = bytes.concat(sig, hexOf(r.json, at(i, ".hint")), message);
        bool valid = vm.parseJsonBool(r.standard, at(n, ".valid"));
        string memory what = string.concat(r.set, ": wrong answer to ", vm.parseJsonString(r.json, at(i, ".name")));
        answers(r.verifiers[0], bytes.concat(registered[keccak256(pk)], sig, message), valid, what);
        answers(r.verifiers[1], bytes.concat(registered[keccak256(pk)], hinted), valid, what);
        answers(r.verifiers[2], bytes.concat(expanded[keccak256(pk)], sig, message), valid, what);
        answers(r.verifiers[3], bytes.concat(expanded[keccak256(pk)], hinted), valid, what);
    }

    /// The packed key: for each vector of the set that has a whole key, src/mldsa/*/geas/MLDSA*KP.eas on what
    /// src/mldsa/*/geas/MLDSA*ExpandP.eas returns for its key, which must answer as the vector says.
    function checkPacked(string memory set, string memory matrix) internal {
        kernel("MLDSAForward");
        kernel(matrix);
        address expand = deployed(string.concat(set, "ExpandP"));
        address verifier = verifierAt(string.concat(set, "KP"));
        string memory standard = vm.readFile(string.concat("vectors/", set, ".json"));
        uint256 count;
        for (uint256 n = 0; vm.keyExistsJson(standard, at(n, "")); n++) {
            if (!vm.keyExistsJson(standard, at(n, ".pk"))) continue;
            bytes memory pk = hexOf(standard, at(n, ".pk"));
            if (expanded[keccak256(pk)].length == 0) {
                (bool ok, bytes memory key) = expand.staticcall(bytes.concat(pk, hex"00"));
                require(ok && key.length > 0, string.concat(set, ": no packed key"));
                (bool other, bytes memory none) = expand.staticcall(bytes.concat(pk, hex"01"));
                require(other && none.length == 0, string.concat(set, ": a packed key for another byte"));
                expanded[keccak256(pk)] = key;
            }
            answers(verifier, bytes.concat(expanded[keccak256(pk)], hexOf(standard, at(n, ".sig")), hexOf(standard, at(n, ".msg"))),
                    vm.parseJsonBool(standard, at(n, ".valid")), string.concat(set, "KP: wrong answer to ", vm.parseJsonString(standard, at(n, ".name"))));
            count++;
        }
        require(count > 0, string.concat(set, ": no vector"));
        emit log_named_uint(string.concat(set, "ExpandP: vectors, each on KP"), count);
    }

    function test_MLDSA44Register() public { checkRegistered("MLDSA44", "MLDSA44Matrix3", 1); }
    function test_MLDSA65Register() public { checkRegistered("MLDSA65", "MLDSA65Matrix2", 2); }
    function test_MLDSA87Register() public { checkRegistered("MLDSA87", "MLDSA87Matrix3", 3); }
    function test_MLDSA44ExpandP() public { checkPacked("MLDSA44", "MLDSA44Matrix"); }
    function test_MLDSA65ExpandP() public { checkPacked("MLDSA65", "MLDSA65Matrix"); }
    function test_MLDSA87ExpandP() public { checkPacked("MLDSA87", "MLDSA87Matrix"); }
    function test_MLDSA44() public { check("MLDSA44"); }
    function test_MLDSA44K() public { checkWithKernels("MLDSA44K", "MLDSA44Matrix"); }
    function test_MLDSA65K() public { checkWithKernels("MLDSA65K", "MLDSA65Matrix"); }
    function test_MLDSA87K() public { checkWithKernels("MLDSA87K", "MLDSA87Matrix"); }
    function test_MLDSA44H() public { checkWithKernels("MLDSA44H", "MLDSA44Matrix"); }
    function test_MLDSA65H() public { checkWithKernels("MLDSA65H", "MLDSA65Matrix"); }
    function test_MLDSA87H() public { checkWithKernels("MLDSA87H", "MLDSA87Matrix"); }
    function test_MLDSA44KC() public { checkCodeKey("MLDSA44KC", "MLDSA44Matrix", cut(21216)); }
    function test_MLDSA65KC() public { checkCodeKey("MLDSA65KC", "MLDSA65Matrix", cut(21120, 16992)); }
    function test_MLDSA87KC() public { checkCodeKey("MLDSA87KC", "MLDSA87Matrix", cut(22176, 22176, 23328)); }
    function test_MLDSA44HC() public { checkCodeKey("MLDSA44HC", "MLDSA44Matrix", cut(21216)); }
    function test_MLDSA65HC() public { checkCodeKey("MLDSA65HC", "MLDSA65Matrix", cut(21120, 16992)); }
    function test_MLDSA87HC() public { checkCodeKey("MLDSA87HC", "MLDSA87Matrix", cut(22176, 22176, 23328)); }
    function test_MLDSA44K2() public { checkTwo("MLDSA44K2", "MLDSA44Matrix3", new uint256[](0), 4, 4); }
    function test_MLDSA65K2() public { checkTwo("MLDSA65K2", "MLDSA65Matrix2", new uint256[](0), 6, 5); }
    function test_MLDSA87K2() public { checkTwo("MLDSA87K2", "MLDSA87Matrix3", new uint256[](0), 8, 7); }
    function test_MLDSA44H2() public { checkTwo("MLDSA44H2", "MLDSA44Matrix3", new uint256[](0), 4, 4); }
    function test_MLDSA65H2() public { checkTwo("MLDSA65H2", "MLDSA65Matrix2", new uint256[](0), 6, 5); }
    function test_MLDSA87H2() public { checkTwo("MLDSA87H2", "MLDSA87Matrix3", new uint256[](0), 8, 7); }
    function test_MLDSA44KC2() public { checkTwo("MLDSA44KC2", "MLDSA44Matrix3", cut(21216), 4, 4); }
    function test_MLDSA65KC2() public { checkTwo("MLDSA65KC2", "MLDSA65Matrix2", cut(21120, 16992), 6, 5); }
    function test_MLDSA87KC2() public { checkTwo("MLDSA87KC2", "MLDSA87Matrix3", cut(22176, 22176, 23328), 8, 7); }
    function test_MLDSA44HC2() public { checkTwo("MLDSA44HC2", "MLDSA44Matrix3", cut(21216), 4, 4); }
    function test_MLDSA65HC2() public { checkTwo("MLDSA65HC2", "MLDSA65Matrix2", cut(21120, 16992), 6, 5); }
    function test_MLDSA87HC2() public { checkTwo("MLDSA87HC2", "MLDSA87Matrix3", cut(22176, 22176, 23328), 8, 7); }
    function test_MLDSA44J2() public { checkTwo("MLDSA44J2", "MLDSA44Matrix3", new uint256[](0), 4, 4); }
    function test_MLDSA65J2() public { checkTwo("MLDSA65J2", "MLDSA65Matrix2", new uint256[](0), 6, 5); }
    function test_MLDSA87J2() public { checkTwo("MLDSA87J2", "MLDSA87Matrix3", new uint256[](0), 8, 7); }
    function test_MLDSA44JC2() public { checkTwo("MLDSA44JC2", "MLDSA44Matrix3", cut(21216), 4, 4); }
    function test_MLDSA65JC2() public { checkTwo("MLDSA65JC2", "MLDSA65Matrix2", cut(21120, 16992), 6, 5); }
    function test_MLDSA87JC2() public { checkTwo("MLDSA87JC2", "MLDSA87Matrix3", cut(22176, 22176, 23328), 8, 7); }
    function test_MLDSA44J2I() public { checkTwo("MLDSA44J2I", "MLDSA44Matrix3", new uint256[](0), 4, 4); }
    function test_MLDSA65J2I() public { checkTwo("MLDSA65J2I", "MLDSA65Matrix2", new uint256[](0), 6, 5); }
    function test_MLDSA87J2I() public { checkTwo("MLDSA87J2I", "MLDSA87Matrix3", new uint256[](0), 8, 7); }
    function test_MLDSA44J2M() public { checkTwo("MLDSA44J2M", "MLDSA44Matrix3", new uint256[](0), 4, 4); }
    function test_MLDSA65J2M() public { checkTwo("MLDSA65J2M", "MLDSA65Matrix2", new uint256[](0), 6, 5); }
    function test_MLDSA87J2M() public { checkTwo("MLDSA87J2M", "MLDSA87Matrix3", new uint256[](0), 8, 7); }
    function test_MLDSA44JC2I() public { checkTwo("MLDSA44JC2I", "MLDSA44Matrix3", cut(21216), 4, 4); }
    function test_MLDSA65JC2I() public { checkTwo("MLDSA65JC2I", "MLDSA65Matrix2", cut(21120, 16992), 6, 5); }
    function test_MLDSA87JC2I() public { checkTwo("MLDSA87JC2I", "MLDSA87Matrix3", cut(22176, 22176, 23328), 8, 7); }
    function test_MLDSA44JC2M() public { checkTwo("MLDSA44JC2M", "MLDSA44Matrix3", cut(21216), 4, 4); }
    function test_MLDSA65JC2M() public { checkTwo("MLDSA65JC2M", "MLDSA65Matrix2", cut(21120, 16992), 6, 5); }
    function test_MLDSA87JC2M() public { checkTwo("MLDSA87JC2M", "MLDSA87Matrix3", cut(22176, 22176, 23328), 8, 7); }
    function test_MLDSA44KP() public { checkWithKernels("MLDSA44KP", "MLDSA44Matrix"); }
    function test_MLDSA65KP() public { checkWithKernels("MLDSA65KP", "MLDSA65Matrix"); }
    function test_MLDSA87KP() public { checkWithKernels("MLDSA87KP", "MLDSA87Matrix"); }
    function test_MLDSA44X() public { check("MLDSA44X"); }
    function test_MLDSA65() public { check("MLDSA65"); }
    function test_MLDSA65X() public { check("MLDSA65X"); }
    function test_MLDSA87() public { check("MLDSA87"); }
    function test_MLDSA87X() public { check("MLDSA87X"); }
    function test_FNDSA512() public { check("FNDSA512"); }
    function test_FNDSA1024() public { check("FNDSA1024"); }
    function test_P521() public { check("P521"); }
    function test_P521H() public { check("P521H"); }
    function test_SLHDSA128s() public { check("SLHDSA128s"); }
    function test_SLHDSA128s2() public { checkOn("SLHDSA128s2", "SLHDSA128s"); }
    function test_SLHDSA128s2I() public { check("SLHDSA128s2I"); }
    function test_SLHDSA192s() public { check("SLHDSA192s"); }
    function test_SHRINCS() public { check("SHRINCS"); }
}
