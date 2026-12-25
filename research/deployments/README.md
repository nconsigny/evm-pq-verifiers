# Deployments

## What the deployed codes answer

Until 2026-12-24 these programs returned the word 0 for what is not a signature, in a call that succeeded, and **the
contracts below still do**. A caller that looks at nothing but the success of the call accepts every signature there.
A proof frame of EIP-8141 is such a caller ("the claim holds if and only if the call succeeds, whatever it returns"):
never name one of those addresses as the verifier of a claim. The programs of src/ refuse in a proof frame
(units/test_refusals.py), but none is made for one: a frame gives its verifier the key and the message first and then
the proof, and those bytes would be read as `pk || sig || msg`. A true claim is refused, and one that passed would say
nothing of the message that it names.

## The contracts

| Program | Network | Address | Deployment |
|---|---|---|---|
| SLHDSA128s | Sepolia (11155111) and hegota-devnet-0 (705632405) | `0x91a0f60b7d6acfc1df1d44ea1b706aca5f37a355` | 2026-12-23, the code of commit 4f7460c: Sepolia tx `0x116c160ddf01298e8b0e3c84e1b9c697c071bbbd6c52931801b9a7b68fc47451`, Hegota tx `0x993487e98c5cfa2185da0888cc7a8077007dbfea0a35cd6940d0e7087ac85d7c`, 1,933,867 gas each |
| SLHDSA128s, earlier code | Sepolia (11155111) | `0xffca9ce037938dc3081285ac5ec83120f2bdd823` | tx `0x0dd740b6a9e671761537f72dd25a23519b979b3340a93a1d13dfcac2e9032eef`, 1,919,400 gas |
| SLHDSA128s, earlier code | hegota-devnet-0 (705632405) | `0x6594157f1d690cbebaa93dd13579feb14e81f5c9` | tx `0x415aaf6543fc7199a7f18b2c9d2a41f6ccf80d8826340117b54bc9814aa4818c`, 1,919,400 gas |
| SHRINCS | Sepolia (11155111) | `0x813636ea32fa45cc86b6eab662ac5b41c7980217` | 2026-12-23, the code of commit 4f7460c: tx `0x74832a96171506eb6f533d8b5f8fb7d21eedca61c1a2630c514759276ca1db64`, 2,950,475 gas |
| SHRINCS, earlier code | Sepolia (11155111) | `0xc9bcda853252232da2f52669665d1625274264e5` | tx `0xcb50cc64be5ec31a5dd18843e123736de99ce45a0afe1fe64a1cae0ad2c61b70`, 2,928,036 gas |

All of these are codes from before 2026-12-24: they return the word 0, in a call that succeeds, for what is not a
signature (above). A caller must look at the word, and no proof frame of EIP-8141 may name them. The code of src/ is
not deployed.

**SHRINCS at 0x813636ea32fa45cc86b6eab662ac5b41c7980217** is src/shrincs/geas/SHRINCS.hex as of commit 4f7460c, with
the fixes of the audit, created by the deterministic deployer (research/tools/deploy_slhdsa.py with the argument
SHRINCS). The code there is that file, the 176 vectors of vectors/SHRINCS.json are answered as expected (`eth_call`),
and the first valid signature of the BIP sent as a transaction used 88,135 gas in all (tx
`0xad7f33ff5120f164c33c5e221c39562126b9e65eeaa6881c9244316f784e830a`). A contract that calls it with 46,075 gas on a
valid stateful signature of a 65,536-byte message gets a failed call; the earlier address answers 0 there (its window
is 37,525 to 46,300), and both answer 1 with 2,000,000 gas.

The code at SHRINCS's earlier address is src/shrincs/geas/SHRINCS.hex as of commit 9e48b4e (the sha256 of its code is
e4337913…, read on chain and equal), before the fix of 2026-12-23 (its answer did not require 32 bytes from address 2,
which is SHA-256 on Sepolia; the gas of a call chosen by its caller could still have a valid signature of a long
message answered 0). The deployment's record is not in this repository. The 176 vectors of vectors/SHRINCS.json are
answered there as expected (`eth_call`). A stateful verification sent as a transaction, the first valid signature of
the BIP (548 bytes, one sibling; 601 bytes of calldata), used 88,124 gas in all (tx
`0x2c0142d7ff90483b04385ab536a975fd3a5afa42a8e76078c592de55351f5290`).

**SLHDSA128s at 0x91a0f60b7d6acfc1df1d44ea1b706aca5f37a355** is src/slhdsa/geas/SLHDSA128s.hex as of commit 4f7460c,
with the fixes of the audit, created on both networks by the deterministic deployer (salt 0), so the address is a
function of the code (research/tools/deploy_slhdsa.py; research/deployments/*.json). On both, the code there is that
file, the 50 vectors of vectors/SLHDSA128s.json are answered as expected (`eth_call`), and a verification sent as a
transaction used 709,202 gas in all (Sepolia tx `0x5ed6956129caf818b376e54caa4bbe03a3970d06bde1403de821825ece11134d`,
Hegota tx `0x7910f1d14271ae01d21c42d10fc230bdae0f36a6f1a5160df9724d33ef13fcbe`). A contract that calls it with 37,250
or 46,075 gas on a valid signature of a 65,536-byte message (an `eth_call` with that contract as a state override)
gets a failed call; the earlier address answers 0 there, and both answer 1 with 2,000,000 gas.

The code at each earlier address of SLHDSA128s is src/slhdsa/geas/SLHDSA128s.hex as of commit 9e48b4e (the sha256 of
its code is 11391db1…), before the fixes of 2026-12-23 (src/slhdsa/README.md, "The SHA-256 precompile"): address 2 is
SHA-256 on both networks, so the deployed code answers as FIPS 205 does, except that a caller who chooses the gas of a
call can have a valid signature of a long message answered 0 in place of a failed call. The receipts are
research/deployments/slhdsa128s-*-receipt.json. The 50 vectors of vectors/SLHDSA128s.json are answered there as
expected (`eth_call`), and a verification sent as a transaction used 709,191 gas in all on both (Sepolia tx
`0x36ed77cc4c4f5edaae10920d3393bbcc5eede9dbd58794280d6da35c139e25ec`, Hegota tx
`0xba57b656d60be6fecd909adf20600b0df5b2339307904af151dac06dcc2b4429`: the execution, the 21,000 of a transaction and
7,920 bytes of calldata).

### ML-DSA-44 and ML-DSA-65, junction states, key in code (2026-12-20)

On Sepolia (11155111) and hegota-devnet-0 (705632405), at the same addresses on both: the programs are created by the
deterministic deployer, so each address is a function of the code, and the test keys by the registration programs,
from standard public keys.

| what | address | gas | Sepolia transaction | hegota-devnet-0 transaction |
|---|---|---|---|---|
| MLDSAForward2 (kernel) | `0x378b1a8cb95120513d57b6ebe8a6bea4651b6ef3` | 11,167,271 | `0x0c51a37327e5463ca5c7d8af32a081a9c0c65c0b33635d53e0c03a9f9f32f9ad` | `0x7c33ef3e4b4af198946acb7eb5ff77c63bd7c20f911babf6dd130297a3743774` |
| MLDSA44Matrix3 (kernel) | `0xb14402f07a897109776c2b40042de73d8d5635e3` | 34,075,614 | `0xdc984c3926219ae345ddfde56b6d82fd96d2095c3b88961b1ca33d14731b78c6` | `0xebd618924a3468417051e5f6ec07bbe31451101c0aa2a39cf417e88fb5fdb092` |
| MLDSA65Matrix2 (kernel) | `0x01261f7ec80d117c4b0cd666eb2c2234d0746eb6` | 31,608,559 | `0x9b513cb478bef523b3ca9405629eb6b9d9111cf6214cc00a08c95c925ff3e909` | `0x07e1027894c19b795605f69d4ce358426b8a9323ba255fd553c9cef7c5a805bf` |
| MLDSA44JC2 | `0xe75eee8febfca0a0aaec006a511dfa12fc50fdcc` | 37,852,803 | `0x44adea44b9a9fa6cc7064eb3f2611dbabee3dd197bd86edd51a774a3aaf7814e` | `0xcc52c316540b75251d6d794c4bd33199b74c01e030c630076021cbbfc0499243` |
| MLDSA65JC2 | `0x7e72fe454ef08c8a6eeae25f8ce3288348b991b7` | 37,800,206 | `0x1f07922f9d51fea193c2313d6331b542b7144f95d9d56f5140097e62baa65202` | `0x9f31588e7c882c083d6f23caa2f253d1a4e9a19dc3322e88852b745bf0ccdab6` |
| MLDSA44Register | `0xdbbf4e3cf329fd4321e7f3cb90a864b9a269a9c9` | 22,838,519 | `0x9dbc524c7a33c566adaf1f8f9fd1fd593aabd04b897000e930181b57742610bc` | `0xce9f562efbea6e6c59285a707afe625338b915ddd894e63350a92a7885ddd280` |
| MLDSA65Register | `0x52f0cc7f2c55c1784e74c90ae4a68d83313f2c55` | 22,838,507 | `0x433b90589b33d0972ac90e7169b050b8546e5e8bf7f690a20ea6618cba4acaa2` | `0xf114430a3bdeee2a0a3483f61eff85e83f19e4ef25babef4f40f40875b067455` |
| test key, ML-DSA-44 | `0x5525bfcf6b5f1634fe3adc6a1304a376e57c6692` | 34,293,931 | `0x7bfd03067c5c2fab440c10ee350116ed17f1ccd6b3c75815cbc90527a031f50f` | `0xf19bf8e917b9ead5b16087046b2e4312139d53458f469b547f11f9a96debd5d1` |
| test key, ML-DSA-65, chunk 0 | `0xfa07ebda3df0cc3efff3da29450e36f1ace08cf0` | 34,126,259 | `0x3aa5330657c8257e6619bbb24bd46d4abf75c6afa52129e8b0b6a865afdaeb45` | `0xac70e91b41dd7057b2c246ccf9bcffc36a8a026752f28a49fc972f7ff38dcb13` |
| test key, ML-DSA-65, chunk 1 | `0x561b77624954ec7020b72646d9f935ef07e1bc2c` | 27,543,859 | `0x4ab39d92635aa60679c42986a848db2ddaf4a3fbd4d44f12b78d710e00baf838` | `0x76c8cb7e11aec02a3373cf10731c1c235e410649be8535b7b6a496830fe0c014` |

- The code at each address is the program's `.hex` (compared after each creation). The test keys are the public keys
  that most vectors of vectors/MLDSA44.json and vectors/MLDSA65.json use; each was given, as its 1,312 or 1,952
  standard bytes, to MLDSA44Register or MLDSA65Register, which expanded it on chain and created the key contract: the
  code there is the reference's expansion (compared), and a second call returns the same address.
- `eth_call` of MLDSA44JC2 and MLDSA65JC2 on those key contracts, on both networks: the 39 standard vectors of the key
  with their junctions (12 and 11 signatures that hold, the others not), one bit changed in the junctions at three
  places, an account without code as the key, an input cut by a byte, an empty input: 45 inputs each, every answer as
  expected.
- One verification of a 32-byte message sent as a transaction used **448,248** gas (ML-DSA-44) and **572,849**
  (ML-DSA-65), on both networks, the figures computed before deploying. Sepolia:
  `0xd9cffed994ae5e24343ce9aec3dd5c4f485f15e917daf12e3461afcf3b531d9f`,
  `0x1bd71e8e7b5220e5a5a6fc572d841ac22040ed7277cf34e4ddd618b20c434aed`; hegota-devnet-0:
  `0x1cfa40641cc6869d4f606c143a078e7d9076d56210f69979ec6486cfb4e6d8b7`,
  `0xacb8648ce8781881244fb3dc1c3007ecf0ce0c27921d9b2f1f5038f0ff1865e5`.
- In all: 12 transactions and 295,166,625 gas a network, of which 198,181,479 once for the seven programs and
  95,964,049 for the three key contracts. research/tools/deploy_jc2.py did it and research/deployments/ has its log.

### ML-DSA-87, junction states, key in code (2026-12-20)

The same on the same two networks, with the forward kernel that is already there:

| what | address | gas | Sepolia transaction | hegota-devnet-0 transaction |
|---|---|---|---|---|
| MLDSA87Matrix3 (kernel) | `0x8ae255f80e2b5047dbb2c189d318247b96da3f47` | 32,343,937 | `0x1318d4b834662d2b26afaff8e8e4b484765759f4f5d5cec65906fd54285a828f` | `0x4818151edffd9bfc1bf7da6eb97863c55d2ac1af4d8f7ccd8c733231ecbbe9d3` |
| MLDSA87JC2 | `0x7fe6c4a6b912fd95c7ac706fcee817cd22300354` | 33,179,891 | `0x5e7973d2fae5b1dd6e19b016dd14bf549db2a508f15adf7ac39619f363a1241a` | `0x848a92947d7d6349a21f29f14c27f7d201bcb42e7c862ddb6702c9b2da3fe51f` |
| MLDSA87Register | `0xfe34b977a12f2af14cbded219678ae8c83a16ac3` | 22,838,507 | `0xf49440d79c63aa4b17dbc32e4ed68a98fdfd171763a82a088ffe2c585a2c5440` | `0x8c5583864b45b091667ce21388b7442769019193b68c8d90157ba28eabb648ac` |
| test key, ML-DSA-87, chunk 0 | `0xa1336edef4b2d597f2bc109435986f2a151b5294` | 36,008,198 | `0xbe9a4bb63b4d944a545839cc271cb8e3302fa31ddff39100a515efa9a058aa34` | `0xeaafa925dd65c755f0d723cfd0b8dccaa9c62e0235b3c10b290e4f191b4c0f3b` |
| test key, ML-DSA-87, chunk 1 | `0xe28c7ec42ae19ad55776f5ab4d63a5e9a0347fb8` | 36,009,152 | `0x6527a4715165db4d7382485dc41cd36986611baccc48b817e8e3bd4e12ad593f` | `0xcb6945029038540d0187292294502d0b7c3e18ad66887137c1e3f931bb2cfcb1` |
| test key, ML-DSA-87, chunk 2 | `0xf00fb327ed634dff8c8f39e3e082bb919b05b7de` | 37,611,195 | `0x6eece0171058b94b8bec2d995a8dd184a4946b7024a7b284bcf3d468a9536c97` | `0x3bb8ba5b331ba804bc1f9971013f5e6c0a36e88d112e66b8a065a62bb98c77af` |

- The test key (the public key that most vectors of vectors/MLDSA87.json use, 2,592 bytes) was registered by
  MLDSA87Register in three calls; the code of each key contract is the reference's expansion (compared).
- `eth_call` of MLDSA87JC2 on both networks: 48 inputs (12 signatures that hold), every answer as expected.
- A verification of a 32-byte message sent as a transaction used **806,720** gas on both networks (Sepolia
  `0x0eaed32999f00e5d105ce30b834e188a9582ecd1fd6aff6f1c76f42b8cc610d1`, hegota-devnet-0
  `0xa3885c96f48f19fb287313af8cca4439d8c50fc7fffbf06f0ed0347f6637cb0e`).
- 197,990,880 gas a network for these six transactions.

### NIST's ACVP cases against deployed programs (2026-12-20)

The expansion and the two other interfaces of the junction family, at the three levels, on the same two networks (the
kernels are those above):

| what | address | gas | Sepolia transaction | hegota-devnet-0 transaction |
|---|---|---|---|---|
| MLDSA44Expand | `0xe1a070a325ec27031979ccd784e71e0d31f8e67b` | 22,623,769 | `0xcb03a900382ce170ea21804a0268dc621af71e57687771c06acfa87ea091aff1` | `0x8a4720a095d32d35288ae3a6dc52fe7a1355fc7b5f285f5a8766cf114cf79e6e` |
| MLDSA44J2I | `0x15b0616197299b80d70dd808fffac5568049aede` | 37,763,059 | `0xedfbf55d752bd78a652c87427a7008398bfa5914ec755449a302bfa0b2601034` | `0x74689c48c4226e8ab5184745e50bf8307e88a7ce0fc496ea3266f75496b548c4` |
| MLDSA44J2M | `0x1403c712f923730c4d0596c6a8936603b39712f4` | 27,414,314 | `0x90aa31d88fec829d91f7c052456706a544e3d36ba0b2a804890be3ae92cfaf58` | `0x9761b6b21ce6ab5069fd7e72e92b67f15e3e8a5373a5ad6eb4f420ca6a09270e` |
| MLDSA65Expand | `0x5d1786382b145616c5f310f1cb6534979912af0d` | 22,623,757 | `0xb4425106bf75dc44f564366460907befcf723f9f886ab27834927f2fbf43eff3` | `0xe851fe919b799915f8c0418989d392bfdfff210b301f150dcbfe255fb6b114c2` |
| MLDSA65J2I | `0x63e6189d65335b4836d9b57f1c7c7567544537c5` | 37,647,020 | `0xf10d5aec86557eeb6c5493f3cbc2d2060667ccf4e583cb5b819836821bcbf905` | `0xea23785df4316cc2e9642e5de3fef70eb3698f719b6e3883cc6d95ba3da798a5` |
| MLDSA65J2M | `0x3bf9d5d885161673bce07fc41137c2bb06082564` | 28,633,293 | `0xd448f8a27dc4e9cb4f9931c21016d9f74a698faa57529bd55d66559be0656691` | `0x6f72dca8261a9cff2576683c8270d6516d84a2900e0298017827d85db0ec6f89` |
| MLDSA87Expand | `0x30c70ab5c38302cd379582dc8df83994f65b2642` | 22,623,757 | `0xc7ebd018ab2efe865f91dd1367dfaf6c54bb9b783ed06264c130b45e307c10e3` | `0x207e61c1bf4d44cb01584c5c034e59859915bf264a31bb0fadbd8d7b62c77ccb` |
| MLDSA87J2I | `0x1c29110c043d1829ced4f77f39c0301821a14671` | 33,153,558 | `0x85556c7860424d6fa198074c0d22a5fd233aa3d83904694179725aa3bb8f44c0` | `0x9f09cd42ed6b61bb20ddf97f5cbdbfce8b3bbd5febe09282998f3cdeb2621977` |
| MLDSA87J2M | `0xfabbad7a6ddd97ca5021c7bd4fd35891e0a6a4af` | 30,882,453 | `0x8672bf0a934636bc1dcf09b2c9ebde0d7f8c0bd3eb41878eb98efcb7f2244057` | `0xb9a66bad2170ca30f5ac317963fb49816e8fc3fc608d1873e643a1fc109ea4b9` |

Every case of NIST's ACVP file for ML-DSA signature verification (60 a level, 180 in all, each with its own public
key) was run on each network by `eth_call`, nothing sent: the case's standard public key is given to MLDSA*Expand,
which returns the expanded key (equal to the reference's for the 180 keys); that key, the signature, the junctions and
the case's M' are given to MLDSA*J2I, or its mu to MLDSA*J2M; the answer is compared with NIST's testPassed.

| ML-DSA-44, 65 and 87, on Sepolia and on hegota-devnet-0 | external, pure | external, pre-hash | internal, M' given | internal, mu given |
|---|---|---|---|---|
| answered as NIST says | 15 of 15 | 15 of 15 | 15 of 15 | 15 of 15 |

M' is formatted by the caller as FIPS 204 says (here research/tools/acvp_onchain.py with ref/mldsa_acvp.py): the
programs do not format it and compute no pre-hash, so the pre-hash group is ML-DSA.Verify_internal on the M' of
HashML-DSA, not HashML-DSA.Verify with its hash computed on chain. The registered-key path (JC2I, JC2M on contracts
made by MLDSA*Register) runs the same 180 cases in units/test_mldsa_acvp.py and in the forge test, not on the
networks: each case has its own key, and 180 keys would be about 12 GB of gas of code.
