"""What the node of a network says of the registration of a standard ML-DSA public key (src/mldsa/*/geas/MLDSA*Register.eas):
for each chunk of the key of the first vector of vectors/MLDSA44.json (65, 87), `eth_call` and `eth_estimateGas`
of a transaction that calls the registration program at its address, the program and its kernel being given as
code overrides. Nothing is deployed and no key is used: the sender is an address that nobody has.
Usage: register_estimate.py RPC_URL [Name ...]"""
import json, os, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "tools")]
import keyblob
import kernels
import pq

SENDER = "0x00000000000000000000000000000000000000aa"


def rpc(url, method, params):
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "body.json")
        open(path, "w").write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        out = subprocess.run(["curl", "-s", "-m", "120", "-X", "POST", "-H", "Content-Type: application/json", "--data-binary", "@" + path, url],
                             capture_output=True, text=True).stdout
    try:
        return json.loads(out)
    except Exception:
        return {"error": out[:200]}


def asked(url, method, call, overrides, good):
    """An answer that `good` accepts, the node being asked again if not: some backends ignore the overrides."""
    answer = {}
    for attempt in range(12):
        answer = rpc(url, method, [call, "latest", overrides])
        if "result" in answer and good(answer["result"]):
            break
    return answer


if __name__ == "__main__":
    url, names = sys.argv[1], sys.argv[2:] or ["MLDSA44", "MLDSA65", "MLDSA87"]
    print("chain", rpc(url, "eth_chainId", []).get("result"), "block", rpc(url, "eth_blockNumber", []).get("result"))
    for name in names:
        pk = bytes.fromhex(pq.listed(name)[0]["pk"])
        at = "0x" + keyblob.register_address(name).hex()
        overrides = {at: {"code": "0x" + pq.code_of(name + "Register")}}
        overrides.update({a: {"code": "0x" + code} for a, code in kernels.kernels(name + "Register").items()})
        for c, want in enumerate(keyblob.registered_key(name, pk)):
            data = pk + bytes([c])
            call = {"from": SENDER, "to": at, "data": "0x" + data.hex()}
            said = asked(url, "eth_call", call, overrides, lambda r: len(r) == 42)
            estimate = asked(url, "eth_estimateGas", call, overrides, lambda r: int(r, 16) > 1000000)
            local = pq.run_at(at, data, {a: held["code"][2:] for a, held in overrides.items()})
            print("%sRegister, the chunk %d (%d bytes of code): eth_call %s (%s); eth_estimateGas %s; the execution here %d" % (
                name, c, keyblob.sizes(name)[c] + 1, said.get("result", str(said.get("error"))[:120]),
                "the address of the rule" if said.get("result") == "0x" + want.hex() else "not the address of the rule",
                int(estimate["result"], 16) if "result" in estimate else str(estimate.get("error"))[:160], local[1]))
