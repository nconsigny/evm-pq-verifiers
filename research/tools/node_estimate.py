"""What the node of a network estimates for a transaction that calls a verifier on one valid vector, the
verifier, its kernels and its key contracts being given to the estimate as code overrides (nothing is deployed).
Usage: node_estimate.py RPC_URL Name [Name ...]"""
import json, os, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "tools")]
import pq

def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rpc_body.json")
    open(path, "w").write(body)
    out = subprocess.run(["curl", "-s", "-m", "90", "-X", "POST", "-H", "Content-Type: application/json", "--data-binary", "@" + path, url],
                         capture_output=True, text=True).stdout
    try:
        return json.loads(out)
    except Exception:
        return {"error": out[:200]}

url, names = sys.argv[1], sys.argv[2:]
sender = "0x66EBd4B9F873Dabb686Fa39DF9bEcB2f3E5b045B"
verifier = "0x00000000000000000000000000000000005e71f1"
for name in names:
    vectors = pq.vectors_of(name)
    v = next(v for v in vectors if v["valid"] and len(v["msg"]) == 64)
    data, accounts = pq.prepared(name, v)
    overrides = {verifier: {"code": "0x" + pq.code_of(name)}}
    for address, code in accounts.items():
        overrides[address if address.startswith("0x") else "0x" + address] = {"code": "0x" + code}
    call = {"from": sender, "to": verifier, "data": "0x" + data.hex()}
    said = None
    for attempt in range(25):
        answer = rpc(url, "eth_call", [call, "latest", overrides])
        if answer.get("result", "0x") not in ("0x", None):
            break
    estimate = None
    for attempt in range(25):
        e = rpc(url, "eth_estimateGas", [call, "latest", overrides])
        if "result" in e:
            estimate = int(e["result"], 16)
            # a backend that ignores the overrides sees a call to an account without code: the floor alone
            if estimate > 15000 + 64 * len(data) + 2000 or attempt == 24:
                break
    z = data.count(0)
    floor = 15000 + 64 * len(data)
    print("%-10s input %6d bytes  eth_call %s  eth_estimateGas %s  (floor alone %d; 16/4 calldata %d)" % (
        name, len(data), answer.get("result", answer.get("error"))[-4:] if isinstance(answer.get("result"), str) else str(answer.get("error"))[:80],
        estimate, floor, 16 * (len(data) - z) + 4 * z))
