"""The kernels of ML-DSA and the permutations in Yul against the geas ones at the ends of the ranges of their lanes, and the
kernels on any calldata: the outputs must be the same. (Random inputs: `python3 tools/yul.py test`.)"""
import os,sys,random
sys.path.insert(0,os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),'tools'))
import yul,pq
from concurrent.futures import ThreadPoolExecutor
Q=8380417; r=random.Random(99)
def ln(n,vals): return b''.join(r.choice(vals).to_bytes(8,'big') for _ in range(n))
def fld(n,vals): return b''.join(r.choice(vals).to_bytes(4,'big') for _ in range(n))
jobs=[]
for vals in ([0],[2*Q-1],[0,2*Q-1],[1,Q-1,Q,Q+1,2*Q-1]):
    jobs+=[('MLDSAForward2',ln(256,vals)) for _ in range(8)]
for k,c in (('MLDSA44Matrix3',5),('MLDSA65Matrix2',6),('MLDSA87Matrix3',8)):
    for a in ([0],[(1<<27)-1],[0,(1<<27)-1],[Q,15*Q,1]):
        for f in ([0],[2**32-1],[0,2**32-1],[Q-1,1]):
            jobs+=[(k,ln(256*c,a)+fld(264*c,f)) for _ in range(3)]
    jobs+=[(k,r.randbytes(3104*c)) for _ in range(24)]+[(k,b''),(k,r.randbytes(77))]   # any calldata: the two are the same function
F=2**64-1
for u in ('KeccakF2','units/Keccak1x','units/Keccak1y','units/Keccak4y'):
    for vals in ([0],[F],[0,F],[1,1<<63],[0x5555555555555555,0xaaaaaaaaaaaaaaaa]):
        for n in (1,2,7):
            w=b''.join((b''.join(r.choice(vals).to_bytes(8,'big') for _ in range(4)) if '4y' in u else bytes(24)+r.choice(vals).to_bytes(8,'big')) for _ in range(25))
            jobs.append((u,w if u=='KeccakF2' else w+n.to_bytes(32,'big')+r.choice([bytes(1800),b'\xff'*1800,r.randbytes(1800)])))
with ThreadPoolExecutor(8) as p: res=list(p.map(lambda j:(pq.run(yul.code_of(j[0]),j[1])[0],pq.run(pq.code_of(yul.geas_of(j[0])),j[1])[0]),jobs))
bad=[(j[0],i) for i,(j,(a,b)) in enumerate(zip(jobs,res)) if a!=b or a is None]
print(len(jobs),'inputs,',len(bad),'differ',bad[:20])
sys.exit(1 if bad else 0)
