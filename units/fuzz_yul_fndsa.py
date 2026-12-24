"""The FN-DSA verifiers in Yul against those in geas, on inputs made from the valid vectors by a change drawn at random; the
answers must be equal, and no run may fail. `python3 units/fuzz_yul_fndsa.py [inputs of each size] [seed]`."""
import os,sys,random,collections; R=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
count=int(sys.argv[1]) if len(sys.argv)>1 else 600; seed=int(sys.argv[2]) if len(sys.argv)>2 else 1
sys.path[:0]=[R+'tools',R+'ref']
import pq,yul,fndsa
from concurrent.futures import ThreadPoolExecutor

def recoded(rng,sig,logn,size):
    """A signature with some coefficients of s2 changed, encoded again (None if it does not fit)."""
    s=fndsa.decode_s2(sig[41:],logn)
    if s is None: return None
    s=list(s); n=1<<logn; kind=rng.randrange(6)
    for _ in range(rng.choice([1,1,2,8])):
        i=rng.randrange(n)
        s[i]=[s[i]+1,s[i]-1,-s[i],0,rng.choice([840,-840,841,-841,895,896,1023]),rng.randrange(-200,201)][kind]
    v=at=0
    for x in s:
        m=abs(x); v|=(int(x<0)|((m&0x7f)<<1)|(1<<(8+(m>>7))))<<at; at+=9+(m>>7)
    if rng.randrange(8)==0 and at<8*size: v|=1<<rng.randrange(at,8*size)
    return sig[:41]+(v&((1<<(8*size))-1)).to_bytes(size,'little')

def changed(rng,pk,sig,msg,others,logn):
    w=bytearray(pk+sig+msg); P,S=len(pk),len(sig); kind=rng.randrange(16)
    if kind==0: pass
    elif kind==1: w[rng.randrange(len(w))]^=1<<rng.randrange(8)
    elif kind==2: w[rng.randrange(P)]^=1<<rng.randrange(8)
    elif kind==3: w[P+rng.randrange(41)]^=1<<rng.randrange(8)
    elif kind==4: w[P+41+rng.randrange(S-41)]^=1<<rng.randrange(8)
    elif kind==5 and msg: w[P+S+rng.randrange(len(msg))]^=1<<rng.randrange(8)
    elif kind==6: w=w[:max(0,len(w)-rng.randrange(1,40))]
    elif kind==7: w=w[:rng.choice([0,1,31,32,P-1,P,P+1,P+41,P+S-1,P+S,rng.randrange(P+S)])]
    elif kind==8: w+=rng.choice([bytes(1),rng.randbytes(rng.randrange(1,300))])
    elif kind in (9,10,11):
        t=recoded(rng,sig,logn,S-41)
        if t: w=bytearray(pk+t+msg)
    elif kind==12: w[P:P+S]=rng.choice(others)
    elif kind==13:                              # a value of h that is any number of 14 bits, often Q or more
        h=int.from_bytes(pk[1:],'little'); i=14*rng.randrange(1<<logn); x=rng.choice([12288,12289,12290,16383,rng.randrange(16384)])
        w[1:P]=(h&~(0x3fff<<i)|x<<i).to_bytes(P-1,'little')
    elif kind==14: at=rng.randrange(len(w)-8); w[at:at+8]=rng.randbytes(8)
    else: w[rng.choice([0,P])]=rng.choice([logn,0x30+logn,logn^3,0,rng.randrange(256)])
    return kind,bytes(w)

failed=0
for name,logn in (('FNDSA512',9),('FNDSA1024',10)):
    rng=random.Random('%s %d'%(name,seed)); vs=[[bytes.fromhex(v[k]) for k in ('pk','sig','msg')] for v in pq.vectors_of(name) if v['valid'] and 'pk' in v]
    cases=[changed(rng,*rng.choice(vs),[v[1] for v in vs],logn) for _ in range(count)]
    geas,ours=pq.code_of(name),yul.code_of(name)
    with ThreadPoolExecutor(8) as p: a=list(p.map(lambda c: pq.run(geas,c[1])[0],cases)); b=list(p.map(lambda c: pq.run(ours,c[1])[0],cases))
    diff=[i for i in range(count) if a[i]!=b[i] or b[i] not in (pq.ONE,pq.REFUSED)]; failed+=len(diff)
    print('%s: %d inputs (%d different), %d accepted, %d not equal; by kind of change: %s'%(name,count,len({c[1] for c in cases}),sum(x==pq.ONE for x in b),len(diff),dict(sorted(collections.Counter(c[0] for c in cases).items()))))
sys.exit(1 if failed else 0)
