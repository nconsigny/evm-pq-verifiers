"""The stages of FN-DSA-512 in Yul (yul/units/FNDSA512Hash, Decode, Product) against those in geas: the whole output, byte by
byte, on the inputs of vectors/FNDSA512.json (valid and not), cut and empty ones, and random signatures of many kinds
(those of units/test_fndsa.py). `python3 units/test_yul_fndsa_stages.py [random inputs]` prints the mean gas on the valid vectors."""
import os,sys,random; R=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
count=int(sys.argv[1]) if len(sys.argv)>1 else 200; sys.argv=['stages']
sys.path[:0]=[R+'tools',R+'units',R+'ref']
import pq,yul,test_fndsa as T
from concurrent.futures import ThreadPoolExecutor
rng=random.Random(512); T.rnd.seed(512)
vectors=[(v['valid'],pq.prepared('FNDSA512',v)[0]) for v in pq.vectors_of('FNDSA512')]
one=next(d for ok,d in vectors if ok)
odd=[b'',b'\x09',one[:897],one[:898],one[:1562],one[:1563],one[:1564],b'\x08'+one[1:],one[:897]+b'\x38'+one[898:]]
drawn=[]
for i in range(count):
    h=[rng.randrange(12289) for _ in range(512)] if i%2 else None
    if i%4==1: h[rng.randrange(512)]=rng.randrange(12289,16384)
    drawn.append(b''.join(T.inputs(9,msg=rng.randbytes(rng.choice([0,1,5,6,7,32,69,70,71,136,205,206,207,rng.randrange(600)])),h=h)))
bad=0
for name in ('Hash','Decode','Product'):
    n='units/FNDSA512'+name; geas,ours=pq.code_of(n),yul.code_of(n)
    datas=[d for _,d in vectors]+odd+drawn
    with ThreadPoolExecutor(8) as p: a=list(p.map(lambda d: pq.run(geas,d),datas)); b=list(p.map(lambda d: pq.run(ours,d),datas))
    diff=[i for i,(x,y) in enumerate(zip(a,b)) if x[0]!=y[0] or x[0] is None]; bad+=len(diff)
    ok=[i for i,(v,_) in enumerate(vectors) if v]; g,y=(sum(r[i][1] for i in ok)/len(ok) for r in (a,b))
    print('%-8s %d inputs (%d vectors, %d short or not of the degree, %d drawn), %d not equal; mean gas of the valid: geas %d, Yul %d (%+.2f%%); bytes %d, %d'%(
        name,len(datas),len(vectors),len(odd),len(drawn),len(diff),g,y,100*(y/g-1),len(geas)//2,len(ours)//2)); print('   ',diff[:10]) if diff else None
sys.exit(1 if bad else 0)
