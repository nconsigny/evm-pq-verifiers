"""SHRINCS in Yul arranged as the geas is (SHRINCSLoops.yul: loops over the trees, the levels and the chains), against the
geas and against src/shrincs/yul/SHRINCS.yul, which is unrolled: what the language changes, and what the arrangement does.

    python3 research/yul/shrincs_loops.py"""
import os,sys,re
ROOT=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0,os.path.join(ROOT,'tools'))
import yul,pq
from concurrent.futures import ThreadPoolExecutor
raw=open(os.path.join(ROOT,'research','yul','SHRINCSLoops.yul')).read()
text=re.sub(r"^[ \t]*//@include (\S+)[ \t]*$",lambda m:open(yul.ROOT+'/src/'+m.group(1)).read(),raw,flags=re.M)
g=re.search(r"^//@solc (.*)$",text,re.M); st={**yul.DEFAULTS,**dict(i.split('=',1) for i in g.group(1).split())} if g else dict(yul.DEFAULTS)
code=yul.compile_(text,st); cs=yul.cases_of('SHRINCS')
with ThreadPoolExecutor(8) as p:
    o=list(p.map(lambda c:pq.run(code,c[1]),cs)); b=list(p.map(lambda c:pq.run(pq.code_of('SHRINCS'),c[1]),cs)); s=list(p.map(lambda c:pq.run(yul.code_of('SHRINCS'),c[1]),cs))
print(len(code)//2,'bytes; wrong:',sum(x[0]!=yul.wanted(c[0]) for x,c in zip(o,cs)),'of',len(cs),st)
for what,f in (('stateless',lambda x:x>250000),('stateful',lambda x:x<=250000)):
    i=[k for k,c in enumerate(cs) if c[0]['valid'] and f(b[k][1])]; m=lambda r:sum(r[k][1] for k in i)/len(i)
    print('%-10s %2d vectors: geas %d, Yul with loops %d (%+.1f%%), Yul as shipped %d (%+.1f%%)'%(what,len(i),m(b),m(o),100*(m(o)/m(b)-1),m(s),100*(m(s)/m(b)-1)))
