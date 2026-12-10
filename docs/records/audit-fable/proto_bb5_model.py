# Model of BabyBear5.sol and of StarkVerifier5's lazy sums (_lazySum, _dotRow, _powers), with EVM
# 256-bit wrap-around, against an independent reference (schoolbook polynomials mod x^5-2).
import random
P=2013265921; M32=0xffffffff; U=(1<<256)-1
def evm_add(a,b): return (a+b)&U
def evm_mul(a,b): return (a*b)&U
def evm_sub(a,b): return (a-b)&U
def shl(n,x): return (x<<n)&U
def shr(n,x): return x>>n
def co(a): return [a>>128, (a>>96)&M32,(a>>64)&M32,(a>>32)&M32,a&M32]
def pack(c): return (c[0]<<128)|(c[1]<<96)|(c[2]<<64)|(c[3]<<32)|c[4]
# ---- reference
def rmul(a,b):
    r=[0]*9
    for i in range(5):
        for j in range(5): r[i+j]+=a[i]*b[j]
    return [(r[k]+2*(r[k+5] if k+5<9 else 0))%P for k in range(5)]
def rpow(a,e):
    r=[1,0,0,0,0]
    while e:
        if e&1: r=rmul(r,a)
        a=rmul(a,a); e>>=1
    return r
def rinv(a): return rpow(a,P**5-2)
# ---- BabyBear5.sol
Z1,Z2,Z3,Z4=815036133,609564788,1956349769,645581151
def isCanonical(a):
    return (shr(128,a)<P) and ((a>>96)&M32)<P and ((a>>64)&M32)<P and ((a>>32)&M32)<P and (a&M32)<P and shr(128,a)<0x100000000
def add(a,b):
    x,y=co(a),co(b); return pack([(x[i]+y[i])%P for i in range(5)])
def sub(a,b):
    x,y=co(a),co(b); return pack([ (x[i]+evm_sub(P,y[i]))%P for i in range(5)])
def mul(a,b):
    a0,a1,a2,a3,a4=co(a); b0,b1,b2,b3,b4=co(b)
    r0=evm_add(evm_mul(a0,b0),shl(1,a1*b4+a2*b3+a3*b2+a4*b1))%P
    r1=evm_add(a0*b1+a1*b0,shl(1,a2*b4+a3*b3+a4*b2))%P
    r2=evm_add(a0*b2+a1*b1+a2*b0,shl(1,a3*b4+a4*b3))%P
    r3=evm_add(a0*b3+a1*b2+a2*b1+a3*b0,shl(1,a4*b4))%P
    r4=(a0*b4+a1*b3+a2*b2+a3*b1+a4*b0)%P
    return pack([r0,r1,r2,r3,r4])
def mulBase(a,s): return pack([c*s%P for c in co(a)])
def mulMonomial(a,e):
    r=a
    for _ in range(e): r=(((r&M32)*2%P)<<128)|(r>>32)
    return r
def invBase(a):
    assert a%P!=0,"ZeroDivision"
    e=0x77ffffff; r=1
    for i in range(31,0,-1):
        r=r*r%P
        if (e>>(i-1))&1: r=r*a%P
    return r
def frob(a,k):
    z=(Z1,Z2,Z3,Z4) if k==1 else (Z2,Z4,Z1,Z3) if k==2 else (Z3,Z1,Z4,Z2) if k==3 else (Z4,Z3,Z2,Z1)
    c=co(a); return (a & (M32<<128)) | ((c[1]*z[0]%P)<<96)|((c[2]*z[1]%P)<<64)|((c[3]*z[2]%P)<<32)|(c[4]*z[3]%P)
def inv(a):
    b=mul(frob(a,1),frob(a,2)); c=mul(b,frob(b,2))
    A,C=co(a),co(c)
    n=(A[0]*C[0]+2*(A[1]*C[4]+A[2]*C[3]+A[3]*C[2]+A[4]*C[1]))%P
    return mulBase(c,invBase(n))
# ---- checks
assert P==2**31-2**27+1
assert pow(2,(P-1)//5,P)==Z1 and Z1*Z1%P==Z2 and Z2*Z1%P==Z3 and Z3*Z1%P==Z4 and Z4*Z1%P==1, "Z constants"
assert 0x77ffffff==P-2
# x^5-2 irreducible over F_p: 2 is not a 5th power (5 | p-1) 
assert (P-1)%5==0 and pow(2,(P-1)//5,P)!=1
G27=0x1a427a41
assert pow(G27,1<<27,P)==1 and pow(G27,1<<26,P)==P-1, "G27 order"
assert pow(31,(P-1)//2,P)!=1 and pow(31,(P-1)//3,P)!=1 and pow(31,(P-1)//5,P)!=1, "31 generator (p-1=2^27*3*5)"
assert (P-1)==(1<<27)*15
rnd=random.Random(1)
def rel(): return [rnd.randrange(P) for _ in range(5)]
edge=[[0]*5,[1,0,0,0,0],[P-1]*5,[0,0,0,0,1],[0,1,0,0,0],[P-1,0,0,0,0],[0,0,0,0,P-1]]
els=edge+[rel() for _ in range(300)]
for a in els:
    for b in els[:40]:
        assert co(mul(pack(a),pack(b)))==rmul(a,b)
        assert co(sub(pack(a),pack(b)))==[(x-y)%P for x,y in zip(a,b)]
        assert co(add(pack(a),pack(b)))==[(x+y)%P for x,y in zip(a,b)]
    if any(a):
        assert co(inv(pack(a)))==rinv(a), a
        assert rmul(a,co(inv(pack(a))))==[1,0,0,0,0]
    for k in (1,2,3,4):
        assert co(frob(pack(a),k))==rpow(a,P**k)
    for e in range(5):
        m=[0]*5; m[e]=1
        assert co(mulMonomial(pack(a),e))==rmul(a,m)
try:
    inv(0); raise SystemExit("inv(0) did not revert")
except AssertionError: pass
print("BabyBear5 model: mul/add/sub/inv/frobenius/mulMonomial agree with the reference on", len(els), "elements; inv(0) reverts; Z, G27, 31 constants right")

# ---- lazy sums (StarkVerifier5)
m85=0x1fffffffffffffffffffff
def lazyMul(x,y):
    x0,x1,x2,x3,x4=co(x)
    y0,y1,y2,y3,y4=shr(128,y),(y>>96)&M32,(y>>64)&M32,(y>>32)&M32,y&M32
    tA=shl(170,evm_add(x0*y0,shl(1,x1*y4+x2*y3+x3*y2+x4*y1)))
    tA|=shl(85,evm_add(x0*y1+x1*y0,shl(1,x2*y4+x3*y3+x4*y2)))
    tA|=evm_add(x0*y2+x1*y1+x2*y0,shl(1,x3*y4+x4*y3))
    tB=shl(85,evm_add(x0*y3+x1*y2+x2*y1+x3*y0,shl(1,x4*y4)))
    tB|=(x0*y4+x1*y3+x2*y2+x3*y1+x4*y0)&U
    return tA,tB
def reduceLanes(sA,sB):
    return pack([shr(170,sA)%P,(shr(85,sA)&m85)%P,(sA&m85)%P,shr(85,sB)%P,(sB&m85)%P])
def lazySum(ys,pw,a):
    uA=uB=0; stored=[]
    for y in ys:
        tA,tB=lazyMul(pw,y); uA=evm_add(uA,tA); uB=evm_add(uB,tB)
        c=co(pw); stored.append(((c[0]<<170)|(c[1]<<85)|c[2],(c[3]<<85)|c[4]))
        rA,rB=lazyMul(pw,a); pw=reduceLanes(rA,rB)
    return reduceLanes(uA,uB),pw,stored
def dotRow(stored,row):
    sA=sB=0
    for v,(a,b) in zip(row,stored):
        sA=evm_add(sA,evm_mul(v,a)); sB=evm_add(sB,evm_mul(v,b))
    return reduceLanes(sA,sB)
def ref_lazy(ys,pw,a):
    s=[0]*5; pw=co(pw); a=co(a)
    for y in ys:
        t=rmul(pw,[c%P for c in co(y)]); s=[(u+v)%P for u,v in zip(s,t)]; pw=rmul(pw,a)
    return s,pw
def ref_dot(pows,row):
    s=[0]*5
    for v,pw in zip(row,pows): s=[(u+v*c)%P for u,c in zip(s,pw)]
    return s
MAXY=pack([M32]*5)      # every 32-bit word all ones (the bound's assumption; not canonical)
MAXC=pack([P-1]*5)
for count in (115,363,593,4096,1<<17):
    # worst case that keeps pw at p-1 forever: a = 1, pw = (p-1,...,p-1)
    for ys,pw,a,name in (([MAXY]*count,MAXC,1<<128,"y=2^32-1, pw=p-1 (a=1)"),([MAXC]*count,MAXC,1<<128,"y=p-1, pw=p-1 (a=1)")):
        got,nxt,st=lazySum(ys,pw,a); want,wn=ref_lazy(ys,pw,a)
        assert co(got)==want and co(nxt)==wn,(count,name)
    row=[M32]*count; st=[((P-1)<<170|(P-1)<<85|(P-1),(P-1)<<85|(P-1))]*count
    assert co(dotRow(st,row))==ref_dot([[P-1]*5]*count,row),count
    print("lazy sums exact at count",count,"with every coefficient at its maximum")
# the first count at which a lane would carry (theory), for the record
per=9*(P-1)*M32
print("_lazySum: a lane carries only past count =",(1<<85)//per,"; _dotRow past",(1<<85)//((P-1)*M32),"; the p00l's largest counts are 363 (one _lazySum) and 278 (one _dotRow segment)")
# random agreement incl. stored powers
for _ in range(200):
    cnt=rnd.randrange(1,40); ys=[pack(rel()) for _ in range(cnt)]; pw=pack(rel()); a=pack(rel())
    got,nxt,st=lazySum(ys,pw,a); want,wn=ref_lazy(ys,pw,a); assert co(got)==want and co(nxt)==wn
    row=[rnd.randrange(1<<32) for _ in range(cnt)]
    pows=[]; q=co(pw)
    for _ in range(cnt): pows.append(q); q=rmul(q,co(a))
    assert co(dotRow(st,row))==ref_dot(pows,row)
print("random lazy sums and row dots agree with the reference")
