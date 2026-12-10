# Poseidon2 paper (eprint 2023/323, sec. 5.3) condition on the internal matrix M_I = J + diag(d):
# the minimal polynomials of M_I^k, k = 1..2t, have degree t and are irreducible.
p = 2013265921
t = 24
shifts = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,18,19,20,21,22,23]
diag = [p-2] + [1 << s for s in shifts]
M = [[(1 + (diag[i] if i == j else 0)) % p for j in range(t)] for i in range(t)]
def mm(A,B):
    return [[sum(A[i][k]*B[k][j] for k in range(t)) % p for j in range(t)] for i in range(t)]
def charpoly(A):
    # Faddeev-LeVerrier: returns coefficients c[0..t], c[t]=1 (ascending powers)
    n=t; c=[0]*(n+1); c[n]=1
    Mk=[[0]*n for _ in range(n)]
    for k in range(1,n+1):
        # Mk = A*Mk + c[n-k+1] I
        Mk = mm(A,Mk)
        for i in range(n): Mk[i][i]=(Mk[i][i]+c[n-k+1])%p
        AM = mm(A,Mk)
        tr = sum(AM[i][i] for i in range(n))%p
        c[n-k] = (-tr*pow(k,-1,p))%p
    return c
def pmod(a,f):
    a=a[:]; df=len(f)-1
    while len(a)-1>=df:
        co=a[-1]
        if co:
            for i in range(df+1):
                a[len(a)-1-df+i]=(a[len(a)-1-df+i]-co*f[i])%p
        a.pop()
    while len(a)>1 and a[-1]==0: a.pop()
    return a
def pmul(a,b,f):
    r=[0]*(len(a)+len(b)-1)
    for i,x in enumerate(a):
        if x:
            for j,y in enumerate(b): r[i+j]=(r[i+j]+x*y)%p
    return pmod(r,f)
def ppow(a,e,f):
    r=[1]
    while e:
        if e&1: r=pmul(r,a,f)
        a=pmul(a,a,f); e>>=1
    return r
def pgcd(a,b):
    a=a[:];b=b[:]
    while not (len(b)==1 and b[0]==0):
        inv=pow(b[-1],-1,p); bm=[x*inv%p for x in b]
        a,b=b,pmod(a,bm) if len(a)>=len(bm) else a
        if len(b)==0: b=[0]
    return a
def irreducible(f):
    n=len(f)-1
    x=[0,1]
    xp=x; pows={}
    for k in range(1,n+1):
        xp=ppow(xp,p,f); pows[k]=xp
    # x^(p^n) == x mod f
    if pmod(pows[n],f)!=pmod(x,f): return False
    for q in [2,3]:
        k=n//q
        d=pows[k][:]
        while len(d)<2: d.append(0)
        d[1]=(d[1]-1)%p
        while len(d)>1 and d[-1]==0: d.pop()
        g=pgcd(f,d)
        if len(g)!=1: return False
    return True
bad=[]
A=[row[:] for row in M]
for k in range(1,2*t+1):
    f=charpoly(A)
    ok=irreducible(f)
    if not ok: bad.append(k)
    A=mm(A,M)
print("powers k in 1..%d whose characteristic polynomial is NOT irreducible:"%(2*t), bad)
