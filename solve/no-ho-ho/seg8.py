import numpy as np, csi

def load_sess(name):
    prev=0; out=[]
    for i in range(10):
        c=csi.load(f'{name}/{i:02d}_var__log__vendor__phy_ring0'); out.append(c[prev:]); prev=len(c)
    return out

def dp_seg(u1,u2,K):
    n=len(u1)
    cs1=np.concatenate([[0],np.cumsum(u1.real)]); sn1=np.concatenate([[0],np.cumsum(u1.imag)])
    cs2=np.concatenate([[0],np.cumsum(u2.real)]); sn2=np.concatenate([[0],np.cumsum(u2.imag)])
    def cost(i,j):
        L=j-i
        a=complex(cs1[j]-cs1[i],sn1[j]-sn1[i]); b=complex(cs2[j]-cs2[i],sn2[j]-sn2[i])
        return (L-abs(a))+(L-abs(b))
    INF=1e18; dp=np.full((K+1,n+1),INF); prv=np.zeros((K+1,n+1),int); dp[0,0]=0
    for k in range(1,K+1):
        for j in range(1,n+1):
            best=INF; bi=0
            for i in range(k-1,j):
                v=dp[k-1,i]+cost(i,j)
                if v<best: best=v; bi=i
            dp[k,j]=best; prv[k,j]=bi
    out=[]; j=n
    for k in range(K,0,-1):
        i=prv[k,j]; out.append((i,j)); j=i
    return out[::-1]

def split_long(acc,acc2):
    u1=acc/np.abs(acc); u2=acc2/np.abs(acc2)
    sg=dp_seg(u1,u2,8)
    lens=[j-i for i,j in sg]
    k=int(np.argmax(lens))
    if lens[k] > 1.5*np.median(lens):
        i0,j0=sg[k]
        sub=dp_seg(u1[i0:j0],u2[i0:j0],2)
        sg=sg[:k]+[(i0+sub[0][0],i0+sub[0][1]),(i0+sub[1][0],i0+sub[1][1])]+sg[k+1:]
    return sg

def fingerprint(acc,acc2,sg):
    out=[]
    for (i,j) in sg:
        a=np.mean(acc[i:j]); b=np.mean(acc2[i:j])
        out.append((round(float(np.degrees(np.angle(a)))), round(float(np.degrees(np.angle(b)))), int(j-i)))
    return out

if __name__=='__main__':
    for nm in ['callsA','callsC','callsD','callsE','callsF','callsG']:
        S=load_sess(nm)
        acc,acc2=csi.avg_traj(S,300)
        sg=split_long(acc,acc2)
        print(nm, fingerprint(acc,acc2,sg))
