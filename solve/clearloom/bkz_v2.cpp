#include <bits/stdc++.h>
using namespace std;
using i64 = long long;
using i128 = __int128_t;
using ld = long double;

int n, m, d;
long long q, eb, M, scale_s;
int BETA;
ld DELTA_LLL;
double TIME_LIMIT;
long long NODE_LIMIT;
vector<vector<i128>> B;
vector<vector<ld>> bs, mu;
vector<ld> r;
vector<vector<long long>> A;
vector<long long> bv;
chrono::steady_clock::time_point T0;
double elapsed(){ return chrono::duration<double>(chrono::steady_clock::now()-T0).count(); }
static inline ld to_ld(i128 x){ return (ld)x; }
long long mygcd(long long a, long long b){ a=llabs(a); b=llabs(b); while(b){ long long t=a%b; a=b; b=t;} return a; }

void recompute_gso(){
    bs.assign(d, vector<ld>(d, 0));
    mu.assign(d, vector<ld>(d, 0));
    r.assign(d, 0);
    for(int i=0;i<d;i++){
        vector<ld> v(d);
        for(int t=0;t<d;t++) v[t]=to_ld(B[i][t]);
        for(int j=0;j<i;j++){
            ld dot=0; for(int t=0;t<d;t++) dot += v[t]*bs[j][t];
            ld muv = dot / r[j];
            mu[i][j]=muv;
            for(int t=0;t<d;t++) v[t]-=muv*bs[j][t];
        }
        ld nr=0; for(int t=0;t<d;t++){ bs[i][t]=v[t]; nr+=v[t]*v[t]; }
        r[i]=nr;
    }
}

void update_block(int k, int kmax){
    for(int i=k;i<=kmax;i++){
        vector<ld> v(d);
        for(int t=0;t<d;t++) v[t]=to_ld(B[i][t]);
        for(int j=0;j<i;j++){
            ld dot=0; for(int t=0;t<d;t++) dot += v[t]*bs[j][t];
            ld muv=dot/r[j];
            mu[i][j]=muv;
            for(int t=0;t<d;t++) v[t]-=muv*bs[j][t];
        }
        ld nr=0; for(int t=0;t<d;t++){ bs[i][t]=v[t]; nr+=v[t]*v[t]; }
        r[i]=nr;
    }
    for(int i=kmax+1;i<d;i++){
        for(int j=k;j<=kmax;j++){
            ld dot=0; for(int t=0;t<d;t++) dot += to_ld(B[i][t])*bs[j][t];
            mu[i][j]=dot/r[j];
        }
    }
}

void lll_from(int start_k, ld delta, double tlim){
    int k=max(start_k,1);
    long long steps=0;
    while(k<d){
        for(int j=k-1;j>=0;j--){
            i64 qq = llround(mu[k][j]);
            if(qq!=0){
                for(int t=0;t<d;t++) B[k][t]-=(i128)qq*B[j][t];
                for(int l=0;l<j;l++) mu[k][l]-=(ld)qq*mu[j][l];
                mu[k][j]-=(ld)qq;
            }
        }
        if(r[k] >= (delta - mu[k][k-1]*mu[k][k-1])*r[k-1]){
            k++;
        } else {
            swap(B[k-1],B[k]);
            ld mu_ij=mu[k][k-1];
            ld Bi=r[k-1], Bj=r[k];
            ld newBi = Bj + mu_ij*mu_ij*Bi;
            ld newBj = Bi*Bj/newBi;
            for(int t=0;t<d;t++){ ld obi=bs[k-1][t], obj=bs[k][t]; bs[k-1][t]=obj+mu_ij*obi; bs[k][t]=(Bj/newBi)*obi-(mu_ij*Bi/newBi)*obj; }
            if(k-1>0) for(int l=0;l<k-1;l++) swap(mu[k-1][l],mu[k][l]);
            mu[k][k-1]=mu_ij*Bi/newBi;
            r[k-1]=newBi; r[k]=newBj;
            for(int i=k+1;i<d;i++){
                ld old_i=mu[i][k-1], old_j=mu[i][k];
                mu[i][k-1]=(mu_ij*old_i*Bi + old_j*Bj)/newBi;
                mu[i][k]=old_i - mu_ij*old_j;
            }
            k=max(k-1,1);
        }
        steps++;
        if((steps & 0x3FFF)==0 && elapsed()>tlim) break;
    }
}

void lll_block(int k, int kmax, ld delta){
    // first size-reduce block rows against rows before k
    for(int i=k;i<=kmax;i++){
        for(int j=k-1;j>=0;j--){
            i64 qq=llround(mu[i][j]);
            if(qq!=0){
                for(int t=0;t<d;t++) B[i][t]-=(i128)qq*B[j][t];
                for(int l=0;l<j;l++) mu[i][l]-=(ld)qq*mu[j][l];
                mu[i][j]-=(ld)qq;
            }
        }
    }
    // local LLL within block
    int kk=k+1;
    while(kk<=kmax){
        for(int j=kk-1;j>=k;j--){
            i64 qq=llround(mu[kk][j]);
            if(qq!=0){
                for(int t=0;t<d;t++) B[kk][t]-=(i128)qq*B[j][t];
                for(int l=0;l<j;l++) mu[kk][l]-=(ld)qq*mu[j][l];
                mu[kk][j]-=(ld)qq;
            }
        }
        if(r[kk] >= (delta - mu[kk][kk-1]*mu[kk][kk-1])*r[kk-1]){
            kk++;
        } else {
            swap(B[kk-1],B[kk]);
            ld mu_ij=mu[kk][kk-1];
            ld Bi=r[kk-1], Bj=r[kk];
            ld newBi = Bj + mu_ij*mu_ij*Bi;
            ld newBj = Bi*Bj/newBi;
            for(int t=0;t<d;t++){ ld obi=bs[kk-1][t], obj=bs[kk][t]; bs[kk-1][t]=obj+mu_ij*obi; bs[kk][t]=(Bj/newBi)*obi-(mu_ij*Bi/newBi)*obj; }
            if(kk-1>0) for(int l=0;l<kk-1;l++) swap(mu[kk-1][l],mu[kk][l]);
            mu[kk][kk-1]=mu_ij*Bi/newBi;
            r[kk-1]=newBi; r[kk]=newBj;
            for(int i=kk+1;i<d;i++){
                ld old_i=mu[i][kk-1], old_j=mu[i][kk];
                mu[i][kk-1]=(mu_ij*old_i*Bi + old_j*Bj)/newBi;
                mu[i][kk]=old_i - mu_ij*old_j;
            }
            kk=max(kk-1,k+1);
        }
    }
}

bool check_row(int i, vector<int>& sol, long long& maxe_out){
    bool ok=true; vector<int> x(n);
    for(int j=0;j<n;j++){
        i128 v=B[i][j];
        if(v % scale_s != 0){ ok=false; break; }
        i128 t=v/scale_s;
        if(t < -1 || t > 1){ ok=false; break; }
        x[j]=(int)t;
    }
    if(!ok) return false;
    long long max_minus=0, max_plus=0;
    for(int ii=0;ii<m;ii++){
        i128 sum=0;
        for(int j=0;j<n;j++) sum += (i128)A[ii][j]*x[j];
        i128 d1 = sum - (i128)bv[ii];
        i128 d2 = sum + (i128)bv[ii];
        long long r1 = (long long)(d1 % q); if(r1<0) r1+=q; r1=min(r1,q-r1);
        long long r2 = (long long)(d2 % q); if(r2<0) r2+=q; r2=min(r2,q-r2);
        max_minus=max(max_minus,r1); max_plus=max(max_plus,r2);
    }
    if(max_minus<=eb){ sol=x; maxe_out=max_minus; return true; }
    if(max_plus<=eb){ sol.assign(n,0); for(int j=0;j<n;j++) sol[j]=-x[j]; maxe_out=max_plus; return true; }
    return false;
}

bool scan_solution(vector<int>& sol, long long& maxe){
    for(int i=0;i<d;i++) if(check_row(i,sol,maxe)) return true;
    return false;
}

vector<vector<i128>> make_unimodular(vector<long long> c){
    int b=c.size();
    long long g=0; for(auto x:c) g=mygcd(g, x);
    if(g==0) return {};
    for(auto &x:c) x/=g;
    vector<i128> cw(b); for(int i=0;i<b;i++) cw[i]=c[i];
    vector<vector<i128>> U(b, vector<i128>(b,0));
    for(int i=0;i<b;i++) U[i][i]=1;
    for(int i=1;i<b;i++){
        i128 a=cw[0], bb=cw[i];
        if(bb==0) continue;
        if(a==0){
            swap(cw[0],cw[i]);
            for(int cc=0;cc<b;cc++) swap(U[0][cc],U[i][cc]);
            continue;
        }
        long long aa=(long long)(a<0?-a:a), bbb=(long long)(bb<0?-bb:bb);
        long long old_r=aa, rr=bbb, old_s=1, s=0, old_t=0, t=1;
        while(rr!=0){
            long long qq=old_r/rr;
            long long tmp=old_r-qq*rr; old_r=rr; rr=tmp;
            tmp=old_s-qq*s; old_s=s; s=tmp;
            tmp=old_t-qq*t; old_t=t; t=tmp;
        }
        long long g64=old_r, x=old_s, y=old_t;
        if(a<0) x=-x; if(bb<0) y=-y;
        i128 n0=(i128)x*cw[0] + (i128)y*cw[i];
        i128 ni=(-(i128)(bb/g64))*cw[0] + (i128)(a/g64)*cw[i];
        cw[0]=n0; cw[i]=ni;
        i128 eA=a/g64, eB=bb/g64, eC=-y, eD=x;
        for(int cc=0;cc<b;cc++){
            i128 u0=U[0][cc], ui=U[i][cc];
            U[0][cc]=eA*u0+eB*ui; U[i][cc]=eC*u0+eD*ui;
        }
    }
    if(cw[0]==-1){ for(int cc=0;cc<b;cc++) U[0][cc]=-U[0][cc]; cw[0]=1; }
    // verify first row equals c
    for(int cc=0;cc<b;cc++) if(U[0][cc]!=(i128)c[cc]) { /* mismatch */ }
    return U;
}

long long enum_nodes;
ld enum_bound;
vector<long long> best_c;
bool best_found;

void enumerate_rec(int level, int k, int kmax, ld partial, vector<long long>& c, bool nonzero){
    if(enum_nodes > NODE_LIMIT) return;
    enum_nodes++;
    if(level < k){
        if(nonzero && partial < enum_bound){
            enum_bound=partial; best_c=c; best_found=true;
        }
        return;
    }
    int i=level;
    ld center=0;
    for(int j=i+1;j<=kmax;j++) center -= (ld)c[j-k]*mu[j][i];
    ld rem=enum_bound-partial;
    if(rem<=0) return;
    ld rad=sqrtl(rem/r[i]);
    long long lo=(long long)ceill(center-rad), hi=(long long)floorl(center+rad);
    if(lo>hi) return;
    long long c0=llround(center);
    long long maxd=max(llabs(lo-c0), llabs(hi-c0));
    for(long long dd=0; dd<=maxd; dd++){
        long long xs[2]={c0-dd,c0+dd};
        int np=(dd==0)?1:2;
        for(int pass=0;pass<np;pass++){
            long long x=xs[pass];
            if(x<lo||x>hi) continue;
            ld diff=(ld)x-center;
            ld np_=partial+diff*diff*r[i];
            if(np_>=enum_bound) continue;
            c[i-k]=x;
            enumerate_rec(i-1,k,kmax,np_,c,nonzero||(x!=0));
            if(enum_nodes>NODE_LIMIT) return;
        }
    }
    c[i-k]=0;
}

int main(){
    ios::sync_with_stdio(false); cin.tie(nullptr);
    cin >> n >> m >> q >> eb >> M >> scale_s;
    A.assign(m, vector<long long>(n));
    for(int i=0;i<m;i++) for(int j=0;j<n;j++) cin >> A[i][j];
    bv.assign(m,0); for(int i=0;i<m;i++) cin >> bv[i];
    cin >> BETA >> DELTA_LLL >> TIME_LIMIT >> NODE_LIMIT;
    d=n+m+1;
    B.assign(d, vector<i128>(d,0));
    for(int j=0;j<n;j++){ B[j][j]=scale_s; for(int i=0;i<m;i++) B[j][n+i]=A[i][j]; }
    for(int i=0;i<m;i++) B[n+i][n+i]=q;
    for(int i=0;i<m;i++) B[n+m][n+i]=bv[i];
    B[n+m][n+m]=M;
    T0=chrono::steady_clock::now();
    recompute_gso();
    lll_from(1, 0.75L, TIME_LIMIT);
    cout << "LLL0 done t="<<elapsed()<<endl;
    lll_from(1, 0.99L, TIME_LIMIT);
    cout << "LLL099 done t="<<elapsed()<<endl;
    vector<int> sol; long long maxe;
    if(scan_solution(sol,maxe)){
        cout << "FOUND_EARLY maxe="<<maxe<<endl;
        cout << "S:"; for(int j=0;j<n;j++) cout<<" "<<sol[j]; cout<<endl; return 0;
    }
    int tour=0; long long total_ins=0;
    while(elapsed() < TIME_LIMIT){
        tour++;
        bool changed=false;
        for(int k=0;k<d && elapsed()<TIME_LIMIT;k++){
            int kmax=min(k+BETA-1,d-1);
            int bsz=kmax-k+1;
            enum_nodes=0; enum_bound=r[k]; best_found=false; best_c.assign(bsz,0);
            vector<long long> c(bsz,0);
            enumerate_rec(kmax,k,kmax,0.0L,c,false);
            if(best_found && enum_bound < r[k]*(1.0L-1e-9L)){
                total_ins++;
                auto U=make_unimodular(best_c);
                if(!U.empty()){
                    vector<vector<i128>> newrows(bsz, vector<i128>(d,0));
                    for(int rr=0;rr<bsz;rr++){
                        for(int ss=0;ss<bsz;ss++){
                            i128 u=U[rr][ss]; if(u==0) continue;
                            for(int t=0;t<d;t++) newrows[rr][t]+=u*B[k+ss][t];
                        }
                    }
                    for(int rr=0;rr<bsz;rr++) B[k+rr]=newrows[rr];
                    update_block(k,kmax);
                    lll_block(k,kmax, DELTA_LLL);
                    changed=true;
                    if(scan_solution(sol,maxe)){
                        cout << "FOUND tour="<<tour<<" k="<<k<<" maxe="<<maxe<<" ins="<<total_ins<<" t="<<elapsed()<<endl;
                        cout << "S:"; for(int j=0;j<n;j++) cout<<" "<<sol[j]; cout<<endl; return 0;
                    }
                }
            }
        }
        // refresh GSO and do full LLL at end of tour
        recompute_gso();
        lll_from(1, DELTA_LLL, TIME_LIMIT);
        if(scan_solution(sol,maxe)){
            cout << "FOUND_TOUR tour="<<tour<<" maxe="<<maxe<<" t="<<elapsed()<<endl;
            cout << "S:"; for(int j=0;j<n;j++) cout<<" "<<sol[j]; cout<<endl; return 0;
        }
        ld mn=1e100L; for(int i=0;i<d;i++){ ld nr=0; for(int t=0;t<d;t++){ld x=to_ld(B[i][t]); nr+=x*x;} mn=min(mn,nr); }
        cout << "tour "<<tour<<" changed="<<changed<<" ins="<<total_ins<<" minnorm="<<sqrt((double)mn)<<" t="<<elapsed()<<endl;
        if(!changed) break;
    }
    cout << "DONE no solution t="<<elapsed()<<endl;
    return 0;
}
