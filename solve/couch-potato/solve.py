#!/usr/bin/env python3
"""couch potato - BackdoorCTF 2026
living_room.sr -> RC-5 keys on IR + CEC OSD hints; teletext.t42 -> pages, X/27/0 fastext links -> 7E1,
then line the HOLD/REVEAL presses up with the carousel timing.
"""
import zipfile, re, sys

SR = 100000
HSET = {0x15,0x02,0x49,0x5e,0x64,0x73,0x38,0x2f,0xd0,0xc7,0x8c,0x9b,0xa1,0xb6,0xfd,0xea}
H84 = {0x15:0,0x02:1,0x49:2,0x5e:3,0x64:4,0x73:5,0x38:6,0x2f:7,0xd0:8,0xc7:9,0x8c:10,0x9b:11,0xa1:12,0xb6:13,0xfd:14,0xea:15}
CTRL = {0x00:'alpha-black',0x01:'alpha-red',0x02:'alpha-green',0x03:'alpha-yellow',0x04:'alpha-blue',0x05:'alpha-magenta',0x06:'alpha-cyan',0x07:'alpha-white',
        0x08:'flash',0x09:'steady',0x0a:'endbox',0x0b:'startbox',0x0c:'normsize',0x0d:'doubleheight',0x0e:'doublewidth',0x0f:'doublesize',
        0x10:'mosaic-black',0x11:'mosaic-red',0x12:'mosaic-green',0x13:'mosaic-yellow',0x14:'mosaic-blue',0x15:'mosaic-magenta',0x16:'mosaic-cyan',0x17:'mosaic-white',
        0x18:'CONCEAL',0x19:'contig',0x1a:'sep',0x1b:'ESC',0x1c:'blackbg',0x1d:'newbg',0x1e:'holdmosaic',0x1f:'releasemosaic'}

def load_sr(path='living_room.sr'):
    z = zipfile.ZipFile(path)
    return b''.join(z.read(n) for n in ['logic-1-1','logic-1-2','logic-1-3'])

def runs_of(bits):
    runs=[]; cur=bits[0]; st=0
    for i in range(1,len(bits)):
        if bits[i]!=cur:
            runs.append((cur,st,i-st)); cur=bits[i]; st=i
    runs.append((cur,st,len(bits)-st))
    return runs

def crc8(s):
    c=0
    for ch in s.encode():
        c^=ch
        for _ in range(8):
            c=((c<<1)^0x07)&0xff if c&0x80 else (c<<1)&0xff
    return c

# ---------------- RC-5 (IR) ----------------
def decode_ir(raw):
    ir = bytes(b & 1 for b in raw)
    runs = runs_of(ir)
    # frame start = falling edge preceded by > 5 ms idle high
    starts=[]
    for k,(lvl,st,d) in enumerate(runs):
        if lvl==0 and d>50 and k>0 and runs[k-1][2] > 500:
            starts.append(st)
    HALF=88.89; BIT=2*HALF
    def lvl(t): return ir[t] if 0<=t<len(ir) else 1
    frames=[]
    for t0 in starts:
        bits=''; ok=True
        for k in range(14):
            c=t0+k*BIT
            a=lvl(int(round(c-HALF/2))); b=lvl(int(round(c+HALF/2)))
            if a==b: ok=False; bits+='?'
            else: bits += '1' if (a==1 and b==0) else '0'
        frames.append((t0/SR, bits, ok))
    return frames

def rc5_fields(bits):
    T=int(bits[2]); A=int(bits[3:8],2); C=int(bits[8:14],2)
    return T,A,C

SYS0={0:'0',1:'1',2:'2',3:'3',4:'4',5:'5',6:'6',7:'7',8:'8',9:'9',16:'VOL+',17:'VOL-',32:'PROGRAMME+',33:'PROGRAMME-',60:'TEXT',55:'RED',54:'GREEN',50:'YELLOW',52:'CYAN'}
SYS2={41:'HOLD',43:'SIZE',44:'REVEAL',45:'MIX',46:'CANCEL'}

# ---------------- CEC ----------------
# frame = start bit (3.7 ms low + 0.8 ms high), then 2.4 ms slots: header byte, then
# [EOM][ACK] after every byte. bit 0 = 1.5 ms low, bit 1 = 0.6 ms low; ACK bit 0 = TV pulled low.
def decode_cec(raw):
    cec = bytes((b>>1)&1 for b in raw)
    runs = runs_of(cec)
    lows = [(st,d) for lvl,st,d in runs if lvl==0]
    frames=[]; cur=None
    for st,d in lows:
        if d>=320:
            if cur: frames.append(cur)
            cur=[st,[]]
        elif cur is not None:
            cur[1].append((st,d))
    if cur: frames.append(cur)
    out=[]
    for st0,rl in frames:
        base=st0+450; sl={}
        for st,d in rl:
            k=round((st-base)/240)
            if k>=0 and abs(st-(base+k*240))<=30: sl[k]=d
        if not sl: continue
        mx=max(sl); arr=[sl.get(k,0) for k in range(mx+1)]
        bits=''.join('1' if (d and d<=100) else '0' for d in arr)
        h=int(bits[:8],2)
        ack = len(bits)>9 and bits[9]=='0'
        data=[]; i=10
        while i+8<=len(bits):
            data.append(int(bits[i:i+8],2))
            eom = bits[i+8] if i+8<len(bits) else '1'
            a   = bits[i+9] if i+9<len(bits) else '1'
            ack = ack and a=='0'
            i+=10
            if eom=='1': break
        out.append((st0/SR, h>>4, h&15, data, ack))
    return out

def cec_text(init,dest,data):
    if not data: return f"{init}->{dest} (poll)"
    op=data[0]
    if op==0x44 and len(data)>=2:
        ui={0x30:'Channel Up?',0x72:'F2 Red',0x73:'F3 Green',0x74:'F4 Yellow',0x71:'F1 Blue'}
        return f"{init}->{dest} User Control Pressed 0x{data[1]:02X} ({ui.get(data[1],'?')})"
    if op==0x45: return f"{init}->{dest} User Control Released"
    if op==0x64:
        s=''.join(chr(x) if 32<=x<127 else '.' for x in data[1:]).lstrip('.')
        return f"{init}->{dest} Set OSD String '{s}'"
    names={0x82:'Active Source',0x84:'Report Physical Address',0x87:'Device Vendor ID',0x8c:'Give Device Vendor ID',0x8f:'Give Device Power Status',0x90:'Report Power Status'}
    return f"{init}->{dest} {names.get(op,hex(op))} " + ' '.join(f'{x:02X}' for x in data[1:])


MOSAIC = {
 1:'flag{vanilla_sponge_cake_topped', 2:'flag{almond_custard_tart_coated', 3:'_with_candied_caramel_and_syrup}',
 4:'_with_roasted_walnuts_and_honey}', 5:'_with_crushed_sugar_and_almonds}', 6:'_with_whipped_cream_and_berries}',
 7:'_with_clotted_cream_and_almonds}', 8:'flag{almond_sponge_slice_coated', 9:'flag{banana_sponge_tart_layered',
 11:'_with_candied_fudge_and_almonds}', 14:'flag{coconut_marble_tart_topped', 15:'_with_melted_cream_and_cherries}',
 16:'flag{caramel_butter_roll_glazed', 18:'_with_roasted_sugar_and_berries}', 19:'flag{banana_fudge_trifle_topped',
 20:'_with_clotted_honey_and_almonds}', 22:'flag{almond_butter_slice_coated', 23:'flag{coffee_custard_cake_glazed',
}
TEXT = {10:'flag{coconut_marble_gateau}', 12:'flag{lemon_marble_gateau}', 13:'flag{ginger_cheese_gateau}', 21:'flag{toffee_fudge_pudding}'}

# ---------------- T42 teletext ----------------
class TT:
    def __init__(self, path='teletext.t42'):
        d=open(path,'rb').read()
        self.pk=[d[i:i+42] for i in range(0,len(d),42)]
        self.pages=[]; cur=None
        for i,p in enumerate(self.pk):
            mag,row=self.mr(p)
            if row==0 and all(x in HSET for x in p[2:10]):
                if cur: self.pages.append(cur)
                cur={'i':i,'mag':mag,'nib':tuple(H84[x] for x in p[2:10]),'rows':{},'extra':{}}
            elif cur is not None:
                if row<=24: cur['rows'][row]=p[2:42]
                else: cur['extra'].setdefault(row,[]).append(p[2:42])
        if cur: self.pages.append(cur)
    @staticmethod
    def mr(p):
        a=H84[p[0]]; b=H84[p[1]]
        return (a & 7 or 8), (((a>>3)&1) | (b<<1))
    @staticmethod
    def hdr_text(pg, pk):
        p=pk[pg['i']]
        return ''.join(chr(x&0x7f) for x in p[10:42])
    def hdr_secs(self, pg):
        # seconds since 21:04:00, from the header clock  HH:MM/SS
        m=re.search(r'([0-9][0-9]):([0-9][0-9])/([0-9][0-9])', self.hdr_text(pg,self.pk))
        if not m: return None
        base=21*3600+4*60
        return int(m.group(1))*3600+int(m.group(2))*60+int(m.group(3))-base
    def sub(self, pg):
        return pg['nib'][2] + 10*(pg['nib'][3]-8)
    def rowtext(self, data):
        vis=[]; marked=[]; conceal=False
        for b in data:
            v=b&0x7f
            if v<0x20:
                if v==0x18: conceal=True; marked.append('[C]')
                elif v in range(0,8) or v in range(0x10,0x18):
                    if conceal: marked.append('[/C]')
                    conceal=False
                continue
            vis.append(chr(v)); marked.append(chr(v))
        return ''.join(vis), ''.join(marked)
    def links(self, pg):
        data=pg['extra'][27][0]
        nib=[H84[b] for b in data if b in HSET]
        res=[]
        for i in range(6):
            u,t,S1,X,S3,Y = nib[1+6*i:1+6*(i+1)]
            m=((X>>3)&1) | ((Y&0xC)>>1)
            mag=pg['mag']^m
            page=(t<<4)|u
            res.append(f"{mag}{page:02X}")
        return res

def main():
    raw = load_sr()
    print("="*74)
    print("  couch potato  -  BackdoorCTF 2026  -  solve")
    print("="*74)
    print(f"[*] living_room.sr : sigrok session, {len(raw)} samples @ 100 kHz = {len(raw)/SR:.0f} s, probes: IR, CEC")

    # ---- IR ----
    frames = decode_ir(raw)
    print(f"\n[1] RC-5 on IR : {len(frames)} frames, 14-bit S1 S2 T A4..A0 C5..C0, half-bit 889 us")
    presses=[]
    for t,bits,ok in frames:
        if not ok:
            print(f"    t={t:7.3f}s  {bits}  (truncated / glitch - ignored)"); continue
        T,A,C = rc5_fields(bits)
        name = (SYS0 if A==0 else SYS2 if A==2 else {}).get(C, f"?")
        if A not in (0,2):
            print(f"    t={t:7.3f}s  sys={A:2d} cmd={C:2d}  (foreign remote - ignored)"); continue
        if presses and presses[-1][1:]==(A,C) and abs(t-presses[-1][0])<0.2:
            continue  # key repeat
        presses.append((t,A,C,name,T))
    for t,A,C,name,T in presses:
        print(f"    t={t:7.3f}s  sys={A}  cmd={C:2d}  {name:<11s} toggle={T}")

    # ---- CEC ----
    cec = decode_cec(raw)
    print(f"\n[2] CEC (HDMI) : {len(cec)} frames   (ACK = TV acknowledged that frame)")
    for t,ini,des,data,ack in cec:
        tag = '  [ACK]' if ack else '  [noACK]'
        print(f"    t={t:7.3f}s  {cec_text(ini,des,data)}{tag}")

    osd=[(t,bytes(d[2:]),ack) for t,ini,des,d,ack in cec if d and d[0]==0x64]
    good=[(t,d) for t,d,ack in osd if ack]
    bad=[(t,d) for t,d,ack in osd if not ack]
    print("\n    OSD strings that were ACKed:")
    for t,d in good:
        print(f"        t={t:7.3f}s  '{d.decode()}'")
    grp={}
    for t,d in bad: grp.setdefault(d,[]).append(t)
    print("    un-ACKed retries (decoys): " + ', '.join(f"'{d.decode()}' x{len(ts)}" for d,ts in grp.items()))

    # time sync: 21:05:00 at capture t -> offset between capture clock and teletext header clock
    off=None
    for t,d in good:
        m=re.search(rb'(\d\d):(\d\d):(\d\d)', d)
        if m:
            hh,mm,ss=int(m.group(1)),int(m.group(2)),int(m.group(3))
            off = hh*3600+mm*60+ss - (21*3600+4*60) - t
            w0 = hh*3600+mm*60+ss - t
            print(f"    time sync : {hh:02d}:{mm:02d}:{ss:02d} at capture t={t:.3f}s  =>  capture t=0 is {int(w0//3600):02d}:{int(w0%3600//60):02d}:{w0%60:05.2f}  (header clock = capture + {off:.1f}s)")
            break

    # ---- teletext ----
    tt = TT()
    print(f"\n[3] teletext.t42 : {len(tt.pk)} packets, {len(tt.pages)} pages")
    p100 = next(pg for pg in tt.pages if pg['mag']==1 and pg['nib'][:2]==(0,0))
    p552 = next(pg for pg in tt.pages if pg['mag']==5 and pg['nib'][:2]==(2,5))
    p555 = next(pg for pg in tt.pages if pg['mag']==5 and pg['nib'][:2]==(5,5))
    hidden=[pg for pg in (p100,p552,p555) if pg['extra']]
    for pg,name in ((p100,'100 GRANDTEXT index'),(p552,'552 LATE NIGHT QUIZ'),(p555,'555 YOUR STARS TONIGHT')):
        print(f"    page {name:<24s} hidden-row r27={bool(pg['extra'])}")

    # PGCRC8 hint: crc8 of the page-number string
    for t,d in good:
        m=re.search(rb'PGCRC8\s+([0-9A-F]{2})', d)
        if m:
            want=int(m.group(1),16)
            hits=[f"{pg['mag']}{pg['nib'][1]<<4|pg['nib'][0]:02X}" for pg in hidden if crc8(f"{pg['mag']}{pg['nib'][1]<<4|pg['nib'][0]:02X}")==want]
            dec=[]
            for t2,d2,ack2 in osd:
                if ack2: continue
                m2=re.search(rb'PGCRC8\s+([0-9A-F]{2})', d2)
                if m2 and int(m2.group(1),16)!=want:
                    v=int(m2.group(1),16)
                    dec=[f"{pg['mag']}{pg['nib'][1]<<4|pg['nib'][0]:02X}" for pg in hidden if crc8(f"{pg['mag']}{pg['nib'][1]<<4|pg['nib'][0]:02X}")==v]
                    dval=m2.group(1).decode()
            print(f"    PGCRC8 {want:02X} (ACKed) = crc8('{'/'.join(hits)}') -> page {hits[0]}" + (f"  |  decoy {dval} = crc8('{'/'.join(dec)}')" if dec else ""))
            break

    print("\n[4] X/27/0 Fastext links (vbit2 / ETS 300 706 layout: units,tens,S1,S2+M1,S3,S4+M23)")
    for pg,label in ((p552,'552 LATE NIGHT QUIZ'),(p100,'100 GRANDTEXT index'),(p555,'555 YOUR STARS TONIGHT')):
        r24 = tt.rowtext(pg['rows'][24])[0].strip() if 24 in pg['rows'] else ''
        print(f"    {label:<24s} r24: {r24}")
        cols=['RED','GREEN','YELLOW','CYAN','extra','extra']
        for c,l in zip(cols, tt.links(pg)):
            print(f"        {c:<6s} -> {l}")

    # ---- follow the red link of 552 -> 7E1 carousel ----
    print("\n[5] RED on 552 -> page 7E1 (mag 7 page 0xE1) - 'QUIZ ANSWERS' 24-subpage carousel")
    e71=[]
    for k,pg in enumerate(tt.pages):
        if pg['mag']==7 and pg['nib'][:2]==(1,14):
            e71.append((tt.hdr_secs(pg), tt.sub(pg), pg))
    e71.sort()
    # header clock -> capture time
    cap=[(w-off, s, pg) for w,s,pg in e71]
    def on_air(T):
        cur=None
        for k,(w,s,pg) in enumerate(cap):
            if w<=T:
                j=k+1
                while j<len(cap) and cap[j][1]==s: j+=1
                nxt = cap[j][0] if j<len(cap) else w+3
                cur=(w,nxt,s,pg)
        return cur
    def desc(sub):
        return MOSAIC.get(sub) or TEXT.get(sub) or '(no answer on this page)'
    def hms(w):
        w=int(w+21*3600+4*60); return f"{w//3600:02d}:{w%3600//60:02d}:{w%60:02d}"
    HOLD=31.501; REL1=37.501; UNHOLD1=46.501; HOLD2=73.001; REL2=79.001; UNHOLD2=88.001
    print(f"    capture t=0 is {hms(off)} (CEC time sync) ; 7E1 subpages on air (capture s):")
    seen={}
    for w,s,pg in cap:
        if 0<=w<=120: seen.setdefault(s,[]).append(w)
    for s in sorted(seen, key=lambda s: min(seen[s])):
        if min(seen[s])<100: print(f"        sub {s:2d} : " + ', '.join(f"{x:5.1f}" for x in seen[s]))
    print()
    w1,w1e,s1,pg1 = on_air(HOLD)
    print(f"    HOLD @{HOLD:.3f}s ({hms(HOLD+off)}) freezes sub {s1:2d}/24 (on air {w1:4.1f}..{w1e:4.1f}s)  ->  {desc(s1)}")
    w2,w2e,s2,pg2 = on_air(REL1)
    print(f"    REVEAL @{REL1:.3f}s shows the frozen sub {s1:2d}  (row starts with 0x18 conceal)")
    w3,w3e,s3,pg3 = on_air(UNHOLD1)
    print(f"    HOLD @{UNHOLD1:.3f}s releases -> display moves on to sub {s3:2d}")
    w4,w4e,s4,pg4 = on_air(HOLD2)
    print(f"    HOLD @{HOLD2:.3f}s ({hms(HOLD2+off)}) freezes sub {s4:2d}/24 (on air {w4:4.1f}..{w4e:4.1f}s)  ->  {desc(s4)}")
    w5,w5e,s5,pg5 = on_air(REL2)
    print(f"    REVEAL @{REL2:.3f}s shows the frozen sub {s4:2d}  (row starts with 0x18 conceal)")
    w6,w6e,s6,pg6 = on_air(UNHOLD2)
    print(f"    HOLD @{UNHOLD2:.3f}s releases -> display moves on to sub {s6:2d}")
    print()
    flag = desc(s1)+desc(s4)
    print(f"    first half  (sub {s1:2d}, revealed while HOLDed): {desc(s1)}")
    print(f"    second half (sub {s4:2d}, revealed while HOLDed): {desc(s4)}")
    print()
    print(f"    >>> {flag}")

if __name__ == '__main__':
    main()
