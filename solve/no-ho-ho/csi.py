import struct, numpy as np

def load(path):
    d = open(path, 'rb').read()
    n = len(d) // 24
    c = np.zeros((n, 3), complex)
    for i in range(n):
        r = d[i*24:(i+1)*24]
        re = struct.unpack('<6h', r[12:24])
        c[i] = [complex(re[0], re[1]), complex(re[2], re[3]), complex(re[4], re[5])]
    return c

def load_callsA():
    prev = 0
    out = []
    for i in range(10):
        c = load(f'callsA/{i:02d}_var__log__vendor__phy_ring0')
        out.append(c[prev:])
        prev = len(c)
    return out

def avg_traj(allc, M=600):
    acc = np.zeros(M, complex); acc2 = np.zeros(M, complex)
    for ch in allc:
        n = len(ch)
        z1 = ch[:, 1] * np.conj(ch[:, 0]); z2 = ch[:, 2] * np.conj(ch[:, 0])
        u1 = z1 / np.abs(z1); u2 = z2 / np.abs(z2)
        idx = (np.arange(n) * M / n).astype(int)
        b1 = np.zeros(M, complex); b2 = np.zeros(M, complex)
        for k in range(M):
            sel = idx == k
            if sel.any():
                b1[k] = np.mean(u1[sel]); b2[k] = np.mean(u2[sel])
        for arr in (b1, b2):
            for k in range(1, M):
                if arr[k] == 0:
                    arr[k] = arr[k-1]
            arr[:] = np.convolve(np.r_[arr[-2:], arr, arr[:2]], np.ones(5)/5, 'valid')
        acc += b1 / np.abs(b1); acc2 += b2 / np.abs(b2)
    return acc / len(allc), acc2 / len(allc)
