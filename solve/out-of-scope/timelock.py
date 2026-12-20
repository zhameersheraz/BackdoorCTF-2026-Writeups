#!/usr/bin/env python3
"""Compute x_T = a^(2^T) mod N for the Kestrel vault time-lock.

OpenSSL BIGNUMs are capped at 2^29 bits, so the exponent 2^T is applied in two
chunks: first a^(2^T1) mod N, then (that)^(2^T2) mod N with T1+T2 = T.
"""
import ctypes, json, time, os, sys

DLL = r'C:\Users\ASUS\.workbuddy-ai\binaries\python\versions\3.13.12\DLLs\libcrypto-3-x64.dll'
lib = ctypes.CDLL(DLL)
vp = ctypes.c_void_p
lib.BN_new.restype = vp
lib.BN_bin2bn.argtypes = [ctypes.c_char_p, ctypes.c_int, vp]; lib.BN_bin2bn.restype = vp
lib.BN_set_bit.argtypes = [vp, ctypes.c_int]; lib.BN_set_bit.restype = ctypes.c_int
lib.BN_mod_exp.argtypes = [vp, vp, vp, vp, vp]; lib.BN_mod_exp.restype = ctypes.c_int
lib.BN_bn2bin.argtypes = [vp, ctypes.c_char_p]; lib.BN_bn2bin.restype = ctypes.c_int
lib.BN_num_bits.argtypes = [vp]; lib.BN_num_bits.restype = ctypes.c_int
lib.BN_CTX_new.restype = vp

v = json.load(open('vault.json'))
N = int(v['N']); a = int(v['a']); T = int(v['T'])
Nb = N.to_bytes((N.bit_length()+7)//8, 'big')
ab = a.to_bytes((a.bit_length()+7)//8, 'big')

M = lib.BN_bin2bn(Nb, len(Nb), None)
ctx = lib.BN_CTX_new()

def sq_chain(cur_bn, steps):
    E = lib.BN_new()
    assert lib.BN_set_bit(E, steps) == 1
    R = lib.BN_new()
    t0 = time.time()
    ok = lib.BN_mod_exp(R, cur_bn, E, M, ctx)
    dt = time.time() - t0
    assert ok == 1
    print(f'[+] chunk T={steps} done in {dt:.1f}s ({dt/steps*1e6:.3f} us/iter)', flush=True)
    return R

cur = lib.BN_bin2bn(ab, len(ab), None)
chunks = [400_000_000, 315_000_000]
assert sum(chunks) == T, (sum(chunks), T)
t0 = time.time()
for i, steps in enumerate(chunks):
    cur = sq_chain(cur, steps)
    print(f'[+] chunk {i+1}/{len(chunks)} finished, total elapsed {time.time()-t0:.1f}s', flush=True)

nbits = lib.BN_num_bits(cur)
buf = ctypes.create_string_buffer((nbits+7)//8)
lib.BN_bn2bin(cur, buf)
res = int.from_bytes(buf.raw[:len(buf)], 'big')
print(f'[+] ALL DONE in {time.time()-t0:.1f}s, {nbits} bits', flush=True)
open('xT.txt', 'w').write(str(res) + '\n')
print('[+] wrote xT.txt:', str(res)[:60] + '...', flush=True)
