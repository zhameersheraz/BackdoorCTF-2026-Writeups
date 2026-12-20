#!/usr/bin/env python3
"""Compact inspection of evidence.jpg: C2PA manifests, signatures, vault, BLND."""
import hashlib, io, struct, sys
import cbor2
from PIL import Image
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes

PATH = 'out_of_scope/evidence.jpg'
data = open(PATH, 'rb').read()

i = 2; chunks = []
while i < len(data):
    m = data[i+1]
    if m == 0xDA: break
    ln = struct.unpack('>H', data[i+2:i+4])[0]
    seg = data[i+4:i+2+ln]
    if m == 0xEB:
        en = struct.unpack('>I', seg[4:8])[0]
        chunks.append((en, seg[8:]))
    i += 2 + ln
stream = chunks[0][1] + b''.join(p[8:] for _, p in chunks[1:])

def boxes(buf, start, end):
    p = start
    while p + 8 <= end:
        ln = struct.unpack('>I', buf[p:p+4])[0]
        typ = buf[p+4:p+8]
        hdr = 8
        if ln == 1: ln = struct.unpack('>Q', buf[p+8:p+16])[0]; hdr = 16
        yield p, ln, typ, buf[p+hdr:p+ln], buf[p:p+ln]
        p += ln

def label_of(body):
    dln = struct.unpack('>I', body[:4])[0]
    return body[8:dln][17:].split(b'\0')[0].decode(), dln

def get_cbor(jumb_body):
    _, dln = label_of(jumb_body)
    for p, ln, typ, body, raw in boxes(jumb_body, dln, len(jumb_body)):
        if typ == b'cbor':
            return body
    return None

print(f'file        : evidence.jpg ({len(data)} bytes)')
print(f'APP11       : {len(chunks)} segments -> JUMBF store {len(stream)} bytes')
bi = data.find(b'BLND') - 4
bln = struct.unpack('>H', data[bi+2:bi+4])[0]
w, h = struct.unpack('>HH', data[bi+8:bi+12])
print(f'APP12 BLND  : offset {bi} len {bln} -> {w}x{h} 1-bit bitmap ({bln-6} bytes)')
print()

for p, ln, typ, body, raw in boxes(stream, 8, len(stream)):
    if typ != b'jumb': continue
    lbl, dln = label_of(body)
    if not lbl.startswith('urn:c2pa:'): continue
    claim = None; sig = None; hashd = None; vault = None; asserts = {}
    for p2, ln2, t2, b2, r2 in boxes(body, dln, len(body)):
        if t2 != b'jumb': continue
        l2, dl2 = label_of(b2)
        if l2 == 'c2pa.claim.v2':
            claim = cbor2.loads(get_cbor(b2))
        elif l2 == 'c2pa.signature':
            tag = cbor2.loads(get_cbor(b2))
            sig = tag.value
        elif l2 == 'c2pa.assertions':
            for p3, ln3, t3, b3, r3 in boxes(b2, dl2, len(b2)):
                if t3 != b'jumb': continue
                l3, dl3 = label_of(b3)
                asserts[l3] = (b3, r3)
                if l3 == 'c2pa.hash.data':
                    hashd = cbor2.loads(get_cbor(b3))
                if l3 == 'org.kestrel.vault':
                    vault = cbor2.loads(get_cbor(b3))
    prot, unprot, payload, sigbytes = sig
    hdrs = cbor2.loads(prot)
    leaf = x509.load_der_x509_certificate(hdrs[33][0], default_backend())
    print(f'MANIFEST {lbl}')
    print(f'  title       : {claim.get("dc:title")}')
    print(f'  generator   : {claim["claim_generator_info"]["name"]} {claim["claim_generator_info"]["version"]}')
    print(f'  signer      : {leaf.subject.rfc4514_string()} (serial {leaf.serial_number:040x})')
    # verify COSE signature over claim cbor
    claim_cbor = None
    for p2, ln2, t2, b2, r2 in boxes(body, dln, len(body)):
        if t2 == b'jumb':
            l2, _ = label_of(b2)
            if l2 == 'c2pa.claim.v2': claim_cbor = get_cbor(b2)
    r = int.from_bytes(sigbytes[:32], 'big'); s = int.from_bytes(sigbytes[32:], 'big')
    Sig = cbor2.dumps(['Signature1', prot, b'', claim_cbor])
    ok = True
    try:
        leaf.public_key().verify(utils.encode_dss_signature(r, s), Sig, ec.ECDSA(hashes.SHA256()))
    except Exception:
        ok = False
    print(f'  COSE ES256  : {"valid" if ok else "INVALID"}  sig {sigbytes.hex()[:32]}...')
    print(f'  assertions  : {", ".join(asserts.keys())}')
    # hashed URIs
    bad = 0
    for grp in ('created_assertions', 'gathered_assertions'):
        for it in claim.get(grp, []):
            lab = it['url'].split('/')[-1]
            if lab not in asserts or hashlib.sha256(asserts[lab][0]).hexdigest() != it['hash'].hex():
                bad += 1
    print(f'  claim hashes: {sum(len(claim.get(g,[])) for g in ("created_assertions","gathered_assertions"))} assertions, {bad} mismatches')
    if hashd:
        print(f'  data hash   : {hashd["hash"].hex()[:32]}... exclusions {[(e["start"], e["length"]) for e in hashd["exclusions"]]}')
    if vault:
        print('  VAULT ASSERTION:')
        for k in ('N', 'T', 'a'):
            v = vault[k]
            print(f'    {k:10s} = {v if len(str(v)) < 20 else str(v)[:36] + "..." + f" ({len(str(v))} digits)"}')
        for k in ('cipher', 'ciphertext', 'hash', 'key_format', 'nonce'):
            print(f'    {k:10s} = {vault[k]}')
    print()
