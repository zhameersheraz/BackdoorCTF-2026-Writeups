# Out of Scope - BackdoorCTF 2026

| Player | Team | Division | Category |
|---|---|---|---|
| zham | 0xZen | Open | Misc |

**Flag:** `flag{c2p4_k3str3l_bl1nd_sp0t_715m}`

---

## 1. What we got

The card was a Misc challenge (439 pts, 178 solves, author abaddon) called Out of Scope, description "Everything is in scope."

`out_of_scope.7z` contains two files:

- `evidence.jpg`, 178,702 bytes
- `root_ca.pem`, 704 bytes, a self-signed P-256 root CA: `CN=Kestrel Observatory Root CA, O=Kestrel Observatory Imaging`

So it is a provenance challenge. The photo carries C2PA content credentials, the root CA is there so we can check the chain, and something in the manifest store is holding a vault.

![recon](assets/01-recon.png)

---

## 2. Recon: the C2PA store

The JPEG has two APP11 segments, which are the JPEG XT transport for JUMBF boxes. Each segment payload starts with `JP`, two bytes `02 11`, a 4-byte box instance number, and then the box. The continuation segment repeats the 8-byte box header (`00 01 4d 7d "jumb"`), so when reassembling the stream I had to skip those 8 bytes on every segment after the first. Total: one `c2pa` superbox of 85,373 bytes.

Inside are three manifests:

| # | label | title | generator | signer |
|---|---|---|---|---|
| 1 | `urn:c2pa:8bda74cf-...` | `sky_plate_01.jpg` | GIMP 2.10.38 | Ingest Pipeline 02 |
| 2 | `urn:c2pa:a238c0b9-...` | `sky_detail_plate.png` | Darktable 4.8.1 | Export Worker 01 |
| 3 | `urn:c2pa:2e447c18-...` | `sky_plate_export.jpg` | Darktable 4.8.1 | Export Worker 01 |

The story is a sky photo that went through an observatory pipeline: the plate was opened in GIMP, then the detail plate was cropped (`30,70,340,160`), rotated 90 degrees clockwise, colour adjusted and halftoned in Darktable, and finally exported.

All three `c2pa.signature` boxes are COSE_Sign1 (tag 18, ES256, detached payload) and all three signatures verify over the claim CBOR with the leaf key in the `x5chain` header. The leaf certs chain to the root in `root_ca.pem`, both with EKU `1.3.6.1.5.5.7.3.36` (document signing) and `digitalSignature` key usage. The root has no name constraints, which is a nice fit for "everything is in scope".

Every claim hashed-URI hash is the SHA-256 of the corresponding assertion JUMBF body, and all 15 of them (3 + 5 + 7) match. The vault is in manifest 3 as a gathered assertion, and manifest 3's claim lists all 7 assertions (3 created + 4 gathered), so the vault is inside the signed scope.

![store](assets/05-store.png)

`c2pa_inspect.py` does the parsing, signature checks, hash checks and prints the vault in one go:

![c2pa](assets/02-c2pa.png)

### 2.1 The vault assertion

`org.kestrel.vault` is a CBOR map:

```
N          = 235891730965098211131128527753249924...  (617 digits, 2048-bit)
T          = 715000000
a          = 489871083486872836621962067483082123...  (616 digits)
cipher     = aes-256-gcm
ciphertext = 5d141275...3a058a  (50 bytes = 34 B ct + 16 B tag)
hash       = sha256
key_format = decimal(x_T) + ':' + seal_token
nonce      = d28e788770c4ffaa89b7d7b6
```

`x_T = a^(2^T) mod N` is the classic Rivest-Shamir-Wagner time-lock. `N` is a random 2048-bit semiprime (no small factors, Fermat and Pollard p-1 came up empty), so without `phi(N)` the only way to `x_T` is 715,000,000 sequential squarings. The key is `sha256(decimal(x_T) + ":" + seal_token)` and the flag is the AES-GCM plaintext.

So there are two unknowns: `x_T` (just CPU time) and `seal_token` (somewhere in the evidence).

---

## 3. Out of scope: the BLND segment

Between the second APP11 segment and the DQT tables there is an APP12 (`FFEC`) segment of 6,810 bytes that nobody in the C2PA story references:

```
42 4c 4e 44 00 a0 01 54 ...   "BLND"  width=160  height=340  + 6,800 bytes
```

`BLND` is a 160x340 raw 1-bit bitmap, MSB first, 1 = ink. And look at manifest 3's `c2pa.hash.data`:

```
exclusions: [(20, 85405), (85425, 6812)]
```

The first exclusion is the whole JUMBF store (`20 + 85405 = 85425`), the second is exactly the APP12 segment (`85425 + 6812 = 92237`). I verified that `sha256(evidence.jpg with both ranges removed) = ccec4b21...88e`, which is the `hash.data` hash. So the BLND pixels are literally out of scope: they are not covered by the hard binding, while the vault assertion itself is covered by the claim hash `d39fcd6d...`.

![scope](assets/06-scope.png)

What is the bitmap? Manifest 2's `c2pa.thumbnail.claim` is a 160x340 1-bit PNG of the detail plate (the halftone of the cropped region). BLND is a second, different halftone of the same detail plate: pixel-wise they agree on 76.3% of the bits, and their low-pass images correlate strongly. XOR-ing them (after rotating 90 degrees counter-clockwise to undo the detail plate's `rotate_90_cw`) leaves the halftone moire plus something burned into the pattern.

A 3x3 median filter on the XOR makes it readable:

```
SEAL TOKEN:
K3Y_9F2A_7C4B
```

The token line is 13 characters on a 19 px cell grid, centered: `K3Y_9F2A_7C4B` (K3Y = KEY, then two groups of four hex digits).

![xor](assets/07-xor.png)

`extract_token.py` reproduces the XOR from the file:

![token](assets/03-token.png)

---

## 4. Cracking the time-lock

Now for `x_T = a^(2^T) mod N` with `T = 715,000,000`.

A plain gmpy2 loop `x = x*x % N` measured 2.7 us per squaring (about 32 minutes). OpenSSL's `BN_mod_exp` with `E = 2^T` is faster because the whole loop runs in C with Montgomery squaring: about 2.0 us per squaring. One catch: OpenSSL caps BIGNUMs at 2^29 bits, and `2^715,000,000` needs 715 million bits, so `BN_set_bit` fails with `BN_R_BIGNUM_TOO_LONG`. Splitting the exponent works fine:

```
T = 400,000,000 + 315,000,000
x1  = a^(2^400000000) mod N      802.6 s
x_T = x1^(2^315000000) mod N     646.7 s
total                            1449.4 s  (~24 min)
```

`timelock.py` drives libcrypto through ctypes, saves `x_T` to `xT.txt`, and the result is a 617-digit number starting `2231264349254284963423213902683063110532...`.

![timelock](assets/08-timelock.png)

---

## 5. Solve run

`solve.py` parses the JPEG/JUMBF, pulls the vault, reproduces the BLND XOR, loads `x_T` from `xT.txt` (or computes it if missing), derives the key and decrypts:

```python
key = hashlib.sha256(f'{xT}:{SEAL_TOKEN}'.encode()).digest()
pt  = AESGCM(key).decrypt(bytes.fromhex(vault['nonce']), bytes.fromhex(vault['ciphertext']), None)
```

Real run:

```
[*] vault assertion:
    cipher     = aes-256-gcm
    hash       = sha256
    T          = 715000000
    key_format = decimal(x_T) + ':' + seal_token
    nonce      = d28e788770c4ffaa89b7d7b6
    N          = 235891730965098211131128... (617 digits)
    a          = 489871083486872836621962... (616 digits)
[*] seal_token = K3Y_9F2A_7C4B  (from xor_token.png: BLND ^ detail thumbnail)
[*] x_T = 2231264349254284963423213902683063110532... (617 digits)
[*] key = sha256(f"{x_T}:K3Y_9F2A_7C4B") = 5b843a72c345607cdf6635b84b872a7372b3d0855ccccefa2e2cbce91a344314
FLAG: flag{c2p4_k3str3l_bl1nd_sp0t_715m}
```

![solve](assets/04-solve.png)

---

## 6. Flag

```
flag{c2p4_k3str3l_bl1nd_sp0t_715m}
```

Solver: `solve.py`. Helpers: `parse_c2pa.py` (APP11 reassembly and JUMBF box tree), `dump_cbor.py` (all CBOR payloads), `c2pa_inspect.py` (compact manifest/signature/vault summary), `extract_token.py` (BLND XOR), `timelock.py` (OpenSSL time-lock), `make_shots.py` and `make_figs.py` (figures). Working notes are in `notes.md`.

## 7. Notes / what I learned

- C2PA `hash.data` exclusions are where the "out of scope" bytes live: here the APP12 `BLND` segment was excluded along with the JUMBF store, so its pixels could carry a message that no hash covers.
- The C2PA thumbnail of an ingredient is a useful reference: XOR-ing the extra halftone bitmap against it turned a noisy 1-bit image into readable text.
- A 2048-bit RSA time-lock with a random semiprime is just ~24 minutes of Montgomery squarings in OpenSSL; the only real snag was the 2^29-bit BIGNUM cap, solved by splitting `T` into two exponents.
