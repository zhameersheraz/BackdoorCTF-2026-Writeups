# Out of Scope - working notes

Challenge: BackdoorCTF 2026, Misc, 439 pts, 178 solves, author abaddon. Description: "Everything is in scope."
Files: `out_of_scope.7z` -> `out_of_scope/evidence.jpg` (178,702 B), `out_of_scope/root_ca.pem` (704 B).

## evidence.jpg structure

- JFIF 800x600 RGB, quality ~95, custom low DQT tables. No EXIF/XMP.
- APP11 x2 (JPEG XT JUMBF transport): one 85,373-byte `jumb` superbox labelled `c2pa` (box length 0x14d7d).
  - segment 1: 64,000 B payload (instance 1, starts with 8-byte box header `00 01 4d 7d 6a 75 6d 62`)
  - segment 2: 21,381 B payload (instance 2, repeats the 8-byte box header; skip it when reassembling)
  - header after Lp: `JP` + `02 11` + 4-byte instance number.
- APP12 (`FFEC`) 6,810 B: `BLND` + u16 width 160 (0x00a0) + u16 height 340 (0x0154) + 6,800 B raw 1-bit bitmap (160x340, MSB first, 1 = ink).
- DQT x2, SOF0, DHT x4, SOS.

## C2PA manifest store (3 manifests)

| # | label | title | signer | size |
|---|---|---|---|---|
| 1 | urn:c2pa:8bda74cf-33f2-49d2-b065-6f006a9e1480 | sky_plate_01.jpg | Ingest Pipeline 02 | 19210 |
| 2 | urn:c2pa:a238c0b9-3e75-4777-89bd-40026bbfb0a2 | sky_detail_plate.png | Export Worker 01 | 20102 |
| 3 | urn:c2pa:2e447c18-67e6-4496-b1cd-6e7206c254a5 | sky_plate_export.jpg | Export Worker 01 | 46023 |

- Manifest 1 (GIMP 2.10.38 / c2pa-rs 0.92.4): created, resized thumbnail 400x300, filtered monochrome_halftone.
- Manifest 2 (Darktable 4.8.1): parentOf sky_plate_01.jpg; cropped (30,70,340,160), rotate_90_cw, color_adjustments, monochrome_halftone.
- Manifest 3 (active, Darktable 4.8.1): opened sky_plate_01.jpg, edited; ingredients sky_plate_01.jpg (parentOf) + sky_detail_plate.png (componentOf); gathered assertion `org.kestrel.vault`.
- All 7 assertions of manifest 3 are hashed in the claim (created 3 + gathered 4) -> "everything is in scope".
- All COSE_Sign1 (ES256, tag 18, detached payload = claim CBOR) signatures verify against the leaf certs.
- Cert chain: leaf -> Kestrel Observatory Root CA (self-signed P-256, serial 392f5159501fcf67e0bec736599708dd74e64738, SKI fea3fdc83f96ded320b6a1eabcf287e39e8b5162). Leafs: Ingest Pipeline 02 (serial 380a76150b3644f4f56064823e8f6e66138923b9), Export Worker 01 (serial 681ce56e564b1ca1390b3e5aa04201f7e4e56c13). EKU 1.3.6.1.5.5.7.3.36 (documentSigning), KU digitalSignature. Root has no name constraints ("everything is in scope").
- c2pa.signature JUMBF body = COSE_Sign1 CBOR; sha256 of the signature JUMBF body is the `claimSignature` hash used in ingredient validationResults (verified: 690cf6b5... for manifest 2).
- Claim hashed URIs = sha256 of assertion JUMBF body (verified for all).

## org.kestrel.vault assertion (CBOR map, in manifest 3)

```
N      : 2048-bit RSA modulus (617 digits)
T      : 715000000
a      : 2046-bit base (616 digits)
cipher : aes-256-gcm
ciphertext : 50 bytes hex (34 B ct + 16 B tag), nonce 12 B hex d28e788770c4ffaa89b7d7b6
hash   : sha256
key_format : decimal(x_T) + ':' + seal_token
```
- Classic Rivest-Shamir-Wagner time-lock: x_T = a^(2^T) mod N. N composite 2048-bit, no small factors, Fermat/Pollard p-1 negative.
- Key = sha256(f"{x_T}:{seal_token}") -> AES-256-GCM.

## seal_token = hidden in the out-of-scope BLND bitmap

- Manifest 3 `c2pa.hash.data` exclusions: [20, 85405] (JUMBF) and [85425, 6812] (the APP12 BLND segment). BLND is excluded from the data hash -> literally out of scope.
- BLND is a 160x340 1-bit halftone of the sky_detail_plate (ingredient 2), 76.3% identical to the C2PA thumbnail `c2pa.thumbnail.claim` (thumbs/thumb4.png, 160x340 1-bit PNG) -> BLND is a second, different halftone rendering of the same plate.
- XOR(BLND, thumb4) (after rotating 90 deg CCW to undo the detail plate rotation) reveals text burned into the halftone:
  - line 1 (smaller font): `SEAL TOKEN:`
  - line 2 (13 chars, 19 px cells, centered): `K3Y_9F2A_7C4B`
- Reading: K(47..65) 3(66..84) Y(85..103) _(104..122) 9(123..141) F(142..160) 2(161..179) A(180..198) _(199..217) 7(218..236) C(237..255) 4(256..274) B(275..293). 13*19=247, (340-247)/2=46.5.

## Time-lock run

- OpenSSL BN_mod_exp (libcrypto-3-x64.dll via ctypes) with E = 2^steps; BIGNUM capped at 2^29 bits, so split T = 400,000,000 + 315,000,000.
- chunk 1: 802.6 s (2.007 us/iter); chunk 2: 646.7 s (2.053 us/iter); total 1449.4 s (~24 min).
- x_T = 2231264349254284963423213902683063110532... (617 digits), written to xT.txt.

## Decrypt

- key = sha256(f"{x_T}:K3Y_9F2A_7C4B".encode()).digest() = 5b843a72c345607cdf6635b84b872a7372b3d0855ccccefa2e2cbce91a344314
- AESGCM(key).decrypt(nonce, ct, None) -> 34-byte plaintext
- flag: flag{c2p4_k3str3l_bl1nd_sp0t_715m}

## Figures (assets/)

- terminal screenshots (make_shots.py): 01-recon, 02-c2pa, 03-token, 04-solve
- analysis figures (make_figs.py): 05-store (manifest store tree), 06-scope (byte layout + exclusions + BLND structure), 07-xor (thumbnail/BLND/XOR/median), 08-timelock (time-lock + key derivation)

## Files

- solve.py (final solver), parse_c2pa.py, dump_cbor.py, c2pa_inspect.py, extract_token.py, timelock.py, make_shots.py, make_figs.py
- logs: recon_out.txt, c2pa_out.txt, token_out.txt, solve_out.txt, timelock_out.txt, cbor_dump.txt
- data: vault.json, xT.txt, xor_token.png
