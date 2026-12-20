#!/usr/bin/env python3
"""Recon for Understand The Flow: PE sections, entropy, canvas blob, README."""
import hashlib, os, pefile

P = 'dist/BOOTX64.EFI'
pe = pefile.PE(P)
raw = open(P, 'rb').read()
print('file       : BOOTX64.EFI (%d bytes)' % len(raw))
print('sha256     : %s' % hashlib.sha256(raw).hexdigest())
print('machine    : x86-64   subsystem: %d (EFI application)' % pe.OPTIONAL_HEADER.Subsystem)
print('image base : 0x%x   entry RVA: 0x%x' % (pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.AddressOfEntryPoint))
print()
print('== sections ==')
print('name      VA       VSize    Raw      entropy  flags')
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode()
    print('%-8s  %06x   %05x    %05x    %.3f    %s' % (
        name, s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.get_entropy(),
        'code' if s.Characteristics & 0x20000000 else 'data'))
print()
app = pe.get_data(0x8000, 0x5b0)
print('== appmeta ==')
print('size       : 0x%x = %d bytes = 91 x 16' % (len(app), len(app)))
print('printable  : %.3f before the VM runs' % (sum(32 <= b < 127 for b in app) / len(app)))
print('first 16   : %s' % app[:16].hex(' '))
print()
print('== .rdata constants ==')
print('0x7000     : KDF / sysconf / appinit / corelib names')
print('0x7150     : 16-byte seed')
print('0x71a8     : AES rcon table')
print('0x71c0     : AES S-box (63 7c 77 7b f2 6b 6f c5 ...)')
print('0x72c0     : image base qword 0x%x' % pe.OPTIONAL_HEADER.ImageBase)
print()
print('== README ==')
print(open('dist/README', encoding='utf-8').read().strip())
