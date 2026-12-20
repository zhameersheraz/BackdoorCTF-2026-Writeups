# tetris scratch notes

- handout challenge.elf 207144 B, x86-64 PIE, NEEDED libcrypto.so.3 / libSDL2-2.0.so.0 / libstdc++ / libc / libgcc_s. strings: "Orbital Tetris", "TETRIS headless replay", "--replay FILE execute a 30-placement replay headlessly", replay format 30 lines "piece_index rotation x", piece_index 0..29 (position in fixed sequence), rotation 0..3, x 0..9. main prints "flag=%s" on success.
- embedded blob TETINST1 at .vma_data file offset 0x20e80 (vaddr same), count=6, chunks length-prefixed: sizes 272, 64, 46944, 9624, 30, 224.
- chunk decrypt: out[i] = c[i] ^ (0x33*i) ^ (i>>4) ^ tab[i&3] ^ last[chunk]; tab at 0x20b48 = 37 91 c4 5e; last = 37 fa 37 9b 9b 86. (first byte also works with the same formula: tab[0]^last[0]=0)
- chunk0 TETCHK1\0 CheckpointData 0x110: ver=2 @8, mask=0x1ceb00da @0xc, seed=0x5eed1234 @0x10, target=850 @0x14, actions=30 @0x18, count=3 @0x1c, 3x32 digests @0x20, 3x40 row masks @0x80 (20 u16 each), 3x u32 scores @0xf8 = 350/550/850, 3x u16 @0x104 = 3,5,8, 3x u16 @0x10a = 2,0,0.
- chunk1 TETFLAG1 FlagData 0x40: ver=1 @8, srcA @0xc = bd86afd7bc0085b9be8188c05d71bbb2, srcB @0x1c = d9325132f45d2919db7eb812f17c3f41, len=16 @0x2c, ct @0x30 = e597f6b8496fb4330991cfb840268523.
- chunk2/3 are obfuscated VM images (4 sections each). Loader unpacks them (byte swizzle at 0xf5ba) and decrypts with 0xdd30 ("embedded vmc"/"embedded vmb" keys) -> vmc_sec0..3 = [8496,15720,15228,7452], vmb_sec0..3 = [288,3876,1716,3696].
- VMC = stack VM: 12-byte insns (op,a,b,c,imm64), 22 ops: 01 push imm, 02 loada, 03 drop, 04 dup, 05 swap, 06 load, 07 store, 08 add, 09 sub, 0a xor, 0b and, 0c mul, 0d rol, 0e jmp, 0f jz, 10 call, 11 ret, 12 halt, 13 sys, 14 ror, 15 shr. entry 0x10000, checkpoint 0x14000, sha256 0x18da4, finalize 0x1c000.
- VMC mem: board 0x0..0x9f (20 u64 rows), piece table 0x200..0x57f (7*4*4 u64), col masks 0x600.., row-valid 0xc00/0xd00, masked digests 0x1000..0x105f, target 0x1100, digest out 0x1280, action cnt 0x1300, score 0x1308, lines 0x1310, cum clears 0x1318, checkpoint at 0x1340 (10,20,30), call cnt 0x1348, ok cnt 0x1350, masked srcA 0x1400, masked srcB 0x1410, len 0x1420, mask 0x1428, ct 0x1440, key 0x1600, iv 0x1680, action rec 0x2000.. (idx,piece,rot,x,y), sha req 0x9400.
- VMC per action: checks [0x2000]==[0x1300], [0x2008]==seq[action] @0xe00, rot 0..3, x 0..9, y 0..19; collision at 0x11c08 hard drop from row 0; landing row == [0x2020]; OR piece into board; compact full rows (0x3ff); score d8 = 100/300/500/800 + 50*([0x1318]-1); "VMC-EVEN" 105-byte msg at 0x9000 -> sha256 0x1200; at action 10/20/30 -> checkpoint builder 0x14000: "TETRIS-CHECKPOINT" 140-byte msg at 0x9100 -> sha256 0x1280; compare vs mem[0x1000+0x20*(k-1)] with mask xor -> cancels to digest[k-1]. finalize 0x1c000: requires [0x1360]==0, [0x1350]==3, [0x1308]==[0x1100]; "TETRIS-FLAG-KEY-v1" 70-byte msg at 0x9200 -> sha256 0x1600; iv at 0x1680 from 0x1410.
- host prepare 0xd82e: mem[0x1100]=target 850, mem[0x1420]=ct len, mem[0x1428]=W=0x1ceb00da, masked digests mem[0x1000+0x20k+i] = d[k][i]^Wbyte^(0x2f*(k+1))^(0x6b*i)^0x5a; mem[0x1400+i]=srcA[i]^Wbyte^(0x27*i)^0xc3; mem[0x1410+i]=srcB[i]^Wbyte^(0x27*i)^0xc3; memcpy mem[0x1440]<-ct.
- finalize tail: mem[0x9236+i] = mem[0x1400+i]^Wbyte^C[i] with C[i]=(0x27*i)^0xc3 -> masks cancel -> tail=srcA. iv = mem[0x1410+i]^Wbyte^C[i] = srcB.
- msg 0x9200: "TETRIS-FLAG-KEY-v1" + digest[2] + u32(850) + srcA = 70 bytes (0x46).
- 0xf9c0 checks counters then key=mem[0x1600] (32B), iv=mem[0x1680] (16B), ct=mem[0x1440] len=[0x1420]; 0x155d0 EVP_aes_256_ctr(key=rdi, iv=rsi, in=rdx, len=rcx, out=r8).
- key = sha256(msg) = 4101e06aea209a485001eb13de142fedd8d2839e2d41716f5765db68c074c164; iv = srcB; decrypt ct -> flag{vmception!}.
- no winning replay needed: checkpoint check pins mem[0x1280]=digest[2], masks cancel everywhere.

## Figures (assets/)

- 06-chunks.png: TETINST1 chunk sizes and the 4-section bytecode layout of VMC / VMB.
- 07-mask.png: how the 0x1ceb00da mask cancels between prepare, checkpoint check and finalize.
- 08-keymsg.png: the 70-byte key message layout, SHA-256 key and AES-256-CTR decrypt.
- make_figs.py regenerates 06..08 from the chunk / VM data in analyze_out.txt.
