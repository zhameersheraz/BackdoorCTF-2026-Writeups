# couch potato scratch notes

- unzip public.zip -> living_room.sr (sigrok session), teletext.t42, remote_codes.txt (TV service manual, RC-5 key table, system 0 TV / system 2 teletext, PROGRAMME+Fastext keys also forwarded over CEC).
- living_room.sr: zip with version/metadata/logic-1-1..3. metadata: 100 kHz, 2 probes (IR, CEC), unitsize 1 -> bit0 IR, bit1 CEC. 12,000,000 samples = 120 s.
- RC-5: 14 bits S1 S2 T A4..A0 C5..C0, biphase, half-bit 889 us. first decoder printed 0 frames (was comparing run start indices instead of run lengths for the idle gap). also had sample period as 1 us instead of 10 us -> all numbers 10x off. after fixing: 38 frames.
  keys: VOL+ x2, PROGRAMME+, TEXT, GREEN, 5 5 2, RED, HOLD/REVEAL/REVEAL/HOLD, SIZE x2, HOLD/REVEAL/REVEAL/HOLD, VOL-. 3 junk frames (2 truncated, 1 foreign system 5).
- CEC: start 3.7 ms low + 0.8 ms high, 0 bit = 1.5 ms low, 1 bit = 0.6 ms low, header = init<<4|dest, EOM+ACK after every byte. ACK slot low = TV acked. kept reading payload one bit early at first (EOM/ACK pair between header and first data byte); fixed by walking slots at 2.4 ms from the long start-low run.
  device 3 = source. keys forwarded: 0x30 PROGRAMME+, 0x73 GREEN, 0x72 RED.
  OSD strings (0x64) sent 3x each, only the ACKed ones count:
    #1 21:05:00 @20.0s ACK   | retries 21:05:47 noACK
    #2 PGCRC8 07 @23.694s ACK | retries PGCRC8 12 noACK
    #3 HIDDEN ROW @26.06s ACK | retries 21:04:29 noACK
  21:05:00 at t=20 -> capture t=0 is 21:04:40.
  crc8 poly 0x07 init 0: crc8("552")=0x07, crc8("555")=0x12 -> page 552.
- teletext.t42: 42-byte packets [MRAG][MRAG][40]. Hamming 8/4 MRAG. row 0 header, row 27 hidden. header payload: page units, page tens+0x0A, sub units, sub tens+8, ..., 32 chars. page numbers hex -> 552 = mag 5 page 0x52, 7E1 = mag 7 page 0xE1. text 7-bit + odd parity; mosaic rows = 2x3 blocks; 0x18 = conceal.
  regex for header clock failed until I noticed two spaces before the time ('GRANDTEXT Fri 18 Dec  21:04/00  ').
  pages with row 27: 100, 552, 555. 552 = LATE NIGHT QUIZ, row 24 = Ans A/B/C/D colours.
  X/27/0 links: [units][tens][S1][S2+M1][S3][S4+M2,M3], mag = target XOR current. first got magazine bits wrong (read S2 as whole low nibble of nibble 4) -> RED pointed to mag 5. checked vbit2 layout -> RED on 552 = m=2 -> 5 XOR 2 = 7 -> 7E1.
- 7E1 = QUIZ ANSWERS, 24 subpages, rows start with 0x18. subpages on air (capture s, header clock = capture + 40 s):
  21@1, 22@8/11, 23@15/18, 24@24, 1@29/32, 2@36/42, 3@47/53, 4@54/61, 5@65, 6@70/76, 7@77/81, 8@88/91, 9@99
- mosaic text can't be read from print() -> dumped each subpage grid to PNG with PIL, read the big letters off the image. sub 01 = flag{vanilla_sponge_cake_topped, sub 03 = _with_candied_caramel_and_syrup} (decoy!), sub 06 = _with_whipped_cream_and_berries}, sub 10/12/13/21 = plain concealed decoy flags, 555 has a lucky code flag.
- FIRST WRONG FLAG: I lined the capture up with the start of the teletext recording instead of using the CEC time sync, and assumed no ACK check -> got sub 1 + sub 3 = flag{vanilla_sponge_cake_topped_with_candied_caramel_and_syrup}, which was rejected.
- fixed: ACKed time sync 21:05:00 @ t=20 -> t=0 = 21:04:40. HOLD @31.501 = 21:05:11 -> sub 01 on air (29..36). REVEAL @37.501 shows it. HOLD @46.501 releases. HOLD @73.001 = 21:05:53 -> sub 06 on air (70..77). REVEAL @79.001 shows it. HOLD @88.001 releases -> sub 8.
- flag{vanilla_sponge_cake_topped_with_whipped_cream_and_berries}
- solve.py does the whole chain: sigrok -> RC-5 -> CEC (ACK, time sync, crc8) -> T42 pages/subpages/mosaics -> X/27/0 -> carousel timeline. had a pile of half-broken scripts in the work dir from doing the pieces one by one; solve.py is all of it tidied up.

## Figures (assets/)

- 07-rc5.png: decoded RC-5 frame waveform on the IR line plus the 20 key presses over the 120 s capture.
- 08-cec.png: CEC Set OSD String frames, ACKed hints vs un-ACKed retries, time sync and PGCRC8.
- 09-carousel.png: 7E1 subpage air times with HOLD/REVEAL markers and the two frozen windows.
- make_figs.py regenerates 07..09 from living_room.sr and teletext.t42 via solve.py.
