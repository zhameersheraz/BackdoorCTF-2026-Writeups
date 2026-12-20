# couch potato - BackdoorCTF 2026

| Player | Team | Division | Category |
|---|---|---|---|
| zham | 0xZen | Open | Misc |

**Flag:** `flag{vanilla_sponge_cake_topped_with_whipped_cream_and_berries}`

---

## 1. What we got

> Last night Grandpa was watching Avengers: Doomsday on TV. During the ad break he got bored, grabbed the remote and went poking around Teletext, and he swears he saw the flag on "that page with the hidden bit". Now he can't remember which page.
>
> Luckily his paranoid grandson had a logic analyser on the IR receiver and the HDMI cable, and a capture card recording Teletext the whole evening. He even dug out the TV's service manual.
>
> Find what Grandpa was looking at while Doom took a commercial break.
>
> Flag format: `flag{...}`, all lowercase.

`public.zip` has three files: `living_room.sr` (19 KB), `remote_codes.txt` (900 B) and `teletext.t42` (326 KB).

I read `remote_codes.txt` first: it's the TV service manual and explains how the two probes fit together. RC-5 remote, system 0 = TV keys, system 2 = teletext keys (HOLD, SIZE, REVEAL, MIX, CANCEL). Note 7.3.5 says PROGRAMME and Fastext keys go to the TV as normal and are also forwarded to the HDMI source via CEC. So the CEC line is the TV's own view of what was pressed.

![recon](assets/01-recon.png)

---

## 2. The capture file

I assumed `living_room.sr` was a Saleae export at first, but it's a plain zip: a sigrok session with `version`, `metadata` and `logic-1-1..3`. The metadata says 100 kHz, 2 probes, `unitsize=1`, probe1=IR, probe2=CEC. One byte per sample, bit0 = IR, bit1 = CEC, 12,000,000 samples = 120 s.

`teletext.t42` starts with `5e15 c7a1 38c7 ...`, a header packet with `GRANDTEXT Fri 18 ... 21:04/00` in it. Kept that in mind for later, because it's a wall clock.

---

## 3. RC-5 on the IR line

RC-5 is 14 bits, MSB first: `S1 S2 T A4..A0 C5..C0`, biphase (Manchester), half-bit 889 us. IR receiver output is active low, so a `1` bit is (high, low) and a `0` bit is (low, high). Toggle bit `T` flips on each new press and stays the same during the ~114 ms key repeats.

Two bugs in my first decoder:

- It printed **zero frames**: I was comparing the *start index* of a run to the next run instead of comparing run *lengths* for the idle gap, so every frame got dropped.
- Before that I had the sample period as 1 us instead of 10 us (100 kHz), so every "us" number was off by 10x. The half-bit at ~88.9 samples = 889 us is what showed the numbers were right.

After fixing, 38 frames. Collapsing the key repeats, the evening goes: `VOL+`, `VOL+`, `PROGRAMME+`, `TEXT`, `GREEN`, `5`, `5`, `2`, `RED`, then `HOLD -> REVEAL -> REVEAL -> HOLD`, `SIZE`, `SIZE`, then a second `HOLD -> REVEAL -> REVEAL -> HOLD`, `VOL-`.

There are 3 junk frames too (two truncated bursts, one from a different remote on system 5), ignored.

![rc5 waveform and presses](assets/07-rc5.png)

![rc5 decode](assets/02-rc5.png)

---

## 4. HDMI-CEC

CEC at 100 kHz: start bit is 3.7 ms low + 0.8 ms high; a `0` bit is 1.5 ms low, a `1` bit is 0.6 ms low. Header byte = `initiator<<4 | destination`, and after every byte there's an EOM bit and an ACK bit. ACK is the interesting one: the TV acknowledges by pulling the line low in the ACK slot, so an un-acknowledged frame has that bit sitting high.

I kept reading the payload one bit early at first because of the EOM/ACK pair sitting between the header and the first data byte; walking slots at a fixed 2.4 ms spacing from the long start-low run fixed it.

Device 3 is the HDMI source. It forwards the keys the manual promised: `PROGRAMME+` -> 0x30, `GREEN` -> 0x73, `RED` -> 0x72. Then it sends `Set OSD String` (0x64) overlays, each sent 3 times as a retry. **Only the ones the TV ACKed count**:

- `#1 21:05:00` at t=20.0 s (retries `21:05:47` never ACKed)
- `#2 PGCRC8 07` at t=23.694 s (retries `PGCRC8 12` never ACKed)
- `#3 HIDDEN ROW` at t=26.06 s (retries `21:04:29` never ACKed)

That gives two things. First, **`21:05:00` at capture t=20.0 s is a time sync**, so capture t=0 is 21:04:40, and that's how the remote presses line up with the teletext header clock. Second, **`PGCRC8 07`** is a CRC-8 (poly 0x07, init 0) over the page number string: `crc8("552") = 0x07`, while the decoy `12` is `crc8("555")`. So the page is **552**, and it has a **hidden row** (row 27).

![cec osd frames](assets/08-cec.png)

![cec decode](assets/03-cec.png)

---

## 5. Teletext (`teletext.t42`)

T42 is 42-byte packets: `[MRAG][MRAG][40 bytes payload]`. The first two bytes are Hamming 8/4 coded: magazine + row. Row 0 is the page header, rows 1-24 display, **row 27 hidden**. Header payload is 8 Hamming nibbles `[page units, page tens (+0x0A), subpage units, subpage tens (+8), 0, 0, 0, 1]` + 32 chars. Page numbers are **hex**, so 552 is magazine 5, page 0x52, and `7E1` is magazine 7, page 0xE1.

Text bytes are 7-bit ASCII with odd parity. Rows can be mosaic mode instead (2x3 block graphics, the big letters on the quiz answers). `0x18` is **conceal**: everything after it on that row stays hidden until REVEAL.

My regex for the header timestamp kept failing on `21:04/00` even though it was right there in the hex dump. The header string has two spaces before the time (`'GRANDTEXT Fri 18 Dec  21:04/00  '`), and matching `[0-9][0-9]:[0-9][0-9]/[0-9][0-9]` over the parity-stripped text fixed it.

Pages 100, 552 and 555 are the only ones with a row-27 hidden row. 552 is **LATE NIGHT QUIZ** and its row 24 has `Ans A / Ans B / Ans C / Ans D` in red/green/yellow/cyan.

Every page with colour prompts carries an **X/27/0** packet with six 6-nibble link records: `[units][tens][S1][S2+M1][S3][S4+M2,M3]`. The target magazine is stored relative to the current one (`m = target_mag XOR page_mag`), split over bit 3 of nibble 4 (`M1`) and bits 1-2 of nibble 6 (`M2,M3`); S1..S4 is subcode (all `3F7F` here = any subpage). I had the magazine bits wrong at first: was reading S2 as the whole low nibble of nibble 4 and shifting the wrong way, which sent the RED link to a magazine-5 page. Checked the vbit2 `Packet::Fastext` layout and then RED on 552 came out as `m = 2 -> 5 XOR 2 = 7`, page `0xE1` = **7E1**.

So grandpa's `RED` ("Ans A") jumps from 552 to **7E1, QUIZ ANSWERS**, a 24-subpage carousel in magazine 7, and its rows start with `0x18` so nothing shows until REVEAL.

![teletext decode](assets/04-teletext.png)

---

## 6. Inside the 7E1 carousel

24 concealed subpages ("Answer part:" + `Press REVEAL`). Revealed, they're block-mosaic text, and there are flags everywhere:

![carousel](assets/06-carousel.png)

- sub 01 `flag{vanilla_sponge_cake_topped`, sub 03 `_with_candied_caramel_and_syrup}` (a decoy half that looks like it pairs with 01)
- sub 02/04, 05, 06, 07, 08, 09, 11, 14/15, 16, 18, 19/20, 22, 23: more mosaic halves (decoys)
- sub 10 `flag{coconut_marble_gateau}`, 12 `flag{lemon_marble_gateau}`, 13 `flag{ginger_cheese_gateau}`, 21 `flag{toffee_fudge_pudding}`: plain concealed text flags (decoys)
- 17 and 24 say `(no answer on this page)`; page 555 has a concealed `Lucky code: flag{coffee_velvet_muffin}` (decoy too)

I couldn't read the mosaic pages in the terminal because block characters don't survive `print()`, so I dumped each subpage's 40x24 grid to a PNG with PIL (the contact sheet above) and read the big letters off the image.

**Timing.** The header clock (`21:04/00 ... 21:07/26`) is the wall clock, and from the CEC time sync capture t=0 = 21:04:40, so capture time = header clock - 21:04:40. The 7E1 subpages on air during the capture (each sent twice, a few seconds apart):

| sub | capture s | sub | capture s |
|---|---|---|---|
| 21 | 1.0 | 3 | 47.0, 53.0 |
| 22 | 8.0, 11.0 | 4 | 54.0, 61.0 |
| 23 | 15.0, 18.0 | 5 | 65.0 |
| 24 | 24.0 | 6 | 70.0, 76.0 |
| 1 | 29.0, 32.0 | 7 | 77.0, 81.0 |
| 2 | 36.0, 42.0 | 8 | 88.0, 91.0 |
| | | 9 | 99.0 |

My first attempt at this got the **wrong flag**: I lined the capture up with the start of the teletext recording instead of using the CEC time sync, and ignored the ACK bits on the OSD strings, which gave sub 01 + sub 03 = `flag{vanilla_sponge_cake_topped_with_candied_caramel_and_syrup}`. That was rejected.

With the ACKed time sync, `HOLD` at 31.501 s (21:05:11) freezes sub **01** (on air 29.0-36.0 s); `REVEAL` at 37.501 s shows `flag{vanilla_sponge_cake_topped`; `HOLD` at 46.501 s releases and the display moves to sub 02. `HOLD` at 73.001 s (21:05:53) freezes sub **06** (on air 70.0-77.0 s); `REVEAL` at 79.001 s shows `_with_whipped_cream_and_berries}`; `HOLD` at 88.001 s releases to sub 8.

Joining the two halves gives the flag:

`flag{vanilla_sponge_cake_topped` + `_with_whipped_cream_and_berries}`

![carousel timing](assets/09-carousel.png)

![solve](assets/05-solve.png)

---

## 7. Flag

```
flag{vanilla_sponge_cake_topped_with_whipped_cream_and_berries}
```

Solver: `solve.py` (attached): sigrok session -> RC-5 -> CEC (ACK bits, time sync, PGCRC8) -> T42 pages/subpages/mosaics -> X/27/0 links -> carousel timeline -> flag. Working notes are in `notes.md`.

---

## 8. Notes / what I learned

- The RC-5 and CEC layers are routine once the timing is right. The trap is that OSD strings are sent three times and only the ACKed copy counts, and the ACKed time sync anchors the whole capture.
- Teletext `X/27/0` links XOR the current magazine with the target magazine. The hidden subpages carry decoy flags, and the two halves only join when HOLD/REVEAL are read against the CEC clock.
- Mosaic text does not come out of the 7-bit text dump, so rendering each subpage's 2x3 blocks to an image and reading it was the fastest way through.
