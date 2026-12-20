# chronicle scratch notes

- 01:07 handout public (1).zip: challenge (30384 B), run.sh, lib/{libc.so.6, libm.so.6, ld-linux-x86-64.so.2, libscudo.so}. nc 136.71.32.116 6025. card: Pwn, 471 pts, 134 solves, author delete, "something something idk".
- 01:08 run.sh: SCUDO_OPTIONS='release_to_os_interval_ms=-1:allocation_ring_buffer_size=0', LD_PRELOAD=lib/libscudo.so, bundled ld + libc. heap is Scudo, not glibc.
- 01:10 checksec: PIE, Full RELRO, canary, NX, not stripped, no debug info. symbols present: keepalive 0x9000, draft_count 0x9008, drafts 0x9010, bundle 0x9c10, bundle_len 0xa410, dossier 0xa418, dossier_index 0x7010, board_state 0xb000, workroom 0xc050, compositor 0xc058.
- 01:12 commands: draft add/close, edit, read, upload, apply, show, room enter/leave/label, journal add/label/close, display add/label/close, info, manual, exit.
- 01:14 draft entry (0x18): ptr, size, active(+0x10), is_journal(+0x14). find_draft needs active!=0. find_any only needs ptr!=0 -> freed draft still readable. draft_shelve frees ptr, sets active=0, leaves ptr.
- 01:15 draft_read: uses find_any, rejects is_journal unless... actually rejects is_journal==1 straight away. span_check with allow_negative = !active: pos down to -0x40, len up to size+0x40.
- 01:16 draft_amend: find_draft (active only), is_journal only allowed pos=-0x40 len=0x40. span_check allow_neg=1.
- 01:18 journal add: malloc(0x80), "JRNL", +0x10 buf=0, +0x18 len=0, +0x20 cap=0x800, +0x28 label, +0x48=0x33, +0x50 "local journal". stored in drafts with is_journal=1. dossier global = same ptr.
- 01:18 draft close on journal index: draft_shelve has no is_journal check -> frees journal chunk, global dossier still points there. dangling pointer.
- 01:20 display add: malloc(0x100), "PANEL", +0x18 = render_entry (0x1210), +0x40=0x17, +0x48 "offline display". display close frees it, compositor=0.
- 01:22 leak: display add, display close, draft add 256 -> reclaims 0x100 chunk, read 0 0 256 -> offset 0x18 = render_entry -> pie = leak - 0x1210. confirmed remote: 0x7b5f03e54210 -> pie 0x7b5f03e53000.
- 01:25 entry_check: dossier!=0, *(u32)dossier=="JRNL", [dossier+0x48]==0x33, [dossier+0x10]!=0, [dossier+0x18]!=0, len<=cap, cap<=0x800, buf in [board_state, board_state+0x1050], len<=end-buf.
- 01:26 entry_apply(len): entry_check, to_ulong, 1<=len<=0x800, len<=dossier->len, read_block(dossier->buf, len) -> arbitrary write inside board_state.
- 01:28 plan: journal add (idx j), draft close j, draft add 128 (idx d, reclaims same 0x80 chunk), edit d 0 128 with fake dossier {JRNL, buf=pie+0xb000, len=0x800, cap=0x800, label, +0x48=0x33, "local journal"}. apply 2048 writes 0x800 bytes over board_state.
- 01:30 first test failed with "request unavailable". wrote buf=0xb040 raw (not pie-relative) -> below board_state -> entry_check fail. then wrote pie+0xc040 because i confused board_state+0x1040 with 0xb040 -> len 0x800 > 0xc050-0xc040 -> still fail. actual show ptr is board_state+0x40 = 0xb040 (display_show: mov rax,[rip+...] -> 0xb040, mov rdx,[...] -> 0xb048). with buf=pie+0xb000 and offsets relative to board_state everything passed ("applied").
- 01:33 show: mov rax,[0xb040]; mov rdx,[0xb048]; rdi=rsi=0; call rax.
- 01:34 gadgets: pop rax;ret 0x30b0, syscall;ret 0x30c0, mov rsp,rdx;ret 0x30d0. binary GNU property = IBT only, no SHSTK, so ret-based pivot works.
- 01:35 chain at board_state+0x100 (0xb100): pop rax, 15, syscall, SigreturnFrame(rax=59, rdi=binsh, rsi=argv, rdx=0, rip=syscall). board_state+0x40=pie+0x30d0, board_state+0x48=pie+0xb100. binsh at board_state+0x400, argv at +0x500.
- 01:36 remote run: apply applied, show -> shell -> id hacker, cat flag.txt -> flag{you_think_im_crazy_the_way_ive_been_cooking_this}. run twice, same flag.
- 01:40 writeup + 5 screenshots (recon, uaf, leak, fake, solve). analyze.py/probe_leak.py/probe_write5.py outputs saved.

## Figures (assets/)

- 06-heap.png: Scudo LIFO reuse chains for the display leak and the journal UAF / board_state write.
- 07-srop.png: board_state layout, stack pivot gadget and the rt_sigreturn chain.
- make_figs.py regenerates 06..07 from the offsets in analyze_out.txt / fake_out.txt.
