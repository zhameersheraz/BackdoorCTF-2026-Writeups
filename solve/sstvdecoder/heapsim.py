#!/usr/bin/env python3
"""Offline simulator of the challenge: glibc-2.39-style heap (tcache + bins + top)
plus exact replicas of do_upload / do_unload / do_convert / parse_wav / decoder.
Absolute addresses are used for heap (base) and libc (libc base).
"""
import struct, math

WS = {0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20}

def p64(x): return struct.pack('<Q', x & 0xffffffffffffffff)
def u64(b, o=0): return struct.unpack('<Q', b[o:o+8])[0]

def req2size(req):
    return max(0x20, (req + 8 + 15) & ~15)

def csize2tidx(sz):
    return (sz - 0x20 + 0xf) // 0x10

MINSIZE = 0x20
TCACHE_MAX_BINS = 64

class HeapSim:
    def __init__(self, base=0x555555554000, libc=0x7f0000000000, maxmem=0x100000, libcsize=0x300000):
        self.base = base
        self.libc = libc
        self.heap = bytearray(maxmem)
        self.lmem = bytearray(libcsize)
        self.top = base + 0x290          # top chunk header
        self.top_size = maxmem - 0x290
        self.tcache = {}                 # nb -> [head, count]
        self.tcache_key = 0x1122334455667788
        self.unsorted = []               # oldest first (traverse from bk)
        self.bins = {}                   # nb -> list of user addrs (oldest first)
        self.last_remainder = None
        self.slots = [None, None, None]
        self.events = []
        # load libc image (for vtables / code / rodata inspection)
        try:
            from elftools.elf.elffile import ELFFile
            with open('lib/libc.so.6', 'rb') as lf:
                le = ELFFile(lf)
                for seg in le.iter_segments():
                    if seg['p_type'] == 'PT_LOAD':
                        va = seg['p_vaddr']
                        data = seg.data()[:seg['p_filesz']]
                        if va + len(data) <= len(self.lmem):
                            self.lmem[va:va+len(data)] = data
                # apply RELR relative relocations (DT_RELR)
                relr = le.get_section_by_name('.relr.dyn')
                if relr is not None:
                    raw = relr.data()
                    ents = struct.unpack('<%dQ' % (len(raw)//8), raw)
                    where = 0
                    for ent in ents:
                        if (ent & 1) == 0:
                            where = ent
                            cur = u64(self.lmem[where:where+8])
                            self.lmem[where:where+8] = p64(libc + cur)
                            where += 8
                        else:
                            bitmap = ent >> 1
                            for i in range(63):
                                if (bitmap >> i) & 1:
                                    off = where + 8*i
                                    cur = u64(self.lmem[off:off+8])
                                    self.lmem[off:off+8] = p64(libc + cur)
                            where += 8*63
                # apply dynamic relocations (RELATIVE and 64-bit to defined symbols)
                dynsym = le.get_section_by_name('.dynsym')
                for secname in ('.rela.dyn', '.rela.plt'):
                    sec = le.get_section_by_name(secname)
                    if sec is None: continue
                    for r in sec.iter_relocations():
                        off = r['r_offset']; typ = r['r_info_type']
                        if off + 8 > len(self.lmem): continue
                        if typ == 8:  # R_X86_64_RELATIVE
                            val = libc + r['r_addend']
                        elif typ in (1, 6, 7):  # 64, GLOB_DAT, JUMP_SLOT
                            sym = dynsym.get_symbol(r['r_info_sym'])
                            if sym['st_value'] == 0: continue
                            val = libc + sym['st_value'] + (r['r_addend'] if r.is_RELA() else 0)
                        else:
                            continue
                        self.lmem[off:off+8] = p64(val)
        except Exception as ex:
            print('warning: could not load libc image:', ex)
        # runtime libc data
        self.wr(libc + 0x2054c0, p64(libc + 0x2054e0))   # _IO_list_all = &_IO_2_1_stderr_
        self.wr(libc + 0x2054e0, p64(0xfbad2086))        # stderr flags
        self.wr(libc + 0x2054e8, p64(0))                 # stderr read_ptr
        self.wr(libc + 0x2054f0, p64(0))
        self.wr(libc + 0x2054f8, p64(0))
        self.wr(libc + 0x205500, p64(0))

    # --- raw memory (absolute addresses) ---
    def _buf(self, addr):
        if self.base <= addr < self.base + len(self.heap):
            return self.heap, addr - self.base
        if self.libc <= addr < self.libc + len(self.lmem):
            return self.lmem, addr - self.libc
        raise ValueError('address out of modelled range: %#x' % addr)
    def rd(self, addr, n):
        b, o = self._buf(addr)
        return bytes(b[o:o+n])
    def wr(self, addr, data):
        b, o = self._buf(addr)
        b[o:o+len(data)] = data
    def rq(self, addr):
        return u64(self.rd(addr, 8))
    def wq(self, addr, v):
        self.wr(addr, p64(v))
    def chunksize(self, user):
        return self.rq(user - 8) & ~7
    def _set_inuse(self, user, size):
        # set PREV_INUSE of the chunk following (user,size)
        nxt = user - 0x10 + size
        self.wq(nxt + 8, self.rq(nxt + 8) | 1)

    # --- tcache ---
    def _tc_put(self, nb, user):
        head, cnt = self.tcache.get(nb, [0, 0])
        enc = ((user >> 12) ^ head) & 0xffffffffffffffff
        self.wq(user, enc)
        self.wq(user + 8, self.tcache_key)
        self.tcache[nb] = [user, cnt + 1]

    def _tc_get(self, nb):
        head, cnt = self.tcache.get(nb, [0, 0])
        if cnt <= 0 or head == 0:
            return None
        e = head
        if e % 16 != 0:
            raise RuntimeError('malloc(): unaligned tcache chunk detected (%#x)' % e)
        nxt = (self.rq(e) ^ (e >> 12)) & 0xffffffffffffffff
        self.tcache[nb] = [nxt, cnt - 1]
        self.wq(e + 8, 0)
        return e

    # --- bins ---
    def _unsorted_insert(self, user, size):
        ptr = self.libc + 0x204b20
        self.wq(user, ptr)
        self.wq(user + 8, ptr)
        if size >= 0x400:  # largebin range (not smallbin)
            self.wq(user + 0x10, 0)
            self.wq(user + 0x18, 0)
        # set_foot
        self.wq(user - 0x10 + size, size)
        self.unsorted.append(user)

    def _bin_insert(self, user, size):
        lst = self.bins.setdefault(size, [])
        lst.append(user)   # newest at end

    def _bin_remove(self, size, user):
        lst = self.bins[size]
        lst.remove(user)
        if not lst:
            del self.bins[size]

    def malloc(self, size, tag=''):
        nb = req2size(size)
        # 1. tcache
        if csize2tidx(nb) < TCACHE_MAX_BINS:
            e = self._tc_get(nb)
            if e is not None:
                self.events.append(('malloc-tcache', tag, hex(e), 'nb=%#x' % nb))
                return e
        # 2. smallbin exact
        if nb < 0x400 and self.bins.get(nb):
            user = self.bins[nb].pop(0)
            if not self.bins[nb]: del self.bins[nb]
            self._set_inuse(user, nb)
            self.events.append(('malloc-smallbin', tag, hex(user), 'nb=%#x' % nb))
            return user
        # 3. unsorted
        while self.unsorted:
            victim = self.unsorted[0]
            size = self.chunksize(victim)
            if size == nb:
                self.unsorted.pop(0)
                if victim == self.last_remainder: self.last_remainder = None
                self._set_inuse(victim, size)
                self.events.append(('malloc-unsorted', tag, hex(victim), 'nb=%#x' % nb))
                return victim
            if nb < 0x400 and len(self.unsorted) == 1 and victim == self.last_remainder and size > nb + MINSIZE:
                # split last remainder
                self.unsorted.pop(0)
                rem = victim + nb
                rsize = size - nb
                self.wq(victim - 8, nb | 1)
                self.wq(rem - 8, rsize | 1)
                self.wq(rem - 0x10 + rsize, rsize)
                self.last_remainder = rem
                self.unsorted.append(rem)
                self.events.append(('malloc-lastrem', tag, hex(victim), 'nb=%#x' % nb))
                return victim
            self.unsorted.pop(0)
            if victim == self.last_remainder: self.last_remainder = None
            self._bin_insert(victim, size)
            self.events.append(('sort-bin', tag, hex(victim), 'size=%#x' % size))
        # 4. binmap search: smallest bin size >= nb
        cands = [s for s, l in self.bins.items() if l and s >= nb]
        if cands:
            bsize = min(cands)
            victim = self.bins[bsize].pop(0)
            if not self.bins[bsize]: del self.bins[bsize]
            rsize = bsize - nb
            if rsize < MINSIZE:
                self._set_inuse(victim, bsize)
                self.events.append(('malloc-bin', tag, hex(victim), 'nb=%#x size=%#x' % (nb, bsize)))
                return victim
            rem = victim + nb
            self.wq(victim - 8, nb | 1)
            self.wq(rem - 8, rsize | 1)
            self.wq(rem - 0x10 + rsize, rsize)
            self.last_remainder = rem
            self.unsorted.append(rem)
            if rsize >= 0x400:
                self.wq(rem + 0x10, 0)
                self.wq(rem + 0x18, 0)
            self.events.append(('malloc-split', tag, hex(victim), 'nb=%#x size=%#x rem=%#x@%#x' % (nb, bsize, rsize, rem)))
            return victim
        # 5. top
        if self.top_size < nb:
            raise RuntimeError('oom')
        victim = self.top + 0x10
        rem = self.top + nb
        rsize = self.top_size - nb
        self.wq(self.top + 8, nb | 1)
        self.top = rem
        self.top_size = rsize
        self.wq(rem + 8, rsize | 1)
        self.events.append(('malloc-top', tag, hex(victim), 'nb=%#x' % nb))
        return victim

    def free(self, user, tag=''):
        if user is None:
            return
        chunk = user - 0x10
        if chunk % 16 != 0:
            raise RuntimeError('misaligned free %#x' % user)
        size = self.rq(chunk + 8) & ~7
        if size < 0x20 or size % 16 != 0:
            raise RuntimeError('invalid size %#x at %#x' % (size, user))
        tc_idx = csize2tidx(size)
        if tc_idx < TCACHE_MAX_BINS:
            if self.rq(user + 8) == self.tcache_key:
                # walk tcache list to see if chunk is already there
                head, cnt = self.tcache.get(size, [0, 0])
                cur = head
                seen = 0
                while cur and seen <= 7:
                    if cur == user:
                        raise RuntimeError('double free detected in tcache 2 (%#x)' % user)
                    cur = (self.rq(cur) ^ (cur >> 12)) & 0xffffffffffffffff
                    seen += 1
            head, cnt = self.tcache.get(size, [0, 0])
            if cnt >= 7:
                pass  # fall through to normal free (not used in our flow)
            else:
                self._tc_put(size, user)
                self.events.append(('free-tcache', tag, hex(user), 'nb=%#x' % size))
                return
        # normal free
        if chunk == self.top:
            raise RuntimeError('double free or corruption (top)')
        nxt = chunk + size
        if nxt == self.top:
            # merge into top
            self.top = chunk
            self.top_size += size
            self.wq(chunk + 8, self.top_size | 1)
            self.events.append(('free-topmerge', tag, hex(user), 'nb=%#x' % size))
            return
        nsize = self.rq(nxt + 8) & ~7
        if nsize <= 0x10 or nsize >= 0x100000:
            raise RuntimeError('free(): invalid next size (normal) at %#x nsize=%#x' % (user, nsize))
        if not (self.rq(nxt + 8) & 1):
            raise RuntimeError('double free or corruption (!prev) at %#x' % user)
        # nextinuse check
        nnext = nxt + nsize
        nextinuse = self.rq(nnext + 8) & 1
        if not nextinuse:
            raise RuntimeError('coalesce forward not modelled at %#x' % user)
        self.wq(nxt + 8, self.rq(nxt + 8) & ~1)
        if user in self.unsorted or any(user in l for l in self.bins.values()):
            raise RuntimeError('double free (unsorted/bins) %#x' % user)
        self._unsorted_insert(user, size)
        self.events.append(('free-unsorted', tag, hex(user), 'nb=%#x' % size))

    # --- challenge ops ---
    def upload(self, name, size, data, notes):
        for b in name:
            if b in WS: raise RuntimeError('whitespace in name')
        for b in notes:
            if b in WS: raise RuntimeError('whitespace in notes')
        slot = next((i for i, s in enumerate(self.slots) if s is None), None)
        if slot is None:
            return 'no free slots'
        st = self.malloc(0x48, 'struct')
        self.wr(st, b'\x00' * 0x48)
        self.wr(st, name + b'\x00')
        dp = self.malloc(size, 'data')
        assert len(data) == size
        self.wr(dp, data)
        self.wq(st + 0x20, dp)
        self.wr(st + 0x28, notes + b'\x00')
        self.slots[slot] = {'struct': st, 'size': size, 'data': dp, 'name': name, 'notes': notes}
        return 'uploaded into slot %d' % slot

    def slot_data(self, idx):
        s = self.slots[idx]
        if s is None: return None
        return self.rq(s['struct'] + 0x20)

    def unload(self, idx):
        s = self.slots[idx]
        if s is None: return 'invalid slot'
        d = self.rq(s['struct'] + 0x20)
        self.free(d, 'data%d' % idx)
        self.free(s['struct'], 'struct%d' % idx)
        self.slots[idx] = None
        return 'slot %d released' % idx

    def convert(self, idx):
        s = self.slots[idx]
        if s is None: return 'invalid slot'
        w = self.parse_wav(self.rq(s['struct'] + 0x20), s['size'])
        if w is None: return 'invalid wav file'
        doff, ns, rate, ch = w
        return self.decode(doff, ns, rate)

    # --- decoder (exact replicas) ---
    def parse_wav(self, addr, size):
        if size <= 0x2b: return None
        if self.rd(addr, 4) != b'RIFF': return None
        if self.rd(addr + 8, 4) != b'WAVE': return None
        pos = 0xc; have_fmt = False; have_data = False
        data_off = 0; data_len = 0; channels = rate = bits = 0
        while size >= pos + 8:
            cid = self.rd(addr + pos, 4)
            csize = struct.unpack('<I', self.rd(addr + pos + 4, 4))[0]
            if cid == b'fmt ':
                if size < pos + 0x18: return None
                channels = struct.unpack('<H', self.rd(addr + pos + 0xa, 2))[0]
                rate = struct.unpack('<I', self.rd(addr + pos + 0xc, 4))[0]
                bits = struct.unpack('<H', self.rd(addr + pos + 0x16, 2))[0]
                have_fmt = True
            elif cid == b'data':
                data_off = (pos + 8) & 0xffffffff
                data_len = csize
                have_data = True
            adv = (((csize + 1) & 0xfffffffe) + 8) & 0xffffffff
            if adv == 0: break
            pos += adv
        if not (have_fmt and have_data): return None
        if bits != 0x10 or channels == 0: return None
        if data_off > size: return None
        if size < data_off + data_len:
            data_len = (size - data_off) & 0xffffffff
        nsamples = (data_len >> 1) // channels
        return (addr + data_off, nsamples, rate, channels)

    def samples(self, addr, nsamples):
        raw = self.rd(addr, nsamples * 2)
        return list(struct.unpack('<%dh' % nsamples, raw))

    @staticmethod
    def goertzel(samples, pos, count, rate, freq):
        if count <= 0: return 0.0
        x = (count * freq) / rate + 0.5
        omega = (2.0 * math.pi / count) * x
        coeff = 2.0 * math.cos(omega)
        s = 0.0; s1 = 0.0; s2 = 0.0
        for i in range(count):
            s = coeff * s1 - s2 + float(samples[pos + i])
            s2 = s1; s1 = s
        real = s1 - math.cos(omega) * s2
        imag = math.sin(omega) * s2
        return math.sqrt(real * real + imag * imag)

    def find_leader(self, samples, nsamples, rate):
        B = int(0.01 * rate)
        if B <= 0: B = 1
        pos = 0
        while nsamples > pos + B:
            m1900 = self.goertzel(samples, pos, B, rate, 1900.0)
            m1200 = self.goertzel(samples, pos, B, rate, 1200.0)
            if m1900 > 800.0 and m1900 > m1200 * 1.5:
                return pos
            pos += B
        return -1

    def read_vis(self, samples, pos, nsamples, rate):
        w = int(0.03 * rate)
        pos += int(0.3 * rate)
        pos += int(0.01 * rate)
        pos += int(0.3 * rate)
        pos += w
        vis = 0
        for i in range(7):
            if nsamples <= pos + w:
                return -1
            m1100 = self.goertzel(samples, pos, w, rate, 1100.0)
            m1300 = self.goertzel(samples, pos, w, rate, 1300.0)
            bit = 1 if m1100 > m1300 else 0
            vis |= bit << i
            pos += w
        return vis

    def decode(self, addr, nsamples, rate):
        samples = self.samples(addr, nsamples)
        L = self.find_leader(samples, nsamples, rate)
        if L < 0: return 'could not find SSTV header'
        v = self.read_vis(samples, L, nsamples, rate)
        if v == 8: return 'decoded'
        return 'vis=%d' % v

    # --- debug ---
    def dump_state(self, label=''):
        print('--- state %s: top=%#x' % (label, self.top - self.base))
        for i, s in enumerate(self.slots):
            if s: print('  slot%d struct=%#x data=%#x size=%#x' % (i, s['struct'], self.rq(s['struct']+0x20), s['size']))
            else: print('  slot%d free' % i)
        for nb in sorted(self.tcache):
            head, cnt = self.tcache[nb]
            if cnt: print('  tcache %#x: head=%#x count=%d' % (nb, head, cnt))
        if self.unsorted: print('  unsorted:', [hex(x) for x in self.unsorted])
        for nb in sorted(self.bins):
            if self.bins[nb]: print('  bin %#x:' % nb, [hex(x) for x in self.bins[nb]])
        if self.last_remainder: print('  last_remainder=%#x' % self.last_remainder)
