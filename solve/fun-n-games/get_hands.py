#!/usr/bin/env python3
"""Run the game with dummy moves and dump the outer's dealt hands (D[0x84..0x94]) at each hand start."""
import struct, emu, sys

outer = open('challenge', 'rb').read()
e = emu.Emu(outer, b'', trace=False)
def on_driver(uc, addr, size, ud):
    e.driver_sp = uc.reg_read(emu.UC_ARM64_REG_SP) - 0x300
e.outer.uc.hook_add(emu.UC_HOOK_CODE, on_driver, begin=0x402950, end=0x402950)
orig = e.do_ptrace
hands = []
def traced(p, req, pid, addr, data):
    r = orig(p, req, pid, addr, data)
    if req == 0x4204:
        child = e.procs.get(pid)
        try:
            x0 = child.uc.reg_read(emu.UC_ARM64_REG_X0)
            st = bytes(child.uc.mem_read(x0, 16))
            op = st[8] if len(st) > 8 else -1
        except Exception:
            op = -1
        if op in (2,3):
            D = e.outer.r64(e.driver_sp + 0x128)
            if D:
                d = bytes(e.outer.uc.mem_read(D, 0x138))
                key = (d[0x84:0x94], struct.unpack_from('<I', d, 0x124)[0])
                if key not in hands:
                    hands.append(key)
                    print("SEEN", len(hands), d[0x84:0x94].hex(), "f4=%d" % struct.unpack_from('<H', d, 0xf4)[0], "124=%d 128=%d 12c=%d" % struct.unpack_from('<3I', d, 0x124))
    return r
e.do_ptrace = traced
script = b"5245\n" + (b"l\n00\n00\n" * 18)
e.stdin.append(script)
res = e.run(e.outer, deadline=__import__('time').time() + 600)
print("res", res)
print("STDERR tail:", bytes(e.err.buf[-300:]).decode('latin1'))
print("STDOUT:", bytes(e.out.buf).decode('latin1'))
