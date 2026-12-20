from client import Client
import re
ANSI=re.compile(rb'\x1b\[[0-9;]*m')
c=Client()
def read(i,pos,n):
    out=c.cmd(f'read {i} {pos} {n}')
    assert out.endswith(b'\n'), repr(out)
    return out[:-1]
print(c.cmd_text('display add').strip())
print(c.cmd_text('display close').strip())
print(c.cmd_text('draft add 256').strip())
d=read(0,0,256)
print('len',len(d))
for i in range(0,len(d),16):
    chunk=d[i:i+16]
    print(f'{i:04x}: {chunk.hex():32s} {chunk!r}')
c.close()
