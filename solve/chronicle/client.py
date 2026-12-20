#!/usr/bin/env python3
import socket, time, re, sys
HOST='136.71.32.116'; PORT=6025
ANSI=re.compile(rb'\x1b\[[0-9;]*m')
PROMPT=b'chronicle# '
class Client:
    def __init__(self, host=HOST, port=PORT):
        self.s=socket.create_connection((host,port),timeout=10)
        self.buf=b''
        self.recv_until(PROMPT, 30)
    def recv_until(self, needle, timeout=20.0):
        self.s.settimeout(timeout)
        while needle not in self.buf:
            c=self.s.recv(65536)
            if not c: break
            self.buf+=c
        i=self.buf.find(needle)
        if i<0:
            out=self.buf; self.buf=b''; return out
        out=self.buf[:i]; self.buf=self.buf[i+len(needle):]
        return out
    def cmd(self, line, timeout=20.0):
        if isinstance(line,str): line=line.encode()
        self.s.sendall(line+b'\n')
        return self.recv_until(PROMPT, timeout)
    def cmd_text(self, line, timeout=20.0):
        out=self.cmd(line,timeout)
        return ANSI.sub(b'',out).decode('utf-8','replace')
    def close(self):
        self.s.close()
if __name__=='__main__':
    c=Client()
    for cmd in ['info','draft add 64','draft add 64','draft close 0']:
        out=c.cmd_text(cmd)
        print(f'$ {cmd}\n{out!r}')
    out=c.cmd('read 0 -64 128')
    print('read raw len', len(out), repr(out))
    print('hex', out.hex())
