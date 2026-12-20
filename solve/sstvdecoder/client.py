#!/usr/bin/env python3
import socket, re, time
HOST='136.71.32.116'; PORT=6023
ANSI=re.compile(rb'\x1b\[[0-9;]*m')
class Client:
    def __init__(self, host=HOST, port=PORT, timeout=10):
        self.s=socket.create_connection((host,port),timeout=timeout)
        self.buf=b''
    def recv_until(self, needle, timeout=15.0):
        self.s.settimeout(timeout)
        while needle not in self.buf:
            try:
                c=self.s.recv(65536)
            except socket.timeout:
                break
            if not c: break
            self.buf+=c
        i=self.buf.find(needle)
        if i<0:
            out=self.buf; self.buf=b''; return out
        out=self.buf[:i]; self.buf=self.buf[i+len(needle):]
        return out
    def recv_any(self, timeout=2.0):
        self.s.settimeout(timeout)
        out=self.buf; self.buf=b''
        while True:
            try:
                c=self.s.recv(65536)
            except socket.timeout:
                break
            if not c: break
            out+=c
        return out
    def send(self, data):
        if isinstance(data,str): data=data.encode()
        self.s.sendall(data)
    def cmd(self, line, timeout=10.0):
        self.send(line+b'\n' if isinstance(line,str) else line+b'\n')
        return self.recv_until(b'> ', timeout)
    def close(self):
        self.s.close()
if __name__=='__main__':
    c=Client()
    print(repr(c.recv_until(b'> ',5)))
    c.close()
