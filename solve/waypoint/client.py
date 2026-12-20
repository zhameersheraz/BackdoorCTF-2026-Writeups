import socket

HOST, PORT = "136.71.32.116", 6026
PROMPT = b"waypoint> "
PROMPT_PREFIX = b"\x1b[0;36m["


class Remote:
    def __init__(self, host=HOST, port=PORT, timeout=10):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(timeout)
        self.buf = b""
        self.read_until(PROMPT)

    def read_until(self, marker=PROMPT, timeout=10):
        self.s.settimeout(timeout)
        while marker not in self.buf:
            try:
                d = self.s.recv(4096)
            except socket.timeout:
                break
            if not d:
                break
            self.buf += d
        i = self.buf.find(marker)
        if i < 0:
            out, self.buf = self.buf, b""
            return out
        out = self.buf[: i + len(marker)]
        self.buf = self.buf[i + len(marker):]
        return out

    def sendline(self, line):
        if isinstance(line, str):
            line = line.encode()
        self.s.sendall(line + b"\n")

    def sendraw(self, data):
        self.s.sendall(data)

    def cmd(self, line, timeout=10):
        """Send a command line, return the response without the trailing prompt."""
        self.sendline(line)
        return self._strip(self.read_until(timeout=timeout))

    def cmd_payload(self, line, payload, timeout=10):
        """Send a command line followed by a raw payload (calibrate / upload)."""
        self.sendline(line)
        self.sendraw(payload)
        return self._strip(self.read_until(timeout=timeout))

    @staticmethod
    def _strip(out):
        i = out.rfind(PROMPT)
        if i >= 0:
            out = out[:i]
            j = out.rfind(PROMPT_PREFIX)
            if j >= 0:
                out = out[:j]
        return out

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


def parse_id(out):
    """Parse the id printed by registered/assigned/reserved 0x<16 hex>."""
    s = out.decode("latin1")
    for line in s.splitlines():
        for key in ("registered ", "assigned ", "reserved "):
            if line.startswith(key):
                return int(line[len(key):].strip(), 16)
    raise ValueError("no id in %r" % out)
