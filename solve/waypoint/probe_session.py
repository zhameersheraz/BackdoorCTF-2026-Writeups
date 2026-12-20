#!/usr/bin/env python3
"""Short live session: banner commands, a NODE, a LINK and a STORE."""
import re
import sys
from client import Remote

ANSI = re.compile(rb"\x1b\[[0-9;]*m")


def clean(b):
    s = ANSI.sub(b"", b).decode("utf-8", "replace")
    return "".join(c if c in "\n\t" or ord(c) >= 32 else "." for c in s)


def main():
    r = Remote()
    out = []
    for cmd in ("map", "register 128", "audit 0 0 128", "assign LEAK03",
                "reserve 131072", "info"):
        resp = r.cmd(cmd)
        out.append("$ " + cmd)
        for line in clean(resp).replace("\r", "").split("\n"):
            if line.strip():
                out.append(line.rstrip())
        out.append("")
    r.close()
    text = "\n".join(out).rstrip() + "\n"
    open("probe_out.txt", "w", encoding="utf-8").write(text)
    print(text)


if __name__ == "__main__":
    sys.exit(main())
