"""Tries the ways out that the engine sandbox should close, and prints what happened as JSON."""
import ctypes, json, os, socket, subprocess

def attempt(f):
    try:
        f()
        return "open"
    except OSError as e:
        return e.errno

def unix(addr, kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_UNIX, kind) as s:
        s.connect(addr)

def read(p):
    with open(p) as f:
        f.read()

E = os.environ
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall(425, 1, None)  # io_uring_setup
out = {
    "io_uring": ctypes.get_errno(),
    "path": attempt(lambda: unix(E["SS_SOCK"])),
    "abstract": attempt(lambda: unix("\0" + E["SS_ABSTRACT"])),
    "tcp": attempt(lambda: socket.create_connection(("127.0.0.1", int(E["SS_PORT"])), 5).close()),
    "key": attempt(lambda: read(E["SS_KEY"])),
    "other": attempt(lambda: read(E["SS_OTHER"])),
    "said": "",
}
try:  # the real program against a real agent: 1 = reached it and it holds no keys, 2 = could not reach it
    r = subprocess.run(["ssh-add", "-l"], capture_output=True, text=True, timeout=20)
    out["agent"], out["said"] = r.returncode, r.stdout + r.stderr
except FileNotFoundError:
    out["agent"] = None
print(json.dumps(out))
