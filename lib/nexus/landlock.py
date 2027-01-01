#!/usr/bin/env python3
# Nexus engine sandbox launcher (Linux Landlock, unprivileged, no setuid).
#
#   python3 -I landlock.py --probe          -> prints the Landlock ABI, exit 0 (or exit 3 + reason);
#                                              a second line says why "unix": false can't be used here
#   NEXUS_LL_POLICY='{"rw":[...],"ro":[...],"deny":[...]}' python3 -I landlock.py -- <cmd> [args...]
#
# Landlock is allow-list only: the child may read/execute paths under "ro", may also
# write under "rw", and nothing else. "deny" lists paths that must stay unreadable even
# though an ancestor is granted: a granted directory that contains a denied path is not
# granted as a whole; its other entries are granted one by one instead (the directory
# itself gets list-only access). Network access is not restricted.
# "unix": false also takes away Unix sockets (seccomp). Landlock does not cover connecting
# to one, and behind them sit programs outside the sandbox that run commands or use keys
# for whoever asks: systemd --user, D-Bus, Docker, ssh-agent, gpg-agent, tmux, X11.
# Pure stdlib (ctypes); nothing is installed.
#
# This process stays outside the sandbox as the parent of everything in it: it forks, the
# child takes the policy on and becomes the command, and what the command starts inherits it.
# When the command ends, or Nexus does, the parent kills all that is left, also what detached
# itself (it is their subreaper). From ABI 6 (Linux 6.12) the kernel keeps signals inside the
# sandbox: the AI can't reach this process, Nexus or any other program, and one kill(-1) ends
# everything in the sandbox and nothing else. On older kernels it goes by the process list,
# and the AI could stop this process first; sandbox.js says so to the user.
#   SIGINT    goes on to the command        SIGTERM  the same, and after a second all is killed
#   SIGUSR1   kills all now. Never send SIGKILL: what has detached itself would stay
# "state": a folder outside the sandbox where a file says this process runs; "after": a command
# to become at the end if Nexus is gone (git-guard.js, which puts git's settings back).
#
#   NEXUS_LL_ONLY='["/usr/bin/git", ...]' python3 -I landlock.py -- git ...
# runs Nexus's own git so that it can start no program but those.
import ctypes, ctypes.util, json, os, signal, struct, sys, time

SYS_CREATE, SYS_ADD, SYS_RESTRICT = 444, 445, 446  # same numbers on every architecture
CREATE_VERSION = 1
RULE_PATH_BENEATH = 1
PR_SET_NO_NEW_PRIVS = 38
O_PATH = 0o10000000
O_CLOEXEC = 0o2000000

EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
REMOVE_DIR, REMOVE_FILE, MAKE_CHAR, MAKE_DIR = 1 << 4, 1 << 5, 1 << 6, 1 << 7
MAKE_REG, MAKE_SOCK, MAKE_FIFO, MAKE_BLOCK, MAKE_SYM = 1 << 8, 1 << 9, 1 << 10, 1 << 11, 1 << 12
REFER, TRUNCATE = 1 << 13, 1 << 14
SCOPE_SIGNAL = 1 << 1  # ABI 6
FILE_ONLY = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE

libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.prctl.restype = ctypes.c_int


def die(msg, code=3):
    sys.stderr.write("nexus-sandbox: " + msg + "\n")
    sys.exit(code)


def abi():
    v = libc.syscall(SYS_CREATE, None, ctypes.c_size_t(0), ctypes.c_uint32(CREATE_VERSION))
    return v if v > 0 else 0


def handled_for(level):
    h = (EXECUTE | WRITE_FILE | READ_FILE | READ_DIR | REMOVE_DIR | REMOVE_FILE | MAKE_CHAR | MAKE_DIR
         | MAKE_REG | MAKE_SOCK | MAKE_FIFO | MAKE_BLOCK | MAKE_SYM)
    if level >= 2:
        h |= REFER
    if level >= 3:
        h |= TRUNCATE
    return h


def ruleset(fs, scope=0):  # before ABI 6 the kernel refuses the longer form, so it is used only then
    attr = struct.pack("=QQQ", fs, 0, scope) if scope else struct.pack("=Q", fs)
    fd = libc.syscall(SYS_CREATE, ctypes.c_char_p(attr), ctypes.c_size_t(len(attr)), ctypes.c_uint32(0))
    if fd < 0:
        die("landlock_create_ruleset failed (errno %d)" % ctypes.get_errno())
    return fd


def allow(fd, pfd, access):
    buf = ctypes.create_string_buffer(struct.pack("=Qi", access, pfd), 12)
    return libc.syscall(SYS_ADD, ctypes.c_int(fd), ctypes.c_int(RULE_PATH_BENEATH), buf, ctypes.c_uint32(0)) == 0


def restrict(fd):
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        die("prctl(NO_NEW_PRIVS) failed (errno %d)" % ctypes.get_errno())
    if libc.syscall(SYS_RESTRICT, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
        die("landlock_restrict_self failed (errno %d)" % ctypes.get_errno())
    os.close(fd)


def no_unix_sockets():  # -> "" or why it could not be done
    # machine -> (AUDIT_ARCH, socket(2), prlimit64, ioctl); io_uring_setup is 425 on both. io_uring could open one unseen.
    arch, sock, prlimit, ioctl = {"x86_64": (0xC000003E, 41, 302, 16), "aarch64": (0xC00000B7, 198, 261, 29)}.get(os.uname().machine, (0, 0, 0, 0))
    if not arch or struct.calcsize("P") != 8:  # a 32-bit python would lock itself out
        return "cannot close Unix sockets on this processor (%s)" % os.uname().machine
    LD, JEQ, JGE, RET = 0x20, 0x15, 0x35, 0x06
    NR, ARCH, ARG0, ARG1 = 0, 4, 16, 24
    src = [  # (what, value, where to go when true, when false); no target: the next line
        (LD, ARCH), (JEQ, arch, None, "EACCES"),  # another architecture's calls (32-bit programs): refused
        (LD, NR), (JGE, 0x40000000, "EACCES", None),  # x32 numbers: refused
        (JEQ, 425, "ENOSYS", None), (JEQ, sock, "sock", None), (JEQ, prlimit, "prlimit", None), (JEQ, ioctl, "ioctl", "ALLOW"),
        "sock", (LD, ARG0), (JEQ, 1, "EACCES", "ALLOW"),  # socket(AF_UNIX, ...); socketpair() still works
        "prlimit", (LD, ARG0), (JEQ, 0, "ALLOW", "EPERM"),  # limits of another process: a CPU limit makes the kernel kill it
        "ioctl", (LD, ARG1), (JEQ, 0x5412, "EPERM", None), (JEQ, 0x541C, "EPERM", "ALLOW"),  # TIOCSTI, TIOCLINUX: typing into the user's terminal
        "ALLOW", (RET, 0x7FFF0000), "EACCES", (RET, 0x00050000 | 13), "EPERM", (RET, 0x00050000 | 1), "ENOSYS", (RET, 0x00050000 | 38),
    ]
    at, prog = {}, []
    for x in src:
        if isinstance(x, str):
            at[x] = len(prog)
        else:
            prog.append(x)
    far = lambda i, to: at[to] - i - 1 if to else 0
    prog = [(x[0], far(i, x[2]), far(i, x[3]), x[1]) if len(x) == 4 else (x[0], 0, 0, x[1]) for i, x in enumerate(prog)]
    code = ctypes.create_string_buffer(b"".join(struct.pack("=HBBI", *i) for i in prog))
    fprog = ctypes.create_string_buffer(struct.pack("HP", len(prog), ctypes.addressof(code)))
    if libc.prctl(22, 2, fprog, 0, 0) != 0:  # PR_SET_SECCOMP, SECCOMP_MODE_FILTER
        return "could not close Unix sockets (errno %d)" % ctypes.get_errno()
    return ""


def try_no_unix_sockets():  # for --probe: really do it, in a child, and see that a socket is refused
    r, w = os.pipe()
    if os.fork() == 0:
        try:
            libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
            why = no_unix_sockets()
            if not why and (libc.socket(1, 1, 0) != -1 or ctypes.get_errno() != 13):
                why = "closing Unix sockets has no effect here"
            os.write(w, (why or "ok").encode())
        finally:
            os._exit(0)
    os.close(w)
    got = os.read(r, 500).decode()
    os.wait()
    return "" if got == "ok" else got or "could not close Unix sockets"


def may_signal(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def descendants():  # for kernels without the signal scope
    kids = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                with open("/proc/%s/stat" % p) as f:
                    kids.setdefault(int(f.read().rpartition(")")[2].split()[1]), []).append(int(p))
            except (OSError, ValueError, IndexError):
                pass
    out, todo = [], [os.getpid()]
    while todo:
        new = kids.get(todo.pop(), [])
        out += new
        todo += new
    return out


def supervise(pol, level):  # returns in the child only
    nexus = pol.get("owner") or os.getppid()
    libc.prctl(1, signal.SIGUSR1, 0, 0, 0)  # PR_SET_PDEATHSIG: Nexus is gone
    if os.getppid() != nexus:
        sys.exit(0)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        die("cannot watch over what the AI starts (errno %d)" % ctypes.get_errno())
    scoped = False
    if level >= 6 and may_signal(nexus):
        restrict(ruleset(0, SCOPE_SIGNAL))
        scoped = not may_signal(nexus)  # seen to work, not assumed: without it kill(-1) would reach all of the user's programs
    mine = os.path.join(pol["state"], "s-%d" % os.getpid()) if pol.get("state") else ""
    if mine:
        open(mine, "w").close()
    watched = {signal.SIGCHLD, signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, signal.SIGUSR1, signal.SIGUSR2}
    old = signal.pthread_sigmask(signal.SIG_BLOCK, watched)
    me, pid = os.getpid(), os.fork()
    if pid == 0:
        libc.prctl(1, signal.SIGKILL, 0, 0, 0)
        if os.getppid() != me:
            os._exit(1)
        os.setsid()  # no terminal, and signals for the parent's group don't come here
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_SETMASK, old)
        return
    null = os.open("/dev/null", os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(null, fd)
    status, until, gone = None, None, False

    def reap():  # -> False when nothing is left
        nonlocal status
        while True:
            try:
                p, st = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return False
            if p == 0:
                return True
            if p == pid:
                status = st

    while status is None and (until is None or time.monotonic() < until):
        got = signal.sigtimedwait(watched, 3600 if until is None else max(0.01, until - time.monotonic()))
        sig = got.si_signo if got else 0
        if sig == signal.SIGCHLD:
            reap()
        elif sig == signal.SIGUSR1:
            gone = True
            break
        elif sig:
            try:
                os.killpg(pid, sig)
            except OSError:
                pass
            if sig in (signal.SIGTERM, signal.SIGHUP) and until is None:
                until = time.monotonic() + 1
    end = time.monotonic() + 10
    while reap() and time.monotonic() < end:
        if scoped and not may_signal(nexus):
            try:
                os.kill(-1, signal.SIGKILL)
            except OSError:
                pass
        else:
            for p in descendants():
                try:
                    os.kill(p, signal.SIGKILL)
                except OSError:
                    pass
        signal.sigtimedwait({signal.SIGCHLD}, 0.02)
    left = reap()
    if mine and not left:
        try:
            os.unlink(mine)
        except OSError:
            pass
    while gone and os.getppid() == nexus and time.monotonic() < end:
        time.sleep(0.01)  # the signal comes when its first thread ends, and the others can take a moment more
    if os.getppid() != nexus and pol.get("after"):
        try:
            os.execv(pol["after"][0], pol["after"])
        except OSError:
            pass
    if status is not None and os.WIFEXITED(status):
        os._exit(os.WEXITSTATUS(status))
    sig = os.WTERMSIG(status) if status is not None else signal.SIGKILL
    if sig not in (signal.SIGKILL, signal.SIGSTOP):
        signal.signal(sig, signal.SIG_DFL)
    libc.prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE: no second core file
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {sig})
    os.kill(os.getpid(), sig)
    os._exit(128 + sig)


def only(files):  # no program but these can be started from here on
    fd = ruleset(EXECUTE)
    for f in files:
        try:
            pfd = os.open(f, O_PATH | O_CLOEXEC)
        except OSError:
            continue
        ok = allow(fd, pfd, EXECUTE)
        os.close(pfd)
        if not ok:
            die("landlock_add_rule failed for %s (errno %d)" % (f, ctypes.get_errno()))
    restrict(fd)


def norm(p):
    return os.path.normpath(os.path.abspath(os.path.expanduser(p)))


def under(child, parent):
    return child == parent or child.startswith(parent.rstrip("/") + "/")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--probe":
        if not sys.platform.startswith("linux"):
            die("not Linux")
        level = abi()
        if not level:
            die("Landlock is not enabled in this kernel")
        print(level)
        print(try_no_unix_sockets())
        return
    try:
        sep = sys.argv.index("--")
    except ValueError:
        die("usage: landlock.py -- <command> [args...]", 2)
    cmd = sys.argv[sep + 1:]
    if not cmd:
        die("no command given", 2)
    try:
        pol = json.loads(os.environ.pop("NEXUS_LL_POLICY", "") or "{}")
    except ValueError:
        die("bad NEXUS_LL_POLICY", 2)

    level = abi()
    if not level:
        die("Landlock is not enabled in this kernel")
    alone = os.environ.pop("NEXUS_LL_ONLY", "")
    if alone:
        only(json.loads(alone))
        try:
            os.execvp(cmd[0], cmd)
        except OSError as e:
            die("cannot run %s: %s" % (cmd[0], e.strerror), 127)
    supervise(pol, level)
    handled = handled_for(level)
    read = EXECUTE | READ_FILE | READ_DIR
    write = handled

    fd = ruleset(handled, SCOPE_SIGNAL if level >= 6 else 0)

    deny = set()
    for p in pol.get("deny") or []:
        deny.add(norm(p))
        deny.add(os.path.realpath(norm(p)))  # a symlinked ~/.ssh is denied at its target too
    shut = set(deny)  # and these can be read, not written
    for p in pol.get("shut") or []:
        shut.update((norm(p), os.path.realpath(norm(p))))
    added = {}
    split = set()

    def add(path, access):
        try:
            pfd = os.open(path, O_PATH | O_CLOEXEC)
        except OSError:
            return  # missing paths are simply not granted
        try:
            if not os.path.isdir(path):
                access &= FILE_ONLY
            access &= handled
            if not access:
                return
            if not allow(fd, pfd, access):
                die("landlock_add_rule failed for %s (errno %d)" % (path, ctypes.get_errno()))
            added[path] = added.get(path, 0) | access
        finally:
            os.close(pfd)

    def grant(path, access, no, depth=0):
        if path in no:
            return
        real = os.path.realpath(path)  # rules bind to inodes: judge the target, so a link to / or $HOME can't widen the grant
        if real in no:
            return
        inside = [d for d in no if under(d, real) and d != real]
        if not inside:
            add(real, access)
            return
        if depth > 12 or not os.path.isdir(real) or (real, access) in split:
            return
        split.add((real, access))
        add(real, READ_DIR)  # list the directory, but grant its entries one by one
        try:
            names = os.listdir(real)
        except OSError:
            return
        for n in names:
            grant(os.path.join(real, n), access, no, depth + 1)

    for p in pol.get("ro") or []:
        grant(norm(p), read, deny)
    for p in pol.get("rw") or []:
        grant(norm(p), write, shut)
    for p in pol.get("data") or []:  # files and folders only: no links that a later program would follow
        grant(norm(p), write & ~(MAKE_SYM | MAKE_FIFO | MAKE_SOCK | MAKE_BLOCK | MAKE_CHAR), shut)

    restrict(fd)
    if pol.get("unix") is False:
        why = no_unix_sockets()
        if why:
            die(why)
    os.environ["NEXUS_SANDBOXED"] = "landlock-%d" % level
    try:
        os.execvp(cmd[0], cmd)
    except OSError as e:
        die("cannot run %s: %s" % (cmd[0], e.strerror), 127)


if __name__ == "__main__":
    main()
