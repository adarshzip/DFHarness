"""One disposable child per open filesystem. Only the parent writes the case."""

import ctypes
import errno
import os
import re
import resource
import signal
import socket
import struct
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

DEADLINE = 120
MAX_BYTES = 64 << 20
HEADER = struct.Struct("!IHI")  # request number, native result or error, payload size
FAILED, FULL = 256, 257


def serve(channel, path, offset, native):
    with channel.makefile("rb") as requests, native(path, offset) as read:
        for number in range(1, 2**32):
            request = requests.readline(128)
            if not request:
                return
            if not request.endswith(b"\n"):
                raise ValueError("Incomplete inode")
            rc, data = read(request[:-1].decode("ascii"))
            if len(data) > MAX_BYTES:
                raise ValueError("Directory listing exceeds lab limit")
            try:
                channel.sendall(HEADER.pack(number, rc, len(data)))
                channel.sendall(data)
            except OSError:
                # Never append an error frame to a partly sent response.
                return


def child(native):
    parent, path, offset = sys.argv[1:]
    if sys.platform == "linux":
        # PR_SET_PDEATHSIG also covers a parent killed during a blocked read.
        if ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != int(parent):
            raise RuntimeError("Reader lost its supervisor")
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    if soft == resource.RLIM_INFINITY or soft > MAX_BYTES:
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_BYTES, hard))
    with socket.socket(fileno=0) as channel:
        try:
            serve(channel, Path(path), int(offset), native)
        except Exception as exc:
            full = isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT)
            detail = repr(exc).encode()[:1024]
            channel.sendall(HEADER.pack(0, FULL if full else FAILED, len(detail)) + detail)


def receive(channel, size, deadline, check):
    result = bytearray()
    while len(result) < size:
        check()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Directory reader timed out")
        channel.settimeout(min(remaining, 0.1))
        try:
            chunk = channel.recv(min(size - len(result), 65536))
        except TimeoutError:
            continue
        if not chunk:
            raise RuntimeError("Directory reader exited before completing the listing")
        result.extend(chunk)
    return bytes(result)


@contextmanager
def reader(path, offset, check, *, timeout=DEADLINE, script=__file__):
    channel, endpoint = socket.socketpair()
    with channel:
        with endpoint:
            process = subprocess.Popen(
                [sys.executable, "-B", script, str(os.getpid()), str(path), str(offset)],
                stdin=endpoint, stdout=subprocess.DEVNULL,
            )
        number = 0

        def read(inode):
            nonlocal number
            deadline = time.monotonic() + timeout
            check()
            if not re.fullmatch(r"[0-9]+(?:-[0-9]+){0,2}", inode) or len(inode) > 126:
                raise ValueError("Invalid directory identifier")
            number += 1
            channel.settimeout(min(timeout, 0.1))
            channel.sendall(inode.encode("ascii") + b"\n")
            seq, rc, size = HEADER.unpack(receive(channel, HEADER.size, deadline, check))
            if seq == 0 and rc in (FULL, FAILED) and size <= 1024:
                message = receive(channel, size, deadline, check).decode(errors="replace")
                if rc == FULL:
                    raise OSError(errno.ENOSPC, message)
                raise RuntimeError(message)
            if seq != number or rc > 255 or size > MAX_BYTES:
                raise RuntimeError("Invalid directory reader response")
            data = receive(channel, size, deadline, check)
            check()
            if time.monotonic() >= deadline:
                raise TimeoutError("Directory reader timed out")
            return rc, data

        try:
            yield read
        finally:
            channel.close()
            try:
                process.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)


if __name__ == "__main__":
    from trial import reader as native_reader
    from functools import partial
    child(partial(native_reader, limit=MAX_BYTES))
