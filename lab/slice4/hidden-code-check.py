#!/usr/bin/env python3
"""Checks that `smartvpn-engine enroll` does not show the enrollment code
while it is typed at a terminal (S4-02, client-slice-4.md section 9).

It runs the engine in a pseudo-terminal, as a person would, waits for the
prompt, types a made-up code and reads everything the terminal shows. The
Cloud address is a closed loopback port, so the enrollment fails after the
code has been read and nothing is sent anywhere.

Usage: hidden-code-check.py ENGINE_BINARY
Exit 0 when every check passes, 1 otherwise.
"""
import os
import pty
import select
import shutil
import sys
import tempfile
import time

# Made up, in Cloud's format (12 characters from the code alphabet). It is not
# a real code and is never sent: the Cloud address below is a closed port.
CODE = "KQ7M-3RTW-9XHP"


def read_until(fd, deadline, want=None):
    out = b""
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.2)
        if not r:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:  # the child closed the terminal
            break
        if not chunk:
            break
        out += chunk
        if want is not None and want in out:
            break
    return out


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    engine = os.path.abspath(sys.argv[1])
    keys = tempfile.mkdtemp(prefix="svpn-hidden-code-")
    try:
        pid, fd = pty.fork()
        if pid == 0:
            os.execv(engine, [engine, "enroll", "-cloud", "http://127.0.0.1:1",
                              "-name", "pty-check", "-keys", keys])
        before = read_until(fd, time.time() + 10, b"Enrollment code")
        prompted = b"Enrollment code" in before
        time.sleep(0.3)  # let the engine switch echo off after the prompt
        os.write(fd, CODE.encode() + b"\r")
        after = read_until(fd, time.time() + 20)
        _, status = os.waitpid(pid, 0)
        exit_code = os.waitstatus_to_exitcode(status)
        shown = (before + after).decode("utf-8", "replace")
        typed_forms = {CODE, CODE.replace("-", ""), CODE.lower()}
        checks = [
            ("the prompt is shown on the terminal", prompted),
            ("the prompt says the code is not shown", "not shown as you type" in shown),
            ("the typed code does not appear on the terminal",
             not any(t in shown for t in typed_forms)),
            ("the code was read and accepted (the run got as far as calling Cloud)",
             "no enrollment code" not in shown and "code" in shown.lower()
             and ("127.0.0.1:1" in shown or "connect" in shown.lower())),
            ("enroll ended with an error, since Cloud is unreachable (exit %d)" % exit_code,
             exit_code not in (0,)),
        ]
        print("terminal output (the made-up code would appear here if it were echoed):")
        for line in shown.replace("\r", "").splitlines():
            print("  | " + line)
        failed = 0
        for name, ok in checks:
            print(("PASS " if ok else "FAIL ") + name)
            failed += 0 if ok else 1
        print("%d of %d checks passed" % (len(checks) - failed, len(checks)))
        return 1 if failed else 0
    finally:
        shutil.rmtree(keys, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
