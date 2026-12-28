"""Start a program paused: write our PID, wait for a gate file, then exec the program.

The Tetragon backend needs the server's PID *before* the server runs any code, so that the
eBPF policy (which follows that PID and its children) is in place from the first instruction.
exec keeps the PID, so the policy loaded for the gate process covers the real server.

Usage (internal): python -m pactguard.sandbox.gate <pidfile> <gatefile> -- <command...>
"""

from __future__ import annotations

import os
import sys
import time


def main(argv: list[str]) -> None:
    sep = argv.index("--")
    pidfile, gatefile = argv[1], argv[2]
    command = argv[sep + 1:]
    with open(pidfile + ".tmp", "w") as f:
        f.write(str(os.getpid()))
    os.replace(pidfile + ".tmp", pidfile)
    deadline = time.time() + float(os.environ.get("PACTGUARD_GATE_TIMEOUT", "60"))
    while not os.path.exists(gatefile):
        if time.time() > deadline:
            sys.exit("pactguard gate: timed out waiting for the tracer")
        time.sleep(0.02)
    os.execvp(command[0], command)


if __name__ == "__main__":
    main(sys.argv)
