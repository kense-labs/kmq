"""Allocate distinct loopback ports or verify all listeners have closed."""

import contextlib
import socket
import sys


def allocate(count):
    with contextlib.ExitStack() as cleanup:
        ports = []
        for _ in range(count):
            sock = cleanup.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
        print(*ports)


def check_closed(ports):
    for port in ports:
        with socket.socket() as sock:
            sock.settimeout(1)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                raise RuntimeError(f"Leaked listener on port {port}")
    print(f"  [OK] Closed all {len(ports)} loopback ports")


if __name__ == "__main__":
    if sys.argv[1] == "allocate":
        allocate(int(sys.argv[2]))
    elif sys.argv[1] == "closed":
        check_closed([int(arg) for arg in sys.argv[2:]])
    else:
        raise SystemExit("Expected allocate COUNT or closed PORTS...")
