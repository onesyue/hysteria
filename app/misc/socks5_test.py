import argparse
import json
import socket
import time
from contextlib import closing
from importlib import import_module

PROXY = ("127.0.0.1", 1080)
TARGET = "1.1.1.1"
DNS_REQUEST = (
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x05baidu\x03com\x00\x00\x01\x00\x01"
)


def check_tcp(s, port):
    s.connect((TARGET, port))
    s.sendall(b"GET / HTTP/1.1\r\nHost: " + TARGET.encode() + b"\r\n\r\n")
    data = s.recv(1024)
    if not data:
        return "No data received"
    if not data.startswith(b"HTTP/1.1 "):
        return "Invalid response received"


def check_udp(s, port):
    destination = (TARGET, port)
    s.sendto(DNS_REQUEST, destination)
    rsp, address = s.recvfrom(4096)
    if (
        address != destination
        or len(rsp) < 12
        or rsp[:2] != DNS_REQUEST[:2]
        or not rsp[2] & 0x80  # DNS response bit
    ):
        return "Invalid response received"


PROBES = {
    "tcp": (socket.SOCK_STREAM, 80, "HTTP", check_tcp),
    "udp": (socket.SOCK_DGRAM, 53, "DNS", check_udp),
}


def run_probe(name, *, offline, quiet):
    kind, port, request, check = PROBES[name]
    if offline:
        return {"port": port, "status": "not_run"}

    start = time.monotonic()
    try:
        socks = import_module("socks")
        with closing(socks.socksocket(socket.AF_INET, kind)) as s:
            s.set_proxy(socks.SOCKS5, *PROXY)
            if not quiet:
                print(f"{name.upper()} - Sending {request} request to {TARGET}")
            start = time.monotonic()
            error = check(s, port)
    except (ImportError, OSError) as exc:
        if not quiet:
            raise
        error = str(exc) or type(exc).__name__

    elapsed = round((time.monotonic() - start) * 1000, 2)
    if not quiet:
        print(error or f"{name.upper()} test passed")
        print(f"Time: {elapsed} ms")
    return {
        "port": port,
        "status": "failed" if error else "passed",
        "error": error,
        "duration_ms": elapsed,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check TCP and UDP over SOCKS5.")
    parser.add_argument("--json", action="store_true", help="emit one JSON summary")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="show the probe configuration as JSON without PySocks or network access",
    )
    args = parser.parse_args(argv)
    results = {
        name: run_probe(name, offline=args.offline, quiet=args.json) for name in PROBES
    }
    if args.json or args.offline:
        summary = {
            "offline": args.offline,
            "proxy": {"host": PROXY[0], "port": PROXY[1]},
            "target": TARGET,
            **results,
        }
        print(json.dumps(summary, sort_keys=True))
        return int(any(r["status"] == "failed" for r in results.values()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
