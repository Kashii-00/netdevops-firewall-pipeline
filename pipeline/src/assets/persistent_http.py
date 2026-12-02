#!/usr/bin/env python3
"""Persistent HTTP probe used by the revocation test.

Opens ONE http.client.HTTPConnection, sends a request every INTERVAL seconds on that same
connection and prints a UTC timestamp per response. It never reconnects: if the connection
breaks or the local socket changes it reports ERROR and exits non-zero.

Usage (script supplied on stdin by the pipeline):  python3 - HOST PORT INTERVAL DURATION
Only the Python standard library is used.
"""
import datetime
import http.client
import sys
import time


def ts():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def main():
    host, port, interval, duration = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4])
    conn = http.client.HTTPConnection(host, port, timeout=5)
    conn.connect()
    conn.auto_open = 0  # forbid automatic reconnects
    local = conn.sock.getsockname()
    print("%s START local_port=%d" % (ts(), local[1]), flush=True)
    end = time.monotonic() + duration
    seq = 0
    try:
        while time.monotonic() < end:
            seq += 1
            conn.request("GET", "/", headers={"Connection": "keep-alive"})
            resp = conn.getresponse()
            resp.read()
            if conn.sock is None or conn.sock.getsockname() != local:
                print("%s ERROR seq=%d connection was replaced (reconnect forbidden)" % (ts(), seq), flush=True)
                return 4
            print("%s seq=%d status=%d local_port=%d" % (ts(), seq, resp.status, local[1]), flush=True)
            time.sleep(interval)
        print("%s DONE seq=%d" % (ts(), seq), flush=True)
        return 0
    except Exception as exc:  # noqa: BLE001 - report every failure mode verbatim
        print("%s ERROR seq=%d %s: %s" % (ts(), seq, type(exc).__name__, exc), flush=True)
        return 3


if __name__ == "__main__":
    sys.exit(main())
