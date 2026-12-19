"""Benign local load generator to safely test KIDS Live Host Mode detection.

Generates temporary CPU work or localhost TCP traffic only (no malicious payloads).

Usage:
    python3 load_test.py cpu --seconds 15 --workers 2
    python3 load_test.py net --seconds 10 --payload-kb 64
"""

from __future__ import annotations

import argparse
import multiprocessing
import socket
import threading
import time


def _cpu_worker(stop_at: float) -> None:
    x = 0
    while time.monotonic() < stop_at:
        x = (x * 1664525 + 1013904223) & 0xFFFFFFFF


def run_cpu_burst(seconds: float, workers: int) -> None:
    print(f"Starting benign CPU burst: {workers} worker(s) for {seconds:.1f}s...")
    stop_at = time.monotonic() + seconds
    procs = [
        multiprocessing.Process(target=_cpu_worker, args=(stop_at,))
        for _ in range(max(1, workers))
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
    print("CPU burst finished.")


def run_net_burst(seconds: float, payload_kb: int = 64) -> None:
    """Send benign traffic over loopback (127.0.0.1) to test Net RX/TX delta monitoring."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    host, port = server.getsockname()
    server.listen(1)
    stop_event = threading.Event()

    def _accept() -> None:
        conn, _ = server.accept()
        try:
            while not stop_event.is_set():
                data = conn.recv(65536)
                if not data:
                    break
        finally:
            conn.close()
            server.close()

    thread = threading.Thread(target=_accept, daemon=True)
    thread.start()

    print(f"Starting benign loopback network burst on {host}:{port} for {seconds:.1f}s...")
    payload = b"X" * (payload_kb * 1024)
    stop_at = time.monotonic() + seconds
    sent_bytes = 0
    client = socket.create_connection((host, port))
    try:
        while time.monotonic() < stop_at:
            client.sendall(payload)
            sent_bytes += len(payload)
            time.sleep(0.05)
    finally:
        stop_event.set()
        client.close()
        thread.join(timeout=2.0)

    mb = sent_bytes / (1024 * 1024)
    print(f"Loopback network burst finished ({mb:.1f} MB sent).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Safe local load test for KIDS Live Host Mode.")
    sub = parser.add_subparsers(dest="mode", required=True)

    cpu_p = sub.add_parser("cpu", help="Generate temporary CPU load")
    cpu_p.add_argument("--seconds", type=float, default=15.0)
    cpu_p.add_argument("--workers", type=int, default=2)

    net_p = sub.add_parser("net", help="Generate benign loopback traffic")
    net_p.add_argument("--seconds", type=float, default=10.0)
    net_p.add_argument("--payload-kb", type=int, default=64)

    args = parser.parse_args()
    if args.mode == "cpu":
        run_cpu_burst(args.seconds, args.workers)
    else:
        run_net_burst(args.seconds, args.payload_kb)


if __name__ == "__main__":
    main()
