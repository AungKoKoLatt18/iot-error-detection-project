"""
Server - IoT Gateway and Data Corruptor
---------------------------------------
* listens on --listen-port for Client 1          (TCP connection #1)
* connects to Client 2 on --monitor-port         (TCP connection #2)
* corrupts ONLY the DATA field, the control information is forwarded untouched

Injection methods : Bit Flip, Character Substitution, Character Insertion
                    (+ "No Error" option for the error-free reference test)

Modes (--mode)
    ask        menu for every packet (default, good for the live demo)
    none | bitflip | substitute | insert   fixed method for every packet
    all        forward 4 packets per reading: none, bitflip, substitute, insert
               (the SAME original data -> fair comparison)
"""
import argparse
import random
import socket
import sys
import time

import dc_common as dc

ORDER = [dc.INJ_NONE, dc.INJ_BITFLIP, dc.INJ_SUBST, dc.INJ_INSERT]
LOGFILE = "server_log.txt"


def log(text):
    print(text)
    with open(LOGFILE, "a", encoding="utf-8") as f:
        f.write(text + "\n")


def choose_methods(mode):
    if mode == "all":
        return ORDER
    if mode in ORDER:
        return [mode]
    print("\n  Choose the error to inject into this packet:")
    print("   0) No Error (forward unchanged)")
    print("   1) Bit Flip")
    print("   2) Character Substitution")
    print("   3) Character Insertion")
    print("   4) ALL of them (4 packets, same original data)")
    while True:
        c = input("  server choice> ").strip()
        if c in ("0", "1", "2", "3"):
            return [ORDER[int(c)]]
        if c == "4":
            return ORDER
        print("  please type 0-4")


def connect_monitor(host, port):
    for attempt in range(1, 31):
        try:
            s = socket.create_connection((host, port))
            print(f"[Server] connected to Client 2 at {host}:{port} "
                  f"(local port {s.getsockname()[1]})")
            return s
        except OSError:
            if attempt == 1:
                print(f"[Server] waiting for Client 2 at {host}:{port} ...")
            time.sleep(1)
    sys.exit("Client 2 not reachable - start client2_monitor.py first")


def marker(original, corrupted):
    """Second line under the corrupted data marking the differences."""
    if len(original) == len(corrupted):
        return "".join("^" if a != b else " " for a, b in zip(original, corrupted))
    i = 0
    while i < len(original) and original[i] == corrupted[i]:
        i += 1
    return " " * i + "^"


def main():
    ap = argparse.ArgumentParser(description="Server - IoT gateway / corruptor")
    ap.add_argument("--listen-host", default="0.0.0.0")
    ap.add_argument("--listen-port", type=int, default=5000)
    ap.add_argument("--monitor-host", default="127.0.0.1")
    ap.add_argument("--monitor-port", type=int, default=6000)
    ap.add_argument("--mode", default="ask",
                    choices=["ask", "all"] + ORDER)
    ap.add_argument("--seed", type=int, help="fixed seed -> reproducible errors")
    args = ap.parse_args()
    rng = random.Random(args.seed)

    monitor = connect_monitor(args.monitor_host, args.monitor_port)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.listen_host, args.listen_port))
    srv.listen(1)
    print(f"[Server] listening for Client 1 on port {args.listen_port}")

    count = 0
    while True:
        conn, addr = srv.accept()
        print(f"[Server] Client 1 connected from {addr[0]}:{addr[1]}")
        try:
            for line in dc.read_lines(conn):
                try:
                    sid, data, _, raw_ctrl = dc.parse_packet(line)
                except ValueError as e:
                    print(f"[Server] {e}")
                    continue
                count += 1
                log(f"\n[{dc.now()}] ===== packet #{count} from {sid} =====")
                log(f"  RECEIVED  : {line}")
                for method in choose_methods(args.mode):
                    bad, info, _ = dc.inject(method, data, rng)
                    out = f"{sid}|{bad}|{raw_ctrl}"     # control info NOT modified
                    log(f"  --- injection: {dc.INJECTION_NAMES[method]}")
                    log(f"      original  : {data}")
                    log(f"      corrupted : {bad}")
                    log(f"                  {marker(data, bad)}")
                    log(f"      operation : {info}")
                    log(f"      FORWARDED : {out}")
                    try:
                        dc.send_line(monitor, out)
                    except OSError:
                        print("[Server] lost connection to Client 2")
                        monitor = connect_monitor(args.monitor_host, args.monitor_port)
                        dc.send_line(monitor, out)
                    time.sleep(0.15)
        except (ConnectionError, OSError) as e:
            print(f"[Server] connection error: {e}")
        finally:
            conn.close()
            print("[Server] Client 1 disconnected - waiting for a new connection")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[Server] stopped")
