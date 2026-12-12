
import argparse
import random
import socket
import sys
import time

import dc_common as dc


def show_calculations(data):
    """Display the sender-side calculation for every method."""
    print("\n  --- SENDER CALCULATIONS " + "-" * 40)
    bits = dc.data_bits(data)
    ones = bits.count("1")
    print(f"  [1] PARITY BIT (even): {len(data)} chars = {len(bits)} bits, "
          f"{ones} ones -> parity bit = {ones % 2}")

    rows, cols = dc.twod_compute(data).split("_")
    print("  [2] 2D PARITY (even) matrix, one row per character:")
    for line in dc.matrix_lines(data, rows, cols):
        print("  " + line)

    print("  [3] HAMMING (12,8) per character:  check bits p8 p4 p2 p1")
    print("        char | data bits | p8p4p2p1 | codeword (pos 1..12)")
    for ch in data[:8]:
        n = dc._ham_nibble(ch)
        print(f"        {dc.show_char(ch):>4} | {dc.to_bits(ch)}  |   "
              f"{n:04b}   | {dc.hamming_codeword(ch)}")
    if len(data) > 8:
        print(f"        ... ({len(data) - 8} more characters)")
    print("  " + "-" * 64)


def send_reading(sock, sensor_id, data, verbose):
    err = dc.validate_data(data)
    if err:
        print(f"  [!] invalid data: {err}")
        return
    controls = dc.compute_all(data)
    packet = dc.build_packet(sensor_id, data, controls)
    print(f"\n[{dc.now()}] SENSOR DATA : {data}")
    if verbose:
        show_calculations(data)
    print(f"  Control info  : PARITY={controls[dc.M_PARITY]}  "
          f"2DPARITY={controls[dc.M_2D]}  HAMMING={controls[dc.M_HAMMING]}")
    print(f"  Packet sent   : {packet}")
    dc.send_line(sock, packet)


def main():
    ap = argparse.ArgumentParser(description="Client 1 - IoT sensor node")
    ap.add_argument("--host", default="127.0.0.1", help="server IP")
    ap.add_argument("--port", type=int, default=5000, help="server port")
    ap.add_argument("--sensor-id", default="SENSOR01")
    ap.add_argument("--data", help="send this data instead of random readings")
    ap.add_argument("--count", type=int, help="non-interactive: number of packets")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--seed", type=int)
    ap.add_argument("--quiet", action="store_true", help="hide calculation details")
    args = ap.parse_args()
    rng = random.Random(args.seed)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((args.host, args.port))
    except OSError as e:
        sys.exit(f"Cannot connect to server {args.host}:{args.port} -> {e}")
    print(f"[Client 1] connected to Server {args.host}:{args.port} "
          f"from local port {sock.getsockname()[1]}")

    try:
        if args.count:                                   # automatic mode
            for n in range(args.count):
                data = args.data or dc.generate_sensor_data(rng)
                send_reading(sock, args.sensor_id, data, not args.quiet)
                if n < args.count - 1:
                    time.sleep(args.interval)
        else:                                            # interactive menu
            while True:
                print("\n=== CLIENT 1 : IoT SENSOR NODE ===")
                print(" 1) send random sensor reading")
                print(" 2) type sensor data manually")
                print(f" 3) send the sample reading ({dc.SAMPLE_DATA})")
                print(" q) quit")
                ch = input("choice> ").strip().lower()
                if ch == "1":
                    send_reading(sock, args.sensor_id,
                                 dc.generate_sensor_data(rng), not args.quiet)
                elif ch == "2":
                    send_reading(sock, args.sensor_id,
                                 input("data (e.g. TEMP=28.5;HUM=65;AIR=42)> ").strip(),
                                 not args.quiet)
                elif ch == "3":
                    send_reading(sock, args.sensor_id, dc.SAMPLE_DATA, not args.quiet)
                elif ch == "q":
                    break
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        time.sleep(0.3)
        sock.close()          # sends FIN -> visible in Wireshark
        print("\n[Client 1] connection closed")


if __name__ == "__main__":
    main()
