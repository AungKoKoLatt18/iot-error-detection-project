
import argparse
import csv
import os
import socket

import dc_common as dc

CSV_FILE = "monitor_results.csv"


def status(ok):
    return "DATA OK" if ok else "DATA CORRUPTED"


def print_table(rows):
    w1 = max(len(r[0]) for r in rows + [("Error Detection Method", "")])
    w2 = max(len(r[1]) for r in rows + [("", "Status")])

    line = "+-" + "-" * w1 + "-+-" + "-" * w2 + "-+"

    print(line)
    print(f"| {'Error Detection Method':<{w1}} | {'Status':<{w2}} |")
    print(line)

    for a, b in rows:
        print(f"| {a:<{w1}} | {b:<{w2}} |")

    print(line)


def analyse(n, sid, data, controls, verbose):
    res = dc.check_all(data, controls)

    print("\n" + "=" * 70)
    print(f"[{dc.now()}] PACKET #{n}")
    print(f"Sensor ID     : {sid}")
    print(f"Received Data : {data}")

    print(
        f"Control Info  : PARITY={controls[dc.M_PARITY]}  "
        f"2DPARITY={controls[dc.M_2D]}  "
        f"HAMMING={controls[dc.M_HAMMING]}"
    )

    if verbose:
        print("\n  --- RECEIVER CALCULATIONS " + "-" * 38)

        print("  [1] PARITY BIT")
        for d in res[dc.M_PARITY]["detail"]:
            print("      " + d)

        print("  [2] 2D PARITY")
        r2 = res[dc.M_2D]

        if not r2["length_mismatch"]:
            for line in dc.matrix_lines(
                data,
                r2["calc_rows"],
                r2["calc_cols"],
                r2["bad_rows"],
                r2["bad_cols"]
            ):
                print("    " + line)

        for d in r2["detail"]:
            print("      " + d)

        print("  [3] HAMMING (12,8)")
        for d in res[dc.M_HAMMING]["detail"]:
            print("      " + d)

        print("  " + "-" * 64)

    h = res[dc.M_HAMMING]

    if h["correction"] == "NONE_NEEDED":
        corr = "NO ERROR - nothing to correct"

    elif h["correction"] == "CORRECTED":
        corr = "CORRECTED (assumes single-bit error)"

    else:
        corr = "NOT CORRECTABLE"

    print()

    print_table([
        (
            "Method 1: Parity Bit",
            status(res[dc.M_PARITY]["ok"])
        ),
        (
            "Method 2: 2D Parity",
            status(res[dc.M_2D]["ok"])
        ),
        (
            "Method 3: Hamming - detection",
            status(h["ok"])
        ),
        (
            "Method 3: Hamming - correction",
            corr
        )
    ])

    if h["correction"] == "CORRECTED" and not h["ok"]:
        print(f"Hamming corrected data : {h['corrected_data']}")

        print(
            "  (!) Hamming(12,8) can only be trusted for a SINGLE-bit error; "
            "a multi-bit error (e.g. character substitution) may be "
            "mis-corrected to a wrong character."
        )

    if res[dc.M_2D]["corrected"]:
        print(
            f"2D parity (bonus) corrected data : "
            f"{res[dc.M_2D]['corrected']}"
        )

    overall = all(r["ok"] for r in res.values())

    print(
        "OVERALL: " +
        ("all methods report DATA OK" if overall
         else "at least one method reports DATA CORRUPTED")
    )

    new = not os.path.exists(CSV_FILE)

    with open(CSV_FILE, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)

        if new:
            w.writerow([
                "packet",
                "time",
                "sensor",
                "received_data",
                "parity",
                "2d_parity",
                "hamming_detect",
                "hamming_correction",
                "hamming_corrected_data"
            ])

        w.writerow([
            n,
            dc.now(),
            sid,
            data,
            status(res[dc.M_PARITY]["ok"]),
            status(res[dc.M_2D]["ok"]),
            status(h["ok"]),
            h["correction"],
            h["corrected_data"] or ""
        ])


def main():
    ap = argparse.ArgumentParser(
        description="Client 2 - monitoring center"
    )

    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=6000)
    ap.add_argument(
        "--quiet",
        action="store_true",
        help="hide calculation details"
    )

    args = ap.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    srv.bind((args.host, args.port))
    srv.listen(1)

    print(
        f"[Client 2] monitoring center listening on port {args.port} ..."
    )

    n = 0

    while True:
        conn, addr = srv.accept()

        print(
            f"[Client 2] Server connected from {addr[0]}:{addr[1]}"
        )

        try:
            for line in dc.read_lines(conn):
                try:
                    sid, data, controls, _ = dc.parse_packet(line)

                    n += 1

                    analyse(
                        n,
                        sid,
                        data,
                        controls,
                        not args.quiet
                    )

                except (ValueError, KeyError) as e:
                    print(f"[Client 2] bad packet ignored: {e}")

        except OSError as e:
            print(f"[Client 2] connection error: {e}")

        finally:
            conn.close()

            print(
                "[Client 2] Server disconnected - "
                "waiting for a new connection"
            )


if __name__ == "__main__":
    try:
        main()

    except KeyboardInterrupt:
        print("\n[Client 2] stopped")
