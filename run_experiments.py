"""
run_experiments.py - offline evaluation of the 3 detection methods against the
3 injection methods (no sockets needed; uses exactly the same functions as the
client/server programs).

  Part A : one reproducible run per scenario on the sample data (seed 42)
  Part B : Monte-Carlo test, N random readings per injection method
Outputs: experiment_results.csv and a console summary.
"""
import csv
import random
import sys

import dc_common as dc

N = int(sys.argv[1]) if len(sys.argv) > 1 else 10000
METHODS = [dc.INJ_NONE, dc.INJ_BITFLIP, dc.INJ_SUBST, dc.INJ_INSERT]


def one(method, data, rng):
    ctrl = dc.compute_all(data)
    bad, info, _ = dc.inject(method, data, rng)
    res = dc.check_all(bad, ctrl)
    h = res[dc.M_HAMMING]
    if h["correction"] == "CORRECTED" and not h["ok"]:
        fix = "correct" if h["corrected_data"] == data else "WRONG (mis-correction)"
    elif h["correction"] == "NONE_NEEDED":
        fix = "n/a"
    else:
        fix = "not possible"
    return bad, info, res, fix


print("=" * 78)
print("PART A - one run per scenario, sample data, seed 42")
print("=" * 78)
rng = random.Random(42)
rows = []
for m in METHODS:
    bad, info, res, fix = one(m, dc.SAMPLE_DATA, rng)
    r = ["OK" if res[k]["ok"] else "ERROR" for k in dc.METHOD_ORDER]
    print(f"\n{dc.INJECTION_NAMES[m]}\n  data     : {bad}\n  operation: {info}")
    print(f"  Parity={r[0]}  2D={r[1]}  Hamming-detect={r[2]}  Hamming-correction={fix}")

print("\n" + "=" * 78)
print(f"PART B - Monte-Carlo, {N} random sensor readings per injection method")
print("=" * 78)
hdr = f"{'Injection':<24}{'Parity':>9}{'2D Parity':>11}{'Hamming':>10}{'Ham.fix OK':>12}{'Ham.fix WRONG':>15}{'no fix':>9}"
print(hdr)
print("-" * len(hdr))
rng = random.Random(2026)
out = []
for m in METHODS:
    det = {k: 0 for k in dc.METHOD_ORDER}
    fix_ok = fix_bad = fix_na = 0
    for _ in range(N):
        data = dc.generate_sensor_data(rng)
        bad, info, res, fix = one(m, data, rng)
        for k in dc.METHOD_ORDER:
            det[k] += (not res[k]["ok"])
        if not res[dc.M_HAMMING]["ok"]:
            if fix == "correct":
                fix_ok += 1
            elif fix.startswith("WRONG"):
                fix_bad += 1
            else:
                fix_na += 1
    pct = lambda x: f"{100 * x / N:.1f}%"
    if m == dc.INJ_NONE:   # for the error-free test: percentage of FALSE ALARMS
        print(f"{dc.INJECTION_NAMES[m]:<24}{pct(det[dc.M_PARITY]):>9}"
              f"{pct(det[dc.M_2D]):>11}{pct(det[dc.M_HAMMING]):>10}"
              f"{'-':>12}{'-':>15}{'-':>9}   <- false alarms")
    else:
        print(f"{dc.INJECTION_NAMES[m]:<24}{pct(det[dc.M_PARITY]):>9}"
              f"{pct(det[dc.M_2D]):>11}{pct(det[dc.M_HAMMING]):>10}"
              f"{pct(fix_ok):>12}{pct(fix_bad):>15}{pct(fix_na):>9}")
    out.append([dc.INJECTION_NAMES[m], N] + [det[k] for k in dc.METHOD_ORDER]
               + [fix_ok, fix_bad, fix_na])

with open("experiment_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["injection", "trials", "parity_detected", "2d_detected",
                "hamming_detected", "hamming_fix_correct", "hamming_fix_wrong",
                "hamming_not_correctable"])
    w.writerows(out)
print("\nsaved experiment_results.csv")
