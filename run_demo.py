"""
run_demo.py - starts Client 2, Server and Client 1 automatically on localhost
and runs the whole scenario (No Error + 3 injections) on one sensor reading.
Handy for a quick check; for the Wireshark presentation start the three
programs yourself in three terminals (see README.md).
"""
import subprocess
import sys
import time

PY = [sys.executable, "-u"]
c2 = subprocess.Popen(PY + ["client2_monitor.py"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
time.sleep(1)
sv = subprocess.Popen(PY + ["server_gateway.py", "--mode", "all", "--seed", "42"],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
time.sleep(1.5)
c1 = subprocess.run(PY + ["client1_sensor.py", "--data", "TEMP=28.5;HUM=65;AIR=42", "--count", "1"],
                    capture_output=True, text=True)
time.sleep(2.5)
for p in (sv, c2):
    p.terminate()
print("########## CLIENT 1 ##########\n" + c1.stdout)
print("########## SERVER ##########\n" + sv.communicate()[0])
print("########## CLIENT 2 ##########\n" + c2.communicate()[0])
