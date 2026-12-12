# IoT Sensor Network - Error Injection & Detection (Data Communications Project)

Scenario: **Injection** = Bit Flip, Character Substitution, Character Insertion  
**Detection** = Parity Bit, 2D Parity, Hamming Code. Pure Python 3 (standard library only).

| File | Role |
|---|---|
| `dc_common.py` | shared code: framing, packet format, the 3 detection algorithms, the 3 injection methods |
| `client1_sensor.py` | **Client 1** - sensor node (generates data + control info, sends via TCP) |
| `server_gateway.py` | **Server** - gateway, injects errors in DATA, forwards to Client 2 |
| `client2_monitor.py` | **Client 2** - monitoring center, recalculates and compares |
| `run_demo.py` | quick automatic run of all 3 programs on localhost |
| `run_experiments.py` | offline evaluation tables (Monte-Carlo) |

## Live demo (3 terminals, start in THIS order)
```
python client2_monitor.py                 # terminal 1  (listens on 6000)
python server_gateway.py                  # terminal 2  (listens on 5000, menu for error type)
python client1_sensor.py                  # terminal 3  (menu: send reading)
```
Useful options: `server_gateway.py --mode all --seed 42` (sends No-Error + 3 injections of the
same data), `client1_sensor.py --data "TEMP=28.5;HUM=65;AIR=42" --count 1`,
`--monitor-host/--host <IP>` when the programs run on different computers.

## Wireshark
* Same computer: capture on the loopback adapter (Windows: *Adapter for loopback traffic capture*, Linux: `lo`, macOS: `lo0`).
* Display filter: `tcp.port == 5000 || tcp.port == 6000` ; handshake: `tcp.flags.syn == 1` ; data: `tcp.len > 0`
* Start the capture BEFORE starting the programs so the three-way handshakes are recorded.
* Save as `.pcapng`.

## Packet format
`SENSOR_ID|DATA|PARITY:<bit>;2DPARITY:<row parities>_<column parities>;HAMMING:<check nibbles>\n`
