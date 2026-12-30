# acepro-gui

Host-side GUI for **Anycubic Color Engine (ACE)** multi-color units — one tool for both **ACE Pro (Gen1)** and **ACE 2 Pro (Gen2)**.

A single Tkinter window to control and debug ACE units over the serial port: feed / retract, drying, RFID, slot readout, plus a raw frame log with structured JSON / protobuf decoding.

## Supported devices

| Device        | Protocol        | Frame                                                              | Baud                             |
| ------------- | --------------- | ------------------------------------------------------------------ | -------------------------------- |
| ACE Pro (Gen1)| JSON            | `FF AA + len(2 LE) + JSON + crc16(2 LE) + FE`                      | 115200                           |
| ACE 2 Pro (Gen2) | Protocol Buffers | `FF AA + FLAG + SEQ(2 LE) + CMD + LEN + PAYLOAD + crc16(2 LE) + FE` | 230400 (RS-485 via CH343)        |

Both generations share **CRC-16/MCRF4XX** (poly `0x8408`, reflected, init `0xFFFF`).

## Features

- Unified control panel for both generations (protocol-specific behavior handled internally).
- Feed / retract / stop, feed speed, drying (target temp + duration), RFID on/off, 4-slot readout.
- ACE 2 Pro: discover (UID), get info (firmware / boot version), get status, get temp, raw command with hex protobuf payload.
- Message interaction log — TX (blue) / RX (green) with raw HEX + structured decode.
- Structured protobuf decoding for ACE 2 Pro responses, including `float32` / `float64` fields (temperature, humidity).
- Auto-refresh for ACE 2 Pro status (toggleable, on by default; no keepalive needed for Gen2).

## Requirements

- Python 3.8+
- `pyserial` (Tkinter ships with the standard library)

```bash
pip install pyserial
```

## Usage

```bash
python3 acepro_gui.py                                # open the window, pick port + protocol
python3 acepro_gui.py --port COM7 --proto ace2       # auto-connect
```

`--proto`: `ace1` = ACE Pro (default) · `ace2` = ACE 2 Pro.

## Protocol references

- **ACE Pro (Gen1)**: FYSETC/ACEPRO JSON protocol.
- **ACE 2 Pro (Gen2)**: [multiACE](https://github.com/decay71/multiACE) `ace_protocol_v2.py` — verified against real hardware (2026-12-30).

> Frame-format note (2026-12-30): ACE 2 Pro uses `[FLAG:1][SEQ:2 LE]`, **not** `[SEQ:1][TYPE:2 BE]`; the CRC covers `FLAG..PAYLOAD`. Older reverse-engineering used the wrong layout, which made the CRC fail and the device silently drop frames.

## License

MIT — see [LICENSE](LICENSE).
