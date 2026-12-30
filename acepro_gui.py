#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ACE 上位机 — Tkinter GUI（同时支持 ACE Pro 初代 + ACE 2 Pro）
==============================================================
功能:
  - 链路保持: ACE Pro 每 2s 轮询 get_status, 避免 3 秒无帧断连
  - ACE Pro (Gen1): JSON 帧 / 115200 / 进退料·烘干·RFID·槽位信息
  - ACE 2 Pro (Gen2): protobuf 帧 / 230400(RS-485 经 CH343) / 枚举·状态·原始命令
  - 报文交互: TX(蓝) / RX(绿) 双向日志, 含原始 HEX + JSON / protobuf 解析

协议来源:
  ACE Pro : FYSETC/ACEPRO (dev) protocol_ace1.py + PROTOCOL.md
    帧: [FF AA] [len u16 LE] [JSON utf8] [crc16 u16 LE] [FE]
    CRC: poly 0x8408 反射, init 0xFFFF (CRC-16/MCRF4XX)
  ACE 2 Pro: multiACE (decay71/multiACE ace_protocol_v2.py) 实锤, 2026-12-30 接真机核对
    帧: [FF AA] [FLAG:1] [SEQ:2 LE] [CMD:1] [LEN:1] [PAYLOAD:LEN] [crc16 u16 LE] [FE]
    FLAG: 请求=0x00, 响应=0x80; CRC 覆盖 FLAG..PAYLOAD (5+len 字节)
    (poly 0x8408 反射 init 0xFFFF = 与 ACE Pro 同算法); payload 为 Protocol Buffers (wire-format)

⚠️ 已实锤修正 (2026-12-30): 原以为 [SEQ:1][TYPE:2BE] 是错的, 真值是 [FLAG:1][SEQ:2LE];
   CRC 覆盖从 FLAG 起 (5+len 字节), 不含 FE/FFAA 头. 旧逆向导致 CRC 必错、设备静默丢帧.

依赖: pip install pyserial   (tkinter 为 Python 自带)
用法: python3 acepro_gui.py            # 打开窗口手动选串口+协议
      python3 acepro_gui.py --port COM7 [--proto ace2]  # 指定串口/协议自动连
"""

import argparse
import json
import queue
import struct
import sys
import threading
import time
from datetime import datetime

try:
    import serial
    import serial.tools.list_ports
except ImportError:
    print("缺 pyserial, 先装: pip install pyserial")
    sys.exit(1)

try:
    import tkinter as tk
    from tkinter import ttk, scrolledtext, messagebox
except ImportError:
    print("缺 tkinter (Python 需带 Tk)")
    sys.exit(1)


# ---------------------------------------------------------------------------
# 通用: CRC-16 (poly 0x8408 反射, init 0xFFFF)
# ACE Pro 与 ACE 2 Pro 的 CRC 算法一致, 复用同一函数.
# ---------------------------------------------------------------------------
def crc16_mcrf4xx(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc & 0xFFFF


def fmt_hex(b: bytes) -> str:
    return " ".join(f"{x:02X}" for x in b)


# ---------------------------------------------------------------------------
# ACE Pro (Gen1) 协议层: JSON 帧
# ---------------------------------------------------------------------------
def build_frame(obj) -> bytes:
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(payload) >= 1024:
        raise ValueError("payload 超 1024 字节, 设备会冻死, 拒绝发送")
    crc = crc16_mcrf4xx(payload)
    if crc.to_bytes(2, "little") == b"\xff\xaa":
        obj = dict(obj)
        obj["_pad"] = obj.get("_pad", 0) + 1
        return build_frame(obj)
    return (
        b"\xff\xaa"
        + struct.pack("<H", len(payload))
        + payload
        + struct.pack("<H", crc)
        + b"\xfe"
    )


class FrameParser:
    """流式解析 ACE1 帧, 处理粘包/半包/坏帧重同步, 返回 (json_obj, raw_frame) 列表"""

    def __init__(self):
        self.buf = bytearray()

    def feed(self, chunk: bytes):
        self.buf += chunk
        out = []
        while True:
            if len(self.buf) < 7:
                break
            if self.buf[0] != 0xFF or self.buf[1] != 0xAA:
                idx = self.buf.find(b"\xff\xaa")
                if idx == -1:
                    self.buf = bytearray(b"\xff") if (self.buf and self.buf[-1] == 0xFF) else bytearray()
                    break
                self.buf = self.buf[idx:]
                if len(self.buf) < 7:
                    break
            plen = struct.unpack("<H", self.buf[2:4])[0]
            flen = 7 + plen
            if len(self.buf) < flen:
                break
            if self.buf[4 + plen + 2] != 0xFE:
                nxt = self.buf.find(b"\xff\xaa", 1)
                self.buf = self.buf[nxt:] if nxt != -1 else bytearray()
                continue
            frame = bytes(self.buf[:flen])
            self.buf = self.buf[flen:]
            payload = frame[4:4 + plen]
            crc_rx = struct.unpack("<H", frame[4 + plen:4 + plen + 2])[0]
            if crc_rx != crc16_mcrf4xx(payload):
                continue
            try:
                out.append((json.loads(payload.decode("utf-8")), frame))
            except (ValueError, UnicodeDecodeError):
                continue
        return out


# ---------------------------------------------------------------------------
# ACE 2 Pro (Gen2) 协议层: protobuf 帧
# ---------------------------------------------------------------------------
# 命令码表 — 以 multiACE (decay71/multiACE ace_protocol_v2.py) 实锤为准
# ⚠️ 早期 hakimio gist 的映射有错, 已按 multiACE 修正:
#   0x0D = GET_FILAMENT_INFO(13, 需槽位参数)  ← 原误记 GET_RFID_CACHE
#   0x44 = FILAMENT_IDENTIFY(68)              ← 原误记 GET_FILAMENT_INFO
#   0x49 = GET_KEY_STATE(73)                  ← 原误记 GET_SENSOR_STATE
ACE2_CMDS = {
    0x00: "DISCOVER_DEVICE",
    0x01: "ASSIGN_DEVICE_ID",
    0x02: "IAP_UPGRADE",        # OTA 系列, hakimio gist 补充 (multiACE 未列全)
    0x03: "IAP_FIRMWARE",
    0x04: "IAP_UPGRADE_FINISH",
    0x05: "IAP_VERSION",
    0x06: "GET_STATUS",
    0x07: "GET_INFO",
    0x08: "FEED_OR_ROLLBACK",
    0x09: "STOP_FEED_OR_ROLLBACK",
    0x0A: "UPDATE_SPEED",
    0x0B: "DRYING",
    0x0C: "SET_DRY_TEMP",
    0x0D: "GET_FILAMENT_INFO",
    0x0E: "SET_RFID_ENABLE",
    0x13: "SET_FEED_CHECK",
    0x40: "GET_TEMP",
    0x41: "SET_DRY_POWER",
    0x42: "SET_VALVE",
    0x44: "FILAMENT_IDENTIFY",
    0x45: "RFID_TEST",
    0x46: "FLASH_LED",
    0x47: "SET_FAN",
    0x49: "GET_KEY_STATE",
    0x4C: "GET_FEED_INFO",
}

# 无参命令 (payload 恒空, 一键发): 枚举/状态/查询类
ACE2_NOARG = [
    0x00, 0x05, 0x06, 0x07, 0x40, 0x49, 0x4C,
]

# 状态码表 (multiACE 实锤)
ACE2_SLOT_STATES = {
    0: 'ready', 1: 'feeding', 2: 'rollback', 3: 'assisting',
    4: 'rollback_assisting', 5: 'preloading', 6: 'upgrading',
    129: 'feed_error', 130: 'rollback_error', 131: 'assist_error',
    132: 'preload_error', 133: 'stuck_error', 134: 'tangled_error',
    135: 'motor_error',
}
ACE2_FILAMENT_STATES = {0: 'empty', 1: 'idle', 2: 'identified', 3: 'identifying'}
# 协议下拉框展示名 (内部值仍是 ace1/ace2)
PROTO_OPTIONS = [("ace1", "ACE Pro"), ("ace2", "ACE 2 Pro")]
PROTO_BY_LABEL = {lbl: key for key, lbl in PROTO_OPTIONS}
ACE2_DRY_STATES = {0: 'stop', 1: 'starting', 2: 'keeping', 3: 'stopping', 4: 'ptc_error', 5: 'ntc_error'}
# 进/退料模式 (FEED_OR_ROLLBACK field 4)
ACE2_FEED_MODE_FEED = 0
ACE2_FEED_MODE_ROLLBACK = 1
ACE2_FEED_MODE_ASSIST = 2
ACE2_FEED_MODE_ROLLBACK_ASSIST = 3


def build_ace2_frame(seq: int, flags: int, cmd: int, payload: bytes = b"") -> bytes:
    """ACE 2 Pro 帧打包 (V2, 对齐 multiACE ace_protocol_v2.py 实锤).

    帧布局:
      FF AA [FLAG:1] [SEQ:2 LE] [CMD:1] [LEN:1] [PAYLOAD:LEN] [CRC16:2 LE] FE
    FLAG: 请求=0x00, 响应=0x80
    CRC-16/Kermit 覆盖 FLAG..PAYLOAD (5+len 字节).
    """
    if len(payload) >= 256:
        raise ValueError("ACE2 payload 超 255 字节")
    inner = bytearray([
        flags & 0xFF,
        seq & 0xFF, (seq >> 8) & 0xFF,
        cmd & 0xFF,
        len(payload) & 0xFF,
    ])
    inner.extend(payload)
    crc = crc16_mcrf4xx(bytes(inner))  # poly 0x8408 反射 init 0xFFFF, 覆盖 FLAG..PAYLOAD
    return (
        b"\xff\xaa"
        + bytes(inner)
        + bytes([crc & 0xFF, (crc >> 8) & 0xFF])
        + b"\xfe"
    )


class Ace2FrameParser:
    """流式解析 ACE2 帧, 返回 (seq, type, cmd, payload, raw, crc_ok) 列表.

    CRC 校验失败不丢帧 (crc_ok=False), 抓包优先.
    """

    def __init__(self):
        self.buf = bytearray()

    def feed(self, chunk: bytes):
        self.buf += chunk
        out = []
        while True:
            # 最小帧(空 payload) = 2(FFAA)+1(FLAG)+2(SEQ)+1(CMD)+1(LEN)+2(CRC)+1(FE) = 10
            if len(self.buf) < 10:
                break
            if self.buf[0] != 0xFF or self.buf[1] != 0xAA:
                idx = self.buf.find(b"\xff\xaa")
                if idx == -1:
                    self.buf = bytearray(b"\xff") if (self.buf and self.buf[-1] == 0xFF) else bytearray()
                    break
                self.buf = self.buf[idx:]
                if len(self.buf) < 10:
                    break
            flags = self.buf[2]
            seq = self.buf[3] | (self.buf[4] << 8)
            cmd = self.buf[5]
            plen = self.buf[6]
            flen = 7 + plen + 2 + 1  # header(7) + payload + crc(2) + fe(1)
            if len(self.buf) < flen:
                break
            if self.buf[7 + plen + 2] != 0xFE:
                nxt = self.buf.find(b"\xff\xaa", 1)
                self.buf = self.buf[nxt:] if nxt != -1 else bytearray()
                continue
            raw = bytes(self.buf[:flen])
            self.buf = self.buf[flen:]
            payload = raw[7:7 + plen]
            crc_rx = struct.unpack("<H", raw[7 + plen:7 + plen + 2])[0]
            crc_ok = crc_rx == crc16_mcrf4xx(raw[2:7 + plen])  # FLAG..PAYLOAD
            out.append((seq, flags, cmd, payload, raw, crc_ok))
        return out


# ---------------------------------------------------------------------------
# Protocol Buffers 通用 wire-format 解码 (不依赖 .proto schema)
# 用于把未知 ACE2 payload 拆成 field/wire/value, 逆向利器.
# ---------------------------------------------------------------------------
def _read_varint(data: bytes, i: int):
    val = 0
    shift = 0
    while i < len(data):
        b = data[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return val, i


def pb_decode(data: bytes):
    """返回 [(field, wire_type, value)] 列表.

    wire_type: 0=varint(int) 1=fixed64(double) 2=bytes 5=fixed32(float)
    fixed32/fixed64 直接解成 float/double (multiACE 实锤, 湿度/温度是 float).
    """
    out = []
    i = 0
    n = len(data)
    while i < n:
        try:
            tag, i = _read_varint(data, i)
        except Exception:
            break
        field = tag >> 3
        wt = tag & 7
        if wt == 0:
            val, i = _read_varint(data, i)
            out.append((field, wt, val))
        elif wt == 2:
            ln, i = _read_varint(data, i)
            raw = data[i:i + ln]
            i += ln
            out.append((field, wt, bytes(raw)))
        elif wt == 5:
            if i + 4 > n:
                break
            out.append((field, wt, struct.unpack_from('<f', data, i)[0]))
            i += 4
        elif wt == 1:
            if i + 8 > n:
                break
            out.append((field, wt, struct.unpack_from('<d', data, i)[0]))
            i += 8
        else:
            # 未知 wire type (3/4=group, 或脏数据), 放弃剩余
            break
    return out


def pb_varint(value: int) -> bytes:
    r = bytearray()
    while value > 0x7F:
        r.append((value & 0x7F) | 0x80)
        value >>= 7
    r.append(value & 0x7F)
    return bytes(r)


def pb_uint32(field: int, value: int) -> bytes:
    return pb_varint((field << 3) | 0) + pb_varint(int(value))


def pb_bool(field: int, value: bool) -> bytes:
    return pb_varint((field << 3) | 0) + pb_varint(1 if value else 0)


def pb_decode_map(data: bytes):
    """dict 版解码: {field_num: [(wire_type, value), ...]}，供结构化解析用。"""
    out = {}
    for f, wt, val in pb_decode(data):
        out.setdefault(f, []).append((wt, val))
    return out


def _fval(fields, num, default=0):
    return fields.get(num, [(0, default)])[0][1]


def _fstr(fields, num, default=''):
    val = fields.get(num, [(2, b'')])[0][1]
    if isinstance(val, bytes):
        try:
            return val.decode('utf-8')
        except UnicodeDecodeError:
            return val.hex()
    return default


def ace2_decode_status(fields):
    """GET_STATUS 响应 → v1 风格 status dict (对齐 multiACE _decode_status)。"""
    slots = []
    for wt, slot_payload in fields.get(9, []):
        if wt != 2:
            continue
        sub = pb_decode_map(slot_payload)
        slot_state = ACE2_SLOT_STATES.get(_fval(sub, 1, 0), 'unknown')
        filament_state = ACE2_FILAMENT_STATES.get(_fval(sub, 2, 0), 'unknown')
        slots.append({
            'index': len(slots),
            'status': filament_state if filament_state != 'identified' else 'ready',
            'slot_status': slot_state,
            'sku': '', 'type': '',
            'rfid': 2 if filament_state == 'identified' else 0,
            'brand': '', 'color': [0, 0, 0],
        })
    while len(slots) < 4:
        slots.append({'index': len(slots), 'status': 'empty', 'slot_status': 'unknown',
                      'sku': '', 'type': '', 'rfid': 0, 'brand': '', 'color': [0, 0, 0]})

    dry_status = {'status': 'stop', 'target_temp': 0, 'duration': 0, 'remain_time': 0}
    for wt, dry_payload in fields.get(2, []):
        if wt != 2:
            continue
        dsub = pb_decode_map(dry_payload)
        _raw = _fval(dsub, 1, 0)
        dry_status = {
            'status': ACE2_DRY_STATES.get(_raw & 0x0F, 'stop'),
            'target_temp': _fval(dsub, 2, 0),
            'duration': _fval(dsub, 3, 0),
            'remain_time': _fval(dsub, 4, 0),
            'raw_status': _raw,
        }
        break

    any_busy = any(s.get('slot_status') in ('feeding', 'rollback', 'preloading') for s in slots)
    return {
        'status': 'busy' if any_busy else 'ready',
        'dryer_status': dry_status,
        'temp': _fval(fields, 3, 0),
        'humidity': _fval(fields, 4, 0),
        'enable_rfid': 1 if _fval(fields, 5, 0) else 0,
        'fan_speed': 0,
        'feed_assist_count': _fval(fields, 7, 0),
        'slots': slots,
    }


def ace2_decode_response(cmd: int, payload: bytes):
    """把 ACE2 响应 payload 解析成 v1 风格 result dict (对齐 multiACE)。

    供 GUI 结构化字段填充; 无 payload 返回 {}。
    """
    if not payload:
        return {}
    fields = pb_decode_map(payload)
    if cmd == 0x00:  # DISCOVER_DEVICE
        return {'uid1': _fval(fields, 1), 'uid2': _fval(fields, 2), 'uid3': _fval(fields, 3)}
    if cmd == 0x07:  # GET_INFO
        return {
            'model': 'ACE 2 Pro',
            'firmware': _fstr(fields, 1, ''),
            'boot_version': _fstr(fields, 2, ''),
        }
    if cmd == 0x06:  # GET_STATUS
        return ace2_decode_status(fields)
    if cmd == 0x40:  # GET_TEMP
        return {
            'box1_temp': _fval(fields, 1, 0.0),
            'box2_temp': _fval(fields, 2, 0.0),
            'ptc1_temp': _fval(fields, 3, 0.0),
            'ptc2_temp': _fval(fields, 4, 0.0),
            'env_temp': _fval(fields, 5, 0.0),
            'env_humidity': _fval(fields, 6, 0.0),
        }
    if cmd in (0x0D, 0x44):  # GET_FILAMENT_INFO / FILAMENT_IDENTIFY
        return {
            'index': _fval(fields, 1, 0),
            'sku': _fstr(fields, 3, ''),
            'type': _fstr(fields, 4, ''),
            'rfid': 2 if _fstr(fields, 4, '') else 0,
            'code': _fval(fields, 12, 0),
        }
    if cmd == 0x4C:  # GET_FEED_INFO
        slots = []
        for wt, fi_payload in fields.get(1, []):
            if wt != 2:
                continue
            fi = pb_decode_map(fi_payload)
            slots.append({
                'index': len(slots),
                'steps': _fval(fi, 1, 0),
                'length': _fval(fi, 2, 0),
                'decoder': _fval(fi, 3, 0),
            })
        return {'feed_info': slots}
    code = _fval(fields, 1, 0)
    if isinstance(code, int) and code != 0:
        return {'code': code, 'msg': 'error_%d' % code}
    return {}


def desc_ace2_frame(seq: int, flags: int, cmd: int, payload: bytes, crc_ok: bool) -> str:
    name = ACE2_CMDS.get(cmd, f"UNKNOWN(0x{cmd:02X})")
    lines = [
        f"seq={seq} flags=0x{flags:02X} cmd=0x{cmd:02X}({name}) "
        f"len={len(payload)} crc={'OK' if crc_ok else '???'}"
    ]
    if payload:
        for f, wt, val in pb_decode(payload):
            if wt == 0:
                lines.append(f"  field{f}: varint {val}")
            elif wt == 2:
                hint = ""
                if len(val) == 12:
                    hint = "   <-- 12B, 疑似 96-bit STM32 UID"
                elif len(val) == 21:
                    hint = "   <-- 21B, 疑似料名"
                lines.append(f"  field{f}: bytes[{len(val)}] {fmt_hex(val)}{hint}")
            elif wt == 5:
                lines.append(f"  field{f}: fixed32 {fmt_hex(val)}")
            elif wt == 1:
                lines.append(f"  field{f}: fixed64 {fmt_hex(val)}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 设备层: 串口 + 后台读线程
# ---------------------------------------------------------------------------
class AceProDevice:
    """ACE Pro (Gen1) 设备: 115200, JSON 帧"""

    def __init__(self, port, event_queue):
        self.ser = serial.Serial(port, 115200, timeout=0.1)
        self.parser = FrameParser()
        self.event_queue = event_queue
        self.write_lock = threading.Lock()
        self.running = True
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()

    def _read_loop(self):
        while self.running:
            try:
                n = self.ser.in_waiting
                if n:
                    data = self.ser.read(n)
                    for obj, raw in self.parser.feed(data):
                        self.event_queue.put((
                            "rx",
                            fmt_hex(raw),
                            json.dumps(obj, ensure_ascii=False, indent=2),
                        ))
                        self.event_queue.put(("resp", obj))
                else:
                    time.sleep(0.01)
            except Exception as e:
                if self.running:
                    self.event_queue.put(("error", str(e)))
                time.sleep(0.05)

    def send(self, obj, log=True) -> bytes:
        frame = build_frame(obj)
        with self.write_lock:
            self.ser.write(frame)
            self.ser.flush()
        if log:
            self.event_queue.put(("tx", fmt_hex(frame), json.dumps(obj, ensure_ascii=False)))
        return frame

    def close(self):
        self.running = False
        try:
            self.ser.close()
        except Exception:
            pass


class Ace2Device:
    """ACE 2 Pro (Gen2) 设备: 230400, protobuf 帧 (RS-485 经 CH343 USB-UART)"""

    def __init__(self, port, event_queue):
        self.ser = serial.Serial(port, 230400, timeout=0.1)
        self.parser = Ace2FrameParser()
        self.event_queue = event_queue
        self.write_lock = threading.Lock()
        self.running = True
        self.seq = 0  # 发送序列号, 每次 +1 (2 字节 LE)
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()

    def _read_loop(self):
        while self.running:
            try:
                n = self.ser.in_waiting
                if n:
                    data = self.ser.read(n)
                    for seq, flags, cmd, payload, raw, crc_ok in self.parser.feed(data):
                        self.event_queue.put((
                            "rx",
                            fmt_hex(raw),
                            desc_ace2_frame(seq, flags, cmd, payload, crc_ok),
                        ))
                        # 结构化响应派发 (仅响应帧 flags&0x80, 且 CRC 过)
                        if crc_ok and (flags & 0x80):
                            self.event_queue.put(("resp2", cmd, ace2_decode_response(cmd, payload)))
                else:
                    time.sleep(0.01)
            except Exception as e:
                if self.running:
                    self.event_queue.put(("error", str(e)))
                time.sleep(0.05)

    def send(self, cmd: int, payload: bytes = b"", seq: int = None, flags: int = 0, log=True) -> bytes:
        if seq is None:
            seq = self.seq
            self.seq = (self.seq + 1) & 0xFFFF
        frame = build_ace2_frame(seq, flags, cmd, payload)
        with self.write_lock:
            self.ser.write(frame)
            self.ser.flush()
        if log:
            self.event_queue.put(("tx", fmt_hex(frame), desc_ace2_frame(seq, flags, cmd, payload, True)))
        return frame

    def close(self):
        self.running = False
        try:
            self.ser.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# GUI 层
# ---------------------------------------------------------------------------
class AceProGUI:
    POLL_MS = 2000  # ACE Pro 状态轮询周期(链路保持)

    def __init__(self, root):
        self.root = root
        root.title("ACE 上位机 (ACE Pro / ACE 2 Pro)")
        root.geometry("1200x880")

        self.device = None
        self.proto = tk.StringVar(value="ace1")  # 内部值: ace1=ACE Pro, ace2=ACE 2 Pro
        self.proto_disp = tk.StringVar(value="ACE Pro")  # 下拉框展示名
        self.event_queue = queue.Queue()
        self.pending_status = 0
        self.log_poll = tk.BooleanVar(value=False)
        self.autoscroll = tk.BooleanVar(value=True)
        self.var_auto_refresh = tk.BooleanVar(value=True)  # ACE2 周期自动刷新状态(非保活)

        self.var_conn = tk.StringVar(value="未连接")
        self.var_model = tk.StringVar(value="-")
        self.var_firmware = tk.StringVar(value="-")
        self.var_status = tk.StringVar(value="-")
        self.var_action = tk.StringVar(value="-")
        self.var_temp = tk.StringVar(value="-")
        self.var_fan = tk.StringVar(value="-")
        self.var_dryer = tk.StringVar(value="-")
        self.var_rfid = tk.StringVar(value="-")
        self.var_slots = [tk.StringVar(value=f"槽{i}: -") for i in range(4)]

        # ACE2 侧变量
        self.var2_type = tk.StringVar(value="00")
        self.var2_boot = tk.StringVar(value="-")       # boot 版本
        self.var2_uid = tk.StringVar(value="-")        # UID (uid1-uid2-uid3)
        self.var2_humidity = tk.StringVar(value="-")   # 湿度

        self._build_ui()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(50, self._poll_events)
        self.root.after(self.POLL_MS, self._poll_status)

    # ---------------- UI 构建 ----------------
    def _build_ui(self):
        # 顶部: 串口 + 协议 + 连接
        top = ttk.Frame(self.root, padding=(8, 6))
        top.pack(fill="x")
        ttk.Label(top, text="串口:").pack(side="left")
        self.combo_port = ttk.Combobox(top, width=20, state="readonly")
        self.combo_port.pack(side="left", padx=(4, 4))
        ttk.Button(top, text="刷新", width=6, command=self._refresh_ports).pack(side="left")
        ttk.Label(top, text="协议:").pack(side="left", padx=(10, 0))
        self.combo_proto = ttk.Combobox(
            top, width=12, state="readonly", textvariable=self.proto_disp,
            values=[lbl for _, lbl in PROTO_OPTIONS])
        self.combo_proto.pack(side="left", padx=(4, 4))
        self.combo_proto.bind("<<ComboboxSelected>>", self._on_proto_change)
        self.btn_conn = ttk.Button(top, text="连接", width=8, command=self._toggle_connect)
        self.btn_conn.pack(side="left", padx=(8, 12))
        ttk.Label(top, textvariable=self.var_conn, foreground="#d33").pack(side="left")
        ttk.Checkbutton(top, text="ACE2自动刷新", variable=self.var_auto_refresh).pack(side="left", padx=(12, 0))
        self._refresh_ports()

        # 中部: 单页合并 (左=设备信息+槽位+报文日志, 右=控制区延伸到底)
        mid = ttk.Frame(self.root)
        mid.pack(fill="both", expand=True, padx=8, pady=(4, 8))
        self._build_info_panel(mid)
        self._build_ctrl_panel(mid)
        self._apply_proto_ui()

    def _build_info_panel(self, mid):
        """左侧: 设备信息 + 槽位 + 报文日志（ACE1/ACE2 共用, 字段按协议显隐）"""
        left = ttk.Frame(mid)
        left.pack(side="left", fill="both", expand=True, padx=(0, 6))

        lf_info = ttk.LabelFrame(left, text="设备信息", padding=6)
        lf_info.pack(fill="x", pady=(0, 6))
        grid = [
            ("型号", self.var_model), ("固件", self.var_firmware),
            ("状态", self.var_status), ("动作", self.var_action),
            ("温度", self.var_temp), ("湿度", self.var2_humidity),
            ("风扇", self.var_fan), ("烘干", self.var_dryer),
            ("RFID", self.var_rfid),
        ]
        for r, (name, var) in enumerate(grid):
            ttk.Label(lf_info, text=f"{name}:").grid(row=r // 2, column=(r % 2) * 2, sticky="w", padx=(0, 4), pady=1)
            ttk.Label(lf_info, textvariable=var, foreground="#05a").grid(row=r // 2, column=(r % 2) * 2 + 1, sticky="w", pady=1)

        # ACE2 专属信息区 (Boot/UID), ACE1 时隐藏
        self.lf_ace2 = ttk.LabelFrame(left, text="ACE 2 Pro 专属", padding=6)
        self.lf_ace2.pack(fill="x", pady=(0, 6))
        for c, (name, var) in enumerate([("Boot", self.var2_boot), ("UID", self.var2_uid)]):
            ttk.Label(self.lf_ace2, text=f"{name}:").grid(row=0, column=c * 2, sticky="w", padx=(0, 4), pady=1)
            ttk.Label(self.lf_ace2, textvariable=var, foreground="#05a").grid(row=0, column=c * 2 + 1, sticky="w", pady=1)

        self.lf_slots = ttk.LabelFrame(left, text="槽位料信息", padding=6)
        self.lf_slots.pack(fill="x", pady=(0, 6))
        for i in range(4):
            ttk.Label(self.lf_slots, textvariable=self.var_slots[i], foreground="#630").grid(row=i, column=0, sticky="w", pady=1)

        # 报文日志 (左栏下半, 占剩余高度; 让右侧控制区能延伸到底)
        lf_log = ttk.LabelFrame(left, text="报文交互 (TX→ 发送 / RX← 接收)", padding=4)
        lf_log.pack(fill="both", expand=True)
        bar = ttk.Frame(lf_log); bar.pack(fill="x")
        ttk.Button(bar, text="清空日志", command=self._clear_log).pack(side="left")
        ttk.Checkbutton(bar, text="记录心跳/轮询", variable=self.log_poll).pack(side="left", padx=8)
        ttk.Checkbutton(bar, text="自动滚动", variable=self.autoscroll).pack(side="left")

        self.log = scrolledtext.ScrolledText(lf_log, font=("Consolas", 10), wrap="none", state="disabled")
        self.log.pack(fill="both", expand=True)
        self.log.tag_config("ts", foreground="#999")
        self.log.tag_config("tx", foreground="#05c", font=("Consolas", 10, "bold"))
        self.log.tag_config("rx", foreground="#090", font=("Consolas", 10, "bold"))
        self.log.tag_config("hex", foreground="#888")
        self.log.tag_config("json", foreground="#222")

    def _build_ctrl_panel(self, mid):
        """右侧: 控制区（进/退料 + 烘干 + RFID 共用, ACE2 枚举/原始命令专属）
        用 Canvas+Scrollbar 包裹, 内容多时可垂直滚动, 避免控件被遮挡。"""
        right = ttk.Frame(mid, width=470)
        right.pack(side="right", fill="y", padx=(6, 0))
        right.pack_propagate(False)

        canvas = tk.Canvas(right, highlightthickness=0, bg="#f0f0f0")
        vsb = ttk.Scrollbar(right, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        inner = ttk.Frame(canvas)
        self._ctrl_win = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(self._ctrl_win, width=e.width))

        # 滚轮滚动: 鼠标进入右侧区才接管, 避免干扰底部日志区滚动
        def _wheel(e):
            try:
                if getattr(e, "delta", 0):
                    canvas.yview_scroll(int(-e.delta / 120), "units")
                else:
                    canvas.yview_scroll(-1 if e.num == 4 else 1, "units")
            except Exception:
                pass

        def _bind_wheel(_):
            canvas.bind_all("<MouseWheel>", _wheel)
            canvas.bind_all("<Button-4>", _wheel)
            canvas.bind_all("<Button-5>", _wheel)

        def _unbind_wheel(_):
            canvas.unbind_all("<MouseWheel>")
            canvas.unbind_all("<Button-4>")
            canvas.unbind_all("<Button-5>")

        for w in (canvas, inner):
            w.bind("<Enter>", _bind_wheel)
            w.bind("<Leave>", _unbind_wheel)

        lf_op = ttk.LabelFrame(inner, text="进/退料", padding=6)
        lf_op.pack(fill="x", pady=(0, 6))
        row = ttk.Frame(lf_op); row.pack(fill="x", pady=2)
        ttk.Label(row, text="槽位").pack(side="left")
        self.sp_index = ttk.Spinbox(row, from_=0, to=3, width=4)
        self.sp_index.pack(side="left", padx=(4, 10))
        self.sp_index.set(0)
        ttk.Label(row, text="长度").pack(side="left")
        self.en_length = ttk.Entry(row, width=6)
        self.en_length.pack(side="left", padx=(4, 10))
        self.en_length.insert(0, "100")
        ttk.Label(row, text="速度").pack(side="left")
        self.en_speed = ttk.Entry(row, width=6)
        self.en_speed.pack(side="left", padx=(4, 0))
        self.en_speed.insert(0, "20")

        bf = ttk.Frame(lf_op); bf.pack(fill="x")
        btns = [
            ("进料", self._cmd_feed), ("退料", self._cmd_unwind),
            ("停进料", self._cmd_stop_feed), ("停退料", self._cmd_stop_unwind),
            ("进料调速", self._cmd_set_feed_speed), ("退料调速", self._cmd_set_unwind_speed),
        ]
        for i, (txt, cb) in enumerate(btns):
            ttk.Button(bf, text=txt, command=cb).grid(
                row=i // 2, column=i % 2, sticky="ew", padx=2, pady=2)
        bf.columnconfigure((0, 1), weight=1)

        lf_dry = ttk.LabelFrame(inner, text="烘干 / 其它", padding=6)
        lf_dry.pack(fill="x", pady=(0, 6))
        drow = ttk.Frame(lf_dry); drow.pack(fill="x", pady=2)
        ttk.Label(drow, text="温度").pack(side="left")
        self.en_dtemp = ttk.Entry(drow, width=5)
        self.en_dtemp.pack(side="left", padx=(4, 10))
        self.en_dtemp.insert(0, "60")
        ttk.Label(drow, text="时长(min)").pack(side="left")
        self.en_ddur = ttk.Entry(drow, width=5)
        self.en_ddur.pack(side="left", padx=(4, 0))
        self.en_ddur.insert(0, "240")
        bf2 = ttk.Frame(lf_dry); bf2.pack(fill="x")
        b2 = [
            ("开烘干", self._cmd_dry), ("关烘干", self._cmd_dry_stop),
            ("进料辅助开", self._cmd_assist_on), ("进料辅助关", self._cmd_assist_off),
            ("RFID开", self._cmd_rfid_on), ("RFID关", self._cmd_rfid_off),
        ]
        for i, (txt, cb) in enumerate(b2):
            ttk.Button(bf2, text=txt, command=cb).grid(
                row=i // 2, column=i % 2, sticky="ew", padx=2, pady=2)
        bf2.columnconfigure((0, 1), weight=1)

        ttk.Button(inner, text="读槽位信息(4槽)", command=self._cmd_read_slots).pack(fill="x", pady=(0, 2))
        ttk.Button(inner, text="刷新状态", command=self._cmd_refresh).pack(fill="x", pady=(0, 6))

        # ACE2 专属区 (枚举 + 无参命令 + 原始命令 + 回应显示), ACE1 时隐藏
        self.lf_ace2_ctrl = ttk.LabelFrame(inner, text="ACE 2 Pro 枚举 / 原始命令", padding=6)
        self.lf_ace2_ctrl.pack(fill="x")

        r1 = ttk.Frame(self.lf_ace2_ctrl); r1.pack(fill="x", pady=2)
        ttk.Button(r1, text="DISCOVER", command=lambda: self._ace2_send(0x00)).pack(side="left", padx=(0, 6))
        ttk.Button(r1, text="读状态", command=self._ace2_read_status).pack(side="left", padx=(0, 10))
        ttk.Label(r1, text="seq:").pack(side="left")
        self.en2_seq = ttk.Entry(r1, width=4)
        self.en2_seq.pack(side="left", padx=(2, 8))
        self.en2_seq.insert(0, "0")
        ttk.Label(r1, text="flags:").pack(side="left")
        self.en2_type = ttk.Entry(r1, width=4, textvariable=self.var2_type)
        self.en2_type.pack(side="left", padx=(2, 6))
        ttk.Label(r1, text="(00请求/80响应)").pack(side="left")

        # 无参命令快捷按钮 (3 列, 名字长的命令也能完整显示)
        lf_noarg = ttk.LabelFrame(self.lf_ace2_ctrl, text="无参命令 (一键发, payload 空)", padding=6)
        lf_noarg.pack(fill="x", pady=(4, 4))
        for i, cmd in enumerate(ACE2_NOARG):
            name = ACE2_CMDS[cmd]
            ttk.Button(lf_noarg, text=f"{name}",
                       command=lambda c=cmd: self._ace2_send(c)).grid(
                row=i // 3, column=i % 3, sticky="ew", padx=2, pady=2)
        for c in range(3):
            lf_noarg.columnconfigure(c, weight=1)

        # 原始命令发送
        lf_raw = ttk.LabelFrame(self.lf_ace2_ctrl, text="原始命令 (有参命令在此填 protobuf payload hex)", padding=6)
        lf_raw.pack(fill="x", pady=(0, 4))
        r2 = ttk.Frame(lf_raw); r2.pack(fill="x", pady=2)
        ttk.Label(r2, text="cmd:").pack(side="left")
        self.en2_cmd = ttk.Entry(r2, width=5)
        self.en2_cmd.pack(side="left", padx=(2, 8))
        self.en2_cmd.insert(0, "08")
        ttk.Label(r2, text="payload:").pack(side="left")
        self.en2_payload = ttk.Entry(r2, width=26)
        self.en2_payload.pack(side="left", padx=(2, 8))
        ttk.Button(r2, text="发送", command=self._ace2_send_raw).pack(side="left")

        # ACE2 回应解码显示区
        lf_resp = ttk.LabelFrame(self.lf_ace2_ctrl, text="设备回应（最近一条 protobuf 解码）", padding=6)
        lf_resp.pack(fill="x")
        mono2 = ("Consolas", 9)
        self.txt_ace2_resp = tk.Text(lf_resp, font=mono2, wrap="none", height=7,
                                     state="disabled", bg="#f7f7f7", fg="#222")
        sb2 = ttk.Scrollbar(lf_resp, command=self.txt_ace2_resp.yview)
        self.txt_ace2_resp.configure(yscrollcommand=sb2.set)
        self.txt_ace2_resp.pack(side="left", fill="both", expand=True)
        sb2.pack(side="right", fill="y")

    def _apply_proto_ui(self):
        """按当前协议显示/隐藏专属控件区。"""
        is_ace2 = self.proto.get() == "ace2"
        if hasattr(self, "lf_ace2"):
            if is_ace2:
                self.lf_ace2.pack(fill="x", pady=(0, 6), before=self.lf_slots)
            else:
                self.lf_ace2.pack_forget()
        if hasattr(self, "lf_ace2_ctrl"):
            if is_ace2:
                self.lf_ace2_ctrl.pack(fill="x")
            else:
                self.lf_ace2_ctrl.pack_forget()

    # ---------------- 连接管理 ----------------
    def _refresh_ports(self):
        ports = [p.device for p in serial.tools.list_ports.comports()]
        self.combo_port["values"] = ports
        if ports and not self.combo_port.get():
            self.combo_port.set(ports[0])

    def _toggle_connect(self):
        if self.device is None:
            port = self.combo_port.get()
            if not port:
                messagebox.showwarning("提示", "先选串口")
                return
            try:
                if self.proto.get() == "ace2":
                    self.device = Ace2Device(port, self.event_queue)
                else:
                    self.device = AceProDevice(port, self.event_queue)
            except Exception as e:
                messagebox.showerror("连接失败", str(e))
                return
            self.btn_conn.config(text="断开")
            self.var_conn.set(f"已连接 {port}")
            self._apply_proto_ui()
            self.root.after(300, self._initial_probe)
        else:
            self.device.close()
            self.device = None
            self.btn_conn.config(text="连接")
            self.var_conn.set("未连接")

    def _on_proto_change(self, event=None):
        """协议切换：若已连接则断开，并刷新界面显隐。"""
        self.proto.set(PROTO_BY_LABEL.get(self.proto_disp.get(), "ace1"))
        if self.device is not None:
            self.device.close()
            self.device = None
            self.btn_conn.config(text="连接")
            self.var_conn.set("未连接")
        self._apply_proto_ui()

    def _initial_probe(self):
        if not self.device:
            return
        if self.proto.get() == "ace2":
            # DISCOVER 拿 UID + GET_INFO 拿版本 + GET_STATUS 拿状态
            self._ace2_send(0x00)  # DISCOVER
            self._ace2_send(0x07)  # GET_INFO
            self._ace2_send(0x06)  # GET_STATUS
        else:
            self.device.send({"method": "get_info"})
            self.device.send({"method": "get_status"})
            for i in range(4):
                self.device.send({"method": "get_filament_info", "params": {"index": i}})

    # ---------------- ACE Pro 命令封装 ----------------
    def _idx(self):
        return int(self.sp_index.get())

    def _f(self):
        try:
            return float(self.en_length.get()), float(self.en_speed.get())
        except ValueError:
            messagebox.showwarning("提示", "长度/速度填数字")
            return None

    def _send(self, method, params=None):
        """统一命令入口：按协议路由到 ACE1(JSON) 或 ACE2(protobuf)。"""
        if not self.device:
            return
        params = params or {}
        if self.proto.get() == "ace2":
            cmd, payload = self._ace2_method_to_cmd(method, params)
            self.device.send(cmd, payload)
        else:
            self.device.send({"method": method, "params": params})

    def _ace2_method_to_cmd(self, method, params):
        """ACE1 方法名 → ACE2 (cmd, payload)，对齐 multiACE _method_to_v2。"""
        idx = int(params.get("index", 0))
        if method == "feed_filament":
            length = int(params.get("length", 0)); speed = int(params.get("speed", 50))
            return 0x08, pb_uint32(1, idx) + pb_uint32(2, speed) + pb_uint32(3, length) + pb_uint32(4, ACE2_FEED_MODE_FEED)
        if method == "unwind_filament":
            length = int(params.get("length", 0)); speed = int(params.get("speed", 50))
            return 0x08, pb_uint32(1, idx) + pb_uint32(2, speed) + pb_uint32(3, length) + pb_uint32(4, ACE2_FEED_MODE_ROLLBACK)
        if method in ("stop_feed_filament", "stop_unwind_filament"):
            return 0x09, pb_uint32(1, idx)
        if method in ("update_feeding_speed", "update_unwinding_speed"):
            speed = int(params.get("speed", 50))
            return 0x0A, pb_uint32(1, idx) + pb_uint32(2, speed)
        if method == "start_feed_assist":
            speed = int(params.get("speed", 10))
            return 0x08, pb_uint32(1, idx) + pb_uint32(2, speed) + pb_uint32(3, 0) + pb_uint32(4, ACE2_FEED_MODE_ASSIST)
        if method == "stop_feed_assist":
            return 0x09, pb_uint32(1, idx)
        if method == "drying":
            temp = int(params.get("temp", 50)); duration = int(params.get("duration", 0))
            return 0x0B, pb_uint32(1, temp) + pb_uint32(2, duration) + pb_bool(3, False)
        if method == "drying_stop":
            return 0x0B, pb_uint32(1, 0) + pb_uint32(2, 0)
        if method == "enable_rfid":
            return 0x0E, pb_uint32(1, 0) + pb_bool(2, True)
        if method == "disable_rfid":
            return 0x0E, pb_uint32(1, 0) + pb_bool(2, False)
        if method == "get_filament_info":
            return 0x0D, pb_uint32(1, idx)
        if method == "get_info":
            return 0x07, b""
        if method == "get_status":
            return 0x06, b""
        if method == "get_temp":
            return 0x40, b""
        return 0x06, b""

    def _cmd_feed(self):
        p = self._f()
        if p:
            self._send("feed_filament", {"index": self._idx(), "length": p[0], "speed": p[1]})

    def _cmd_unwind(self):
        p = self._f()
        if p:
            self._send("unwind_filament", {"index": self._idx(), "length": p[0], "speed": p[1]})

    def _cmd_stop_feed(self):
        self._send("stop_feed_filament", {"index": self._idx()})

    def _cmd_stop_unwind(self):
        self._send("stop_unwind_filament", {"index": self._idx()})

    def _cmd_set_feed_speed(self):
        p = self._f()
        if p:
            self._send("update_feeding_speed", {"index": self._idx(), "speed": p[1]})

    def _cmd_set_unwind_speed(self):
        p = self._f()
        if p:
            self._send("update_unwinding_speed", {"index": self._idx(), "speed": p[1]})

    def _cmd_assist_on(self):
        self._send("start_feed_assist", {"index": self._idx()})

    def _cmd_assist_off(self):
        self._send("stop_feed_assist", {"index": self._idx()})

    def _cmd_dry(self):
        try:
            temp = int(self.en_dtemp.get())
            dur = int(self.en_ddur.get())
        except ValueError:
            messagebox.showwarning("提示", "烘干温度/时长填整数")
            return
        self._send("drying", {"temp": temp, "duration": dur})

    def _cmd_dry_stop(self):
        self._send("drying_stop")

    def _cmd_rfid_on(self):
        self._send("enable_rfid")

    def _cmd_rfid_off(self):
        self._send("disable_rfid")

    def _cmd_read_slots(self):
        for i in range(4):
            self._send("get_filament_info", {"index": i})

    def _cmd_refresh(self):
        self.pending_status += 1
        self._send("get_status")

    # ---------------- ACE 2 Pro 命令封装 ----------------
    def _ace2_params(self):
        try:
            seq = int(self.en2_seq.get() or "0", 0) if (self.en2_seq.get() or "").strip() else None
        except ValueError:
            seq = None
        try:
            flags = int(self.en2_type.get() or "00", 16)
        except ValueError:
            flags = 0
        return seq, flags

    def _ace2_send(self, cmd: int, payload: bytes = b""):
        if not self.device:
            return
        seq, flags = self._ace2_params()
        self.device.send(cmd, payload, seq=seq, flags=flags)

    def _ace2_read_status(self):
        """一键发 GET_STATUS(0x06)/GET_INFO(0x07)/GET_TEMP(0x40)，看设备回应。"""
        for c in (0x06, 0x07, 0x40):
            self._ace2_send(c)

    def _update_ace2_resp(self, text):
        """把最近一条 ACE2 回应帧的解码结果写进显示区。"""
        if not hasattr(self, "txt_ace2_resp"):
            return
        self.txt_ace2_resp.configure(state="normal")
        self.txt_ace2_resp.delete("1.0", "end")
        self.txt_ace2_resp.insert("1.0", text)
        self.txt_ace2_resp.configure(state="disabled")

    def _ace2_send_raw(self):
        if not self.device:
            return
        try:
            cmd = int(self.en2_cmd.get(), 16)
        except ValueError:
            messagebox.showwarning("提示", "cmd 填 hex 数字")
            return
        phex = (self.en2_payload.get() or "").strip()
        payload = b""
        if phex:
            try:
                payload = bytes.fromhex(phex)
            except ValueError:
                messagebox.showwarning("提示", "payload hex 格式错误")
                return
        self._ace2_send(cmd, payload)

    # ---------------- 状态轮询(链路保持, 仅 ACE Pro) ----------------
    def _poll_status(self):
        if self.device:
            try:
                if self.proto.get() == "ace1":
                    # ACE Pro: 固件 3 秒无帧断连, 必须周期 get_status 保持链路
                    self.device.send({"method": "get_status"}, log=False)
                elif self.var_auto_refresh.get():
                    # ACE 2 Pro: 无保活需求, 仅刷新显示(默认开)
                    self.device.send(0x06, b"", log=False)
            except Exception:
                pass
        self.root.after(self.POLL_MS, self._poll_status)

    # ---------------- 事件循环 ----------------
    def _poll_events(self):
        while True:
            try:
                ev = self.event_queue.get_nowait()
            except queue.Empty:
                break
            self._handle_event(ev)
        self.root.after(50, self._poll_events)

    def _handle_event(self, ev):
        kind = ev[0]
        if kind == "tx":
            self._log("TX →", ev[1], ev[2], "tx")
        elif kind == "rx":
            self._log("RX ←", ev[1], ev[2], "rx")
            if self.proto.get() == "ace2":
                self._update_ace2_resp(ev[2])
        elif kind == "resp":
            self._dispatch_resp(ev[1])
        elif kind == "resp2":
            self._dispatch_ace2_resp(ev[1], ev[2])
        elif kind == "error":
            self._log("ERR", ev[1], "", "tx")

    def _dispatch_resp(self, obj):
        # 官方响应结构: {"code":.., "msg":.., "id":.., "result":{...}}
        result = obj.get("result") if isinstance(obj, dict) else None
        if not isinstance(result, dict):
            result = {}
        if "status" in result and "slots" in result:
            self._update_status(result)
            if self.pending_status > 0:
                self.pending_status -= 1
                self._log_resp(obj)
            elif self.log_poll.get():
                self._log_resp(obj)
            return
        if "model" in result or "firmware" in result:
            self._update_info(result)
            self._log_resp(obj)
            return
        if "index" in result and ("type" in result or "sku" in result):
            self._update_slot(result)
            self._log_resp(obj)
            return
        self._log_resp(obj)

    def _update_info(self, r):
        self.var_model.set(r.get("model", "-"))
        self.var_firmware.set(r.get("firmware") or r.get("version") or "-")

    def _update_status(self, r):
        self.var_status.set(r.get("status", "-"))
        self.var_action.set(r.get("action", "-"))
        self.var_temp.set(str(r.get("temp", "-")))
        self.var_fan.set(str(r.get("fan_speed", "-")))
        self.var_rfid.set("开" if r.get("enable_rfid") else "关")
        d = r.get("dryer_status") or {}
        self.var_dryer.set(
            f"{d.get('status','-')} 目标{d.get('target_temp','-')}°C 剩余{d.get('remain_time','-')}min")
        for s in r.get("slots", []):
            i = s.get("index", -1)
            if 0 <= i < 4:
                self.var_slots[i].set(
                    f"槽{i}: [{s.get('status','-')}] {s.get('type','-')} "
                    f"rfid={s.get('rfid','-')}")

    def _update_slot(self, r):
        i = r.get("index", -1)
        if 0 <= i < 4:
            self.var_slots[i].set(
                f"槽{i}: {r.get('type','-')} sku={r.get('sku','-')} "
                f"rfid={r.get('rfid','-')} 余量{r.get('current','-')}/{r.get('total','-')}")

    # ---------------- ACE2 结构化字段填充 ----------------
    def _dispatch_ace2_resp(self, cmd, result):
        """ACE2 结构化响应 → 填充统一字段。"""
        if cmd == 0x00:  # DISCOVER → UID
            if result.get("uid1") or result.get("uid2") or result.get("uid3"):
                self.var2_uid.set(
                    f"{result.get('uid1', 0):08X}-"
                    f"{result.get('uid2', 0):08X}-"
                    f"{result.get('uid3', 0):08X}")
        elif cmd == 0x07:  # GET_INFO → 型号/固件/boot
            self.var_model.set(result.get("model", "ACE 2 Pro"))
            self.var_firmware.set(result.get("firmware", "-"))
            self.var2_boot.set(result.get("boot_version", "-"))
        elif cmd == 0x06:  # GET_STATUS → 状态/温度/湿度/烘干/RFID/槽位
            self._update_status_ace2(result)
        elif cmd == 0x40:  # GET_TEMP → 温度/湿度
            self.var_temp.set(str(result.get("box1_temp", "-")))
            self.var2_humidity.set(str(result.get("env_humidity", "-")))
        elif cmd in (0x0D, 0x44):  # GET_FILAMENT_INFO / FILAMENT_IDENTIFY → 槽位
            self._update_slot_ace2(result)

    def _update_status_ace2(self, r):
        self.var_status.set(r.get("status", "-"))
        busy = [s for s in r.get("slots", []) if s.get("slot_status") not in ("ready", "unknown")]
        self.var_action.set(", ".join(f"槽{s['index']}:{s['slot_status']}" for s in busy) or "-")
        self.var_temp.set(str(r.get("temp", "-")))
        self.var2_humidity.set(str(r.get("humidity", "-")))
        self.var_fan.set("-")
        self.var_rfid.set("开" if r.get("enable_rfid") else "关")
        d = r.get("dryer_status") or {}
        self.var_dryer.set(
            f"{d.get('status','-')} 目标{d.get('target_temp','-')}°C 剩余{d.get('remain_time','-')}min")
        for s in r.get("slots", []):
            i = s.get("index", -1)
            if 0 <= i < 4:
                self.var_slots[i].set(
                    f"槽{i}: [{s.get('status','-')}/{s.get('slot_status','-')}]")

    def _update_slot_ace2(self, r):
        i = r.get("index", -1)
        if 0 <= i < 4:
            self.var_slots[i].set(
                f"槽{i}: {r.get('type','-')} sku={r.get('sku','-')} rfid={r.get('rfid','-')}")

    def _log_resp(self, obj):
        self._log("RX ←", "", json.dumps(obj, ensure_ascii=False, indent=2), "rx")

    # ---------------- 日志 ----------------
    def _log(self, direction, hexstr, textstr, tag):
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        self.log.configure(state="normal")
        self.log.insert("end", f"[{ts}] {direction}\n", (tag,))
        if hexstr:
            self.log.insert("end", f"  HEX  {hexstr}\n", ("hex",))
        if textstr:
            self.log.insert("end", f"  {textstr}\n", ("json",))
        self.log.insert("end", "\n", ("json",))
        self.log.configure(state="disabled")
        if self.autoscroll.get():
            self.log.see("end")

    def _clear_log(self):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    # ---------------- 关闭 ----------------
    def _on_close(self):
        if self.device:
            self.device.close()
        self.root.destroy()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", help="串口, 如 /dev/ttyACM0 或 COM7")
    ap.add_argument("--proto", choices=["ace1", "ace2"], default="ace1",
                    help="协议: ace1=ACE Pro 初代(默认), ace2=ACE 2 Pro")
    args = ap.parse_args()

    root = tk.Tk()
    gui = AceProGUI(root)
    gui.proto.set(args.proto)
    gui.proto_disp.set(dict(PROTO_OPTIONS).get(args.proto, "ACE Pro"))
    if args.port:
        gui.combo_port.set(args.port)
        gui._toggle_connect()
    root.mainloop()


if __name__ == "__main__":
    main()
