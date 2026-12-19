# -*- coding: utf-8 -*-
r"""Chatbox USB 安全钥匙 - 校验核心库（Python 实现）v2（2026-10-17 加固）
=====================================================================
加固 v2（防"自模拟插入"）：
  1. 指纹锚在盘上：指纹文件必须与钥匙同盘（<盘>:\key-fingerprint.json）——
     本机文件系统里不再存在任何参与校验的指纹副本（无盘=无物可篡）。
  2. 钥匙与指纹必须位于【可移动盘】（DRIVE_REMOVABLE）——
     固定盘（C:/D:/…）上的任何"钥匙/指纹/克隆"一律不作数。
  3. fail-closed：任何素材缺失/读取失败/异常 = 不通过。

机制：
- 钥匙文件：<授权U盘>:\cbx-key.dat（32 字节随机内容）
- 指纹库：<同一U盘>:\key-fingerprint.json（fast=内容SHA256；serial=授权卷序列号）
- 快速校验（fast）：可移动盘上找到钥匙，且内容 SHA256 == 同盘指纹.fast
- 深度校验（deep）：再要求该盘卷序列号 == 指纹.serial
- 哈希定义（PS/Py 一致）：sha256(ascii("ChatboxUSBKeyV1") + b"\x00" + keybytes).hexdigest()

用法：
  python keycheck.py [--deep] [--json]
  from keycheck import check   # check(mode="fast"|"deep") -> dict（含 fp_path/fp_hash 供守护监测）
"""
import os
import sys
import json
import ctypes
import hashlib

KEY_NAME = "cbx-key.dat"
FP_NAME = "key-fingerprint.json"
KEY_SIZE = 32
DOMAIN = "ChatboxUSBKeyV1"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

DRIVE_LETTERS = "DEFGHIJKLMNOPQRSTUVWXYZ"
DRIVE_REMOVABLE = 2


def drive_type(letter):
    try:
        return ctypes.windll.kernel32.GetDriveTypeW(letter + ":\\")
    except Exception:
        return 0


def fast_hash(keybytes):
    return hashlib.sha256(DOMAIN.encode("ascii") + b"\x00" + keybytes).hexdigest()


def _read_file(path, limit):
    try:
        with open(path, "rb") as f:
            data = f.read(limit + 1)
        return data if len(data) <= limit else None
    except Exception:
        return None


def volume_serial(letter):
    try:
        serial = ctypes.c_uint32(0)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(letter + ":\\"),
            None, 0, ctypes.byref(serial), None, None, None, 0)
        if ok:
            return format(serial.value, "08X")
    except Exception:
        pass
    return None


def check(mode="fast"):
    """返回 dict: ok/reason/mode/letter/path/serial/suspects/fp_path/fp_hash"""
    result = {"ok": False, "reason": "unknown", "mode": mode, "letter": None,
              "path": None, "serial": None, "suspects": [], "fp_path": None, "fp_hash": None}
    hits = []
    for c in DRIVE_LETTERS:
        try:
            root = c + ":\\"
            if drive_type(c) != DRIVE_REMOVABLE:
                continue
            kp = root + KEY_NAME
            if not os.path.isfile(kp):
                continue
            kb = _read_file(kp, KEY_SIZE)
            if kb is None or len(kb) != KEY_SIZE:
                continue
            fpp = root + FP_NAME
            if not os.path.isfile(fpp):
                continue
            fpb = _read_file(fpp, 65536)
            if fpb is None:
                continue
            fp = json.loads(fpb.decode("utf-8-sig"))
            if not isinstance(fp, dict) or not fp.get("fast"):
                continue
            if fast_hash(kb).lower() == str(fp["fast"]).lower():
                hits.append((c, kp, fpp, hashlib.sha256(fpb).hexdigest(),
                             str(fp.get("serial", "")).upper()))
        except Exception:
            pass

    if not hits:
        result["reason"] = "no-key"
        return result

    if mode == "fast":
        c, kp, fpp, fph, ser = hits[0]
        result.update({"ok": True, "reason": "ok", "letter": c, "path": kp,
                       "fp_path": fpp, "fp_hash": fph})
        return result

    for c, kp, fpp, fph, ser in hits:
        s = volume_serial(c)
        if s and ser and s == ser:
            result.update({"ok": True, "reason": "ok", "letter": c, "path": kp,
                           "serial": s, "fp_path": fpp, "fp_hash": fph})
            return result

    result["reason"] = "clone-suspect"
    result["suspects"] = [h[0] for h in hits]
    return result


def main():
    mode = "deep" if "--deep" in sys.argv else "fast"
    as_json = "--json" in sys.argv
    r = check(mode)
    if as_json:
        print(json.dumps(r, ensure_ascii=False))
    else:
        if r["ok"]:
            print("KEY-OK mode=%s letter=%s" % (mode, r.get("letter")))
        else:
            print("KEY-FAIL mode=%s reason=%s" % (mode, r.get("reason")))
    return 0 if r["ok"] else 5


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
