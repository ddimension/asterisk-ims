#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""A stand-in for wwand-rsim's rsim-card: its JSON line protocol over a
USIM that answers T=0 the way a card does (61xx, 6Cxx). Test values only.

  fake_rsim_card.py <spec>      spec "pin": EF_IMSI needs the PIN
                                spec "noefdir": no EF_DIR
AUTHENTICATE: RAND 11.. -> RES a1*8, CK c1*16, IK d1*16; 22.. -> AUTS e1*14;
44.. -> 9862 (MAC).
"""
import json
import sys

spec = sys.argv[1] if len(sys.argv) > 1 else ""
AID = bytes.fromhex("A0000000871002FF49FF0589")
FILES = {
    0x2FE2: bytes.fromhex("98000000000000000091"),       # ICCID 89000000000000000019
    0x6F07: bytes.fromhex("080910100000000010"),         # IMSI 001010000000001
    0x6FAD: bytes.fromhex("00000002"),                   # MNC 2 digits
}
EFDIR = [bytes([0x61, 2 + len(AID) + 4, 0x4F, len(AID)]) + AID + bytes.fromhex("5002FFFF")]

state = {"powered": False, "df": "mf", "ef": None, "pending": b""}


def out(o):
    sys.stdout.write(json.dumps(o) + "\n")
    sys.stdout.flush()


def sw(data, s):
    return (data + bytes([s >> 8, s & 0xFF])).hex().upper()


def tpdu(c):
    cla, ins, p1, p2 = c[0], c[1], c[2], c[3]
    p3 = c[4] if len(c) > 4 else 0
    data = c[5:5 + p3] if len(c) > 5 else b""
    if ins == 0xC0:
        p = state["pending"]
        if p3 != len(p):
            return sw(b"", 0x6C00 | len(p))
        state["pending"] = b""
        return sw(p, 0x9000)
    if ins == 0xA4:
        if p1 == 0x04:
            if not AID.startswith(data) or len(data) < 7:
                return sw(b"", 0x6A82)
            state["df"], state["ef"] = "adf", None
        else:
            fid = int.from_bytes(data, "big")
            if fid == 0x3F00:
                state["df"], state["ef"] = "mf", None
            elif fid in (0x2F00, 0x2FE2) and state["df"] == "mf":
                if fid == 0x2F00 and spec == "noefdir":
                    return sw(b"", 0x6A82)
                state["ef"] = fid
            elif fid in (0x6F07, 0x6FAD) and state["df"] == "adf":
                state["ef"] = fid
            else:
                return sw(b"", 0x6A82)
        if p2 == 0x0C:
            return sw(b"", 0x9000)
        state["pending"] = bytes.fromhex("621A8202412183022F00")
        return sw(b"", 0x6100 | len(state["pending"]))
    if ins == 0xB0:
        ef = state["ef"]
        if ef not in FILES:
            return sw(b"", 0x6986)
        if ef == 0x6F07 and spec == "pin":
            return sw(b"", 0x6982)
        d = FILES[ef]
        if p3 != len(d):
            return sw(b"", 0x6C00 | len(d))
        return sw(d, 0x9000)
    if ins == 0xB2:
        if state["ef"] != 0x2F00:
            return sw(b"", 0x6986)
        if p1 < 1 or p1 > len(EFDIR):
            return sw(b"", 0x6A83)
        r = EFDIR[p1 - 1]
        if p3 != len(r):
            return sw(b"", 0x6C00 | len(r))
        return sw(r, 0x9000)
    if ins == 0x88:
        if state["df"] != "adf" or p2 != 0x81 or len(data) != 34:
            return sw(b"", 0x6A86)
        rand = data[1:17]
        if rand[0] == 0x44:
            return sw(b"", 0x9862)
        if rand[0] == 0x22:
            state["pending"] = bytes([0xDC, 14]) + bytes([0xE1] * 14)
        else:
            state["pending"] = (bytes([0xDB, 8]) + bytes([0xA1] * 8) + bytes([16]) + bytes([0xC1] * 16)
                                + bytes([16]) + bytes([0xD1] * 16) + bytes([8]) + bytes(8))
        return sw(b"", 0x6100 | len(state["pending"]))
    return sw(b"", 0x6D00)


for line in sys.stdin:
    try:
        req = json.loads(line)
    except ValueError:
        out({"ok": False, "error": "bad_request"})
        continue
    op = req.get("op")
    if op in ("power_up", "reset"):
        state.update(powered=True, df="mf", ef=None, pending=b"")
        out({"ok": True, "atr": "3B9F96801FC78031E073FE211B573786609B30800119"})
    elif op == "power_down":
        state["powered"] = False
        out({"ok": True})
    elif op == "status":
        out({"ok": True, "present": True, "powered": state["powered"], "backend": "fake", "reader": spec})
    elif op == "tpdu":
        if not state["powered"]:
            out({"ok": False, "error": "not_powered"})
            continue
        out({"ok": True, "data": tpdu(bytes.fromhex(req.get("data", "")))})
    else:
        out({"ok": False, "error": "bad_request"})
