#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# A stand-in for a router's uhttpd-mod-ubus with wwand.simauth (the
# wwand-simauth README v0.1.0), for card-wwand-test.sh. Test values only:
# IMSI of the test PLMN 001/01, keys that are fixed byte patterns.
#
#   fake_rpcd.py CERT KEY PORTFILE USER PASSWORD
#
# - session login: USER/PASSWORD; every other login fails.
# - The first session expires after its first wwand.simauth call, so that
#   the client must log in again (uhttpd answers -32002 then).
# - wwand.simauth only for modem wwmodem1; wwmodem0 is not_allowed.
# - aka: RAND 11.. -> RES/CK/IK, RAND 22.. -> sync/AUTS, 33.. -> busy,
#   55.. -> RES/CK/IK, then the card is swapped (a new IMSI and a new
#   generation from then on); else mac.
import json
import os
import secrets
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

cert, key, portfile, user, password = sys.argv[1:6]
sessions = {}           # sid -> calls left (None = unlimited)
logins = [0]

IDENT = {"ok": True, "imsi": "001010000000001", "iccid": "89000000000000000001",
         "mnc_digits": 2, "imei": None, "generation": 1700000000}
GOOD = {"ok": True, "res": "a1" * 8, "ck": "c1" * 16, "ik": "d1" * 16}


def swap():
    IDENT["imsi"] = "001010000000002"
    IDENT["iccid"] = "89000000000000000002"
    IDENT["generation"] += 1


def simauth(method, args):
    modem = args.get("modem")
    if method == "list":
        return {"ok": True, "modems": [{"modem": "wwmodem1", "present": True}]}
    if modem == "wwmodem0":
        return {"ok": False, "error": "not_allowed", "detail": "not granted"}
    if modem != "wwmodem1":
        return {"ok": False, "error": "no_such_modem"}
    if method == "identity":
        return IDENT
    if method == "aka":
        r = args.get("rand", "")
        if len(r) != 32 or len(args.get("autn", "")) != 32:
            return {"ok": False, "error": "invalid_challenge"}
        if r == "11" * 16:
            return dict(GOOD, generation=IDENT["generation"])
        if r == "55" * 16:
            swap()
            return dict(GOOD, generation=IDENT["generation"])
        if r == "22" * 16:
            return {"ok": True, "sync": True, "auts": "e1" * 14, "generation": IDENT["generation"]}
        if r == "33" * 16:
            return {"ok": False, "error": "busy", "retry_after_ms": 250}
        return {"ok": False, "error": "mac"}
    return None


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/ubus":
            self.send_response(404)
            self.end_headers()
            return
        n = int(self.headers.get("Content-Length", 0))
        req = json.loads(self.rfile.read(n))
        rid = req.get("id")
        sid, obj, method, args = req["params"]
        if obj == "session" and method == "login":
            if args.get("username") == user and args.get("password") == password:
                logins[0] += 1
                s = secrets.token_hex(16)
                sessions[s] = 1 if logins[0] == 1 else None
                return self.answer({"jsonrpc": "2.0", "id": rid,
                                    "result": [0, {"ubus_rpc_session": s, "timeout": args.get("timeout")}]})
            return self.answer({"jsonrpc": "2.0", "id": rid, "result": [6]})
        left = sessions.get(sid, 0)
        if obj != "wwand.simauth" or left == 0:
            return self.answer({"jsonrpc": "2.0", "id": rid,
                                "error": {"code": -32002, "message": "Access denied"}})
        if left is not None:
            sessions[sid] = left - 1
        r = simauth(method, args)
        if r is None:
            return self.answer({"jsonrpc": "2.0", "id": rid, "result": [3]})
        return self.answer({"jsonrpc": "2.0", "id": rid, "result": [0, r]})


srv = HTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
tmp = portfile + ".tmp"
with open(tmp, "w") as f:
    f.write(str(srv.server_address[1]))
os.rename(tmp, portfile)
srv.serve_forever()
