#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 André Valentin <avalentin@marcant.net>
#
# Spike: an IMS REGISTER from inside a line's netns, the way res_pjsip_ims
# will do it, with everything privileged done by ims-netd over its control
# socket (ims-netd/src/ctl.h): the sockets (made in the line's netns, passed
# over SCM_RIGHTS), the IMS-AKA (RES only; CK/IK stay in ims-netd) and the
# four sec-agree SAs. The flow is wwand-ims ue/reg.uc (TS 24.229 5.1.1,
# TS 33.203 7, RFC 3310, RFC 3329):
#
#   1. sa-reserve: our two inbound SPIs for Security-Client
#   2. REGISTER unprotected, port_uc -> P-CSCF:5060; 401 with AKAv1-MD5
#      and Security-Server
#   3. imsaka (RAND || AUTN from the nonce) -> RES; sa-apply
#   4. REGISTER protected (port_uc -> port_ps, inside the SAs) -> 200
#   5. de-REGISTER (Expires 0) inside the SAs over TCP (port_uc -> port_ps),
#      UDP if TCP does not connect -> 200; sa-clear
#
#   ims-register.py <line> [--socket /run/ims-netd/ctl]
#
# Prints the steps and the answers' status lines and chosen headers; any
# run of six or more digits is masked (IMSI, IMEI, numbers).

import argparse
import base64
import hashlib
import os
import re
import select
import socket
import sys
import time

PORT_UC, PORT_US = 5062, 5064          # wwand-ims sipd/line_ue.uc PAIRS[0]
MMTEL = 'urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel'
ALGS = ['hmac-sha-1-96', 'hmac-md5-96']
EALGS = ['null', 'aes-cbc', 'des-ede3-cbc']
T1, T2 = 0.5, 4.0


def mask(s):
    return re.sub(r'\d{6,}', lambda m: m.group(0)[:3] + '…', s)


def say(*a):
    print(mask(' '.join(str(x) for x in a)), flush=True)


class Ctl:
    def __init__(self, path):
        self.path = path

    def call(self, req, want_fd=False):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        s.settimeout(30)
        s.connect(self.path)
        s.send(req.encode())
        if want_fd:
            msg, fds, _, _ = socket.recv_fds(s, 16384, 1)
        else:
            msg, fds = s.recv(16384), []
        s.close()
        text = msg.decode()
        if text.startswith('ERR'):
            for fd in fds:
                os.close(fd)
            raise RuntimeError('%s: %s' % (req.split()[0], text.strip()))
        if want_fd and not fds:
            # never a socket of our own netns in its place
            raise RuntimeError('%s: no socket attached' % req.split()[0])
        return text, (fds[0] if fds else None)


def kv(text):
    return dict(re.findall(r'(\w+)=("[^"]*"|\S+)', text))


def hostport(addr, port):
    return ('[%s]:%d' % (addr, port)) if ':' in addr else ('%s:%d' % (addr, port))


def md5(s):
    return hashlib.md5(s if isinstance(s, bytes) else s.encode()).hexdigest()


def parse_msg(data):
    head, _, body = data.partition(b'\r\n\r\n')
    lines = head.decode(errors='replace').split('\r\n')
    hs = []
    for ln in lines[1:]:
        if ln[:1] in (' ', '\t') and hs:
            hs[-1] = (hs[-1][0], hs[-1][1] + ' ' + ln.strip())
        elif ':' in ln:
            k, v = ln.split(':', 1)
            hs.append((k.strip().lower(), v.strip()))
    return lines[0], hs, body


def hget(hs, name):
    return [v for k, v in hs if k == name]


def auth_params(v):
    v = re.sub(r'^\s*Digest\s+', '', v, flags=re.I)
    return {k.lower(): (q if q else t) for k, q, t in
            re.findall(r'(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', v)}


def sec_parse(values):
    out = []
    for v in values:
        for e in v.split(','):
            e = e.strip()
            if not e:
                continue
            parts = [p.strip() for p in e.split(';')]
            d = {'mech': parts[0].lower(), 'raw': e}
            for p in parts[1:]:
                k, _, val = p.partition('=')
                d[k.strip().lower()] = val.strip()
            out.append(d)
    return out


def sec_choose(entries):
    best = None
    for e in entries:
        if e['mech'] != 'ipsec-3gpp' or e.get('alg') not in ALGS or e.get('ealg', 'null') not in EALGS:
            continue
        if not all(k in e for k in ('spi-c', 'spi-s', 'port-c', 'port-s')):
            continue
        if e.get('prot', 'esp').lower() != 'esp' or e.get('mod', 'trans').lower() != 'trans':
            continue
        e['q'] = float(e.get('q', '0') or 0)
        if best is None or e['q'] > best['q']:
            best = e
    return best


class UE:
    def __init__(self, ctl, line):
        self.ctl, self.line = ctl, line
        st, _ = ctl.call('status')
        row = next((l for l in st.splitlines() if l.startswith(line + ' ')), '')
        s = kv(row)
        if s.get('tunnel') != 'up':
            raise RuntimeError('tunnel of %s is not up: %s' % (line, row))
        pcscfs = [p for p in s.get('pcscf', '').split(',') if p and p != '-']
        self.ue = s.get('vip6') if s.get('vip6', '-') != '-' else s.get('vip4')
        self.fam = '6' if ':' in self.ue else '4'
        self.pcscf = next((p for p in pcscfs if (':' in p) == (self.fam == '6')), None)
        if not self.pcscf:
            raise RuntimeError('no P-CSCF of the inner address family')
        idt = kv(ctl.call('identity %s' % line)[0])
        imsi, md = idt['imsi'], int(idt['mnc_digits'])
        mcc, mnc = imsi[:3], imsi[3:3 + md].rjust(3, '0')
        self.imsi = imsi
        self.domain = 'ims.mnc%s.mcc%s.3gppnetwork.org' % (mnc, mcc)
        self.impi = '%s@%s' % (imsi, self.domain)
        self.impu = 'sip:%s@%s' % (imsi, self.domain)
        imei = idt.get('imei', '')
        self.instance = ('urn:gsma:imei:%s-%s-0' % (imei[:8], imei[8:14])) if re.fullmatch(r'\d{14,16}', imei) else None
        self.call_id = os.urandom(12).hex() + '@asterisk-ims'
        self.from_tag = os.urandom(4).hex()
        self.cseq = 0
        self.chal = None
        self.server = None
        self.server_raw = None
        self.nc = 0
        self.socks = {}
        say('UE %s, P-CSCF %s, domain %s' % (self.ue, self.pcscf, self.domain))

    def sock(self, kind, port):
        _, fd = self.ctl.call('socket %s %s %s %d' % (self.line, kind, self.fam, port), want_fd=True)
        return socket.socket(fileno=fd)

    def open(self):
        for p in (PORT_UC, PORT_US):
            self.socks[p] = self.sock('udp', p)
        say('sockets: UDP %d and %d from ims-netd (line netns)' % (PORT_UC, PORT_US))

    def authorization(self, extra=''):
        a = 'Digest username="%s", realm="%s", uri="sip:%s"' % (
            self.impi, (self.chal or {}).get('realm', self.domain), self.domain)
        if not self.chal:
            return a + ', nonce="", response=""'
        a += ', nonce="%s", algorithm=%s' % (self.chal['nonce'], self.chal.get('algorithm', 'AKAv1-MD5'))
        if 'opaque' in self.chal:
            a += ', opaque="%s"' % self.chal['opaque']
        return a + extra

    def digest(self, password):
        ha1 = md5(b'%s:%s:' % (self.impi.encode(), self.chal['realm'].encode()) + password)
        ha2 = md5('REGISTER:sip:%s' % self.domain)
        if 'auth' in [q.strip() for q in self.chal.get('qop', '').split(',')]:
            self.nc += 1
            nc, cn = '%08x' % self.nc, os.urandom(8).hex()
            r = md5('%s:%s:%s:%s:auth:%s' % (ha1, self.chal['nonce'], nc, cn, ha2))
            return ', response="%s", qop=auth, nc=%s, cnonce="%s"' % (r, nc, cn)
        return ', response="%s"' % md5('%s:%s:%s' % (ha1, self.chal['nonce'], ha2))

    def build(self, expires, auth, protected, transport='UDP'):
        self.cseq += 1
        branch = 'z9hG4bK' + os.urandom(6).hex()
        contact = '<sip:%s@%s>;expires=%d%s;+g.3gpp.icsi-ref="%s"' % (
            self.imsi, hostport(self.ue, PORT_US), expires,
            (';+sip.instance="<%s>"' % self.instance) if self.instance else '', MMTEL)
        sc = ', '.join('ipsec-3gpp;alg=%s;ealg=%s;mod=trans;prot=esp;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d'
                       % (a, e, self.spi_uc, self.spi_us, PORT_UC, PORT_US) for a in ALGS for e in EALGS)
        hs = [
            ('Via', 'SIP/2.0/%s %s;branch=%s;rport' % (transport, hostport(self.ue, PORT_US), branch)),
            ('Max-Forwards', '70'),
            ('From', '<%s>;tag=%s' % (self.impu, self.from_tag)),
            ('To', '<%s>' % self.impu),
            ('Call-ID', self.call_id),
            ('CSeq', '%d REGISTER' % self.cseq),
            ('Contact', contact),
            ('Expires', str(expires)),
            ('Authorization', auth),
            ('Require', 'sec-agree'),
            ('Proxy-Require', 'sec-agree'),
            ('Supported', 'path, sec-agree'),
            ('Allow', 'INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, MESSAGE, OPTIONS, NOTIFY, REFER, INFO'),
            ('Security-Client', sc),
            ('P-Access-Network-Info', 'IEEE-802.11'),
            ('User-Agent', 'asterisk-ims-spike'),
        ]
        if protected:
            hs.append(('Security-Verify', self.server_raw))
        hs.append(('Content-Length', '0'))
        msg = 'REGISTER sip:%s SIP/2.0\r\n' % self.domain + ''.join('%s: %s\r\n' % h for h in hs) + '\r\n'
        return msg.encode(), branch

    def exchange_udp(self, buf, dport, branch):
        """send from PORT_UC, retransmit (RFC 3261 17.1.2), the final answer
        on either of our ports (Vodafone answers to the Via port)"""
        dst = (self.pcscf, dport) if self.fam == '4' else (self.pcscf, dport, 0, 0)
        wait, deadline = T1, time.time() + 64 * T1
        self.socks[PORT_UC].sendto(buf, dst)
        say('  -> %d bytes UDP %d -> %s' % (len(buf), PORT_UC, hostport(self.pcscf, dport)))
        nxt = time.time() + wait
        while time.time() < deadline:
            r, _, _ = select.select(list(self.socks.values()), [], [], max(0, min(nxt, deadline) - time.time()))
            for s in r:
                data, src = s.recvfrom(65535)
                first, hs, _ = parse_msg(data)
                if branch not in ''.join(hget(hs, 'via')[:1]):
                    continue
                code = int(first.split()[1]) if first.startswith('SIP/2.0') else 0
                port = s.getsockname()[1]
                say('  <- %s (UDP on %d from %s)' % (first, port, hostport(src[0], src[1])))
                if code >= 200:
                    return code, hs
            if time.time() >= nxt:
                self.socks[PORT_UC].sendto(buf, dst)
                wait = min(wait * 2, T2)
                nxt = time.time() + wait
        return 0, []

    def exchange_tcp(self, buf, dport):
        s = self.sock('tcp', PORT_UC)
        s.settimeout(5)
        dst = (self.pcscf, dport) if self.fam == '4' else (self.pcscf, dport, 0, 0)
        try:
            s.connect(dst)
        except OSError as e:
            say('  TCP %d -> %s: %s' % (PORT_UC, hostport(self.pcscf, dport), e))
            s.close()
            return None, []
        s.sendall(buf)
        say('  -> %d bytes TCP %d -> %s (connected)' % (len(buf), PORT_UC, hostport(self.pcscf, dport)))
        data, deadline = b'', time.time() + 32
        while time.time() < deadline:
            try:
                chunk = s.recv(65535)
            except socket.timeout:
                continue
            if not chunk:
                break
            data += chunk
            while b'\r\n\r\n' in data:
                head, _, rest = data.partition(b'\r\n\r\n')
                m = re.search(rb'(?im)^content-length\s*:\s*(\d+)', head)
                clen = int(m.group(1)) if m else 0
                if len(rest) < clen:
                    break
                first, hs, _ = parse_msg(head + b'\r\n\r\n')
                data = rest[clen:]
                say('  <- %s (TCP)' % first)
                code = int(first.split()[1]) if first.startswith('SIP/2.0') else 0
                if code >= 200:
                    s.close()
                    return code, hs
        s.close()
        return 0, []

    def show(self, hs):
        for name in ('p-associated-uri', 'service-route', 'path', 'contact', 'expires',
                     'security-server', 'p-charging-function-addresses', 'feature-caps'):
            for v in hget(hs, name):
                say('     %s: %s' % (name, v if len(v) < 300 else v[:300] + '…'))

    def run(self):
        r, _ = self.ctl.call('sa-reserve %s 0 %s %d %d' % (self.line, self.pcscf, PORT_UC, PORT_US))
        d = kv(r)
        self.spi_uc, self.spi_us = int(d['spi_uc']), int(d['spi_us'])
        say('sa-reserve: inbound SPIs reserved')
        try:
            return self._run()
        finally:
            # must not hide the error that got us here
            try:
                self.ctl.call('sa-clear %s 0' % self.line)
                say('sa-clear: done')
            except (OSError, RuntimeError) as e:
                say('sa-clear: %s' % e)

    def _run(self):
        say('1. REGISTER, unprotected')
        buf, br = self.build(600000, self.authorization(), False)
        code, hs = self.exchange_udp(buf, 5060, br)
        if code != 401:
            say('   expected 401, got %s' % (code or 'no answer'))
            self.show(hs)
            return 1
        self.chal = auth_params(hget(hs, 'www-authenticate')[0])
        self.server_raw = ', '.join(hget(hs, 'security-server'))
        self.server = sec_choose(sec_parse(hget(hs, 'security-server')))
        say('   Security-Server: %s' % self.server_raw)
        if not self.server:
            say('   no acceptable Security-Server entry')
            return 1
        if self.chal.get('algorithm', '').lower() != 'akav1-md5':
            say('   algorithm %s' % self.chal.get('algorithm'))
            return 1
        n = base64.b64decode(self.chal['nonce'])
        rand, autn = n[:16].hex(), n[16:32].hex()

        for attempt in (1, 2):
            a, _ = self.ctl.call('imsaka %s %s %s' % (self.line, rand, autn))
            if a.startswith('RES '):
                break
            if attempt == 2 or not a.startswith('AUTS '):
                say('   ims-aka: %s' % a.split()[0])
                return 1
            say('2. AKA sync failure: REGISTER again with AUTS')
            auts = base64.b64encode(bytes.fromhex(a.split()[1])).decode()
            buf, br = self.build(600000, self.authorization(', auts="%s"' % auts) + self.digest(b''), False)
            code, hs = self.exchange_udp(buf, 5060, br)
            if code != 401:
                say('   expected 401, got %s' % code)
                return 1
            self.chal = auth_params(hget(hs, 'www-authenticate')[0])
            # the new 401's Security-Server counts (fresh SPIs, ports)
            self.server_raw = ', '.join(hget(hs, 'security-server'))
            self.server = sec_choose(sec_parse(hget(hs, 'security-server')))
            if not self.server:
                say('   no acceptable Security-Server entry')
                return 1
            n = base64.b64decode(self.chal['nonce'])
            rand, autn = n[:16].hex(), n[16:32].hex()
        res = bytes.fromhex(a.split()[1])
        say('2. ims-aka: RES from the card; CK/IK stay in ims-netd')

        s = self.server
        self.ctl.call('sa-apply %s 0 %s %s %s %s %s %s' % (self.line, s['alg'], s.get('ealg', 'null'),
                      s['spi-c'], s['spi-s'], s['port-c'], s['port-s']))
        say('3. sa-apply: 4 SAs %s/%s, P-CSCF ports %s/%s' % (s['alg'], s.get('ealg', 'null'), s['port-c'], s['port-s']))

        say('4. REGISTER, protected')
        buf, br = self.build(600000, self.authorization(self.digest(res)), True)
        code, hs = self.exchange_udp(buf, int(s['port-s']), br)
        if code != 200:
            say('   expected 200, got %s' % (code or 'no answer'))
            self.show(hs)
            return 1
        say('   REGISTERED')
        self.show(hs)

        say('5. de-REGISTER inside the SAs, over TCP')
        buf, br = self.build(0, self.authorization(self.digest(res)), True, 'TCP')
        code, hs = self.exchange_tcp(buf, int(s['port-s']))
        if code is None:
            say('   TCP did not connect: de-REGISTER over UDP')
            buf, br = self.build(0, self.authorization(self.digest(res)), True)
            code, hs = self.exchange_udp(buf, int(s['port-s']), br)
        say('   de-REGISTER: %s' % (code or 'no answer'))
        return 0 if code == 200 else 2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('line')
    ap.add_argument('--socket', default='/run/ims-netd/ctl')
    a = ap.parse_args()
    try:
        ue = UE(Ctl(a.socket), a.line)
        ue.open()
        rc = ue.run()
    except (RuntimeError, OSError, KeyError, ValueError) as e:
        say('failed: %s' % e)
        rc = 1
    sys.exit(rc)


if __name__ == '__main__':
    main()
