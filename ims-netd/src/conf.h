/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * ims-netd's configuration, INI style (like Asterisk's own files):
 *
 *   [general]
 *   socket = /run/ims-netd/ctl          ; the control socket
 *   vici = /run/charon.vici             ; charon's vici socket
 *   tunnel = yes                        ; no: cards only (tests)
 *   pcscf_dir = /run/strongswan-ims/pcscf ; ims-pcscf's state_dir
 *   netns_dir = /run/netns              ; where the lines' netns are bound
 *
 *   [line0]                             ; any other section is a line
 *   card = wwand:https://192.0.2.1/ubus#modem=wwmodem1
 *   tls_sha256 = AA:BB:...              ; the router's certificate
 *   username = asterisk                 ; the rpcd login
 *   password_credential = line0-rpcd    ; $CREDENTIALS_DIRECTORY/<name>
 *   ; or: password_file = /etc/ims-netd/line0.secret (mode 0600, root)
 *   session_timeout = 86400
 *   ; the tunnel, everything optional (derived from the IMSI otherwise):
 *   epdg = epdg.example.net             ; the ePDG instead of the 3GPP FQDN
 *   apn = ims                           ; IDr (TS 24.302 7.2.2)
 *   ike_proposals = aes256-sha512-modp4096, default
 *   esp_proposals = aes128gcm16, default
 *   dpd = 20                            ; seconds, 0 = off
 *
 * `;` and `#` start a comment at the beginning of a line, and `;` after a
 * value preceded by white space. Unknown keys are an error.
 */
#ifndef IMS_CONF_H
#define IMS_CONF_H

#define CONF_MAX_LINES 16
#define CONF_STR 512

struct line_conf {
	char name[64];
	char card[CONF_STR];
	char tls_sha256[128];
	char username[128];
	char password_file[CONF_STR];
	char password_credential[128];
	unsigned session_timeout;
	char epdg[256];
	char apn[64];
	char ike_proposals[256];
	char esp_proposals[256];
	int dpd_s;                  /* -1 = default */
};

struct conf {
	char socket[CONF_STR];
	char vici[CONF_STR];
	char pcscf_dir[CONF_STR];
	char netns_dir[CONF_STR];
	char group[64];             /* may use the socket, all but aka; "" = root only */
	int tunnel;
	int n_lines;
	struct line_conf lines[CONF_MAX_LINES];
};

/* 0, or -1 with a message (file:line: what) in err */
int conf_load(const char *path, struct conf *c, char *err, size_t errlen);

/*
 * The line's password, from password_credential or password_file; a file
 * others may read is refused. 0 / -1 with err. Wipe *out after use.
 */
int conf_password(const struct line_conf *l, char *out, size_t len, char *err, size_t errlen);

#endif
