/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * The card API's wwand backend: a router's `wwand.simauth` object over
 * ubus/HTTPS (uhttpd-mod-ubus, JSON-RPC `call`), as the wwand-simauth
 * README (v0.1.0) describes it.
 *
 *   card = wwand:https://192.0.2.1/ubus#modem=wwmodem1
 *
 * - The router's certificate is pinned by its SHA-256 fingerprint
 *   (`tls_sha256`), in place of a CA and a host name: routers carry
 *   self-signed certificates. Without a pin the certificate is checked the
 *   usual way, against the system's CA store and the URL's host name (a
 *   certificate from a CA the host trusts; an IP in the URL must be in its
 *   SAN). Never unchecked; plain http is refused.
 * - The rpcd login (`username`/`password`) gets a session with a long
 *   timeout; every access renews it. When uhttpd refuses the session
 *   (-32002: expired, or rpcd restarted), we log in again once and repeat
 *   the call.
 * - The password stays in memory for that re-login and is wiped on close;
 *   the login body is built by hand and wiped. The answers of `aka` hold
 *   RES/CK/IK: our receive buffer is wiped, json-c's copies are freed
 *   without (they live for the length of one call).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <curl/curl.h>
#include <json-c/json.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "card.h"

#define RX_MAX 65536
#define SID_NULL "00000000000000000000000000000000"
#define RPC_ACCESS_DENIED -32002

struct card_wwand {
	struct card c;
	CURL *curl;
	struct curl_slist *headers;
	char *url;
	char *modem;
	char *username;
	char *password;
	unsigned timeout;
	uint8_t pin[32];
	int pinned;                 /* tls_sha256 given; else CA and host name */
	char sid[64];
	char rx[RX_MAX];
	size_t rx_len;
	int rx_overflow;
	int pin_seen;               /* 1 = the leaf matched, -1 = it did not */
};

/* the router's words go into logs and status lines: printable ASCII only */
static void detail(struct card_wwand *w, const char *msg)
{
	char *p;

	snprintf(w->c.detail, sizeof(w->c.detail), "%s", msg ? msg : "");
	for (p = w->c.detail; *p; p++)
		if ((unsigned char)*p < 0x20 || (unsigned char)*p > 0x7e)
			*p = '?';
}

/* --- the certificate pin ------------------------------------------------ */

static int pin_parse(const char *s, uint8_t out[32])
{
	size_t n = 0;

	if (!s)
		return -1;
	while (*s && n < 32) {
		char b[3] = { s[0], s[0] ? s[1] : 0, 0 };
		char *end;

		if (*s == ':') {
			s++;
			continue;
		}
		if (!b[1])
			return -1;
		out[n++] = (uint8_t)strtoul(b, &end, 16);
		if (*end)
			return -1;
		s += 2;
	}
	return (n == 32 && !*s) ? 0 : -1;
}

static int verify_cb(int preverify, X509_STORE_CTX *x)
{
	SSL *ssl = X509_STORE_CTX_get_ex_data(x, SSL_get_ex_data_X509_STORE_CTX_idx());
	struct card_wwand *w = ssl ? SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl)) : NULL;
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int len = 0;
	X509 *cert;

	(void)preverify;
	if (!w)
		return 0;
	/* the chain above the leaf does not count: the pin decides */
	if (X509_STORE_CTX_get_error_depth(x) > 0) {
		X509_STORE_CTX_set_error(x, X509_V_OK);
		return 1;
	}
	cert = X509_STORE_CTX_get_current_cert(x);
	if (!cert || !X509_digest(cert, EVP_sha256(), md, &len) || len != 32 ||
	    CRYPTO_memcmp(md, w->pin, 32) != 0) {
		w->pin_seen = -1;
		return 0;
	}
	w->pin_seen = 1;
	X509_STORE_CTX_set_error(x, X509_V_OK);
	return 1;
}

static CURLcode ssl_ctx_cb(CURL *curl, void *sslctx, void *arg)
{
	(void)curl;
	SSL_CTX_set_app_data((SSL_CTX *)sslctx, arg);
	SSL_CTX_set_verify((SSL_CTX *)sslctx, SSL_VERIFY_PEER, verify_cb);
	return CURLE_OK;
}

/* --- HTTP --------------------------------------------------------------- */

static size_t rx_cb(char *p, size_t size, size_t n, void *arg)
{
	struct card_wwand *w = arg;
	size_t len = size * n;

	if (w->rx_len + len >= sizeof(w->rx)) {
		w->rx_overflow = 1;
		return 0;
	}
	memcpy(w->rx + w->rx_len, p, len);
	w->rx_len += len;
	w->rx[w->rx_len] = 0;
	return len;
}

static void rx_wipe(struct card_wwand *w)
{
	explicit_bzero(w->rx, w->rx_len + 1 < sizeof(w->rx) ? w->rx_len + 1 : sizeof(w->rx));
	w->rx_len = 0;
}

/* POST body; the parsed answer, or NULL with the error code in *err */
static json_object *post(struct card_wwand *w, const char *body, int *err)
{
	json_object *j;
	CURLcode rc;
	long http = 0;

	w->rx_len = 0;
	w->rx_overflow = 0;
	w->pin_seen = 0;
	curl_easy_setopt(w->curl, CURLOPT_POSTFIELDS, body);
	rc = curl_easy_perform(w->curl);
	curl_easy_getinfo(w->curl, CURLINFO_RESPONSE_CODE, &http);
	if (rc != CURLE_OK) {
		*err = CARD_E_TRANSPORT;
		if (w->pinned && w->pin_seen < 0)
			detail(w, "the router's certificate does not match tls_sha256");
		else if (!w->pinned && rc == CURLE_SSL_CACERT_BADFILE)
			detail(w, "no CA store on this host (install ca-certificates), "
				"or set tls_sha256");
		else if (!w->pinned && rc == CURLE_PEER_FAILED_VERIFICATION)
			detail(w, "the router's certificate is not trusted (no tls_sha256: "
				"checked against the CA store and the host name)");
		else
			detail(w, curl_easy_strerror(rc));
		rx_wipe(w);
		return NULL;
	}
	{
		long connects = 0;

		/* a new connection must have passed the pin: proof that our verify
		 * callback ran (the session cache is off, so no resumption) */
		curl_easy_getinfo(w->curl, CURLINFO_NUM_CONNECTS, &connects);
		if (w->pinned && connects > 0 && w->pin_seen != 1) {
			*err = CARD_E_TRANSPORT;
			detail(w, "the certificate pin was not checked: refused");
			rx_wipe(w);
			curl_easy_setopt(w->curl, CURLOPT_FORBID_REUSE, 1L);
			return NULL;
		}
	}
	if (http != 200 || w->rx_overflow) {
		*err = CARD_E_PROTOCOL;
		snprintf(w->c.detail, sizeof(w->c.detail), "HTTP %ld%s", http,
			w->rx_overflow ? ", answer too long" : "");
		rx_wipe(w);
		return NULL;
	}
	j = json_tokener_parse(w->rx);
	rx_wipe(w);
	if (!j) {
		*err = CARD_E_PROTOCOL;
		detail(w, "the answer is no JSON");
	}
	return j;
}

/* JSON string escaping into out (len bytes); -1 when it does not fit */
static int json_escape(const char *s, char *out, size_t len)
{
	size_t o = 0;

	for (; *s; s++) {
		unsigned char ch = (unsigned char)*s;
		int need = (ch == '"' || ch == '\\') ? 2 : ch < 0x20 ? 6 : 1;

		if (o + need >= len)
			return -1;
		if (need == 2) {
			out[o++] = '\\';
			out[o++] = (char)ch;
		} else if (need == 6) {
			o += (size_t)snprintf(out + o, len - o, "\\u%04x", ch);
		} else {
			out[o++] = (char)ch;
		}
	}
	out[o] = 0;
	return 0;
}

static int login(struct card_wwand *w)
{
	char user[256], pass[512], body[1024];
	json_object *j, *res, *v, *sid;
	int err = CARD_E_AUTH, n;

	w->sid[0] = 0;
	if (json_escape(w->username, user, sizeof(user)) < 0 ||
	    json_escape(w->password, pass, sizeof(pass)) < 0) {
		explicit_bzero(pass, sizeof(pass));
		detail(w, "username or password too long");
		return CARD_E_CONFIG;
	}
	n = snprintf(body, sizeof(body),
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"call\",\"params\":[\"" SID_NULL "\","
		"\"session\",\"login\",{\"username\":\"%s\",\"password\":\"%s\",\"timeout\":%u}]}",
		user, pass, w->timeout);
	explicit_bzero(pass, sizeof(pass));
	if (n < 0 || (size_t)n >= sizeof(body)) {
		explicit_bzero(body, sizeof(body));
		return CARD_E_CONFIG;
	}
	j = post(w, body, &err);
	explicit_bzero(body, sizeof(body));
	if (!j)
		return err;

	err = CARD_E_AUTH;
	detail(w, "login refused");
	if (json_object_object_get_ex(j, "result", &res) &&
	    json_object_is_type(res, json_type_array) && json_object_array_length(res) >= 2 &&
	    json_object_is_type(json_object_array_get_idx(res, 0), json_type_int) &&
	    json_object_get_int(json_object_array_get_idx(res, 0)) == 0 &&
	    (v = json_object_array_get_idx(res, 1)) &&
	    json_object_object_get_ex(v, "ubus_rpc_session", &sid) &&
	    json_object_get_string_len(sid) > 0 &&
	    (size_t)json_object_get_string_len(sid) < sizeof(w->sid)) {
		snprintf(w->sid, sizeof(w->sid), "%s", json_object_get_string(sid));
		w->c.detail[0] = 0;
		err = CARD_OK;
	}
	json_object_put(j);
	return err;
}

/*
 * One call of wwand.simauth; *out is the answer object (ok: true) or NULL.
 * Returns CARD_OK, or the router's error (ok: false), or a transport error.
 */
static int simauth(struct card_wwand *w, const char *method, json_object *args,
	json_object **out, unsigned *retry_ms)
{
	json_object *req, *params, *j, *e, *res, *v, *ok, *f;
	int err = CARD_OK, attempt;

	*out = NULL;
	for (attempt = 0; attempt < 2; attempt++) {
		if (!w->sid[0] && (err = login(w)) != CARD_OK)
			return err;

		req = json_object_new_object();
		params = json_object_new_array();
		json_object_array_add(params, json_object_new_string(w->sid));
		json_object_array_add(params, json_object_new_string("wwand.simauth"));
		json_object_array_add(params, json_object_new_string(method));
		json_object_array_add(params, json_object_get(args));
		json_object_object_add(req, "jsonrpc", json_object_new_string("2.0"));
		json_object_object_add(req, "id", json_object_new_int(2));
		json_object_object_add(req, "method", json_object_new_string("call"));
		json_object_object_add(req, "params", params);
		j = post(w, json_object_to_json_string_ext(req, JSON_C_TO_STRING_PLAIN), &err);
		json_object_put(req);
		if (!j)
			return err;

		if (json_object_object_get_ex(j, "error", &e)) {
			int code = json_object_object_get_ex(e, "code", &v) ? json_object_get_int(v) : 0;

			json_object_put(j);
			if (code == RPC_ACCESS_DENIED && attempt == 0) {
				w->sid[0] = 0;          /* expired or rpcd restarted */
				continue;
			}
			snprintf(w->c.detail, sizeof(w->c.detail),
				"JSON-RPC error %d (the login's ACL lacks wwand.simauth %s?)", code, method);
			return CARD_E_AUTH;
		}
		if (!json_object_object_get_ex(j, "result", &res) ||
		    !json_object_is_type(res, json_type_array) || json_object_array_length(res) < 1) {
			json_object_put(j);
			detail(w, "no result");
			return CARD_E_PROTOCOL;
		}
		if (!json_object_is_type(json_object_array_get_idx(res, 0), json_type_int) ||
		    json_object_get_int(json_object_array_get_idx(res, 0)) != 0) {
			/* ubus status: 4 = wwand.simauth not there (a wwand restart) */
			snprintf(w->c.detail, sizeof(w->c.detail), "ubus status %d",
				json_object_get_int(json_object_array_get_idx(res, 0)));
			json_object_put(j);
			return CARD_E_TRANSPORT;
		}
		v = json_object_array_length(res) >= 2 ? json_object_array_get_idx(res, 1) : NULL;
		if (!v || !json_object_object_get_ex(v, "ok", &ok)) {
			json_object_put(j);
			detail(w, "an answer without ok");
			return CARD_E_PROTOCOL;
		}
		if (!json_object_get_boolean(ok)) {
			err = card_err_from_name(json_object_object_get_ex(v, "error", &f) ?
				json_object_get_string(f) : NULL);
			if (json_object_object_get_ex(v, "retry_after_ms", &f) &&
			    json_object_is_type(f, json_type_int)) {
				int64_t ms = json_object_get_int64(f);

				*retry_ms = ms < 0 ? 0 : ms > 60000 ? 60000 : (unsigned)ms;
			}
			if (json_object_object_get_ex(v, "detail", &f))
				detail(w, json_object_get_string(f));
			json_object_put(j);
			return err;
		}
		*out = json_object_get(v);
		json_object_put(j);
		return CARD_OK;
	}
	return CARD_E_AUTH;
}

static int digits_only(const char *s, size_t min, size_t max)
{
	size_t n = strlen(s);

	if (n < min || n > max)
		return 0;
	for (; *s; s++)
		if (*s < '0' || *s > '9')
			return 0;
	return 1;
}

/* a digit string of min..max digits into dst, else "" */
static void copy_digits(json_object *o, const char *key, char *dst, size_t len,
	size_t min, size_t max)
{
	json_object *v;
	const char *s;

	dst[0] = 0;
	if (!json_object_object_get_ex(o, key, &v) || !json_object_is_type(v, json_type_string))
		return;
	s = json_object_get_string(v);
	if (max < len && digits_only(s, min, max))
		snprintf(dst, len, "%s", s);
}

static int w_identity(struct card *c, struct card_identity *id)
{
	struct card_wwand *w = (struct card_wwand *)c;
	json_object *args = json_object_new_object(), *r = NULL, *v;
	unsigned retry = 0;
	int err;

	json_object_object_add(args, "modem", json_object_new_string(w->modem));
	err = simauth(w, "identity", args, &r, &retry);
	json_object_put(args);
	if (err != CARD_OK)
		return err;

	copy_digits(r, "imsi", id->imsi, sizeof(id->imsi), 6, 15);
	copy_digits(r, "iccid", id->iccid, sizeof(id->iccid), 18, 20);
	copy_digits(r, "imei", id->imei, sizeof(id->imei), 14, 16);
	if (json_object_object_get_ex(r, "mnc_digits", &v) && json_object_is_type(v, json_type_int))
		id->mnc_digits = json_object_get_int(v);
	if (json_object_object_get_ex(r, "generation", &v) && json_object_is_type(v, json_type_int))
		id->generation = (uint64_t)json_object_get_int64(v);
	json_object_put(r);

	if (!id->imsi[0]) {
		detail(w, "no valid IMSI in the answer");
		return CARD_E_PROTOCOL;
	}
	if (id->mnc_digits != 2 && id->mnc_digits != 3)
		id->mnc_digits = 0;
	return CARD_OK;
}

static int get_hex(json_object *o, const char *key, uint8_t *dst, size_t min, size_t max, size_t *len)
{
	json_object *v;
	const char *s;
	size_t n;

	if (!json_object_object_get_ex(o, key, &v) || !json_object_is_type(v, json_type_string))
		return -1;
	s = json_object_get_string(v);
	n = strlen(s);
	if (n % 2 || n / 2 < min || n / 2 > max)
		return -1;
	if (card_hex_decode(s, dst, n / 2) < 0)
		return -1;
	if (len)
		*len = n / 2;
	return 0;
}

static int w_aka(struct card *c, const uint8_t rand[CARD_RAND_LEN],
	const uint8_t autn[CARD_AUTN_LEN], struct card_aka *out, unsigned *retry_ms)
{
	struct card_wwand *w = (struct card_wwand *)c;
	char rh[2 * CARD_RAND_LEN + 1], ah[2 * CARD_AUTN_LEN + 1];
	json_object *args = json_object_new_object(), *r = NULL, *v;
	int err;

	card_hex_encode(rand, CARD_RAND_LEN, rh);
	card_hex_encode(autn, CARD_AUTN_LEN, ah);
	json_object_object_add(args, "modem", json_object_new_string(w->modem));
	json_object_object_add(args, "rand", json_object_new_string(rh));
	json_object_object_add(args, "autn", json_object_new_string(ah));
	err = simauth(w, "aka", args, &r, retry_ms);
	json_object_put(args);
	if (err != CARD_OK)
		return err;

	if (json_object_object_get_ex(r, "generation", &v) && json_object_is_type(v, json_type_int))
		out->generation = (uint64_t)json_object_get_int64(v);
	if (json_object_object_get_ex(r, "sync", &v) && json_object_get_boolean(v)) {
		err = get_hex(r, "auts", out->auts, CARD_AUTS_LEN, CARD_AUTS_LEN, NULL) ? CARD_E_PROTOCOL : CARD_SYNC;
	} else if (get_hex(r, "res", out->res, 4, CARD_RES_MAX, &out->res_len) ||
		   get_hex(r, "ck", out->ck, CARD_CK_LEN, CARD_CK_LEN, NULL) ||
		   get_hex(r, "ik", out->ik, CARD_IK_LEN, CARD_IK_LEN, NULL)) {
		err = CARD_E_PROTOCOL;
	}
	json_object_put(r);
	if (err == CARD_E_PROTOCOL) {
		card_aka_wipe(out);
		detail(w, "aka answered without a valid RES/CK/IK or AUTS");
	}
	return err;
}

static void w_close(struct card *c)
{
	struct card_wwand *w = (struct card_wwand *)c;

	if (w->curl)
		curl_easy_cleanup(w->curl);
	curl_slist_free_all(w->headers);
	if (w->password) {
		explicit_bzero(w->password, strlen(w->password));
		free(w->password);
	}
	free(w->url);
	free(w->modem);
	free(w->username);
	explicit_bzero(w, sizeof(*w));
	free(w);
}

static const struct card_ops ops = {
	.identity = w_identity,
	.aka = w_aka,
	.close = w_close,
};

struct card *card_wwand_open(const struct card_conf *conf, const char *rest, int *err)
{
	struct card_wwand *w;
	const char *hash, *m;

	*err = CARD_E_CONFIG;
	hash = strchr(rest, '#');
	m = hash ? strstr(hash, "modem=") : NULL;
	if (strncmp(rest, "https://", 8) || !m || !m[6] || !conf->username || !conf->password)
		return NULL;

	w = calloc(1, sizeof(*w));
	if (!w)
		return NULL;
	w->c.ops = &ops;
	w->url = strndup(rest, (size_t)(hash - rest));
	w->modem = strndup(m + 6, strcspn(m + 6, "&"));
	w->username = strdup(conf->username);
	w->password = strdup(conf->password);
	w->timeout = conf->session_timeout ? conf->session_timeout : 86400;
	w->pinned = conf->tls_sha256 && conf->tls_sha256[0];
	if (!w->url || !w->modem || !w->username || !w->password ||
	    (w->pinned && pin_parse(conf->tls_sha256, w->pin) < 0) ||
	    !(w->curl = curl_easy_init())) {
		w_close(&w->c);
		return NULL;
	}

	/*
	 * Without a pin: libcurl's own checks, CA store and host name, on.
	 *
	 * With one, the pin replaces the CA and the host name. VERIFYPEER off: curl then
	 * loads no CA store (a host without ca-certificates works), and our
	 * SSL_CTX callback, which needs libcurl's OpenSSL flavour, sets
	 * SSL_VERIFY_PEER with verify_cb, so a mismatch aborts the handshake.
	 * Every setting is checked: a libcurl that ignored the callback would
	 * accept any certificate. post() also checks that the pin was seen.
	 */
	w->headers = curl_slist_append(NULL, "Content-Type: application/json");
	{
		const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);

		if (w->pinned && (!vi || !vi->ssl_version || strncmp(vi->ssl_version, "OpenSSL", 7))) {
			detail(w, "libcurl is not built with OpenSSL: the certificate pin needs it");
			w_close(&w->c);
			return NULL;
		}
	}
	if (!w->headers ||
	    curl_easy_setopt(w->curl, CURLOPT_URL, w->url) ||
	    curl_easy_setopt(w->curl, CURLOPT_PROTOCOLS_STR, "https") ||
	    curl_easy_setopt(w->curl, CURLOPT_REDIR_PROTOCOLS_STR, "https") ||
	    curl_easy_setopt(w->curl, CURLOPT_FOLLOWLOCATION, 0L) ||
	    curl_easy_setopt(w->curl, CURLOPT_NOSIGNAL, 1L) ||
	    curl_easy_setopt(w->curl, CURLOPT_CONNECTTIMEOUT, 3L) ||
	    curl_easy_setopt(w->curl, CURLOPT_TIMEOUT, 10L) ||
	    curl_easy_setopt(w->curl, CURLOPT_WRITEFUNCTION, rx_cb) ||
	    curl_easy_setopt(w->curl, CURLOPT_WRITEDATA, w) ||
	    curl_easy_setopt(w->curl, CURLOPT_HTTPHEADER, w->headers) ||
	    curl_easy_setopt(w->curl, CURLOPT_SSL_SESSIONID_CACHE, 0L)) {
		w_close(&w->c);
		return NULL;
	}
	if (w->pinned
	    ? (curl_easy_setopt(w->curl, CURLOPT_SSL_VERIFYPEER, 0L) ||
	       curl_easy_setopt(w->curl, CURLOPT_SSL_VERIFYHOST, 0L) ||
	       curl_easy_setopt(w->curl, CURLOPT_SSL_CTX_FUNCTION, ssl_ctx_cb) ||
	       curl_easy_setopt(w->curl, CURLOPT_SSL_CTX_DATA, w))
	    : (curl_easy_setopt(w->curl, CURLOPT_SSL_VERIFYPEER, 1L) ||
	       curl_easy_setopt(w->curl, CURLOPT_SSL_VERIFYHOST, 2L))) {
		w_close(&w->c);
		return NULL;
	}
	*err = CARD_OK;
	return &w->c;
}
