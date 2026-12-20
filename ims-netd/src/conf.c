/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/* ims-netd's configuration (conf.h). */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "conf.h"

#define CONF_SOCKET_DEFAULT "/run/ims-netd/ctl"
#define CONF_VICI_DEFAULT "/run/charon.vici"
#define CONF_PCSCF_DIR_DEFAULT "/run/strongswan-ims/pcscf"
#define CONF_NETNS_DIR_DEFAULT "/run/netns"

static char *trim(char *s)
{
	char *e;

	while (isspace((unsigned char)*s))
		s++;
	e = s + strlen(s);
	while (e > s && isspace((unsigned char)e[-1]))
		*--e = 0;
	return s;
}

static int set_str(char *dst, size_t len, const char *v)
{
	if (strlen(v) >= len)
		return -1;
	memcpy(dst, v, strlen(v) + 1);
	return 0;
}

static int name_ok(const char *s)
{
	if (!*s)
		return 0;
	for (; *s; s++)
		if (!isalnum((unsigned char)*s) && *s != '-' && *s != '_')
			return 0;
	return 1;
}

const char *const conf_tunnel_keys[TK_COUNT] = { "epdg", "apn", "ike_proposals", "esp_proposals", "dpd" };

/* a tunnel key into the given fields: 1 taken, 0 not a tunnel key, -1 bad
 * (msg says why) */
static int tunnel_key(const char *k, const char *v, char *epdg, char *apn, char *ike, char *esp,
                      int *dpd, const char **msg)
{
	if (!strcmp(k, "epdg")) {
		if (!*v || strpbrk(v, " ,;") || set_str(epdg, 256, v))
			return *msg = "epdg: one host name or address", -1;
	} else if (!strcmp(k, "apn")) {
		if (!*v || strpbrk(v, " ,;") || set_str(apn, 64, v))
			return *msg = "apn: one identity", -1;
	} else if (!strcmp(k, "ike_proposals")) {
		if (set_str(ike, 256, v))
			return *msg = "ike_proposals too long", -1;
	} else if (!strcmp(k, "esp_proposals")) {
		if (set_str(esp, 256, v))
			return *msg = "esp_proposals too long", -1;
	} else if (!strcmp(k, "dpd")) {
		char *end;
		unsigned long t = strtoul(v, &end, 10);

		if (*end || !*v || t > 3600)
			return *msg = "dpd: seconds, 0 .. 3600", -1;
		*dpd = (int)t;
	} else {
		return 0;
	}
	return 1;
}

static int prefix_of(const char *pfx, const char *s)
{
	return *pfx && *s && !strncmp(s, pfx, strlen(pfx));
}

void conf_tunnel_effective(const struct conf *c, const struct line_conf *l,
                           const char *imsi, const char *iccid, struct tunnel_eff *e)
{
	memset(e, 0, sizeof(*e));
	snprintf(e->apn, sizeof(e->apn), "ims");
	snprintf(e->ike_proposals, sizeof(e->ike_proposals), "aes256-sha512-modp4096, default");
	e->dpd_s = 20;
	snprintf(e->origin[TK_EPDG], sizeof(e->origin[0]), "from the IMSI (TS 23.003 19.4.2.9)");
	snprintf(e->origin[TK_APN], sizeof(e->origin[0]), "default");
	snprintf(e->origin[TK_IKE], sizeof(e->origin[0]), "default");
	snprintf(e->origin[TK_ESP], sizeof(e->origin[0]), "default (strongSwan's)");
	snprintf(e->origin[TK_DPD], sizeof(e->origin[0]), "default");

#define LAYER(src, org) do { \
		if ((src)->epdg[0]) { snprintf(e->epdg, sizeof(e->epdg), "%s", (src)->epdg); \
			snprintf(e->origin[TK_EPDG], sizeof(e->origin[0]), "%s", org); } \
		if ((src)->apn[0]) { snprintf(e->apn, sizeof(e->apn), "%s", (src)->apn); \
			snprintf(e->origin[TK_APN], sizeof(e->origin[0]), "%s", org); } \
		if ((src)->ike_proposals[0]) { snprintf(e->ike_proposals, sizeof(e->ike_proposals), "%s", (src)->ike_proposals); \
			snprintf(e->origin[TK_IKE], sizeof(e->origin[0]), "%s", org); } \
		if ((src)->esp_proposals[0]) { snprintf(e->esp_proposals, sizeof(e->esp_proposals), "%s", (src)->esp_proposals); \
			snprintf(e->origin[TK_ESP], sizeof(e->origin[0]), "%s", org); } \
		if ((src)->dpd_s >= 0) { e->dpd_s = (src)->dpd_s; \
			snprintf(e->origin[TK_DPD], sizeof(e->origin[0]), "%s", org); } \
	} while (0)
	{
		char org[96];

		snprintf(org, sizeof(org), "[%s]", l->name);
		LAYER(l, org);
		for (int i = 0; i < c->n_sims; i++) {
			const struct sim_conf *sc = &c->sims[i];

			if (!prefix_of(sc->imsi, imsi) && !prefix_of(sc->iccid, iccid))
				continue;
			snprintf(org, sizeof(org), "[%s] (SIM %s %s)", sc->name, sc->imsi[0] ? "imsi" : "iccid",
				sc->imsi[0] ? sc->imsi : sc->iccid);
			LAYER(sc, org);
		}
	}
#undef LAYER
}

int conf_load(const char *path, struct conf *c, char *err, size_t errlen)
{
	char buf[1024], *line, *eq, *k, *v, *semi;
	struct line_conf *cur = NULL;
	struct sim_conf *sim = NULL;
	int in_general = 0, n = 0, cur_keys = 0;
	const char *msg;
	int r;
	FILE *f;

	memset(c, 0, sizeof(*c));
	snprintf(c->socket, sizeof(c->socket), "%s", CONF_SOCKET_DEFAULT);
	snprintf(c->vici, sizeof(c->vici), "%s", CONF_VICI_DEFAULT);
	snprintf(c->pcscf_dir, sizeof(c->pcscf_dir), "%s", CONF_PCSCF_DIR_DEFAULT);
	snprintf(c->netns_dir, sizeof(c->netns_dir), "%s", CONF_NETNS_DIR_DEFAULT);
	c->tunnel = 1;

	f = fopen(path, "re");
	if (!f) {
		snprintf(err, errlen, "%s: %s", path, strerror(errno));
		return -1;
	}
#define FAIL(...) do { \
		int _o = snprintf(err, errlen, "%s:%d: ", path, n); \
		if (_o > 0 && (size_t)_o < errlen) \
			snprintf(err + _o, errlen - (size_t)_o, __VA_ARGS__); \
		fclose(f); \
		return -1; \
	} while (0)

	while (fgets(buf, sizeof(buf), f)) {
		n++;
		if (!strchr(buf, '\n') && !feof(f))
			FAIL("line too long");
		line = trim(buf);
		if (!*line || *line == ';' || *line == '#')
			continue;

		if (*line == '[') {
			char *end = strchr(line, ']');

			if (!end || end[1])
				FAIL("bad section header");
			*end = 0;
			line = trim(line + 1);
			if (!strcmp(line, "general")) {
				in_general = 1;
				cur = NULL;
				sim = NULL;
				continue;
			}
			sim = NULL;
			cur_keys = 0;
			if (!name_ok(line) || strlen(line) >= sizeof(cur->name))
				FAIL("line name '%s': letters, digits, - and _ only", line);
			for (int i = 0; i < c->n_lines; i++)
				if (!strcmp(c->lines[i].name, line))
					FAIL("line '%s' twice", line);
			for (int i = 0; i < c->n_sims; i++)
				if (!strcmp(c->sims[i].name, line))
					FAIL("section '%s' twice", line);
			if (c->n_lines >= CONF_MAX_LINES)
				FAIL("more than %d lines", CONF_MAX_LINES);
			cur = &c->lines[c->n_lines++];
			snprintf(cur->name, sizeof(cur->name), "%s", line);
			cur->dpd_s = -1;
			in_general = 0;
			continue;
		}

		eq = strchr(line, '=');
		if (!eq)
			FAIL("expected key = value");
		*eq = 0;
		k = trim(line);
		v = eq + 1;
		/* a comment after the value: white space, then ';' */
		for (semi = v; (semi = strchr(semi, ';')); semi++)
			if (semi > v && isspace((unsigned char)semi[-1])) {
				*semi = 0;
				break;
			}
		v = trim(v);

		if (in_general) {
			if (!strcmp(k, "socket")) {
				if (*v != '/' || set_str(c->socket, sizeof(c->socket), v))
					FAIL("socket: an absolute path");
			} else if (!strcmp(k, "vici")) {
				if (*v != '/' || set_str(c->vici, sizeof(c->vici), v))
					FAIL("vici: an absolute path");
			} else if (!strcmp(k, "pcscf_dir")) {
				if (*v != '/' || set_str(c->pcscf_dir, sizeof(c->pcscf_dir), v))
					FAIL("pcscf_dir: an absolute path");
			} else if (!strcmp(k, "netns_dir")) {
				if (*v != '/' || set_str(c->netns_dir, sizeof(c->netns_dir), v))
					FAIL("netns_dir: an absolute path");
			} else if (!strcmp(k, "group")) {
				if (set_str(c->group, sizeof(c->group), v))
					FAIL("group: a group name");
			} else if (!strcmp(k, "tunnel")) {
				if (!strcmp(v, "yes"))
					c->tunnel = 1;
				else if (!strcmp(v, "no"))
					c->tunnel = 0;
				else
					FAIL("tunnel: yes or no");
			} else {
				FAIL("unknown key '%s' in [general]", k);
			}
			continue;
		}
		if (!cur && !sim)
			FAIL("'%s' outside a section", k);

		/* type = sim, the section's first key: a SIM section, not a line */
		if (!strcmp(k, "type")) {
			if (strcmp(v, "sim"))
				FAIL("type: sim (a line has no type)");
			if (!cur || cur_keys)
				FAIL("type = sim must be the section's first key");
			if (c->n_sims >= CONF_MAX_SIMS)
				FAIL("more than %d SIM sections", CONF_MAX_SIMS);
			sim = &c->sims[c->n_sims++];
			memset(sim, 0, sizeof(*sim));
			snprintf(sim->name, sizeof(sim->name), "%s", cur->name);
			sim->dpd_s = -1;
			memset(cur, 0, sizeof(*cur));
			c->n_lines--;
			cur = NULL;
			continue;
		}
		if (sim) {
			if (!strcmp(k, "imsi") || !strcmp(k, "iccid")) {
				char *dst = k[1] == 'm' ? sim->imsi : sim->iccid;
				size_t max = k[1] == 'm' ? sizeof(sim->imsi) : sizeof(sim->iccid);

				if (!*v || strspn(v, "0123456789") != strlen(v) || set_str(dst, max, v))
					FAIL("%s: digits, a prefix", k);
				continue;
			}
			r = tunnel_key(k, v, sim->epdg, sim->apn, sim->ike_proposals, sim->esp_proposals,
			               &sim->dpd_s, &msg);
			if (r < 0)
				FAIL("%s", msg);
			if (!r)
				FAIL("'%s' cannot be set per SIM", k);
			continue;
		}
		cur_keys++;
		r = tunnel_key(k, v, cur->epdg, cur->apn, cur->ike_proposals, cur->esp_proposals,
		               &cur->dpd_s, &msg);
		if (r < 0)
			FAIL("%s", msg);
		if (r)
			continue;

		if (!strcmp(k, "card")) {
			if (set_str(cur->card, sizeof(cur->card), v))
				FAIL("card too long");
		} else if (!strcmp(k, "tls_sha256")) {
			/* empty is a pin left out by mistake, not "check the CA" */
			if (!*v)
				FAIL("tls_sha256 is empty: give the fingerprint, or leave the "
					"key out for the CA store and host name check");
			if (set_str(cur->tls_sha256, sizeof(cur->tls_sha256), v))
				FAIL("tls_sha256 too long");
		} else if (!strcmp(k, "username")) {
			if (set_str(cur->username, sizeof(cur->username), v))
				FAIL("username too long");
		} else if (!strcmp(k, "password_file")) {
			if (*v != '/' || set_str(cur->password_file, sizeof(cur->password_file), v))
				FAIL("password_file: an absolute path");
		} else if (!strcmp(k, "password_credential")) {
			if (!name_ok(v) || set_str(cur->password_credential, sizeof(cur->password_credential), v))
				FAIL("password_credential: a credential name");
		} else if (!strcmp(k, "rsim_card")) {
			if (*v != '/' || set_str(cur->rsim_card, sizeof(cur->rsim_card), v))
				FAIL("rsim_card: an absolute path");
		} else if (!strcmp(k, "session_timeout")) {
			char *end;
			unsigned long t = strtoul(v, &end, 10);

			if (*end || t < 60 || t > 31536000)
				FAIL("session_timeout: seconds, 60 .. 31536000");
			cur->session_timeout = (unsigned)t;
		} else if (!strcmp(k, "password")) {
			FAIL("no password in the config: password_file or password_credential");
		} else {
			FAIL("unknown key '%s'", k);
		}
	}
	fclose(f);
#undef FAIL

	for (int i = 0; i < c->n_sims; i++)
		if (!c->sims[i].imsi[0] && !c->sims[i].iccid[0]) {
			snprintf(err, errlen, "%s: [%s] a SIM section needs imsi or iccid", path, c->sims[i].name);
			return -1;
		}

	for (int i = 0; i < c->n_lines; i++) {
		struct line_conf *l = &c->lines[i];

		if (!l->card[0]) {
			snprintf(err, errlen, "%s: [%s] has no card", path, l->name);
			return -1;
		}
		if (!strncmp(l->card, "wwand:", 6) &&
		    (!l->username[0] ||
		     (!l->password_file[0] && !l->password_credential[0]))) {
			snprintf(err, errlen, "%s: [%s] a wwand: card needs username and "
				"password_file or password_credential", path, l->name);
			return -1;
		}
	}
	return 0;
}

int conf_password(const struct line_conf *l, char *out, size_t len, char *err, size_t errlen)
{
	char path[CONF_STR + 160];
	struct stat st;
	ssize_t got;
	int fd;

	out[0] = 0;
	if (l->password_credential[0]) {
		const char *dir = getenv("CREDENTIALS_DIRECTORY");

		if (!dir) {
			snprintf(err, errlen, "[%s] password_credential without $CREDENTIALS_DIRECTORY "
				"(LoadCredential= in the unit)", l->name);
			return -1;
		}
		snprintf(path, sizeof(path), "%s/%s", dir, l->password_credential);
	} else if (l->password_file[0]) {
		snprintf(path, sizeof(path), "%s", l->password_file);
	} else {
		snprintf(err, errlen, "[%s] no password configured", l->name);
		return -1;
	}

	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) {
		snprintf(err, errlen, "%s: %s", path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) ||
	    (!l->password_credential[0] && ((st.st_mode & 077) || (st.st_uid != geteuid() && geteuid())))) {
		/* root (ims-netd -t by the admin) reads the service user's file */
		close(fd);
		snprintf(err, errlen, "%s: must be a regular file of ims-netd's user, mode 0600 or tighter", path);
		return -1;
	}
	got = read(fd, out, len - 1);
	close(fd);
	if (got <= 0 || (size_t)got >= len - 1) {
		explicit_bzero(out, len);
		snprintf(err, errlen, "%s: empty or too long", path);
		return -1;
	}
	out[got] = 0;
	while (got > 0 && (out[got - 1] == '\n' || out[got - 1] == '\r'))
		out[--got] = 0;
	if (!got) {
		snprintf(err, errlen, "%s: empty", path);
		return -1;
	}
	return 0;
}
