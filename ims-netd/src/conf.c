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

int conf_load(const char *path, struct conf *c, char *err, size_t errlen)
{
	char buf[1024], *line, *eq, *k, *v, *semi;
	struct line_conf *cur = NULL;
	int in_general = 0, n = 0;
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
				continue;
			}
			if (!name_ok(line) || strlen(line) >= sizeof(cur->name))
				FAIL("line name '%s': letters, digits, - and _ only", line);
			for (int i = 0; i < c->n_lines; i++)
				if (!strcmp(c->lines[i].name, line))
					FAIL("line '%s' twice", line);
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
		if (!cur)
			FAIL("'%s' outside a section", k);

		if (!strcmp(k, "card")) {
			if (set_str(cur->card, sizeof(cur->card), v))
				FAIL("card too long");
		} else if (!strcmp(k, "tls_sha256")) {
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
		} else if (!strcmp(k, "session_timeout")) {
			char *end;
			unsigned long t = strtoul(v, &end, 10);

			if (*end || t < 60 || t > 31536000)
				FAIL("session_timeout: seconds, 60 .. 31536000");
			cur->session_timeout = (unsigned)t;
		} else if (!strcmp(k, "epdg")) {
			if (!*v || strpbrk(v, " ,;") || set_str(cur->epdg, sizeof(cur->epdg), v))
				FAIL("epdg: one host name or address");
		} else if (!strcmp(k, "apn")) {
			if (!*v || strpbrk(v, " ,;") || set_str(cur->apn, sizeof(cur->apn), v))
				FAIL("apn: one identity");
		} else if (!strcmp(k, "ike_proposals")) {
			if (set_str(cur->ike_proposals, sizeof(cur->ike_proposals), v))
				FAIL("ike_proposals too long");
		} else if (!strcmp(k, "esp_proposals")) {
			if (set_str(cur->esp_proposals, sizeof(cur->esp_proposals), v))
				FAIL("esp_proposals too long");
		} else if (!strcmp(k, "dpd")) {
			char *end;
			unsigned long t = strtoul(v, &end, 10);

			if (*end || !*v || t > 3600)
				FAIL("dpd: seconds, 0 .. 3600");
			cur->dpd_s = (int)t;
		} else if (!strcmp(k, "password")) {
			FAIL("no password in the config: password_file or password_credential");
		} else {
			FAIL("unknown key '%s'", k);
		}
	}
	fclose(f);
#undef FAIL

	for (int i = 0; i < c->n_lines; i++) {
		struct line_conf *l = &c->lines[i];

		if (!l->card[0]) {
			snprintf(err, errlen, "%s: [%s] has no card", path, l->name);
			return -1;
		}
		if (!strncmp(l->card, "wwand:", 6) &&
		    (!l->tls_sha256[0] || !l->username[0] ||
		     (!l->password_file[0] && !l->password_credential[0]))) {
			snprintf(err, errlen, "%s: [%s] a wwand: card needs tls_sha256, username and "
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
	    (!l->password_credential[0] && ((st.st_mode & 077) || st.st_uid != geteuid()))) {
		close(fd);
		snprintf(err, errlen, "%s: must be a regular file of ours, mode 0600 or tighter", path);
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
